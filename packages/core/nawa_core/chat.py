"""The dashboard chat: one conversation, kept, sent to whichever model is connected.

The chat is not a second path to a provider. Every turn goes through the same gateway the rest of the
product uses, with the conversation so far as the message list, so a model swapped in the models page
answers the next turn of the same conversation without anything here changing.

Two properties this module keeps, because they are the ones a client notices:

* The history is stored before the model is called, so a reload, a restart or a provider failure
  never loses what the person typed.
* Nothing the model says runs anything. A tool call it proposes is a proposal; the gate that decides
  is the same one in front of every other action, and it is not reached from here.
"""
from __future__ import annotations

from .db.store import new_id, now
from .gateway.failover import MoveRecorder
from .gateway.messages import Message

SYSTEM = ("You are the assistant inside Saqr AI, running on the user's own machine. Answer in the "
          "language the user writes in. You can explain what the product does and read what the "
          "user shows you, but you cannot run anything: a scan or a change is proposed and a "
          "person approves it.")


class ChatError(Exception):
    """A request the chat refuses, with the status the API should answer with."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class Chat:
    """Conversations for one user, stored in the product's own database."""

    def __init__(self, db, router=None, system: str = SYSTEM) -> None:
        self.db = db
        self.router = router
        self.system = system

    # ---- threads ---------------------------------------------------------
    def threads(self, user) -> list:
        rows = self.db.conn.execute(
            "SELECT id, title, model, created_at, updated_at FROM chat_threads"
            " WHERE user_id=? ORDER BY updated_at DESC", (user.id,)).fetchall()
        out = []
        for row in rows:
            thread = dict(row)
            thread["messages"] = self._count(thread["id"])
            out.append(thread)
        return out

    def _count(self, thread_id: str) -> int:
        row = self.db.conn.execute(
            "SELECT COUNT(*) AS n FROM chat_messages WHERE thread_id=?", (thread_id,)).fetchone()
        return int(row["n"] if row else 0)

    def create(self, user, title: str = "") -> dict:
        stamp = now()
        thread_id = new_id("ct")
        self.db.conn.execute(
            "INSERT INTO chat_threads (id, user_id, title, model, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?)", (thread_id, user.id, title.strip()[:200], "", stamp, stamp))
        self.db.conn.commit()
        self.db.audit("chat.thread", thread_id, {"title": title.strip()[:200]}, user.id)
        return self.thread(user, thread_id)

    def thread(self, user, thread_id: str) -> dict:
        row = self.db.conn.execute(
            "SELECT id, title, model, created_at, updated_at FROM chat_threads"
            " WHERE id=? AND user_id=?", (thread_id, user.id)).fetchone()
        if row is None:
            raise ChatError("no such conversation", 404)
        thread = dict(row)
        thread["messages"] = self.messages(user, thread_id)
        return thread

    def messages(self, user, thread_id: str) -> list:
        rows = self.db.conn.execute(
            "SELECT id, role, content, model, ts FROM chat_messages WHERE thread_id=? AND user_id=?"
            " ORDER BY seq", (thread_id, user.id)).fetchall()
        return [dict(row) for row in rows]

    def delete(self, user, thread_id: str) -> dict:
        self.thread(user, thread_id)          # 404s when it is not this user's
        self.db.conn.execute("DELETE FROM chat_messages WHERE thread_id=? AND user_id=?",
                             (thread_id, user.id))
        self.db.conn.execute("DELETE FROM chat_threads WHERE id=? AND user_id=?",
                             (thread_id, user.id))
        self.db.conn.commit()
        self.db.audit("chat.delete", thread_id, {}, user.id)
        return {"deleted": thread_id}

    # ---- turns -----------------------------------------------------------
    def _append(self, user, thread_id: str, role: str, content: str, model: str = "") -> dict:
        message_id = new_id("cm")
        stamp = now()
        # the order of a conversation is the order it was spoken, and timestamps only reach the
        # second, so a stored position is what a reload reads back
        row = self.db.conn.execute(
            "SELECT COALESCE(MAX(seq), 0) AS n FROM chat_messages WHERE thread_id=?",
            (thread_id,)).fetchone()
        seq = int(row["n"] if row else 0) + 1
        self.db.conn.execute(
            "INSERT INTO chat_messages (id, thread_id, user_id, role, content, model, seq, ts)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (message_id, thread_id, user.id, role, content, model, seq, stamp))
        self.db.conn.execute("UPDATE chat_threads SET updated_at=? WHERE id=? AND user_id=?",
                             (stamp, thread_id, user.id))
        self.db.conn.commit()
        return {"id": message_id, "role": role, "content": content, "model": model, "ts": stamp}

    def echo(self, user, thread_id: str, text: str) -> dict:
        """Store the operator's own sentence, the way `send` stores it.

        The commander writes the sentence itself before it acts, so a reload reads the
        same conversation whether the turn was a command or a model turn.
        """
        return self._append(user, thread_id, "user", text)

    def note(self, user, thread_id: str, text: str) -> dict:
        """Store a message the machinery itself produced (a command's reply)."""
        return self._append(user, thread_id, "assistant", text)

    def history(self, user, thread_id: str) -> list:
        """The conversation as the gateway wants it: a plain message list, oldest first."""
        out = []
        if self.system:
            out.append(Message(role="system", content=self.system))
        for row in self.messages(user, thread_id):
            if row["role"] in ("user", "assistant"):
                out.append(Message(role=row["role"], content=row["content"]))
        return out

    def send(self, user, thread_id: str, text: str):
        """Store the question, stream the answer, store the answer. Yields event dicts."""
        text = str(text or "").strip()
        if not text:
            raise ChatError("message is required", 400)
        thread = self.thread(user, thread_id)
        if self.router is None:
            raise ChatError("no model is connected yet", 409)
        stored = self._append(user, thread_id, "user", text)
        yield {"event": "user", "data": {"message": stored}}
        label = self._label()
        if not thread["title"]:
            title = text.splitlines()[0][:80]
            self.db.conn.execute("UPDATE chat_threads SET title=? WHERE id=? AND user_id=?",
                                 (title, thread_id, user.id))
            self.db.conn.commit()
        messages = self.history(user, thread_id)
        yield {"event": "model", "data": {"model": label}}
        parts = []
        # every move this turn makes is shown to the reader and written to the chain: a turn that
        # was answered by another model must not be stored under the name of the one that failed
        recorder = MoveRecorder(self.router)
        moves: list[dict] = []

        def show(taken: list[dict]):
            for move in taken:
                moves.append(move)
                self.db.audit("model.failover", thread_id, move, user.id)
                yield {"event": "model.failover", "data": move}

        try:
            with recorder:
                if hasattr(self.router, "stream"):
                    for chunk in self.router.stream("work", messages, []):
                        yield from show(recorder.drain())
                        parts.append(chunk)
                        yield {"event": "delta", "data": {"text": chunk}}
                else:
                    completion = self.router.complete("work", messages, [])
                    yield from show(recorder.drain())
                    if completion.error:
                        raise RuntimeError(completion.error)
                    for index in range(0, len(completion.text), 24):
                        chunk = completion.text[index:index + 24]
                        parts.append(chunk)
                        yield {"event": "delta", "data": {"text": chunk}}
        except Exception as exc:  # noqa: BLE001 - the failure is shown, not swallowed
            answer = "".join(parts)
            for _ in show(recorder.drain()):
                pass
            if answer:
                self._append(user, thread_id, "assistant", answer, self._answered(label))
            self.db.audit("chat.error", thread_id, {"error": str(exc)[:500]}, user.id)
            yield {"event": "error", "data": {"error": str(exc)[:500]}}
            return
        for _ in show(recorder.drain()):
            pass
        answered = self._answered(label)
        answer = "".join(parts)
        stored = self._append(user, thread_id, "assistant", answer, answered)
        self.db.conn.execute("UPDATE chat_threads SET model=? WHERE id=? AND user_id=?",
                             (answered, thread_id, user.id))
        self.db.conn.commit()
        self.db.audit("chat.turn", thread_id,
                      {"model": answered, "asked": label, "moves": len(moves), "chars": len(answer)},
                      user.id)
        yield {"event": "message", "data": {"message": stored}}
        yield {"event": "done", "data": {}}

    def _answered(self, asked: str) -> str:
        """The model that really answered: the router's own record, not the head of the chain."""
        return str(getattr(self.router, "last_label", None) or asked)

    def _label(self) -> str:
        """The model that will answer, named by the brain itself rather than guessed here.

        A scripted test brain says so in its own name, so a page cannot show a real-looking answer
        that came from a script without the label giving it away.
        """
        entries = []
        if hasattr(self.router, "chain_for"):
            entries = self.router.chain_for("work")
        brains = getattr(self.router, "brains", {}) or {}
        if entries:
            out = getattr(self.router, "out_reason", None)
            for label, brain in entries:
                # a model that is out of the chain is not the one that will answer
                if out is not None and out(label) is not None:
                    continue
                return str(getattr(brain, "name", "") or label)
            label, brain = entries[0][0], entries[0][1]
            return str(getattr(brain, "name", "") or label)
        if "default" in brains:
            return str(getattr(brains["default"], "name", "") or "default")
        return "default"
