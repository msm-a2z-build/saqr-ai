"""The commander: the person's own sentence in the chat that starts the work.

The rule this module exists to keep, stated once and enforced everywhere: nothing the
MODEL says starts anything. A run is started by the operator's own sentence —
«التارجت: example.com ابدأ» — and the model the operator connected (a paid one, a
free one, or a local one) is the intelligence that then plans and drives the
engagement through the brain loop, inside a signed scope, with every stop recorded.

This is what makes the product not "a tool you give a command and it blindly runs":
the sentence only opens the gate; from there the model reasons round by round —
plan, act, verify — and the machinery around it (scope, policy, egress, evidence,
the account gate) stays exactly as strict as it is for every other entry point.

Commands it understands (Arabic first, English accepted the same way):

  start    «التارجت: example.com ابدأ»  ·  «ابدأ على example.com»  ·  "target: example.com start"
  walk     «ابدأ المسار» · «امشي المسار example.com» · "walk example.com" — the 800+ step
           methodology chain, code understanding first
  status   «فين وصلت» · «الحالة» · "status"
  stop     «وقّف» · «أوقف» · "stop"
  report   «التقرير» · "report"
  accounts «حساب: Cookie: session=...» — the answer to a run that stopped for an account
  confirm  «موافق» — the word that turns the pending authorization ask into a signed scope
  help     «مساعدة» · "help"

An authorization asked here is named: the scope records who confirmed it (the signed-in
account), from which thread, and over which host — an authorization nobody can pretend
came from someone else.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .db.scopes import ScopeStore
from .security.sessions import REDACTED_HEADERS

#: the marker a pending authorization ask carries inside the thread, so «موافق»
#: can find what it confirms — the thread's own history is the pending state
ASK_MARKER = "[authorization-needed: {host}]"
KIND_MARKER = "[ask-kind: {kind}]"
RUN_MARKER = "[run: {run_id}]"

#: the methods a chat-created engagement scope allows: the engine needs more than
#: GET/HEAD to actually test (POST for forms, OPTIONS for preflight reading)
ENGAGEMENT_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

#: how long a scope confirmed in chat stays valid
DEFAULT_WINDOW_MINUTES = 120


class CommandError(Exception):
    """A command that cannot be carried out, with the reason already in the operator's language."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass
class Command:
    kind: str                      # start | walk | status | stop | report | accounts | confirm | help | none
    target: str = ""
    raw: str = ""

    @property
    def is_command(self) -> bool:
        return self.kind != "none"


# ---- text understanding ------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"(?:\b(?:\d{1,3}\.){3}\d{1,3}\b)"                                  # an IPv4 literal
    r"|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?"      # a dotted name
    r"|localhost(?::\d+)?",
    re.IGNORECASE,
)

_START_VERBS = ("ابدأ", "ابدئي", "ابدأ", "هاجم", "افحص", "فحص", "اختبر", "شغل",
                "start", "begin", "scan", "attack", "test", "run", "engage")
_WALK_WORDS = ("المسار", "امشي", "المشوار", "امش", "walk", "chain", "methodology")
_STATUS_WORDS = ("فين وصلت", "وصلت فين", "الحاله", "الحالة", "الوضع", "اين وصلت",
                 "أين وصلت", "status", "state", "progress")
_STOP_WORDS = ("وقّف", "وقف", "أوقف", "اوقف", "ايقف", "إيقاف", "الغَ", "الغاء",
               "الغاء التشغيل", "stop", "cancel", "halt", "abort")
_REPORT_WORDS = ("التقرير", "تقرير", "هات التقرير", "report", "summary")
_CONFIRM_WORDS = ("موافق", "أوافق", "اوافق", "تمام صرح", "نعم", "ايوة صرح",
                  "yes authorize", "authorize", "approved", "confirm")
_HELP_WORDS = ("مساعدة", "مساعده", "امر ايه", "تعمل ايه", "تقدر تعمل ايه",
               "help", "commands", "what can you do")
_ACCOUNT_WORDS = ("حساب", "حسابات", "account", "accounts", "credentials", "session")


def extract_target(text: str) -> str:
    """The first thing in the sentence that looks like a target, host part only."""
    for pattern in (_URL_RE, _HOST_RE):
        found = pattern.search(text or "")
        if found:
            raw = found.group(0).rstrip(".,،;")
            host = raw.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip(" .")
            if host:
                return host.lower()
    return ""


def _has(text: str, words: tuple) -> bool:
    lowered = (text or "").lower()
    return any(word in lowered for word in words)


def _is_short(text: str) -> bool:
    """A confirm word is a word, not a sentence: «موافق» confirms, a paragraph does not."""
    return len((text or "").strip()) <= 24


def parse(text: str) -> Command:
    """One sentence in, one command out. A sentence that is none of these is a chat turn."""
    raw = str(text or "").strip()
    if not raw:
        return Command("none", raw=raw)
    target = extract_target(raw)
    if _has(raw, _CONFIRM_WORDS) and _is_short(raw):
        return Command("confirm", target=target, raw=raw)
    if _has(raw, _STOP_WORDS) and not _has(raw, _START_VERBS):
        return Command("stop", target=target, raw=raw)
    if _has(raw, _WALK_WORDS):
        return Command("walk", target=target, raw=raw)
    if _has(raw, _START_VERBS) and target:
        return Command("start", target=target, raw=raw)
    # «التارجت example.com» with no verb still names the work: a start, not a chat turn
    if "التارجت" in raw or "target" in raw.lower():
        if target:
            return Command("start", target=target, raw=raw)
    if _looks_like_accounts(raw):
        return Command("accounts", target=target, raw=raw)
    if _has(raw, _STATUS_WORDS):
        return Command("status", target=target, raw=raw)
    if _has(raw, _REPORT_WORDS):
        return Command("report", target=target, raw=raw)
    if _has(raw, _HELP_WORDS) and _is_short(raw):
        return Command("help", raw=raw)
    return Command("none", raw=raw)


def _looks_like_user_pass(text: str) -> bool:
    """One line, one colon, no scheme, no spaces: the user:pass shape."""
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    head, sep, value = lines[0].partition(":")
    if not sep or not head or not value:
        return False
    if "//" in lines[0] or " " in head or " " in value:
        return False
    return head.lower() not in REDACTED_HEADERS


def _looks_like_accounts(text: str) -> bool:
    """The shape of an answer to a stopped run: session headers, or user:pass lines."""
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() in REDACTED_HEADERS:
            return True
        # «حساب: Cookie: ...» — the word and the header on one line
        stripped = name.strip()
        if stripped in _ACCOUNT_WORDS and sep and ":" in value:
            inner = value.partition(":")[0].strip().lower()
            if inner in REDACTED_HEADERS:
                return True
    if _has(text, _ACCOUNT_WORDS) and re.search(r"[A-Za-z-]+\s*:\s*\S+", text):
        return True
    return _looks_like_user_pass(text)


def parse_account_lines(text: str) -> list[dict]:
    """`Cookie: ...` and `Authorization: ...` lines in, session headers out. Never echoed."""
    out = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        head, _, rest = line.partition(":")
        head = head.strip()
        if head.lower() in _ACCOUNT_WORDS:          # «حساب: Cookie: session=...»
            line = rest.strip()
            head, _, rest = line.partition(":")
            head = head.strip()
        if head.lower() in REDACTED_HEADERS and rest.strip():
            out.append({"header": head, "value": rest.strip()})
    return out


# ---- the run's goal ----------------------------------------------------------

GOAL_TEMPLATE = (
    "Target: {target}\n"
    "Authorized inside the signed scope only; anything outside it is refused by the gate.\n"
    "Engagement order, and it is not negotiable:\n"
    "1. Read and understand the target's code and surface before testing anything.\n"
    "2. Map the attack surface the evidence supports, not guesses.\n"
    "3. Hunt every vulnerability family that applies: injection (SQL, command, LDAP, template), "
    "broken authentication and sessions, broken access control, XSS, SSRF, XXE, deserialization, "
    "file upload, path traversal, information disclosure, misconfiguration, rate-limit absence.\n"
    "4. Every finding is executed and confirmed by the exploit engine — never inferred, "
    "never claimed. A finding without execution proof is not a finding.\n"
    "5. When a step needs an account, stop and ask; the operator answers in the chat.\n"
    "6. Leave behind a report a bug-bounty platform would accept: severity, CWE, "
    "reproduction steps, impact, remediation.\n"
    "الهدف: اختبار شامل للتارجت المصرح به فقط، تحليل الكود أولاً، وتأكيد كل ثغرة بالتنفيذ "
    "الفعلي لا بالاستنتاج، وطلب الحسابات عند الحاجة، وتقرير نهائي جاهز للتقديم."
)


def engagement_goal(target: str) -> str:
    return GOAL_TEMPLATE.format(target=target)


def build_authorization_document(host: str, holder: str, thread_id: str,
                                 minutes: int = DEFAULT_WINDOW_MINUTES) -> dict:
    """The scope document the operator's own confirmation word produces.

    It names everything an authorization must name so nobody can pretend it came from
    someone else: the holder (the signed-in account), the thread it was typed in, the
    host, the window, and the fact that the operator's own sentence is the authority.
    """
    stamp = datetime.now(timezone.utc)
    return {
        "id": "scope-chat-" + uuid.uuid4().hex[:12],
        "name": "chat authorization: " + host,
        "kind": "web_research",
        "targets": [{"kind": "host", "pattern": host, "ports": [443, 80],
                     "methods": ENGAGEMENT_METHODS}],
        "status": "signed",
        "signed_by": holder,
        "signed_at": stamp.isoformat(),
        "expires_at": (stamp + timedelta(minutes=minutes)).isoformat(),
        "authorization": "the operator's own confirmation in chat thread " + thread_id,
        "notes": "created by the commander from the operator's own word (موافق) in the chat",
    }


# ---- the commander -----------------------------------------------------------

class Commander:
    """Turns the operator's sentence into the machinery's calls, and the machinery's
    state back into the operator's language."""

    def __init__(self, api, chat) -> None:
        self.api = api
        self.chat = chat

    # ---- entry -----------------------------------------------------------
    def handle(self, user, thread_id: str, text: str, thread_messages: list) -> list:
        """The operator's sentence handled, as chat events. Empty list: not a command."""
        command = parse(text)
        if not command.is_command:
            return []
        stored = self.chat.echo(user, thread_id, text)
        self._title(user, thread_id, text)
        try:
            reply = self._dispatch(user, thread_id, command, thread_messages)
        except CommandError as exc:
            reply = exc.message
        except Exception as exc:  # noqa: BLE001 - a failure is a reply, never a crash
            reply = ("الحكم وقف على خطأ: " + type(exc).__name__ + ": " + str(exc)[:300])
        note = self.chat.note(user, thread_id, reply)
        return [
            {"event": "user", "data": {"message": stored}},
            {"event": "message", "data": {"message": note}},
            {"event": "done", "data": {}},
        ]

    def _dispatch(self, user, thread_id: str, command: Command, thread_messages: list) -> str:
        if command.kind == "help":
            return HELP_TEXT
        if command.kind == "confirm":
            return self._confirm(user, thread_id, thread_messages)
        if command.kind == "start":
            return self._start(user, thread_id, command.target)
        if command.kind == "walk":
            return self._walk(user, thread_id, command.target, thread_messages)
        if command.kind == "status":
            return self._status(user, thread_id)
        if command.kind == "stop":
            return self._stop(user)
        if command.kind == "report":
            return self._report(user, thread_id)
        if command.kind == "accounts":
            return self._accounts(user, command.raw)
        return ""

    def _title(self, user, thread_id: str, text: str) -> None:
        thread = self.chat.thread(user, thread_id)
        if not thread["title"]:
            self.chat.db.conn.execute(
                "UPDATE chat_threads SET title=? WHERE id=? AND user_id=?",
                (text.strip().splitlines()[0][:80], thread_id, user.id))
            self.chat.db.conn.commit()

    # ---- the words the operator reads ------------------------------------
    @staticmethod
    def _no_model_reply() -> str:
        return ("مفيش موديل متوصل لسه، فمقدرش أبدأ.\n"
                "وصّل موديل الأول — حتى موديل مجاني:\n"
                "1. من شاشة الموديلات: دوس على مزود مجاني (OpenRouter المحاكمة المجانية، "
                "HuggingFace، GitHub Models، GLM) وحط المفتاح المجاني بتاعه.\n"
                "2. أو موديل محلي بدون أي مفتاح: شغّل Ollama أو LM Studio على جهازك وسيب SAQR "
                "يلاقيه لوحده.\n"
                "3. أول ما الموديل يبقى متوصل، اكتب هنا: التارجت: example.com ابدأ")

    # ---- start -----------------------------------------------------------
    def _find_scope(self, user, host: str) -> dict | None:
        """The newest usable scope row this person owns that covers the host."""
        store = ScopeStore(self.api.db)
        for row in store.registry(user):
            if row.get("status") != "signed" or not row.get("hash_matches"):
                continue
            document = row.get("document") or {}
            try:
                from .scope import Scope

                scope = Scope.from_dict(document)
            except Exception:  # noqa: BLE001 - a row that does not parse is skipped, not fatal
                continue
            covered = any(t.matches(host=host, port=443, method="GET",
                                    url="https://" + host + "/") for t in scope.targets)
            covered = covered or any(t.matches(host=host, port=80, method="GET",
                                               url="http://" + host + "/") for t in scope.targets)
            if covered:
                return row
        return None

    def _start(self, user, thread_id: str, target: str) -> str:
        if not target:
            raise CommandError("اكتب التارجت مع الأمر: التارجت: example.com ابدأ")
        if self.chat.router is None:
            return self._no_model_reply()
        scope_row = self._find_scope(user, target)
        if scope_row is None:
            return ("التارجت " + target + " مش مصرح ليه لسه، ومينفعش ألمس حاجة من غير تصريح.\n"
                    "لو عندك تصريح رسمي من صاحب التارجت، اكتب: موافق\n"
                    "وهسجّل التصريح باسم حسابك وبهوست التارجت ومدته "
                    + str(DEFAULT_WINDOW_MINUTES) + " دقيقة.\n"
                    + ASK_MARKER.format(host=target) + "\n"
                    + KIND_MARKER.format(kind="start"))
        return self._launch_brain(user, thread_id, target, scope_row)

    def _launch_brain(self, user, thread_id: str, target: str, scope_row: dict) -> str:
        document = scope_row.get("document") or {}
        if isinstance(document, str):               # a row from the store keeps JSON text
            document = json.loads(document)
        status, payload = self.api.create_run(user, {"goal": engagement_goal(target)})
        if status >= 400:
            raise CommandError("التشغيل رفض: " + json.dumps(payload, ensure_ascii=False)[:200])
        run_id = payload["run"]["id"]
        status, payload = self.api.execute_run(user, run_id, {
            "mode": "brain", "scope": document})
        if status >= 400:
            raise CommandError("محرك التشغيل رفض: " + json.dumps(payload, ensure_ascii=False)[:200])
        self.chat.db.audit("commander.start", thread_id,
                           {"run_id": run_id, "target": target,
                            "scope": scope_row.get("id")}, user_id=user.id)
        return ("يلا. العقل بيدور دلوقتي على " + target + " جوه التصريح الموقّع.\n"
                + RUN_MARKER.format(run_id=run_id) + "\n"
                "الترتيب: يقرأ ويفهم الكود والتشكيل الأول، وبعدين يجرّب كل عائلة ثغرات تنفع، "
                "وكل ثغرة تتأكد بالتنفيذ الفعلي مش بالاستنتاج.\n"
                "لو محتاج حسابات، هيقف ويقولك هنا، وإنت ترد بنفس السطر.\n"
                "تابع لحظة بلحظة من شاشة الـ Run أو التقرير النهائي بعد ما يخلص: "
                "/api/runs/" + run_id + "/report")

    # ---- the 800+ step walk ----------------------------------------------
    def _walk(self, user, thread_id: str, target: str, thread_messages: list) -> str:
        if self.chat.router is None:
            return self._no_model_reply()
        if not target:
            # «ابدأ المسار» without naming a host: the thread's last named target speaks
            target = self._last_target(thread_messages)
        if not target:
            raise CommandError("اكتب التارجت مع الأمر: امشي المسار example.com")
        scope_row = self._find_scope(user, target)
        if scope_row is None:
            return ("التارجت " + target + " مش مصرح ليه لسه.\n"
                    "لو عندك تصريح رسمي، اكتب: موافق\n"
                    + ASK_MARKER.format(host=target) + "\n"
                    + KIND_MARKER.format(kind="walk"))
        return self._launch_walk(user, thread_id, target, scope_row)

    def _last_target(self, thread_messages: list) -> str:
        """The last host this thread named: an ask marker, or an Arabic «التارجت X» line."""
        ask_re = re.compile(re.escape("[authorization-needed: ") + r"([\w.\-]+)" + re.escape("]"))
        named_re = re.compile(r"التارجت\s*[:،]?\s*([\w.\-]+\.[\w.\-]+)")
        for row in reversed(thread_messages or []):
            content = str(row.get("content", ""))
            match = ask_re.search(content)
            if match:
                return match.group(1).lower()
            match = named_re.search(content)
            if match:
                return match.group(1).lower()
        return ""

    def _launch_walk(self, user, thread_id: str, target: str, scope_row: dict) -> str:
        from ..chain import ChainRunner, ModelStepExecutor, chain_registry
        from ..chain import load_catalog

        document = scope_row.get("document") or {}
        if isinstance(document, str):
            document = json.loads(document)
        scope = None
        try:
            from .scope import Scope

            scope = Scope.from_dict(document)
        except Exception as exc:  # noqa: BLE001 - a document that does not load is a refusal
            raise CommandError("التصريح مش قابل للقراءة: " + str(exc)[:200]) from exc

        def guard(step):  # noqa: ARG001 - the check is the target's, not the step's
            try:
                scope.require_active()
                return True, ""
            except Exception as exc:  # noqa: BLE001
                return False, str(exc)

        run_id = "chain-" + uuid.uuid4().hex[:12]
        executor = ModelStepExecutor(self.chat.router)
        runner = ChainRunner(load_catalog(), executor, scope_guard=guard)
        try:
            payload = chain_registry.start(run_id, target, runner, notes="started from the chat")
        except ValueError as exc:
            raise CommandError("المسار رفض البداية: " + str(exc)[:200]) from exc
        payload["run_id"] = run_id
        self.chat.db.audit("commander.walk", thread_id,
                           {"run_id": run_id, "target": target,
                            "scope": scope_row.get("id"),
                            "plan_size": payload.get("plan_size")}, user_id=user.id)
        return ("المسار بدأ على " + target + ": "
                + str(payload.get("plan_size") or "?") + " خطوة متسلسلة، "
                "كل خطوة بتكمل اللي قبلها، والفهم بيتسجل خطوة خطوة.\n"
                + RUN_MARKER.format(run_id=run_id) + "\n"
                "لو خطوة احتاجت حسابات، المسار هيقف ويقولك، وترد هنا بالحسابات.\n"
                "تابع من شاشة المسار (Chain) لحظة بلحظة.")

    # ---- confirm ----------------------------------------------------------
    def _confirm(self, user, thread_id: str, thread_messages: list) -> str:
        host, kind = self._pending_ask(thread_messages)
        if not host:
            return ("مفيش طلب تصريح معلق هنا. اكتب الأول: التارجت: example.com ابدأ "
                    "وهسألك عن التصريح قبل أي حاجة.")
        document = build_authorization_document(host, user.email, thread_id)
        try:
            row = ScopeStore(self.api.db).save(user, document)
        except Exception as exc:  # noqa: BLE001 - a refused authorization is a reply
            return ("التصريح اترفض وما اتسجلش: " + str(exc)[:300] +
                    "\nالتارجت لازم يكون دومين أو IP حقيقي خارج الشبكات المحمية.")
        self.chat.db.audit("commander.authorize", thread_id,
                           {"host": host, "scope": row["id"]}, user_id=user.id)
        if kind == "walk" and self.chat.router is not None:
            return ("تم التصريح باسم " + user.email + " على " + host +
                    " لمدة " + str(DEFAULT_WINDOW_MINUTES) + " دقيقة.\n"
                    + self._launch_walk(user, thread_id, host, row))
        if self.chat.router is None:
            return ("التصريح اتسجل باسم " + user.email + " على " + host +
                    " لمدة " + str(DEFAULT_WINDOW_MINUTES) + " دقيقة.\n"
                    "بس لسه مفيش موديل متوصل:\n" + self._no_model_reply())
        return ("تم التصريح باسم " + user.email + " على " + host +
                " لمدة " + str(DEFAULT_WINDOW_MINUTES) + " دقيقة.\n"
                + self._launch_brain(user, thread_id, host, row))

    def _pending_ask(self, thread_messages: list) -> tuple[str, str]:
        """The newest authorization ask in this thread, as (host, kind)."""
        ask_re = re.compile(re.escape("[authorization-needed: ") + r"([\w.\-]+)" +
                            re.escape("]"))
        kind_re = re.compile(re.escape("[ask-kind: ") + r"(\w+)" + re.escape("]"))
        for row in reversed(thread_messages or []):
            if row.get("role") != "assistant":
                continue
            match = ask_re.search(str(row.get("content", "")))
            if match:
                kind = kind_re.search(str(row.get("content", "")))
                return match.group(1), (kind.group(1) if kind else "start")
        return "", ""

    # ---- status / stop / report -------------------------------------------
    def _run_for_thread(self, user, thread_id: str, statuses: tuple = ()) -> dict | None:
        """The run this thread last named, or this person's newest one."""
        marker_re = re.compile(re.escape("[run: ") + r"([\w\-]+)" + re.escape("]"))
        for row in reversed(thread_messages_for(self.chat, user, thread_id)):
            if row.get("role") != "assistant":
                continue
            match = marker_re.search(str(row.get("content", "")))
            if match:
                try:
                    return self.api.runs.get(user, match.group(1))
                except Exception:  # noqa: BLE001 - a name that is not a run falls through
                    break
        runs = self.api.runs.list_for(user)
        for row in runs:
            if not statuses or row.get("status") in statuses:
                return row
        return None

    def _status(self, user, thread_id: str) -> str:
        run = self._run_for_thread(user, thread_id)
        if run is None:
            return ("مفيش تشغيل لسه باسمك. اكتب: التارجت: example.com ابدأ")
        return self._run_summary(user, run)

    def _run_summary(self, user, run: dict) -> str:
        run_id = run["id"]
        lines = ["التشغيل " + run_id + ": الحالة " + str(run.get("status", "?"))]
        try:
            status, detail = self.api.run_detail(user, run_id)
        except Exception as exc:  # noqa: BLE001
            return lines[0] + " (التفاصيل مش متاحة: " + str(exc)[:150] + ")"
        items = detail.get("items") or []
        summary = None
        needs = None
        for item in items:
            kind = str(item.get("kind") or "")
            if kind == "brain.summary":
                summary = item.get("payload") or item
            if kind in ("brain.needs", "orchestrator.needs"):
                needs = item.get("payload") or item
        payload = {}
        if isinstance(summary, dict):
            payload = summary.get("payload") if "payload" in summary else summary
        if isinstance(payload, dict):
            rounds = payload.get("rounds") or []
            lines.append("جولات العقل: " + str(len(rounds)))
            critical = payload.get("critical") or []
            if critical:
                lines.append("الثغرات المؤكدة بالتنفيذ: " + "؛ ".join(str(c) for c in critical[:5]))
            stopped = payload.get("stopped_because") or ""
            if stopped == "needs_account" or needs:
                lines.append("الوضع: محتاج حسابات — اكتب هنا سطر زي: "
                             "Cookie: session=القيمة")
            elif stopped:
                lines.append("وقف لأن: " + str(stopped))
        if needs and isinstance(needs, dict) and needs.get("needs"):
            lines.append("الاحتياج: " + str(needs["needs"]))
        lines.append("التقرير: /api/runs/" + run_id + "/report")
        lines.append(RUN_MARKER.format(run_id=run_id))
        return "\n".join(lines)

    def _stop(self, user) -> str:
        runs = self.api.runs.list_for(user)
        active = [row for row in runs
                  if row.get("status") in ("queued", "running", "waiting")]
        if not active:
            return "مفيش تشغيل شغال دلوقتي يقف."
        status, payload = self.api.cancel_run(user, active[0]["id"])
        if status >= 400:
            return ("الإيقاف ما نجحش: " + json.dumps(payload, ensure_ascii=False)[:200])
        return "اطلعت إشارة الإيقاف للتشغيل " + active[0]["id"] + ". المحرك بينفذها عند أول فرصة."

    def _report(self, user, thread_id: str) -> str:
        run = self._run_for_thread(user, thread_id)
        if run is None:
            return "مفيش تشغيل لسه يطلع له تقرير."
        lines = [self._run_summary(user, run)]
        try:
            _, detail = self.api.run_detail(user, run["id"])
            findings = [item for item in (detail.get("items") or [])
                        if str(item.get("kind") or "").startswith("finding")]
            if findings:
                lines.append("ملاحظات مسجلة في السجل: " + str(len(findings)))
        except Exception:  # noqa: BLE001 - the summary above still stands
            pass
        lines.append("التقرير الكامل (بالخطوات وإعادة الإنتاج): /api/runs/" + run["id"] +
                     "/report — أو زرار التقرير في شاشة الـ Runs.")
        return "\n".join(lines)

    # ---- accounts ----------------------------------------------------------
    def _accounts(self, user, text: str) -> str:
        runs = self.api.runs.list_for(user)
        waiting = next((row for row in runs if row.get("status") == "waiting"), None)
        if waiting is None:
            return ("مفيش تشغيل مستني حسابات دلوقتي. لما التشغيل يقف محتاج حسابات، "
                    "اكتب هنا سطر زي: Cookie: session=القيمة")
        pending = [row for row in self.api.approvals.pending(user)
                   if row.get("run_id") == waiting["id"]]
        if not pending:
            return ("التشغيل " + waiting["id"] + " مستني، بس مفيش طلب حساب معلق له. "
                    "شوف شاشة الموافقات.")
        approval = pending[0]
        headers = parse_account_lines(text)
        if not headers:
            if _looks_like_user_pass(text):
                return ("وصلني سطر باسم مستخدم وباسورد، بس التشغيل اللي واقف محتاج "
                        "session جاهزة مش تسجيل دخول جديد — سطر زي:\n"
                        "Cookie: session=القيمة\n"
                        "أو\nAuthorization: Bearer القيمة")
            return ("ما فهمتش شكل الحساب. اكتبه كـ header زي:\n"
                    "Cookie: session=القيمة\n"
                    "أو\nAuthorization: Bearer القيمة\n"
                    "والتوقيع بيتخزن في الخزنة وما بيتكتبش في أي سجل.")
        from .security.sessions import put

        saved = 0
        for item in headers[:5]:
            try:
                put(approval["id"], item["header"], item["value"])
                saved += 1
            except Exception as exc:  # noqa: BLE001 - a refused header is a reply
                return ("الخزنة رفضت السطر (" + item["header"] + "): " + str(exc)[:200])
        status, payload = self.api.decide_approval(user, approval["id"],
                                                   {"decision": "allow",
                                                    "note": "provided in chat"})
        if status >= 400:
            return ("الحفظ تم (" + str(saved) + " سطر) بس قرار الموافقة رفض: "
                    + json.dumps(payload, ensure_ascii=False)[:200])
        resume = payload.get("resume") or {}
        if resume.get("queued"):
            return ("استلمت الحسابات (" + str(saved) + " سطر) وخزنتها في الخزنة، "
                    "والتشغيل " + waiting["id"] + " كمّل من نفس النقطة.")
        return ("الحسابات اتخزنت، بس إعادة التشغيل ما حصلتش: "
                + str(resume.get("reason") or json.dumps(payload, ensure_ascii=False)[:200]))


def thread_messages_for(chat, user, thread_id: str) -> list:
    return chat.messages(user, thread_id)


HELP_TEXT = (
    "الأوامر اللي بفهمها (وبالعربي وإنجليزي):\n"
    "• التارجت: example.com ابدأ — أبدأ اختبار شامل على التارجت المصرح به\n"
    "• ابدأ المسار / امشي المسار example.com — مسار المنهجية الكامل (800+ خطوة متسلسلة)\n"
    "• فين وصلت — حالة التشغيل الحالي\n"
    "• التقرير — ملخص التقرير ومكانه\n"
    "• وقّف — إيقاف التشغيل الشغال\n"
    "• موافق — تأكيد التصريح لما أسألك عنه\n"
    "• Cookie: ... — رد الحسابات لما أوقف وأقول محتاج حسابات\n"
    "القواعد اللي مش بتتكسر: جوه التصريح الموقّع بس، وكل ثغرة تتأكد بالتنفيذ "
    "لا الاستنتاج، وأي حاجة محتاجة حسابات أسألك عليها الأول."
)
