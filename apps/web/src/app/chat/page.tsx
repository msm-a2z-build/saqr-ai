"use client";

/* The chat: talk to whichever model is connected, without opening a terminal.

   The conversation lives on the server, so a reload, a second tab or a restart finds it again. Every
   turn goes through the product's model gateway, which is why the model named at the top is the one
   that answers: swap the model in the models page and the next turn of this same conversation uses
   the new one. Nothing the model says runs anything. */

import { useCallback, useEffect, useRef, useState } from "react";

import { useShell } from "@/components/Shell";
import {
  ApiError,
  chatThread,
  chatThreads,
  createChatThread,
  deleteChatThread,
  stream,
  type ChatMessage,
  type ChatThread,
} from "@/lib/api";

export default function ChatPage() {
  const { t } = useShell();
  const [threads, setThreads] = useState<ChatThread[]>([]);
  const [open, setOpen] = useState<ChatThread | null>(null);
  const [draft, setDraft] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [error, setError] = useState("");
  const [model, setModel] = useState("");
  const bottom = useRef<HTMLDivElement | null>(null);

  const loadThreads = useCallback(async () => {
    try {
      const payload = await chatThreads();
      setThreads(payload.threads);
      return payload.threads;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("chat.error"));
      return [];
    }
  }, [t]);

  useEffect(() => {
    void (async () => {
      const list = await loadThreads();
      if (list.length) await select(list[0].id);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const select = async (id: string) => {
    try {
      const thread = await chatThread(id);
      setOpen(thread);
      setModel(thread.model || "");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("chat.error"));
    }
  };

  const start = async () => {
    try {
      const thread = await createChatThread("");
      setOpen(thread);
      setModel("");
      await loadThreads();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("chat.error"));
    }
  };

  const remove = async (id: string) => {
    try {
      await deleteChatThread(id);
      if (open?.id === id) setOpen(null);
      await loadThreads();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("chat.error"));
    }
  };

  const send = async () => {
    const text = draft.trim();
    if (!text || streaming) return;
    let thread = open;
    if (!thread) {
      thread = await createChatThread("");
      setOpen(thread);
    }
    const mine: ChatMessage = {
      id: `local-${Date.now()}`,
      role: "user",
      content: text,
      model: "",
      ts: new Date().toISOString(),
    };
    setOpen({ ...thread, messages: [...(thread.messages ?? []), mine] });
    setDraft("");
    setStreaming(true);
    setError("");
    let answer = "";
    try {
      for await (const item of stream(`/api/chat/threads/${thread.id}/messages`, { message: text })) {
        if (item.event === "delta") {
          answer += String(item.data.text ?? "");
          setOpen((current) =>
            current
              ? {
                  ...current,
                  messages: [
                    ...(current.messages ?? []).filter((m) => m.id !== "streaming"),
                    { id: "streaming", role: "assistant", content: answer, model, ts: "" },
                  ],
                }
              : current,
          );
        } else if (item.event === "model") {
          setModel(String(item.data.model ?? ""));
        } else if (item.event === "error") {
          setError(String(item.data.error ?? t("chat.error")));
        }
      }
      const fresh = await chatThread(thread.id);
      setOpen(fresh);
      await loadThreads();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("chat.error"));
    } finally {
      setStreaming(false);
      bottom.current?.scrollIntoView({ behavior: "smooth" });
    }
  };

  return (
    <div className="grid gap-4 md:grid-cols-[220px_1fr]">
      <aside className="space-y-2">
        <button
          onClick={() => void start()}
          className="w-full rounded border border-line px-3 py-1.5 text-sm"
        >
          {t("chat.new")}
        </button>
        <ul className="space-y-1 text-sm">
          {threads.map((thread) => (
            <li key={thread.id} className="flex items-center gap-1">
              <button
                onClick={() => void select(thread.id)}
                className={
                  "flex-1 truncate rounded px-2 py-1 text-left " +
                  (open?.id === thread.id ? "bg-emerald-500/15 text-emerald-400" : "")
                }
                title={thread.title || t("chat.untitled")}
              >
                {thread.title || t("chat.untitled")}
              </button>
              <button
                onClick={() => void remove(thread.id)}
                className="rounded px-1 text-xs text-muted"
                title={t("chat.delete")}
              >
                ×
              </button>
            </li>
          ))}
          {threads.length === 0 ? <li className="px-2 text-xs text-muted">{t("chat.none")}</li> : null}
        </ul>
      </aside>

      <section className="flex min-h-[60vh] flex-col rounded border border-line">
        <header className="flex items-center justify-between border-b border-line px-3 py-2">
          <h1 className="text-sm font-semibold">{t("chat.title")}</h1>
          <span className="text-xs text-muted">
            {model ? `${t("chat.model")}: ${model}` : t("chat.no_model")}
          </span>
        </header>

        <div className="flex-1 space-y-3 overflow-y-auto px-3 py-3 text-sm">
          {(open?.messages ?? []).length === 0 ? (
            <p className="text-muted">{t("chat.empty")}</p>
          ) : null}
          {(open?.messages ?? []).map((message) => (
            <div key={message.id} className={message.role === "user" ? "text-right" : ""}>
              <div
                className={
                  "inline-block max-w-[85%] whitespace-pre-wrap rounded px-3 py-2 " +
                  (message.role === "user"
                    ? "bg-emerald-500/10 text-emerald-100"
                    : "bg-white/5")
                }
              >
                {message.content || "…"}
              </div>
            </div>
          ))}
          <div ref={bottom} />
        </div>

        {error ? (
          <p className="mx-3 mb-2 rounded bg-red-500/10 px-3 py-2 text-xs text-red-400">{error}</p>
        ) : null}

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void send();
          }}
          className="flex gap-2 border-t border-line px-3 py-2"
        >
          <input
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            placeholder={t("chat.placeholder_ph")}
            className="flex-1 rounded border border-line bg-transparent px-3 py-1.5 text-sm"
          />
          <button
            type="submit"
            disabled={streaming || !draft.trim()}
            className="rounded border border-line px-3 py-1.5 text-sm disabled:opacity-40"
          >
            {streaming ? t("chat.sending") : t("chat.send")}
          </button>
        </form>
      </section>
    </div>
  );
}
