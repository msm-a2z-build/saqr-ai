"use client";

/* The chat: talk to whichever model is connected, without opening a terminal.

   The conversation lives on the server, so a reload, a second tab or a restart finds it again. Every
   turn goes through the product's model gateway, which is why the model named at the top is the one
   that answers: swap the model in the models page and the next turn of this same conversation uses
   the new one. Nothing the model says runs anything. */

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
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

  const messages = open?.messages ?? [];

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("chat.title")}</h1>
          <p>{t("page.chat.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill mono">
            {model ? `${t("chat.model")} · ${model}` : t("chat.no_model")}
          </span>
        </div>
      </div>

      <div className="chatgrid">
        <section className="panel" style={{ display: "flex", flexDirection: "column" }}>
          <div className="head">
            <h2>{t("chat.threads")}</h2>
            <span className="pill">{threads.length}</span>
          </div>
          <div className="chatlist">
            <button className="btn ghost new" onClick={() => void start()}>
              + {t("chat.new")}
            </button>
            {threads.length === 0 ? (
              <p className="hint" style={{ padding: "6px 4px" }}>
                {t("chat.none")}
              </p>
            ) : (
              <div className="threads">
                {threads.map((thread) => (
                  <div key={thread.id} className="flex items-center gap-1">
                    <button
                      onClick={() => void select(thread.id)}
                      className={"thread" + (open?.id === thread.id ? " on" : "")}
                      title={thread.title || t("chat.untitled")}
                    >
                      <span className="name" dir="auto">{thread.title || t("chat.untitled")}</span>
                    </button>
                    <button
                      onClick={() => void remove(thread.id)}
                      className="toggle"
                      title={t("chat.delete")}
                      aria-label={t("chat.delete")}
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="panel chatmain">
          <div className="head">
            <h2 dir="auto">{open?.title || t("chat.untitled")}</h2>
            <span className="flex items-center gap-1.5">
              <span className="pill">{open ? open.id.slice(0, 12) : "—"}</span>
              <Status tone={streaming ? "acc" : "neutral"}>
                {streaming ? t("chat.streaming") : t("chat.idle")}
              </Status>
            </span>
          </div>

          {!model || model.startsWith("scripted") ? (
            <div className="callout warn" style={{ margin: "12px 18px 0" }}>
              {t("chat.no_model.banner")}{" "}
              <Link href="/models/">{t("nav.models")} <span className="arrow">→</span></Link>
            </div>
          ) : null}

          <div className="bubbles">
            {messages.length === 0 ? (
              <div>
                <p className="hint">{t("chat.empty")}</p>
                <div className="card" style={{ margin: "10px 4px", padding: "14px 16px" }}>
                  <p className="hint" style={{ marginBottom: 8 }}>{t("chat.commands_title")}</p>
                  <ul style={{ margin: 0, paddingInlineStart: 18, lineHeight: 1.9 }}>
                    <li dir="auto"><code>التارجت: example.com ابدأ</code> — {t("chat.command_start").split("— ")[1]}</li>
                    <li dir="auto"><code>ابدأ المسار</code> — {t("chat.command_walk").split("— ")[1]}</li>
                    <li dir="auto"><code>فين وصلت</code> — {t("chat.command_status").split("— ")[1]}</li>
                    <li dir="auto"><code>التقرير</code> — {t("chat.command_report").split("— ")[1]}</li>
                    <li dir="auto"><code>وقّف</code> — {t("chat.command_stop").split("— ")[1]}</li>
                  </ul>
                </div>
              </div>
            ) : null}
            {messages.map((message) => (
              <div
                key={message.id}
                className={"bubble" + (message.role === "user" ? " me" : "")}
              >
                <div className="who">
                  {message.role === "user" ? t("chat.you") : message.model || t("chat.model")}
                </div>
                <div className="text" dir="auto">
                  {message.content || "…"}
                </div>
              </div>
            ))}
            <div ref={bottom} />
          </div>

          {error ? (
            <p className="err" style={{ padding: "0 18px 8px" }}>
              {error}
            </p>
          ) : null}

          <form
            onSubmit={(event) => {
              event.preventDefault();
              void send();
            }}
            className="composer"
          >
            <input
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              placeholder={t("chat.placeholder_ph")}
              aria-label={t("chat.placeholder_ph")}
            />
            <button className="btn" type="submit" disabled={streaming || !draft.trim()}>
              {streaming ? t("chat.sending") : t("chat.send")}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
