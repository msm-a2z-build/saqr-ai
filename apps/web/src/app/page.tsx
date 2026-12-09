"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { useShell } from "@/components/Shell";
import type { Key } from "@/lib/i18n";
import { ApiError, createRun, listRuns, streamChat, type Run } from "@/lib/api";

export default function DashboardPage() {
  const { t } = useShell();
  const [runs, setRuns] = useState<Run[]>([]);
  const [goal, setGoal] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const payload = await listRuns();
      setRuns(payload.runs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the runs");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!goal.trim()) {
      setError(t("runs.goal.required"));
      return;
    }
    setCreating(true);
    setError("");
    try {
      const created = await createRun(goal.trim());
      setGoal("");
      await load();
      window.location.assign(`/run/?id=${encodeURIComponent(created.run.id)}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not create the run");
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="wrap">
      <h1>{t("nav.dashboard")}</h1>
      <p className="lead">{t("runs.goal")}</p>

      <div className="card">
        <div className="step">
          <span className="num">1</span>
          <p className="section-title">{t("runs.new")}</p>
        </div>
        <form onSubmit={submit}>
          <label htmlFor="goal">{t("runs.goal")}</label>
          <input
            id="goal"
            value={goal}
            onChange={(event) => setGoal(event.target.value)}
            placeholder={t("runs.goal.ph")}
          />
          <button className="btn block" type="submit" disabled={creating}>
            {creating ? t("runs.creating") : t("runs.create")}
          </button>
        </form>
        {error ? <p className="err">{error}</p> : null}
      </div>

      <ChatCard onFinished={load} />

      <div className="card">
        <h2 className="plain">{t("runs.mine")}</h2>
        {runs.length === 0 ? (
          <p className="hint">{t("runs.empty")}</p>
        ) : (
          <ul className="list">
            {runs.map((run) => (
              <li key={run.id}>
                <Link href={`/run/?id=${encodeURIComponent(run.id)}`} dir="auto">
                  {run.goal}
                </Link>
                <span className="pill">{run.status}</span>
                <span className="pill ltr">{run.id.slice(0, 14)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function ChatCard({ onFinished }: { onFinished: () => Promise<void> }) {
  const { t } = useShell();
  const [message, setMessage] = useState("");
  const [answer, setAnswer] = useState("");
  const [model, setModel] = useState("");
  const [state, setState] = useState<"idle" | "streaming" | "finished" | "stopped" | "failed">("idle");
  const [error, setError] = useState("");
  const abort = useRef<AbortController | null>(null);

  const send = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!message.trim() || state === "streaming") return;
    const controller = new AbortController();
    abort.current = controller;
    setAnswer("");
    setError("");
    setModel("");
    setState("streaming");
    try {
      for await (const chunk of streamChat(message.trim(), controller.signal)) {
        if (chunk.event === "model") setModel(String(chunk.data.model ?? ""));
        else if (chunk.event === "delta") setAnswer((current) => current + String(chunk.data.text ?? ""));
        else if (chunk.event === "error") setError(String(chunk.data.error ?? "the stream reported an error"));
      }
      setState((current) => (current === "streaming" ? "finished" : current));
    } catch (err) {
      if (controller.signal.aborted) {
        setState("stopped");
      } else {
        setState("failed");
        setError(err instanceof ApiError ? err.message : "the stream failed");
      }
    } finally {
      abort.current = null;
      await onFinished();
    }
  };

  const stop = () => {
    abort.current?.abort();
    setState("stopped");
  };

  return (
    <div className="card">
      <div className="step">
        <span className="num">2</span>
        <p className="section-title">{t("chat.title")}</p>
        <span className="flex-1" />
        <span className="pill">{t(("chat." + state) as Key)}</span>
        {model ? <span className="pill ltr">{model}</span> : null}
      </div>
      <form onSubmit={send}>
        <label htmlFor="message">{t("chat.placeholder")}</label>
        <textarea
          id="message"
          rows={2}
          value={message}
          onChange={(event) => setMessage(event.target.value)}
          placeholder={t("chat.placeholder")}
        />
        <div className="flex gap-2 mt-2.5">
          <button className="btn" type="submit" disabled={state === "streaming"}>
            {t("chat.send")}
          </button>
          {state === "streaming" ? (
            <button className="btn ghost" type="button" onClick={stop}>
              {t("chat.stop")}
            </button>
          ) : null}
        </div>
      </form>
      <pre className="out">{answer}</pre>
      {error ? <p className="err">{error}</p> : null}
    </div>
  );
}
