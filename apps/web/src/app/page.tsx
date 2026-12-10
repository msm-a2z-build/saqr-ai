"use client";

/* The dashboard: one place to start a run, talk to the engine, and read what it did.
   The numbers at the top are counted from the run list the server returned, not written by hand,
   so a screen with no runs says zero rather than showing a sample. */

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import type { Key } from "@/lib/i18n";
import { ApiError, createRun, listRuns, streamChat, type Run } from "@/lib/api";

function toneFor(status: string) {
  if (status === "completed" || status === "done") return "ok" as const;
  if (status === "running" || status === "queued") return "acc" as const;
  if (status === "failed" || status === "error") return "bad" as const;
  return "neutral" as const;
}

export default function DashboardPage() {
  const { t } = useShell();
  const [runs, setRuns] = useState<Run[]>([]);
  const [goal, setGoal] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const goalInput = useRef<HTMLInputElement | null>(null);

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

  const running = runs.filter((run) => run.status === "running" || run.status === "queued").length;
  const done = runs.filter((run) => run.status === "completed").length;
  const failed = runs.filter((run) => run.status === "failed" || run.status === "error").length;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("nav.dashboard")}</h1>
          <p>{t("page.dashboard.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill mono">{runs.length} {t("dash.stat.runs")}</span>
        </div>
      </div>

      <div className="grid-4" style={{ marginBottom: 14 }}>
        <div className="stat">
          <div className="k">{t("dash.stat.runs")}</div>
          <div className="v">{runs.length}</div>
          <div className="sub">{t("dash.sub.runs")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.stat.running")}</div>
          <div className="v">{running}</div>
          <div className="sub">{t("dash.sub.running")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.stat.done")}</div>
          <div className="v">{done}</div>
          <div className="sub">{t("dash.sub.done")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.stat.failed")}</div>
          <div className="v">{failed}</div>
          <div className="sub">{t("dash.sub.failed")}</div>
        </div>
      </div>

      <div className="cols">
        <div>
          <section className="panel">
            <div className="head">
              <h2>{t("runs.new")}</h2>
              <span className="pill">{t("ui.goal")}</span>
            </div>
            <div className="body">
              <form onSubmit={submit}>
                <label htmlFor="goal">{t("runs.goal")}</label>
                <div className="flex gap-2">
                  <input
                    id="goal"
                    ref={goalInput}
                    value={goal}
                    onChange={(event) => setGoal(event.target.value)}
                    placeholder={t("runs.goal.ph")}
                  />
                  <button className="btn" type="submit" disabled={creating}>
                    {creating ? t("runs.creating") : t("runs.create")}
                  </button>
                </div>
              </form>
              {error ? <p className="err" style={{ marginTop: 8 }}>{error}</p> : null}
            </div>
          </section>

          <section className="panel">
            <div className="head">
              <h2>{t("dash.recent")}</h2>
              <Link className="hint" href="/console/">
                {t("nav.console")} <span className="arrow">→</span>
              </Link>
            </div>
            <div className="body tight">
              {runs.length === 0 ? (
                <p className="empty">{t("dash.none")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("ui.goal")}</th>
                      <th>{t("ui.status")}</th>
                      <th>{t("ui.id")}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td dir="auto">
                          <Link href={`/run/?id=${encodeURIComponent(run.id)}`}>{run.goal}</Link>
                        </td>
                        <td>
                          <Status tone={toneFor(run.status)}>{run.status}</Status>
                        </td>
                        <td className="mono" style={{ color: "var(--dim)" }}>
                          {run.id.slice(0, 12)}
                        </td>
                        <td style={{ textAlign: "end" }}>
                          <Link className="btn mini" href={`/run/?id=${encodeURIComponent(run.id)}`}>
                            {t("ui.open")}
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </section>
        </div>

        <ChatCard onFinished={load} />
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
    <section className="panel">
      <div className="head">
        <h2>{t("chat.title")}</h2>
        <span className="flex items-center gap-1.5">
          {model ? <span className="pill mono">{model}</span> : null}
          <Status tone={state === "streaming" ? "acc" : state === "failed" ? "bad" : "neutral"}>
            {t(("chat." + state) as Key)}
          </Status>
        </span>
      </div>
      <div className="body">
        <form onSubmit={send}>
          <label htmlFor="message">{t("chat.placeholder")}</label>
          <textarea
            id="message"
            rows={3}
            dir="auto"
            value={message}
            onChange={(event) => setMessage(event.target.value)}
            placeholder={t("chat.placeholder")}
          />
          <div className="flex gap-2" style={{ marginTop: 8 }}>
            <button className="btn ghost" type="submit" disabled={state === "streaming"}>
              {t("chat.send")}
            </button>
            {state === "streaming" ? (
              <button className="btn ghost" type="button" onClick={stop}>
                {t("chat.stop")}
              </button>
            ) : null}
            <span style={{ flex: 1 }} />
            <Link className="btn ghost" href="/chat/">
              {t("nav.chat")} <span className="arrow">→</span>
            </Link>
          </div>
        </form>
        {answer ? (
          <div className="out" dir="auto">
            {answer}
          </div>
        ) : (
          <p className="hint" style={{ marginTop: 10 }}>
            {t("chat.empty")}
          </p>
        )}
        {error ? <p className="err">{error}</p> : null}
      </div>
    </section>
  );
}
