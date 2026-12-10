"use client";

/* The system shell: a real shell on the machine running this server.

   It says what it is before the first prompt, because there is no honest way to offer this quietly:
   every command runs with the full privileges of the user running the server. When the shell is
   switched off, or the server is bound beyond loopback, or this session was opened by the one-time
   link instead of the owner password, the page says exactly which of those it is and does not show a
   prompt that would fail. */

import { useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  shellHistory,
  shellState,
  stream,
  type ShellCommand,
  type ShellState,
} from "@/lib/api";

export default function ShellPage() {
  const { t } = useShell();
  const [state, setState] = useState<ShellState | null>(null);
  const [history, setHistory] = useState<ShellCommand[]>([]);
  const [line, setLine] = useState("");
  const [output, setOutput] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [cwd, setCwd] = useState("");
  const end = useRef<HTMLDivElement | null>(null);

  const load = useCallback(async () => {
    try {
      const [current, runs] = await Promise.all([shellState(), shellHistory()]);
      setState(current);
      setCwd(current.session?.cwd ?? "");
      setHistory(runs.commands);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("shell.error"));
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load]);

  const ready = Boolean(state?.enabled && state?.loopback && state?.owner && state?.password_session);

  const run = async () => {
    const text = line;
    if (!text.trim() || running) return;
    setOutput((rows) => [...rows, `${cwd} $ ${text}`]);
    setLine("");
    setRunning(true);
    setError("");
    try {
      for await (const item of stream("/api/shell/run", { command: text })) {
        if (item.event === "output") {
          setOutput((rows) => [...rows, String(item.data.text ?? "").replace(/\n$/, "")]);
        } else if (item.event === "done") {
          setCwd(String(item.data.cwd ?? cwd));
        }
      }
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("shell.error"));
    } finally {
      setRunning(false);
      end.current?.scrollIntoView({ behavior: "smooth" });
    }
  };

  const blocked = !ready && state;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("shell.title")}</h1>
          <p>{t("page.shell.sub")}</p>
        </div>
        <div className="actions">
          <Status tone={ready ? "ok" : "bad"}>
            {ready ? t("shell.ready") : t("shell.blocked")}
          </Status>
          {state ? <span className="pill mono">{state.bind_host || "127.0.0.1"}</span> : null}
        </div>
      </div>

      <div className="callout warn" style={{ marginBottom: 14 }}>
        {t("shell.warning")}
        {state ? (
          <span className="mono" dir="auto" style={{ display: "block", marginTop: 6, color: "var(--dim)" }}>
            {state.privileges} · {t("shell.bound")}: {state.bind_host || "127.0.0.1"}
          </span>
        ) : null}
      </div>

      {blocked ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {!state!.enabled
            ? t("shell.off").replace("{switch}", state!.switch)
            : !state!.loopback
              ? t("shell.not_loopback").replace("{host}", state!.bind_host)
              : !state!.owner
                ? t("shell.not_owner")
                : t("shell.needs_login")}
        </div>
      ) : null}

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <div className="cols">
        <div className="term">
          <div className="bar">
            <span
              className="lamp"
              style={{ background: ready ? "var(--ok)" : "var(--warn)" }}
              aria-hidden
            />
            <span className="mono">{cwd || "~"}</span>
            <span style={{ flex: 1 }} />
            <span className="mono">
              {running ? t("shell.running") : ready ? t("shell.ready") : t("shell.blocked")}
            </span>
          </div>
          <div className="screen">
            {output.length === 0 ? (
              <p className="hint" style={{ margin: 0 }}>
                {ready ? t("shell.hint") : t("shell.off").split(".")[0]}
              </p>
            ) : null}
            {output.map((row, index) => (
              <pre key={index}>{row}</pre>
            ))}
            <div ref={end} />
          </div>
          {ready ? (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                void run();
              }}
              className="promptline"
            >
              <span style={{ color: "var(--ink)" }}>{cwd || "~"}</span>
              <span style={{ color: "var(--dim)" }}>$</span>
              <input
                value={line}
                onChange={(event) => setLine(event.target.value)}
                placeholder={t("shell.placeholder")}
                aria-label={t("shell.placeholder")}
                autoFocus
              />
              <button className="btn mini" type="submit" disabled={running || !line.trim()}>
                {running ? t("shell.running") : t("shell.run")}
              </button>
            </form>
          ) : (
            <div className="promptline" style={{ color: "var(--dim)" }}>
              <span className="mono">{t("shell.off").split(".")[0]}.</span>
            </div>
          )}
        </div>

        <section className="panel">
          <div className="head">
            <h2>{t("shell.history")}</h2>
            <span className="pill">{history.length}</span>
          </div>
          <div className="body tight">
            {history.length === 0 ? (
              <p className="empty">{t("shell.none")}</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 26 }} />
                    <th>{t("term.commands")}</th>
                    <th>{t("shell.cwd")}</th>
                  </tr>
                </thead>
                <tbody>
                  {history.slice(0, 14).map((row) => (
                    <tr key={row.id}>
                      <td>
                        <span className={row.exit_code === 0 ? "ok" : "err"}>
                          {row.exit_code === 0 ? "✓" : "✗"}
                        </span>
                      </td>
                      <td className="mono" title={row.command} style={{ wordBreak: "break-all" }}>
                        {row.command}
                      </td>
                      <td className="mono" style={{ color: "var(--dim)", wordBreak: "break-all" }}>
                        {row.cwd}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
