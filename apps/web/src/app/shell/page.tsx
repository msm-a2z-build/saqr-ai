"use client";

/* The system shell: a real shell on the machine running this server.

   It says what it is before the first prompt, because there is no honest way to offer this quietly:
   every command runs with the full privileges of the user running the server. When the shell is
   switched off, or the server is bound beyond loopback, or this session was opened by the one-time
   link instead of the owner password, the page says exactly which of those it is and does not show a
   prompt that would fail. */

import { useCallback, useEffect, useRef, useState } from "react";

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

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-2xl font-semibold">{t("shell.title")}</h1>
        <p className="mt-1 max-w-3xl text-sm text-amber-400">{t("shell.warning")}</p>
        {state ? (
          <p className="mt-1 max-w-3xl text-xs text-muted">
            {state.privileges} · {t("shell.bound")}: {state.bind_host || "127.0.0.1"}
          </p>
        ) : null}
      </header>

      {!ready && state ? (
        <p className="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-300">
          {!state.enabled
            ? t("shell.off").replace("{switch}", state.switch)
            : !state.loopback
              ? t("shell.not_loopback").replace("{host}", state.bind_host)
              : !state.owner
                ? t("shell.not_owner")
                : t("shell.needs_login")}
        </p>
      ) : null}

      {error ? (
        <p className="rounded bg-red-500/10 px-3 py-2 text-sm text-red-400">{error}</p>
      ) : null}

      {ready ? (
        <section className="rounded border border-line">
          <div className="h-80 overflow-y-auto bg-black/50 px-3 py-2 font-mono text-xs leading-5">
            {output.length === 0 ? <p className="text-muted">{t("shell.hint")}</p> : null}
            {output.map((row, index) => (
              <pre key={index} className="whitespace-pre-wrap">
                {row}
              </pre>
            ))}
            <div ref={end} />
          </div>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void run();
            }}
            className="flex items-center gap-2 border-t border-line px-3 py-2 font-mono text-xs"
          >
            <span className="text-emerald-400">{cwd || "~"}</span>
            <span className="text-muted">$</span>
            <input
              value={line}
              onChange={(event) => setLine(event.target.value)}
              placeholder={t("shell.placeholder")}
              className="flex-1 bg-transparent outline-none"
              autoFocus
            />
            <button
              type="submit"
              disabled={running || !line.trim()}
              className="rounded border border-line px-2 py-1 font-sans text-xs disabled:opacity-40"
            >
              {running ? t("shell.running") : t("shell.run")}
            </button>
          </form>
        </section>
      ) : null}

      <div className="text-xs">
        <p className="mb-1 font-semibold">{t("shell.history")}</p>
        <ul className="space-y-0.5 font-mono text-muted">
          {history.slice(0, 10).map((row) => (
            <li key={row.id} className="truncate" title={`${row.cwd} · ${row.command}`}>
              {row.exit_code === 0 ? "✓" : "✗"} {row.cwd} · {row.command}
            </li>
          ))}
          {history.length === 0 ? <li>{t("shell.none")}</li> : null}
        </ul>
      </div>
    </div>
  );
}
