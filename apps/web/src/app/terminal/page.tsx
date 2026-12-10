"use client";

/* The terminal: the product's own command line, in the page.

   It runs the same commands the CLI has, as a child process of the dashboard, and the command list
   is read from the CLI's own parser, so a command that is missing here is missing there too. This is
   not a system shell: it cannot run anything that is not a product command, and every command keeps
   the scope checks and approval prompts it has in a terminal. */

import { useCallback, useEffect, useRef, useState } from "react";

import { useShell } from "@/components/Shell";
import {
  ApiError,
  stream,
  terminalCommands,
  terminalHistory,
  type TerminalCommand,
  type TerminalRun,
} from "@/lib/api";

export default function TerminalPage() {
  const { t } = useShell();
  const [commands, setCommands] = useState<TerminalCommand[]>([]);
  const [history, setHistory] = useState<TerminalRun[]>([]);
  const [line, setLine] = useState("");
  const [output, setOutput] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [code, setCode] = useState<number | null>(null);
  const end = useRef<HTMLDivElement | null>(null);

  const load = useCallback(async () => {
    try {
      const [listed, runs] = await Promise.all([terminalCommands(), terminalHistory()]);
      setCommands(listed.commands);
      setHistory(runs.runs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("term.error"));
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async () => {
    const text = line.trim();
    if (!text || running) return;
    const argv = text.split(/\s+/);
    setOutput((rows) => [...rows, "$ " + text]);
    setLine("");
    setRunning(true);
    setError("");
    setCode(null);
    try {
      for await (const item of stream("/api/terminal/run", { argv })) {
        if (item.event === "output") {
          setOutput((rows) => [...rows, String(item.data.text ?? "").replace(/\n$/, "")]);
        } else if (item.event === "exit") {
          setCode(Number(item.data.code ?? 0));
        }
      }
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("term.error"));
    } finally {
      setRunning(false);
      end.current?.scrollIntoView({ behavior: "smooth" });
    }
  };

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-2xl font-semibold">{t("term.title")}</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted">{t("term.lead")}</p>
      </header>

      <div className="grid gap-4 md:grid-cols-[1fr_260px]">
        <section className="rounded border border-line">
          <div className="h-80 overflow-y-auto bg-black/40 px-3 py-2 font-mono text-xs leading-5">
            {output.length === 0 ? (
              <p className="text-muted">{t("term.hint")}</p>
            ) : (
              output.map((row, index) => (
                <pre key={index} className="whitespace-pre-wrap">
                  {row}
                </pre>
              ))
            )}
            <div ref={end} />
          </div>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void run();
            }}
            className="flex items-center gap-2 border-t border-line px-3 py-2 font-mono text-xs"
          >
            <span className="text-emerald-400">saqr</span>
            <input
              value={line}
              onChange={(event) => setLine(event.target.value)}
              placeholder={t("term.placeholder")}
              className="flex-1 bg-transparent outline-none"
            />
            <button
              type="submit"
              disabled={running || !line.trim()}
              className="rounded border border-line px-2 py-1 font-sans text-xs disabled:opacity-40"
            >
              {running ? t("term.running") : t("term.run")}
            </button>
          </form>
          {code !== null ? (
            <p className="border-t border-line px-3 py-1 text-xs text-muted">
              {t("term.exit")}: {code}
            </p>
          ) : null}
        </section>

        <aside className="space-y-3 text-xs">
          {error ? (
            <p className="rounded bg-red-500/10 px-3 py-2 text-red-400">{error}</p>
          ) : null}
          <div>
            <p className="mb-1 font-semibold">{t("term.commands")}</p>
            <ul className="space-y-0.5 font-mono">
              {commands.map((command) => (
                <li key={command.name}>
                  <button
                    className="rounded px-1 hover:text-emerald-400"
                    onClick={() => setLine(command.name + " ")}
                  >
                    {command.name}
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <p className="mb-1 font-semibold">{t("term.history")}</p>
            <ul className="space-y-0.5 font-mono text-muted">
              {history.slice(0, 12).map((row) => (
                <li key={row.id} className="truncate" title={row.command}>
                  {row.exit_code === 0 ? "✓" : "✗"} {row.command}
                </li>
              ))}
              {history.length === 0 ? <li>{t("term.none")}</li> : null}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
