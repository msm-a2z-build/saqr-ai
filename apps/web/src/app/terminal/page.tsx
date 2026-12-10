"use client";

/* The terminal: the product's own command line, in the page.

   It runs the same commands the CLI has, as a child process of the dashboard, and the command list
   is read from the CLI's own parser, so a command that is missing here is missing there too. This is
   not a system shell: it cannot run anything that is not a product command, and every command keeps
   the scope checks and approval prompts it has in a terminal. */

import { useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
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
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("term.title")}</h1>
          <p>{t("page.term.sub")}</p>
        </div>
        <div className="actions">
          <Status tone={running ? "acc" : "neutral"}>
            {running ? t("term.running") : t("chat.idle")}
          </Status>
          <button className="btn ghost" onClick={() => void load()}>
            {t("ui.reload")}
          </button>
        </div>
      </div>

      <div className="cols">
        <div className="term">
          <div className="bar">
            <span className="lamp" aria-hidden />
            <span className="mono">saqr</span>
            <span style={{ flex: 1 }} />
            <span>{commands.length} {t("term.commands")}</span>
          </div>
          <div className="screen">
            {output.length === 0 ? (
              <p className="hint" style={{ margin: 0 }}>
                {t("term.hint")}
              </p>
            ) : (
              output.map((row, index) => <pre key={index}>{row}</pre>)
            )}
            <div ref={end} />
          </div>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void run();
            }}
            className="promptline"
          >
            <span style={{ color: "var(--ink)" }}>saqr</span>
            <input
              value={line}
              onChange={(event) => setLine(event.target.value)}
              placeholder={t("term.placeholder")}
              aria-label={t("term.placeholder")}
            />
            <button className="btn mini" type="submit" disabled={running || !line.trim()}>
              {running ? t("term.running") : t("term.run")}
            </button>
          </form>
          <div className="statusline">
            <span>{t("term.lead").split(".")[0]}.</span>
            <span style={{ flex: 1 }} />
            {code !== null ? (
              <span>
                {t("term.exit")}: <span className={code === 0 ? "ok" : "err"}>{code}</span>
              </span>
            ) : null}
          </div>
        </div>

        <div>
          {error ? (
            <div className="callout bad" style={{ marginBottom: 12 }}>
              {error}
            </div>
          ) : null}

          <section className="panel">
            <div className="head">
              <h2>{t("term.commands")}</h2>
              <span className="pill">{commands.length}</span>
            </div>
            <div className="body" style={{ padding: "10px 12px" }}>
              <div className="flex flex-wrap gap-1.5">
                {commands.map((command) => (
                  <button
                    key={command.name}
                    className="chip mono"
                    style={{ cursor: "pointer" }}
                    onClick={() => setLine(command.name + " ")}
                  >
                    {command.name}
                  </button>
                ))}
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="head">
              <h2>{t("term.history")}</h2>
            </div>
            <div className="body tight">
              {history.length === 0 ? (
                <p className="empty">{t("term.none")}</p>
              ) : (
                <table className="table">
                  <tbody>
                    {history.slice(0, 10).map((row) => (
                      <tr key={row.id}>
                        <td style={{ width: 26 }}>
                          <span className={row.exit_code === 0 ? "ok" : "err"}>
                            {row.exit_code === 0 ? "✓" : "✗"}
                          </span>
                        </td>
                        <td className="mono" title={row.command} style={{ wordBreak: "break-all" }}>
                          {row.command}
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
    </div>
  );
}
