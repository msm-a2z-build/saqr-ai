"use client";

/* The Tool Integration Center: every tool the engine can reach, and the agents
   that declare each one.

   The registry is read from the API, which validates every agent's tool list
   against the live tool registry before it answers — a declared tool that does
   not exist lands in `problems`, and the screen shows it verbatim instead of
   quietly hiding it. */

import { useCallback, useEffect, useMemo, useState } from "react";

import { useShell } from "@/components/Shell";
import {
  ApiError,
  listAgents,
  type Agent,
} from "@/lib/api";

export default function ToolsPage() {
  const { t } = useShell();
  const [agents, setAgents] = useState<Agent[] | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const state = await listAgents();
      setAgents(state.agents);
      const raw = state.problems ?? [];
      setProblems(raw.map((problem) =>
        typeof problem === "string" ? problem : JSON.stringify(problem)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the registry");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // the tool-centric view: who declares what, built from the agents' own lists
  const toolRows = useMemo(() => {
    const map = new Map<string, { tool: string; agents: string[] }>();
    for (const agent of agents ?? []) {
      for (const entry of agent.tools) {
        if (typeof entry !== "string") continue;
        const row = map.get(entry) ?? { tool: entry, agents: [] };
        row.agents.push(agent.id);
        map.set(entry, row);
      }
    }
    return Array.from(map.values()).sort((a, b) => a.tool.localeCompare(b.tool));
  }, [agents]);

  const shown = toolRows.filter((row) =>
    !filter.trim() ? true : row.tool.toLowerCase().includes(filter.trim().toLowerCase()));

  const statusPill = (status: string) =>
    status === "active" ? "pill ok" : status === "partial" ? "pill warn" : "pill";

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("tools.title")}</h1>
          <p>{t("page.tools.sub")}</p>
        </div>
        <div className="actions">
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("tools.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      {problems.length ? (
        <div className="callout warn" style={{ marginBottom: 14 }}>
          {t("tools.problems")}: {problems.join(" · ")}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("tools.registry")}</h2>
          <span className="pill">{shown.length}</span>
          <span style={{ flex: 1 }} />
          <input
            aria-label={t("tools.filter")}
            className="ltr"
            style={{ width: 220 }}
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            placeholder={t("tools.filter")}
          />
        </div>
        <div className="body tight">
          {agents == null ? (
            <p className="empty">—</p>
          ) : shown.length === 0 ? (
            <p className="empty">{t("tools.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 220 }}>{t("tools.col.tool")}</th>
                  <th style={{ minWidth: 300 }}>{t("tools.col.agents")}</th>
                  <th style={{ width: 90 }}>{t("tools.col.count")}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((row) => (
                  <tr key={row.tool}>
                    <td className="mono ltr">{row.tool}</td>
                    <td className="mono" style={{ color: "var(--ink-2)" }}>
                      {row.agents.join(", ")}
                    </td>
                    <td className="mono">{row.agents.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="head">
          <h2>{t("tools.agents")}</h2>
          {agents ? <span className="pill">{agents.length}</span> : null}
        </div>
        <div className="body">
          {agents == null ? (
            <p className="empty">—</p>
          ) : (
            <div className="grid-2">
              {agents.map((agent) => (
                <div key={agent.id} className="regcard">
                  <div className="flex items-center gap-2" style={{ marginBottom: 8 }}>
                    <span className="pill strong">{agent.name}</span>
                    <span className={statusPill(agent.status)}>{agent.status}</span>
                    <span className="hint mono" style={{ marginInlineStart: "auto" }}>
                      {agent.role}
                    </span>
                  </div>
                  <p className="hint" dir="auto" style={{ margin: "0 0 8px" }}>
                    {agent.description}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {agent.tools.map((entry) => (
                      <span key={String(entry)} className="pill mono">
                        {String(entry)}
                      </span>
                    ))}
                  </div>
                  {agent.limits ? (
                    <p className="hint" dir="auto" style={{ margin: "8px 0 0" }}>
                      {t("tools.limits")}: {Array.isArray(agent.limits)
                        ? agent.limits.map(String).join(" · ")
                        : String(agent.limits)}
                    </p>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
