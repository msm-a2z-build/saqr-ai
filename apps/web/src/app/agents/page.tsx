"use client";

/* The agent command center: the agent registry as the registry states it.

   Agents are filtered by the status the registry gives them — the filter options
   are the statuses the registry actually uses, not a list we invented. A registry
   that reports problems about itself shows them in a banner above its agents,
   each problem in its own words. A missing problems key is simply no problems. */

import { useCallback, useEffect, useMemo, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import { ApiError, listAgents, type Agent } from "@/lib/api";

/* a tool may be named as a string or as a record; both render as a chip */
const chipText = (item: string | Record<string, unknown>) =>
  typeof item === "string"
    ? item
    : String(
        (item as { name?: unknown }).name ??
          (item as { id?: unknown }).id ??
          JSON.stringify(item),
      );

/* a problem may be a sentence or a record; both are shown in their own words */
const problemText = (item: string | Record<string, unknown>) =>
  typeof item === "string"
    ? item
    : String(
        (item as { message?: unknown }).message ??
          (item as { detail?: unknown }).detail ??
          (item as { error?: unknown }).error ??
          JSON.stringify(item),
      );

/* limits are a paragraph, or a list of paragraphs */
const limitLines = (value: string | (string | Record<string, unknown>)[]) => {
  if (typeof value === "string") return value.trim() ? [value] : [];
  return value.map((item) => chipText(item)).filter(Boolean);
};

const statusTone = (status: string) =>
  status === "active" ? "ok" : status === "partial" ? "acc" : "neutral";

export default function AgentsPage() {
  const { t } = useShell();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [problems, setProblems] = useState<(string | Record<string, unknown>)[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const payload = await listAgents();
      setAgents(payload.agents);
      // the registry may or may not publish its problems; absence means none
      setProblems(payload.problems ?? []);
    } catch (err) {
      setAgents([]);
      setProblems([]);
      setError(err instanceof ApiError ? err.message : "could not read the agent registry");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const statuses = useMemo(
    () => Array.from(new Set(agents.map((agent) => agent.status))).sort(),
    [agents],
  );

  const shown = filter ? agents.filter((agent) => agent.status === filter) : agents;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("agents.title")}</h1>
          <p>{t("page.agents.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill">{agents.length}</span>
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("agents.reload")}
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
          <strong>{t("agents.problems")}</strong>
          <ul style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
            {problems.map((item, index) => (
              <li key={index} dir="auto">
                {problemText(item)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("nav.agents")}</h2>
          <div className="flex items-center gap-2">
            <select
              aria-label={t("ui.status")}
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
              style={{ width: 180 }}
            >
              <option value="">{t("agents.all")}</option>
              {statuses.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
            <span className="pill">{shown.length}</span>
          </div>
        </div>
        <div className="body">
          {agents.length === 0 && !busy ? (
            <p className="empty">{t("agents.empty")}</p>
          ) : null}

          {agents.length > 0 && shown.length === 0 ? (
            <p className="empty">—</p>
          ) : null}

          {shown.map((agent) => {
            const limits = limitLines(agent.limits ?? "");
            return (
              <section className="card" key={agent.id}>
                <div className="flex flex-wrap items-center gap-2" style={{ marginBottom: 10 }}>
                  <h2 dir="auto" style={{ margin: 0 }}>
                    {agent.name}
                  </h2>
                  <span className="pill mono">{agent.id}</span>
                  {agent.role ? <span className="pill">{agent.role}</span> : null}
                  <Status tone={statusTone(agent.status)}>{agent.status}</Status>
                </div>

                {agent.description ? (
                  <p dir="auto" style={{ marginTop: 0, marginBottom: 12 }}>
                    {agent.description}
                  </p>
                ) : null}

                <div style={{ marginBottom: 10 }}>
                  <span className="section-title">{t("agents.tools")}</span>
                  <div style={{ marginTop: 6 }}>
                    {agent.tools && agent.tools.length ? (
                      <span className="flex flex-wrap gap-1.5">
                        {agent.tools.map((item, index) => (
                          <span
                            key={`${typeof item === "string" ? item : index}`}
                            className="pill mono"
                            dir="auto"
                          >
                            {chipText(item)}
                          </span>
                        ))}
                      </span>
                    ) : (
                      <span className="hint">{t("agents.none.tools")}</span>
                    )}
                  </div>
                </div>

                <div>
                  <span className="section-title">{t("agents.limits")}</span>
                  {limits.length ? (
                    limits.length === 1 ? (
                      <p dir="auto" style={{ margin: "6px 0 0", fontSize: 13, color: "var(--ink-2)" }}>
                        {limits[0]}
                      </p>
                    ) : (
                      <ul style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
                        {limits.map((line, index) => (
                          <li key={index} dir="auto" style={{ color: "var(--ink-2)" }}>
                            {line}
                          </li>
                        ))}
                      </ul>
                    )
                  ) : (
                    <p className="hint" style={{ margin: "6px 0 0" }}>
                      {t("agents.none.limits")}
                    </p>
                  )}
                </div>
              </section>
            );
          })}
        </div>
      </section>
    </div>
  );
}
