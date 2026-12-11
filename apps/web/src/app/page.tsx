"use client";

/* The dashboard: one place to start a run, talk to the engine, and read what it did.
   Every number here is counted from what the server returned — runs from the run list, findings
   from the security center, approvals from the queue, scopes from the registry, skills from the
   directory, providers from the gateway, knowledge from the mirror. A screen with no data says
   zero rather than showing a sample, and a panel whose read failed says so instead of hiding. */

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import type { Key } from "@/lib/i18n";
import {
  ApiError, createRun, get, kbStatus, listApprovals, listRuns, modelsState, scopesState,
  securityState, streamChat,
  type Approval, type KbStatus, type ModelsState, type Run, type ScopesState,
  type SecurityState, type Skill,
} from "@/lib/api";

function toneFor(status: string) {
  if (status === "completed" || status === "done") return "ok" as const;
  if (status === "running" || status === "queued") return "acc" as const;
  if (status === "failed" || status === "error") return "bad" as const;
  return "neutral" as const;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

function sevColor(name: string) {
  if (name === "critical" || name === "high") return "var(--bad)";
  if (name === "medium") return "var(--acc)";
  if (name === "low") return "var(--ok)";
  return "var(--dim)";
}

type Panels = {
  runs: Run[];
  security: SecurityState | null;
  approvals: Approval[];
  scopes: ScopesState | null;
  models: ModelsState | null;
  kb: KbStatus | null;
  skills: number;
  failed: string[];
};

export default function DashboardPage() {
  const { t } = useShell();
  const [goal, setGoal] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const goalInput = useRef<HTMLInputElement | null>(null);
  const [panels, setPanels] = useState<Panels>({
    runs: [], security: null, approvals: [], scopes: null, models: null, kb: null,
    skills: 0, failed: [],
  });

  const load = useCallback(async () => {
    const failed: string[] = [];
    const [runs, security, approvals, scopes, models, kb, skills] = await Promise.allSettled([
      listRuns(), securityState(), listApprovals(), scopesState(), modelsState(),
      kbStatus(), get<{ skills: Skill[] }>("/api/skills"),
    ]);
    const next: Panels = {
      runs: [], security: null, approvals: [], scopes: null, models: null, kb: null,
      skills: 0, failed,
    };
    if (runs.status === "fulfilled") next.runs = runs.value.runs;
    else failed.push(t("nav.dashboard"));
    if (security.status === "fulfilled" && security.value.available) next.security = security.value;
    if (approvals.status === "fulfilled") next.approvals = approvals.value.pending ?? [];
    if (scopes.status === "fulfilled") next.scopes = scopes.value;
    if (models.status === "fulfilled") next.models = models.value;
    if (kb.status === "fulfilled") next.kb = kb.value;
    if (skills.status === "fulfilled") next.skills = (skills.value.skills ?? []).length;
    else failed.push(t("nav.skills"));
    setPanels(next);
  }, [t]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 20000);
    return () => clearInterval(timer);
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

  const running = panels.runs.filter((r) => r.status === "running" || r.status === "queued").length;
  const done = panels.runs.filter((r) => r.status === "completed").length;
  const failedRuns = panels.runs.filter((r) => r.status === "failed" || r.status === "error").length;
  const reportable = panels.security?.counts?.reportable ?? 0;
  const activeScopes = (panels.scopes?.scopes ?? []).filter((s) => s.live === "active").length;
  const providersLive = (panels.models?.providers ?? []).filter(
    (p) => p.has_key || p.free || (p.base_url ?? "").includes("127.0.0.1")).length;
  const providersTotal = (panels.models?.providers ?? []).length;
  const kbEntries = (panels.kb?.cve_count ?? 0) + (panels.kb?.cwe_count ?? 0);
  const integrityOk = panels.security?.integrity?.ok !== false;
  const bySeverity = panels.security?.counts?.by_severity ?? {};
  const severityTotal = SEVERITIES.reduce((sum, name) => sum + (bySeverity[name] ?? 0), 0);
  const recent = panels.runs.slice(0, 8);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("nav.dashboard")}</h1>
          <p>{t("page.dashboard.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill mono">{panels.runs.length} {t("dash.stat.runs")}</span>
          <span className="pill mono">
            {providersLive}/{providersTotal} {t("dash.kpi.providers")}
          </span>
          <Status tone={integrityOk ? "ok" : "bad"}>
            {t("dash.integrity")}: {t(integrityOk ? "dash.integrity.ok" : "dash.integrity.bad")}
          </Status>
        </div>
      </div>

      <div className="grid-4" style={{ marginBottom: 8 }}>
        <div className="stat">
          <div className="k">{t("dash.stat.runs")}</div>
          <div className="v">{panels.runs.length}</div>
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
          <div className="v">{failedRuns}</div>
          <div className="sub">{t("dash.sub.failed")}</div>
        </div>
      </div>

      <div className="grid-4" style={{ marginBottom: 14 }}>
        <div className="stat">
          <div className="k">{t("dash.kpi.findings")}</div>
          <div className="v">{reportable}</div>
          <div className="sub">{t("dash.sub.findings")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.kpi.approvals")}</div>
          <div className="v">{panels.approvals.length}</div>
          <div className="sub">{t("dash.sub.approvals")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.kpi.scopes")}</div>
          <div className="v">{activeScopes}</div>
          <div className="sub">{t("dash.sub.scopes")}</div>
        </div>
        <div className="stat">
          <div className="k">{t("dash.kpi.kb")}</div>
          <div className="v">{kbEntries ? kbEntries.toLocaleString() : 0}</div>
          <div className="sub">{t("dash.sub.kb")}</div>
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
              <h2>{t("dash.quick")}</h2>
              <span className="pill mono">{panels.skills} {t("dash.kpi.skills")}</span>
            </div>
            <div className="body">
              <div className="quick">
                <Link className="btn ghost" href="/run/">{t("dash.quick.new")}</Link>
                <Link className="btn ghost" href="/recon/">{t("dash.quick.recon")}</Link>
                <Link className="btn ghost" href="/bugbounty/">{t("dash.quick.bugbounty")}</Link>
                <Link className="btn ghost" href="/chain/">{t("dash.quick.chain")}</Link>
                <Link className="btn ghost" href="/skills/">{t("nav.skills")}</Link>
                <Link className="btn ghost" href="/models/">{t("nav.models")}</Link>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="head">
              <h2>{t("dash.severity")}</h2>
              <Link className="hint" href="/security/">
                {t("nav.security")} <span className="arrow">→</span>
              </Link>
            </div>
            <div className="body">
              {severityTotal === 0 ? (
                <p className="empty">{t("dash.severity.none")}</p>
              ) : (
                <div className="sev-chart">
                  {SEVERITIES.map((name) => {
                    const count = bySeverity[name] ?? 0;
                    const width = Math.round((count / severityTotal) * 100);
                    return (
                      <div className="sev-row" key={name}>
                        <span className="sev-name mono">{name}</span>
                        <span className="sev-track">
                          <span className="sev-fill" style={{ width: `${width}%`,
                            background: sevColor(name) }} />
                        </span>
                        <span className="sev-count mono">{count}</span>
                      </div>
                    );
                  })}
                </div>
              )}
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
              {recent.length === 0 ? (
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
                    {recent.map((run) => (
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

        <div>
          <ChatCard onFinished={load} />
          <section className="panel">
            <div className="head">
              <h2>{t("dash.kpi.providers")}</h2>
              <Link className="hint" href="/models/">
                {t("nav.models")} <span className="arrow">→</span>
              </Link>
            </div>
            <div className="body tight">
              {(panels.models?.providers ?? []).filter((p) => p.has_key || p.free).length === 0 ? (
                <p className="empty">{t("dash.providers.none")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("ui.name")}</th>
                      <th>{t("ui.status")}</th>
                      <th>{t("models.modelcount")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(panels.models?.providers ?? [])
                      .filter((p) => p.has_key || p.free)
                      .slice(0, 8)
                      .map((p) => (
                        <tr key={p.name}>
                          <td className="mono">{p.name}</td>
                          <td>
                            <Status tone={p.has_key ? "ok" : p.free ? "acc" : "neutral"}>
                              {p.has_key ? t("models.haskey") : p.free ? t("models.isfree") : "—"}
                            </Status>
                          </td>
                          <td className="mono" style={{ color: "var(--dim)" }}>
                            {(p.models?.length ?? 0) > 0 ? p.models.length : "—"}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              )}
            </div>
          </section>
          {panels.failed.length > 0 ? (
            <p className="hint" style={{ marginTop: 10 }}>
              {t("dash.load.error")} {panels.failed.join(", ")}
            </p>
          ) : null}
        </div>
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
