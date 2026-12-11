"use client";

/* The methodology chain: one authorized domain in, a walk of ~800 chained steps
   out, each continuing from the one before it. This screen reads only what the
   registry reports: the walk's state comes from the stream the walk itself
   pushes, the steps come from the walk's own records, and the account ask is
   answered in the exact place the walk stops. A field the walk does not carry
   reads "—", never a guess. */

import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  chainCancel,
  chainCredentials,
  chainCatalog,
  chainStatus,
  chainStreamUrl,
  scopesState,
  startChain,
  type ChainCatalog,
  type ChainState,
  type ChainStepRecord,
  type ScopeRow,
} from "@/lib/api";

type CredentialRow = { kind: string; username: string; password: string; notes: string };

const emptyRow = (): CredentialRow => ({ kind: "web", username: "", password: "", notes: "" });

function toneFor(status: string) {
  if (status === "completed") return "ok" as const;
  if (status === "running" || status === "queued") return "acc" as const;
  if (status === "failed" || status === "canceled") return "bad" as const;
  return "neutral" as const;
}

export default function ChainPage() {
  return (
    <Suspense
      fallback={
        <div className="page">
          <p className="hint">…</p>
        </div>
      }
    >
      <ChainScreen />
    </Suspense>
  );
}

function ChainScreen() {
  const { t } = useShell();
  const params = useSearchParams();
  const linkId = params.get("id") ?? "";

  const [scopes, setScopes] = useState<ScopeRow[] | null>(null);
  const [catalog, setCatalog] = useState<ChainCatalog | null>(null);

  // the open walk: id, live state, the steps the walk reported
  const [runId, setRunId] = useState("");
  const [state, setState] = useState<ChainState | null>(null);
  const [steps, setSteps] = useState<ChainStepRecord[] | null>(null);
  const [stepsOpen, setStepsOpen] = useState(true);
  const [streamActive, setStreamActive] = useState(false);
  const [streamFailed, setStreamFailed] = useState(false);

  // the start form
  const [target, setTarget] = useState("");
  const [scopeId, setScopeId] = useState("");
  const [notes, setNotes] = useState("");
  const [flags, setFlags] = useState<Record<string, boolean>>({});

  // the ask: the credentials the walk waits on
  const [rows, setRows] = useState<CredentialRow[]>([emptyRow()]);
  const [answering, setAnswering] = useState(false);
  const [answered, setAnswered] = useState("");
  const [cancelling, setCancelling] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const openInput = useRef<HTMLInputElement | null>(null);

  const loadSide = useCallback(async () => {
    try {
      const [scopeState, cat] = await Promise.all([scopesState(), chainCatalog()]);
      setScopes(scopeState.scopes);
      setCatalog(cat);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the chain's ground");
    }
  }, []);

  const readStatus = useCallback(async (id: string) => {
    try {
      const payload = await chainStatus(id);
      setState(payload);
      setSteps(payload.steps ?? null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setState(null);
        setSteps(null);
        setError(t("chain.notfound"));
      } else {
        setError(err instanceof ApiError ? err.message : "could not read the walk");
      }
    }
  }, [t]);

  // open the walk the link names, or the one the start form just made
  useEffect(() => {
    void loadSide();
    if (linkId) setRunId(linkId);
  }, [loadSide, linkId]);

  useEffect(() => {
    if (runId) void readStatus(runId);
    else {
      setState(null);
      setSteps(null);
    }
  }, [runId, readStatus]);

  // the live push: the walk's own stream carries its state the moment it moves.
  // The stream's status payload carries no steps, so each move re-reads the
  // record once for the step table — the same settled-truth habit the run screen keeps.
  useEffect(() => {
    if (!runId) return;
    if (typeof EventSource === "undefined") {
      setStreamFailed(true);
      return;
    }
    const source = new EventSource(chainStreamUrl(runId));
    const parse = (event: MessageEvent) => JSON.parse(String(event.data)) as Record<string, unknown>;
    source.onopen = () => {
      setStreamActive(true);
      setStreamFailed(false);
    };
    source.addEventListener("chain.status", (event) => {
      const data = parse(event as MessageEvent);
      setState((prev) => {
        const base: ChainState = prev ?? {
          run_id: String(data.run_id ?? runId),
          target: "",
          status: "queued",
          phase: "",
          cursor: 0,
          plan_size: 0,
          needs: "",
          waiting_step: "",
          stopped_because: "",
          error: "",
          done: 0,
          skipped: 0,
          failed: 0,
        };
        return {
          ...base,
          status: String(data.status ?? base.status) as ChainState["status"],
          phase: String(data.phase ?? base.phase),
          cursor: Number(data.cursor ?? base.cursor),
          plan_size: Number(data.plan_size ?? base.plan_size),
          needs: String(data.needs ?? base.needs),
          waiting_step: String(data.waiting_step ?? base.waiting_step),
          done: Number(data.done ?? base.done),
          skipped: Number(data.skipped ?? base.skipped),
          failed: Number(data.failed ?? base.failed),
        };
      });
      void readStatus(runId);
    });
    source.addEventListener("chain.end", () => {
      source.close();
      setStreamActive(false);
      void readStatus(runId);
    });
    source.addEventListener("chain.gone", () => {
      source.close();
      setStreamActive(false);
      setState(null);
      setSteps(null);
    });
    source.addEventListener("chain.timeout", () => {
      // the stream's window closed, not the walk: fall back to polling
      source.close();
      setStreamActive(false);
      setStreamFailed(true);
    });
    source.onerror = () => {
      source.close();
      setStreamActive(false);
      setStreamFailed(true);
    };
    return () => {
      source.close();
      setStreamActive(false);
    };
  }, [runId, readStatus]);

  // the fallback: only when no stream runs does the reader poll while the walk walks
  useEffect(() => {
    const active = state != null && ["queued", "running", "awaiting_credentials"].includes(state.status);
    if (!active || streamActive || !streamFailed) return;
    const timer = setTimeout(() => void readStatus(runId), 2500);
    return () => clearTimeout(timer);
  }, [state, streamActive, streamFailed, runId, readStatus]);

  const start = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!target.trim() || !scopeId) {
      setError(t("chain.idle"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      const made = await startChain({
        target: target.trim(),
        scope_id: scopeId,
        notes: notes.trim(),
        initial_flags: Object.fromEntries(
          Object.entries(flags).filter(([, v]) => v),
        ),
      });
      setTarget("");
      setNotes("");
      setFlags({});
      setAnswered("");
      setRows([emptyRow()]);
      setRunId(made.run_id);
      window.history.replaceState(null, "", `/chain/?id=${encodeURIComponent(made.run_id)}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the walk did not start");
    } finally {
      setBusy(false);
    }
  };

  const answer = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!runId) return;
    const usable = rows.filter((r) => r.username.trim() || r.password.trim());
    if (!usable.length) return;
    setAnswering(true);
    setError("");
    try {
      await chainCredentials(runId, usable);
      setAnswered(t("chain.ask.accepted"));
      setRows([emptyRow()]);
      await readStatus(runId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the answer did not land");
    } finally {
      setAnswering(false);
    }
  };

  const cancel = async () => {
    if (!runId) return;
    setCancelling(true);
    setError("");
    try {
      await chainCancel(runId);
      setAnswered(t("chain.canceled"));
      await readStatus(runId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the stop did not land");
    } finally {
      setCancelling(false);
    }
  };

  const openById = (event: React.FormEvent) => {
    event.preventDefault();
    const id = (openInput.current?.value ?? "").trim();
    if (!id) return;
    setError("");
    setAnswered("");
    setRows([emptyRow()]);
    setRunId(id);
    window.history.replaceState(null, "", `/chain/?id=${encodeURIComponent(id)}`);
  };

  const active = (scopes ?? []).filter((s) => s.live === "active");
  const waiting = state?.status === "awaiting_credentials";
  const walking = state != null && ["queued", "running"].includes(state.status);
  const progress = state && state.plan_size > 0
    ? Math.round(((state.done + state.skipped + state.failed) / state.plan_size) * 100)
    : 0;
  const families = catalog ? Object.entries(catalog.families) : [];
  const stateKey = (s: string) => t(("chain.state." + s) as never);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("nav.chain")}</h1>
          <p>{t("page.chain.sub")}</p>
        </div>
        <div className="actions">
          {state ? <Status tone={toneFor(state.status)}>{stateKey(state.status)}</Status> : null}
          {streamActive ? <span className="pill acc mono">SSE</span> : null}
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>{error}</div>
      ) : null}
      {answered ? (
        <div className="callout" style={{ marginBottom: 14 }}>{answered}</div>
      ) : null}

      <div className="cols">
        <div>
          {/* ---- the start form ---- */}
          <section className="panel">
            <div className="head">
              <h2>{t("chain.title")}</h2>
              {catalog ? (
                <span className="pill mono">
                  {catalog.steps} {t("chain.catalog.steps")} · {catalog.phases} {t("chain.catalog.phases")}
                </span>
              ) : null}
            </div>
            <div className="body">
              {scopes != null && active.length === 0 ? (
                <div className="callout warn" style={{ marginBottom: 12 }}>
                  {t("chain.no.scopes")}{" "}
                  <Link href="/scopes" className="hint">{t("nav.scopes")} →</Link>
                </div>
              ) : null}
              <form onSubmit={start}>
                <label htmlFor="chain-target">{t("chain.f.target")}</label>
                <input
                  id="chain-target"
                  className="mono"
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                  placeholder={t("chain.f.target.ph")}
                  autoComplete="off"
                />
                <label htmlFor="chain-scope" style={{ marginTop: 10 }}>{t("chain.f.scope")}</label>
                <select
                  id="chain-scope"
                  value={scopeId}
                  onChange={(event) => setScopeId(event.target.value)}
                >
                  <option value="">{t("chain.f.scope.ph")}</option>
                  {active.map((scope) => (
                    <option key={scope.id} value={scope.id}>
                      {scope.document?.name || scope.name} ({(scope.document?.targets ?? [])
                        .map((x) => x.pattern).join(", ")})
                    </option>
                  ))}
                </select>
                <label htmlFor="chain-notes" style={{ marginTop: 10 }}>{t("chain.f.notes")}</label>
                <textarea
                  id="chain-notes"
                  rows={2}
                  dir="auto"
                  value={notes}
                  onChange={(event) => setNotes(event.target.value)}
                />
                {catalog && Object.keys(catalog.flag_vocabulary).length ? (
                  <>
                    <div style={{ marginTop: 10 }} className="hint">{t("chain.f.flags")}</div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "4px 14px", margin: "8px 0 12px" }}>
                      {Object.entries(catalog.flag_vocabulary).map(([key, what]) => (
                        <label
                          key={key}
                          className="hint"
                          title={what}
                          style={{ display: "flex", gap: 6, alignItems: "center", cursor: "pointer" }}
                        >
                          <input
                            type="checkbox"
                            checked={flags[key] === true}
                            onChange={(event) =>
                              setFlags((prev) => ({ ...prev, [key]: event.target.checked }))
                            }
                          />
                          <span className="mono">{key}</span>
                        </label>
                      ))}
                    </div>
                  </>
                ) : null}
                <button className="btn" type="submit" disabled={busy || scopes == null || active.length === 0}>
                  {busy ? t("chain.starting") : t("chain.start")}
                </button>
              </form>
            </div>
          </section>

          {/* ---- the ask ---- */}
          {waiting && state ? (
            <section className="panel" style={{ marginTop: 14 }}>
              <div className="head">
                <h2>{t("chain.ask.title")}</h2>
                <Status tone="acc">{stateKey(state.status)}</Status>
              </div>
              <div className="body">
                <p dir="auto" style={{ margin: "0 0 6px" }}>{state.needs || "—"}</p>
                <p className="hint">
                  {t("chain.ask.step")}: <span className="mono">{state.waiting_step || "—"}</span>
                </p>
                <p className="hint" style={{ marginBottom: 10 }}>{t("chain.ask.body")}</p>
                <form onSubmit={answer}>
                  {rows.map((row, index) => (
                    <div key={index} className="flex gap-2" style={{ flexWrap: "wrap", marginBottom: 8 }}>
                      <input
                        aria-label={t("chain.ask.kind")}
                        className="mono"
                        style={{ maxWidth: 110 }}
                        value={row.kind}
                        onChange={(event) =>
                          setRows((prev) => prev.map((r, i) => i === index ? { ...r, kind: event.target.value } : r))}
                        placeholder={t("chain.ask.kind")}
                        autoComplete="off"
                      />
                      <input
                        aria-label={t("chain.ask.user")}
                        value={row.username}
                        onChange={(event) =>
                          setRows((prev) => prev.map((r, i) => i === index ? { ...r, username: event.target.value } : r))}
                        placeholder={t("chain.ask.user")}
                        autoComplete="off"
                      />
                      <input
                        aria-label={t("chain.ask.pass")}
                        type="password"
                        value={row.password}
                        onChange={(event) =>
                          setRows((prev) => prev.map((r, i) => i === index ? { ...r, password: event.target.value } : r))}
                        placeholder={t("chain.ask.pass")}
                        autoComplete="new-password"
                      />
                      <input
                        aria-label={t("chain.ask.notes")}
                        value={row.notes}
                        onChange={(event) =>
                          setRows((prev) => prev.map((r, i) => i === index ? { ...r, notes: event.target.value } : r))}
                        placeholder={t("chain.ask.notes")}
                        autoComplete="off"
                      />
                    </div>
                  ))}
                  <div className="flex gap-2">
                    <button className="btn ghost" type="button" onClick={() => setRows((prev) => [...prev, emptyRow()])}>
                      {t("chain.ask.add")}
                    </button>
                    <button className="btn" type="submit" disabled={answering}>
                      {answering ? t("chain.ask.sending") : t("chain.ask.send")}
                    </button>
                  </div>
                </form>
              </div>
            </section>
          ) : null}

          {/* ---- the live walk ---- */}
          {state ? (
            <section className="panel" style={{ marginTop: 14 }}>
              <div className="head">
                <h2>{t("chain.live")}</h2>
                <Status tone={toneFor(state.status)}>{stateKey(state.status)}</Status>
                <span style={{ flex: 1 }} />
                {walking || waiting ? (
                  <button className="btn ghost" onClick={() => void cancel()} disabled={cancelling}>
                    {t("chain.cancel")}
                  </button>
                ) : null}
              </div>
              <div className="body">
                <div className="grid-4">
                  <div className="stat">
                    <div className="k">{t("chain.progress")}</div>
                    <div className="v mono">{state.done}/{state.plan_size}</div>
                    <div className="sub">
                      {state.done} {t("chain.done")} · {state.skipped} {t("chain.skipped")} ·{" "}
                      {state.failed} {t("chain.failed")}
                    </div>
                  </div>
                  <div className="stat">
                    <div className="k">{t("chain.phase")}</div>
                    <div className="v" style={{ fontSize: 15 }} dir="auto">{state.phase || "—"}</div>
                    <div className="sub mono">cursor {state.cursor}</div>
                  </div>
                  <div className="stat">
                    <div className="k">{t("chain.target")}</div>
                    <div className="v mono" style={{ fontSize: 14 }}>{state.target || "—"}</div>
                    <div className="sub mono">{state.run_id}</div>
                  </div>
                  <div className="stat">
                    <div className="k">{t("chain.status")}</div>
                    <div className="v mono" style={{ fontSize: 14 }}>{state.status}</div>
                    <div className="sub">{streamActive ? "SSE" : streamFailed ? "poll" : "—"}</div>
                  </div>
                </div>
                <div style={{ height: 6, background: "var(--line)", borderRadius: 4, overflow: "hidden", margin: "4px 0 10px" }}>
                  <div style={{ width: `${progress}%`, height: "100%", background: "var(--acc)" }} />
                </div>
                {state.stopped_because ? (
                  <p className="hint">
                    {t("chain.stopped.because")}: <span className="mono">{state.stopped_because}</span>
                  </p>
                ) : null}
                {state.error ? <p className="err">{state.error}</p> : null}

                {stepsOpen && steps && steps.length ? (
                  <div style={{ marginTop: 8 }}>
                    <table className="table">
                      <thead>
                        <tr>
                          <th style={{ width: 150 }}>{t("chain.col.step")}</th>
                          <th style={{ width: 130 }}>{t("chain.col.family")}</th>
                          <th>{t("chain.col.title")}</th>
                          <th style={{ width: 90 }}>{t("chain.col.status")}</th>
                          <th style={{ width: 80 }}>{t("chain.col.findings")}</th>
                          <th style={{ minWidth: 180 }}>{t("chain.col.summary")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {steps.map((step) => (
                          <tr key={step.id}>
                            <td className="mono">{step.id}</td>
                            <td className="mono" style={{ color: "var(--dim)" }}>{step.family}</td>
                            <td dir="auto" title={step.why}>{step.title}</td>
                            <td>
                              <Status
                                tone={
                                  step.status === "done" ? "ok"
                                    : step.status === "failed" || step.status === "blocked_scope" ? "bad"
                                      : step.status === "running" || step.status === "awaiting" ? "acc"
                                        : "neutral"
                                }
                              >
                                {step.status}
                              </Status>
                            </td>
                            <td className="mono">{step.findings || ""}</td>
                            <td style={{ color: "var(--dim)", fontSize: 12 }} dir="auto">
                              {step.summary || step.why || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <button className="btn ghost" style={{ marginTop: 8 }} onClick={() => setStepsOpen(true)}>
                    {t("chain.steps.show")}
                  </button>
                )}

                {state.events && state.events.length ? (
                  <details style={{ marginTop: 10 }}>
                    <summary className="hint">{t("chain.events")} ({state.events.length})</summary>
                    <div className="out mono" style={{ maxHeight: 220, overflow: "auto", fontSize: 12 }}>
                      {state.events.map((entry, index) => (
                        <div key={index}>{JSON.stringify(entry)}</div>
                      ))}
                    </div>
                  </details>
                ) : null}
              </div>
            </section>
          ) : (
            <section className="panel" style={{ marginTop: 14 }}>
              <div className="body">
                <p className="empty">{t("chain.idle")}</p>
                <form onSubmit={openById} className="flex gap-2">
                  <input ref={openInput} className="mono" placeholder={t("chain.open.ph")} autoComplete="off" />
                  <button className="btn ghost" type="submit">{t("chain.open.go")}</button>
                </form>
              </div>
            </section>
          )}
        </div>

        {/* ---- the catalog ---- */}
        <div>
          <section className="panel">
            <div className="head">
              <h2>{t("chain.catalog.title")}</h2>
              {catalog ? <span className="pill mono">{catalog.steps}</span> : null}
            </div>
            <div className="body tight">
              {catalog == null ? (
                <p className="empty">—</p>
              ) : (
                <>
                  <div className="grid-4" style={{ gridTemplateColumns: "repeat(2, 1fr)" }}>
                    <div className="stat">
                      <div className="k">{t("chain.catalog.steps")}</div>
                      <div className="v mono">{catalog.steps}</div>
                    </div>
                    <div className="stat">
                      <div className="k">{t("chain.catalog.phases")}</div>
                      <div className="v mono">{catalog.phases}</div>
                    </div>
                    <div className="stat">
                      <div className="k">{t("chain.catalog.families")}</div>
                      <div className="v mono">{families.length}</div>
                    </div>
                    <div className="stat">
                      <div className="k">{t("chain.catalog.steps")}</div>
                      <div className="v mono">{catalog.account_steps}</div>
                      <div className="sub">{t("chain.ask.kind")}</div>
                    </div>
                  </div>
                  <table className="table" style={{ marginTop: 8 }}>
                    <thead>
                      <tr>
                        <th style={{ width: 60 }}>{t("chain.catalog.phase")}</th>
                        <th>{t("chain.col.title")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(catalog.by_phase).map(([phase, name]) => (
                        <tr key={phase}>
                          <td className="mono">{phase}</td>
                          <td dir="auto">{name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <details style={{ marginTop: 8 }}>
                    <summary className="hint">{t("chain.catalog.families")}</summary>
                    <div className="out mono" style={{ fontSize: 12 }}>
                      {families.map(([name, count]) => (
                        <div key={name}>{name}: {count}</div>
                      ))}
                    </div>
                  </details>
                </>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
