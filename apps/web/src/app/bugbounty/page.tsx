"use client";

/* The Bug Bounty Center: the programs this machine is authorized under, the runs
   they produced, and the state of the whole engagement in one view.

   Everything here reads real rows: a scope row is the signed authorization as the
   registry holds it (with the hash check the gate enforces), a run is the run table.
   A field the record does not carry reads "not recorded", never a default that
   looks like a decision. */

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  listRuns,
  scopesState,
  type Run,
  type ScopeRow,
} from "@/lib/api";

export default function BugBountyPage() {
  const { t } = useShell();
  const [scopes, setScopes] = useState<ScopeRow[] | null>(null);
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const [scopeState, runState] = await Promise.all([scopesState(), listRuns()]);
      setScopes(scopeState.scopes);
      setRuns(runState.runs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the engagement");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const active = (scopes ?? []).filter((s) => s.live === "active");
  const expired = (scopes ?? []).filter((s) => s.live === "expired");
  const running = (runs ?? []).filter((r) => r.status === "running" || r.status === "queued");
  const waiting = (runs ?? []).filter((r) => r.status === "waiting");
  const done = (runs ?? []).filter((r) => r.status === "done" || r.status === "completed");

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("bb.title")}</h1>
          <p>{t("page.bugbounty.sub")}</p>
        </div>
        <div className="actions">
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("bb.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <div className="grid-4">
        <div className="stat">
          <div className="k">{t("bb.stat.scopes")}</div>
          <div className="v">{scopes ? active.length : "—"}</div>
        </div>
        <div className="stat">
          <div className="k">{t("bb.stat.expired")}</div>
          <div className="v">{scopes ? expired.length : "—"}</div>
        </div>
        <div className="stat">
          <div className="k">{t("bb.stat.running")}</div>
          <div className="v">{runs ? running.length : "—"}</div>
        </div>
        <div className="stat">
          <div className="k">{t("bb.stat.waiting")}</div>
          <div className="v">{runs ? waiting.length : "—"}</div>
        </div>
      </div>

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="head">
          <h2>{t("bb.programs")}</h2>
          {scopes ? <span className="pill">{scopes.length}</span> : null}
          <span style={{ flex: 1 }} />
          <Link href="/scopes" className="hint">
            {t("bb.registry.link")}
          </Link>
        </div>
        <div className="body tight">
          {scopes == null ? (
            <p className="empty">—</p>
          ) : scopes.length === 0 ? (
            <p className="empty">{t("bb.empty.programs")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>{t("bb.col.project")}</th>
                  <th>{t("bb.col.authorized")}</th>
                  <th style={{ width: 220 }}>{t("bb.col.window")}</th>
                  <th style={{ minWidth: 180 }}>{t("bb.col.domains")}</th>
                  <th style={{ width: 110 }}>{t("bb.col.state")}</th>
                </tr>
              </thead>
              <tbody>
                {scopes.map((scope) => (
                  <tr key={scope.id}>
                    <td dir="auto">
                      {scope.document?.name || scope.name}
                      {scope.document?.project_id ? (
                        <span className="hint mono" style={{ marginInlineStart: 8 }}>
                          {scope.document.project_id}
                        </span>
                      ) : null}
                    </td>
                    <td className="mono" style={{ color: "var(--dim)" }}>
                      {scope.signed_by || t("scopes.notrecorded")}
                    </td>
                    <td className="mono" style={{ color: "var(--dim)", whiteSpace: "nowrap" }}>
                      {(scope.signed_at || "—").slice(0, 10)} → {(scope.expires_at || "—").slice(0, 10)}
                    </td>
                    <td className="mono" style={{ color: "var(--ink-2)" }}>
                      {(scope.document?.targets ?? [])
                        .map((target) => target.pattern)
                        .join(", ") || "—"}
                    </td>
                    <td>
                      <Status tone={scope.live === "active" ? "ok" : scope.live === "expired" ? "neutral" : "bad"}>
                        {scope.live}
                      </Status>
                      {scope.hash_matches === false ? (
                        <span className="pill bad" style={{ marginInlineStart: 6 }}>
                          {t("bb.hash.mismatch")}
                        </span>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="head">
          <h2>{t("bb.runs")}</h2>
          {runs ? <span className="pill">{runs.length}</span> : null}
          {runs && done.length ? (
            <span className="pill ok">{t("bb.runs.done")}: {done.length}</span>
          ) : null}
        </div>
        <div className="body tight">
          {runs == null ? (
            <p className="empty">—</p>
          ) : runs.length === 0 ? (
            <p className="empty">{t("bb.empty.runs")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ minWidth: 260 }}>{t("bb.col.goal")}</th>
                  <th style={{ width: 110 }}>{t("bb.col.status")}</th>
                  <th style={{ width: 130 }}>{t("ui.time")}</th>
                  <th style={{ width: 120 }}>{t("bb.col.detail")}</th>
                </tr>
              </thead>
              <tbody>
                {runs.slice(0, 40).map((run) => (
                  <tr key={run.id}>
                    <td dir="auto">{run.goal}</td>
                    <td>
                      <Status
                        tone={
                          run.status === "done" || run.status === "completed"
                            ? "ok"
                            : run.status === "failed"
                              ? "bad"
                              : run.status === "running" || run.status === "queued"
                                ? "acc"
                                : "neutral"
                        }
                      >
                        {run.status}
                      </Status>
                    </td>
                    <td className="mono" style={{ color: "var(--dim)", whiteSpace: "nowrap" }}>
                      {run.created_at}
                    </td>
                    <td>
                      <Link className="hint" href={`/run?id=${encodeURIComponent(run.id)}`}>
                        {t("bb.col.detail")}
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
  );
}
