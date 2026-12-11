"use client";

/* The Recon Center: what a run actually recorded, as the surface map it makes.

   The graph is built server-side from the run's own evidence store, restored with
   its chain verified on the way in. A host that is not in the exchanges is not in
   the map — the screen shows the run's record, not an inventory somebody typed. */

import { useCallback, useEffect, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  listRuns,
  runSurface,
  type Run,
  type SurfaceGraph,
} from "@/lib/api";

export default function ReconPage() {
  const { t } = useShell();
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [runId, setRunId] = useState("");
  const [graph, setGraph] = useState<SurfaceGraph | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadRuns = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const state = await listRuns();
      setRuns(state.runs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the runs");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  const openRun = useCallback(async (id: string) => {
    if (!id) return;
    setLoading(true);
    setError("");
    setGraph(null);
    try {
      setGraph(await runSurface(id));
    } catch (err) {
      setGraph(null);
      setError(err instanceof ApiError ? err.message : "could not read the run's surface");
    } finally {
      setLoading(false);
    }
  }, []);

  const hosts = (graph?.nodes ?? []).filter((node) => node.kind === "host");
  const paths = (graph?.nodes ?? []).filter((node) => node.kind === "path");
  const facts = (graph?.nodes ?? []).filter((node) => node.kind === "fact");
  const findings = (graph?.nodes ?? []).filter((node) => node.kind === "finding");
  const exchangeEdges = (graph?.edges ?? []).filter((edge) => edge.kind === "exchange");

  const statusFor = (pathId: string) => {
    const edges = exchangeEdges.filter((edge) => edge.target === pathId);
    if (!edges.length) return null;
    const refused = edges.filter((edge) => edge.refused).length;
    if (refused === edges.length) return "refused";
    if (edges.some((edge) => (edge.status ?? 0) >= 500)) return "error";
    return "seen";
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("recon.title")}</h1>
          <p>{t("page.recon.sub")}</p>
        </div>
        <div className="actions">
          <button className="btn ghost" onClick={() => void loadRuns()} disabled={busy}>
            {t("recon.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("recon.pick")}</h2>
          {runId ? <span className="pill mono">{runId.slice(0, 12)}</span> : null}
        </div>
        <div className="body">
          {runs == null ? (
            <p className="empty">—</p>
          ) : runs.length === 0 ? (
            <p className="empty">{t("recon.empty.runs")}</p>
          ) : (
            <div style={{ maxWidth: 420 }}>
              <label htmlFor="recon-run" className="hint" style={{ display: "block", marginBottom: 6 }}>
                {t("recon.pick.hint")}
              </label>
              <select
                id="recon-run"
                value={runId}
                onChange={(event) => {
                  setRunId(event.target.value);
                  void openRun(event.target.value);
                }}
              >
                <option value="">{t("recon.pick.placeholder")}</option>
                {runs.map((run) => (
                  <option key={run.id} value={run.id}>
                    {run.goal.slice(0, 60)} · {run.status} · {run.created_at}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </section>

      {loading ? <p className="hint" style={{ marginTop: 10 }}>{t("recon.loading")}</p> : null}

      {graph ? (
        <>
          <div className="grid-4" style={{ marginTop: 14 }}>
            <div className="stat">
              <div className="k">{t("recon.stat.hosts")}</div>
              <div className="v">{hosts.length}</div>
            </div>
            <div className="stat">
              <div className="k">{t("recon.stat.paths")}</div>
              <div className="v">{paths.length}</div>
            </div>
            <div className="stat">
              <div className="k">{t("recon.stat.facts")}</div>
              <div className="v">{facts.length}</div>
            </div>
            <div className="stat">
              <div className="k">{t("recon.stat.findings")}</div>
              <div className="v">{findings.length}</div>
            </div>
          </div>

          <section className="panel" style={{ marginTop: 14 }}>
            <div className="head">
              <h2>{t("recon.map")}</h2>
              <span className="pill">
                {graph.node_count} {t("recon.nodes")} · {graph.edge_count} {t("recon.edges")}
              </span>
            </div>
            <div className="body tight">
              {paths.length === 0 ? (
                <p className="empty">{t("recon.empty.map")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th style={{ width: 130 }}>{t("recon.col.host")}</th>
                      <th style={{ minWidth: 240 }}>{t("recon.col.path")}</th>
                      <th style={{ width: 110 }}>{t("recon.col.state")}</th>
                      <th style={{ width: 90 }}>{t("recon.col.requests")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paths.map((node) => {
                      const state = statusFor(node.id);
                      return (
                        <tr key={node.id}>
                          <td className="mono" style={{ color: "var(--dim)" }}>
                            {node.host}
                          </td>
                          <td className="mono ltr">{node.label}</td>
                          <td>
                            <Status
                              tone={state === "seen" ? "ok" : state === "error" ? "bad" : "neutral"}
                            >
                              {state === "seen"
                                ? t("recon.state.seen")
                                : state === "error"
                                  ? t("recon.state.error")
                                  : t("recon.state.refused")}
                            </Status>
                          </td>
                          <td className="mono">
                            {exchangeEdges.filter((edge) => edge.target === node.id).length}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </section>

          {findings.length ? (
            <section className="panel" style={{ marginTop: 14 }}>
              <div className="head">
                <h2>{t("recon.findings")}</h2>
                <span className="pill">{findings.length}</span>
              </div>
              <div className="body">
                <ul style={{ margin: 0, paddingInlineStart: 18 }}>
                  {findings.map((node) => (
                    <li key={node.id} dir="auto" style={{ marginBottom: 6 }}>
                      <span className={node.severity === "critical" || node.severity === "high" ? "pill bad" : "pill"}>
                        {node.severity || "—"}
                      </span>
                      <span style={{ marginInlineStart: 8 }}>{node.label}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </section>
          ) : null}

          <p className="hint" style={{ marginTop: 10, marginBottom: 0 }}>
            {t("recon.note")}
          </p>
        </>
      ) : null}
    </div>
  );
}
