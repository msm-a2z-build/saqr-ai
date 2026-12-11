"use client";

/* The console: assets and leads, and for every line whether the evidence store backs it.
   A lead that was recorded without traffic is not hidden and not dressed up: it is shown as
   unbacked, with the reason it was recorded, because that is what the reader has to weigh. */

import { useCallback, useEffect, useState } from "react";

import { Status, severityClass } from "@/components/Status";
import { useShell } from "@/components/Shell";
import { ApiError, consoleState, type ConsoleState } from "@/lib/api";

function Backed({ backed, label }: { backed: boolean; label: string }) {
  return <Status tone={backed ? "ok" : "neutral"}>{label}</Status>;
}

function runTone(status: string) {
  if (status === "completed") return "ok" as const;
  if (status === "running") return "acc" as const;
  if (status === "refused" || status === "failed") return "bad" as const;
  return "neutral" as const;
}

export default function ConsolePage() {
  const { t } = useShell();
  const [state, setState] = useState<ConsoleState | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      setState(await consoleState());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the evidence stores");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const totals = state?.totals;
  const exchanges = state?.stores.reduce((sum, row) => sum + row.exchanges, 0) ?? 0;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("console.title")}</h1>
          <p>{t("page.console.sub")}</p>
        </div>
        <div className="actions">
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("console.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      {totals ? (
        <div className="grid-4">
          <div className="stat">
            <div className="k">{t("console.runs")}</div>
            <div className="v">
              {totals.runs_completed}/{totals.runs}
            </div>
            <div className="sub">{t("dash.stat.done")}</div>
          </div>
          <div className="stat">
            <div className="k">{t("console.assets")}</div>
            <div className="v">
              {totals.assets_backed}/{totals.assets}
            </div>
            <div className="sub">backed</div>
          </div>
          <div className="stat">
            <div className="k">{t("console.leads")}</div>
            <div className="v">
              {totals.leads_backed}/{totals.leads}
            </div>
            <div className="sub">backed</div>
          </div>
          <div className="stat">
            <div className="k">{t("console.stores")}</div>
            <div className="v">
              {totals.stores_read}/{totals.stores}
            </div>
            <div className="sub">
              {exchanges} {t("console.exchanges")}
            </div>
          </div>
        </div>
      ) : null}

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="head">
          <h2>{t("console.runs")}</h2>
          <span className="pill">{state?.runs.length ?? 0}</span>
        </div>
        <div className="body tight">
          <p className="hint" style={{ padding: "8px 16px", margin: 0, borderBottom: "1px solid var(--line-soft)" }}>
            {t("console.runs_lead")}
          </p>
          {state?.runs_why ? (
            <p className="err" style={{ padding: "8px 16px" }}>
              {state.runs_why}
            </p>
          ) : null}
          {state && state.runs.length === 0 && !state.runs_why ? (
            <p className="empty">{t("console.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 108 }}>{t("ui.status")}</th>
                  <th style={{ width: 84 }}>{t("console.run_kind")}</th>
                  <th style={{ width: 250 }}>{t("console.run_target")}</th>
                  <th style={{ width: 96 }}>{t("console.run_findings")}</th>
                  <th style={{ width: 96 }}>{t("console.run_proof")}</th>
                  <th style={{ minWidth: 300 }}>{t("console.run_evidence")}</th>
                </tr>
              </thead>
              <tbody>
                {(state?.runs ?? []).map((run) => (
                  <tr key={run.id}>
                    <td>
                      <Status tone={runTone(run.status)}>
                        {run.status === "running" ? t("console.run_running") : run.status}
                      </Status>
                      {run.sensitive ? (
                        <div className="hint" style={{ color: "var(--warn)", marginTop: 2 }}>
                          {t("console.sensitive")}
                        </div>
                      ) : null}
                    </td>
                    <td className="mono" style={{ color: "var(--dim)" }}>
                      {run.kind}
                    </td>
                    <td>
                      <div dir="auto" style={{ fontWeight: 500 }}>
                        {run.name}
                      </div>
                      <div className="mono" style={{ color: "var(--dim)", wordBreak: "break-all" }}>
                        {run.target}
                      </div>
                    </td>
                    <td className="mono">
                      {run.findings}
                      <div className="hint">
                        {run.records} {t("console.run_records")}
                      </div>
                    </td>
                    <td className="mono" style={{ color: run.proof_met === false ? "var(--warn)" : "var(--dim)" }}>
                      {run.proof_met === null ? "—" : run.proof_met ? "met" : "not met"}
                      <div className="hint">
                        {run.steps_ran}/{run.steps} {t("console.run_entries")}
                      </div>
                    </td>
                    <td
                      className="mono"
                      title={run.store || ""}
                      style={{
                        color: "var(--dim)",
                        maxWidth: 340,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {run.store || "—"}
                      {run.store && !run.store_present ? (
                        <div style={{ color: "var(--warn)" }}>({t("console.run_gone")})</div>
                      ) : null}
                      {run.sensitive_why ? (
                        <div
                          title={run.sensitive_why}
                          style={{
                            color: "var(--warn)",
                            maxWidth: 420,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {run.sensitive_why}
                        </div>
                      ) : null}
                      {run.note ? (
                        <div title={run.note} style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {run.note}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="head">
          <h2>{t("console.assets")}</h2>
          <span className="pill">{state?.assets.length ?? 0}</span>
        </div>
        <div className="body tight">
          {state && state.assets.length === 0 ? (
            <p className="empty">{t("console.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>{t("ui.status")}</th>
                  <th style={{ width: 70 }}>{t("console.run_kind")}</th>
                  <th>{t("console.run_target")}</th>
                  <th>{t("console.why")}</th>
                </tr>
              </thead>
              <tbody>
                {(state?.assets ?? []).map((asset) => (
                  <tr key={asset.store + asset.url}>
                    <td>
                      <Backed
                        backed={asset.backed}
                        label={asset.backed ? t("console.backed") : t("console.unbacked")}
                      />
                    </td>
                    <td className="mono" style={{ color: "var(--dim)" }}>
                      {asset.method}
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {asset.url}
                    </td>
                    <td className="hint">{asset.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="head">
          <h2>{t("console.leads")}</h2>
          <span className="pill">{state?.leads.length ?? 0}</span>
        </div>
        <div className="body tight">
          {state && state.leads.length === 0 ? (
            <p className="empty">{t("console.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>{t("ui.status")}</th>
                  <th style={{ width: 80 }}>{t("security.severity")}</th>
                  <th>{t("security.finding")}</th>
                  <th>{t("console.why")}</th>
                  <th>{t("console.quote")}</th>
                </tr>
              </thead>
              <tbody>
                {(state?.leads ?? []).map((lead) => (
                  <tr key={lead.store + lead.id}>
                    <td>
                      <Backed
                        backed={lead.backed}
                        label={lead.backed ? t("console.backed") : t("console.unbacked")}
                      />
                    </td>
                    <td>
                      <span className={severityClass(lead.severity)}>{lead.severity}</span>
                    </td>
                    <td>
                      <div dir="auto">{lead.title}</div>
                      <div className="mono" style={{ color: "var(--dim)", wordBreak: "break-all" }}>
                        {lead.check_id}
                        {lead.url ? " · " + lead.url : ""}
                      </div>
                    </td>
                    <td className="hint">{lead.why}</td>
                    <td className="mono" style={{ color: "var(--ink-2)", wordBreak: "break-word" }}>
                      {lead.quote ? lead.quote : null}
                      {lead.quote_hidden ? (
                        <div style={{ color: "var(--warn)" }}>
                          {t("console.quote_hidden")}: {lead.quote_why}
                        </div>
                      ) : null}
                      {!lead.quote && !lead.quote_hidden ? "—" : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="head">
          <h2>{t("console.stores")}</h2>
          <span className="pill">{state?.stores.length ?? 0}</span>
        </div>
        <div className="body tight">
          {(state?.stores ?? []).length === 0 ? (
            <p className="empty">{t("console.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 110 }}>{t("ui.status")}</th>
                  <th>{t("console.stores")}</th>
                  <th style={{ width: 190 }}>{t("console.exchanges")}</th>
                  <th style={{ width: 130 }}>{t("console.findings")}</th>
                </tr>
              </thead>
              <tbody>
                {(state?.stores ?? []).map((store) => (
                  <tr key={store.path}>
                    <td>
                      <Backed
                        backed={store.read}
                        label={store.read ? t("console.read") : t("console.unreadable")}
                      />
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {store.path}
                      {store.why ? (
                        <div style={{ color: "var(--warn)" }}>{store.why}</div>
                      ) : null}
                    </td>
                    <td className="mono">{store.exchanges}</td>
                    <td className="mono">{store.findings}</td>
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
