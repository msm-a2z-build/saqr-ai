"use client";

/* The security screen: the evidence, the verdict on each finding, and the run that produced it.

   Nothing here is summarised away. A finding shows the quote its exchange holds, or the reason the
   store refused to print one; a finding with no verdict says so instead of borrowing the severity
   word. The counters are the store's own counts. */

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, createRun, executeSecurityRun, securityState, signSecurityScope,
  type SecurityFinding, type SecurityState } from "@/lib/api";

const VERDICT_ORDER = [
  "Confirmed",
  "Strong Evidence",
  "Informational",
  "Needs Manual Verification",
  "False Positive",
];

const verdictRank = (finding: SecurityFinding) => {
  const name = finding.verdict?.verdict;
  const index = name ? VERDICT_ORDER.indexOf(name) : -1;
  return index === -1 ? VERDICT_ORDER.length : index;
};

function severityClass(severity: string) {
  const value = (severity || "").toLowerCase();
  if (value === "critical" || value === "high") return "pill strong";
  return "pill";
}

export default function SecurityPage() {
  const { t } = useShell();
  const [state, setState] = useState<SecurityState | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [host, setHost] = useState("");
  const [ports, setPorts] = useState("443");
  const [minutes, setMinutes] = useState("120");
  const [starting, setStarting] = useState(false);
  const [queued, setQueued] = useState("");

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      setState(await securityState());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the security evidence");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const start = async () => {
    setError("");
    setQueued("");
    const wanted = ports
      .split(/[,\s]+/)
      .map((item) => Number(item.trim()))
      .filter((item) => Number.isFinite(item) && item > 0);
    if (!host.trim() || wanted.length === 0) {
      setError("a host and at least one port are needed before a run can be signed");
      return;
    }
    setStarting(true);
    try {
      // the scope is signed on the server as this user; the browser only names the host and ports
      const signed = await signSecurityScope(host.trim(), wanted, Number(minutes));
      const created = await createRun(`security run for ${signed.host}`);
      const scheme = wanted.includes(443) ? "https" : "http";
      const root =
        wanted.includes(443) || wanted.includes(80)
          ? `${scheme}://${signed.host}/`
          : `${scheme}://${signed.host}:${wanted[0]}/`;
      const run = await executeSecurityRun(created.run.id, signed.scope, [root]);
      setQueued(`${run.run_id} · ${run.status} · scope ${signed.scope.id} · ${root}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the run could not be queued");
    } finally {
      setStarting(false);
    }
  };

  const counters = state
    ? [
        { label: t("security.engagements"), value: state.counts.engagements },
        { label: t("security.findings"), value: state.counts.findings },
        { label: t("security.exchanges"), value: state.counts.exchanges },
        { label: t("security.pending"), value: state.counts.plans_pending },
        { label: t("security.reportable"), value: state.counts.reportable ?? 0 },
      ]
    : [];

  const findings = [...(state?.findings ?? [])].sort((a, b) => verdictRank(a) - verdictRank(b));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("security.title")}</h1>
          <p>{t("page.security.sub")}</p>
        </div>
        <div className="actions">
          {state?.path ? (
            <span className="pill mono" title={state.path} style={{ maxWidth: 320, overflow: "hidden" }}>
              {state.path}
            </span>
          ) : null}
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("security.reload")}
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
          <h2>{t("security.run.title")}</h2>
          <span className="pill mono">scope</span>
        </div>
        <div className="body">
          <div className="flex flex-wrap items-end gap-2.5">
            <div style={{ flex: "1 1 240px" }}>
              <label htmlFor="host">{t("security.run.host")}</label>
              <input
                id="host"
                className="ltr"
                value={host}
                onChange={(event) => setHost(event.target.value)}
                placeholder="staging.example.com"
              />
            </div>
            <div style={{ width: 110 }}>
              <label htmlFor="ports">{t("security.run.ports")}</label>
              <input
                id="ports"
                className="ltr"
                value={ports}
                onChange={(event) => setPorts(event.target.value)}
                placeholder="443, 8443"
              />
            </div>
            <div style={{ width: 90 }}>
              <label htmlFor="minutes">{t("security.run.minutes")}</label>
              <input
                id="minutes"
                className="ltr"
                value={minutes}
                onChange={(event) => setMinutes(event.target.value)}
                placeholder="120"
              />
            </div>
            <button className="btn" onClick={() => void start()} disabled={starting}>
              {t("security.run.start")}
            </button>
          </div>
          <p className="hint" style={{ marginTop: 10, marginBottom: 0 }}>
            {t("security.run.hint")}
          </p>
          {queued ? (
            <p className="ok mono" style={{ marginBottom: 0 }}>
              {queued}
            </p>
          ) : null}
        </div>
      </section>

      {state && !state.available ? (
        <div className="callout warn" style={{ marginTop: 14 }}>
          {state.reason ?? t("security.empty")}
        </div>
      ) : null}

      {state && state.available ? (
        <>
          <div className="grid-4" style={{ marginTop: 14 }}>
            {counters.map((item) => (
              <div className="stat" key={item.label}>
                <div className="k">{item.label}</div>
                <div className="v">{item.value}</div>
              </div>
            ))}
          </div>

          <div
            className={"callout" + (state.integrity.ok ? "" : " bad")}
            style={{ marginTop: 14 }}
          >
            {state.integrity.ok ? (
              t("security.integrity.ok")
            ) : (
              <>
                <strong>{t("security.integrity.broken")}</strong>
                <ul style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
                  {state.integrity.broken.map((item) => (
                    <li key={`${item.finding}-${item.version}-${item.evidence_id}`} className="mono">
                      {item.finding} v{item.version} → evidence {item.evidence_id}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>

          <section className="panel" style={{ marginTop: 14 }}>
            <div className="head">
              <h2>{t("security.findings")}</h2>
              <span className="pill">{findings.length}</span>
            </div>
            <div className="body tight">
              {findings.length === 0 ? (
                <p className="empty">{t("security.empty")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th style={{ width: 86 }}>{t("security.severity")}</th>
                      <th style={{ minWidth: 260 }}>{t("security.finding")}</th>
                      <th style={{ width: 240 }}>{t("security.verdict")}</th>
                      <th style={{ minWidth: 320 }}>{t("security.quote")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <span className={severityClass(finding.severity)}>{finding.severity}</span>
                        </td>
                        <td>
                          <div dir="auto">{finding.title}</div>
                          {finding.url ? (
                            <div className="mono" style={{ color: "var(--dim)", wordBreak: "break-all" }}>
                              {finding.url}
                            </div>
                          ) : null}
                          {finding.weakness?.cwe ? (
                            <div className="mono" style={{ color: "var(--ink-2)", marginTop: 2 }}>
                              {`CWE-${finding.weakness.cwe.id} ${finding.weakness.cwe.name}`}
                            </div>
                          ) : null}
                        </td>
                        <td>
                          {finding.verdict ? (
                            <>
                              <span className="pill strong">{finding.verdict.verdict}</span>
                              <div className="hint" style={{ marginTop: 3 }}>
                                {finding.verdict.confidence} ·{" "}
                                {finding.verdict.reportable
                                  ? t("security.reportable")
                                  : t("security.notReportable")}
                              </div>
                              {finding.verdict.reason ? (
                                <div
                                  className="hint"
                                  title={finding.verdict.reason}
                                  style={{
                                    display: "-webkit-box",
                                    WebkitLineClamp: 2,
                                    WebkitBoxOrient: "vertical",
                                    overflow: "hidden",
                                  }}
                                >
                                  {t("security.verdict.reason")}: {finding.verdict.reason}
                                </div>
                              ) : null}
                            </>
                          ) : (
                            <span className="hint">{t("security.noVerdict")}</span>
                          )}
                        </td>
                        <td className="mono" style={{ color: "var(--ink-2)", wordBreak: "break-word" }}>
                          {finding.quote ?? finding.no_traffic_reason ?? "—"}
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
              <h2>{t("security.engagements")}</h2>
              <span className="pill">{state.engagements.length}</span>
            </div>
            <div className="body tight">
              {state.engagements.length === 0 ? (
                <p className="empty">{t("security.empty")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("security.engagements")}</th>
                      <th style={{ width: 120 }}>{t("security.exchanges")}</th>
                      <th style={{ width: 120 }}>{t("security.findings")}</th>
                      <th style={{ width: 140 }}>{t("security.pending")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.engagements.map((item) => (
                      <tr key={item.id}>
                        <td className="mono">{item.id}</td>
                        <td className="mono">{item.exchanges}</td>
                        <td className="mono">{item.findings}</td>
                        <td className="mono">{item.plans_pending}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
