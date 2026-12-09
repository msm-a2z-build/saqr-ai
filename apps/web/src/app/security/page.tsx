"use client";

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

  return (
    <div className="wrap">
      <div className="flex items-center gap-2">
        <h2 className="plain mb-0">{t("security.title")}</h2>
        <span className="flex-1" />
        <button className="btn mini" onClick={() => void load()} disabled={busy}>
          {t("security.reload")}
        </button>
      </div>
      <p className="lead">{state?.path ?? ""}</p>

      {error ? <p className="err">{error}</p> : null}

      <div className="card">
        <div className="text-[13px] text-dim mb-2">{t("security.run.title")}</div>
        <div className="flex flex-wrap items-end gap-2">
          <label className="text-[12.5px] text-dim">
            {t("security.run.host")}
            <input
              className="ltr mt-1 w-[260px] rounded border border-[var(--line)] bg-transparent px-2 py-1 text-[13px]"
              value={host}
              onChange={(event) => setHost(event.target.value)}
              placeholder="staging.example.com"
            />
          </label>
          <label className="text-[12.5px] text-dim">
            {t("security.run.ports")}
            <input
              className="ltr mt-1 w-[110px] rounded border border-[var(--line)] bg-transparent px-2 py-1 text-[13px]"
              value={ports}
              onChange={(event) => setPorts(event.target.value)}
              placeholder="443, 8443"
            />
          </label>
          <label className="text-[12.5px] text-dim">
            {t("security.run.minutes")}
            <input
              className="ltr mt-1 w-[90px] rounded border border-[var(--line)] bg-transparent px-2 py-1 text-[13px]"
              value={minutes}
              onChange={(event) => setMinutes(event.target.value)}
              placeholder="120"
            />
          </label>
          <button className="btn" onClick={() => void start()} disabled={starting}>
            {t("security.run.start")}
          </button>
        </div>
        <p className="hint mb-0 mt-2">{t("security.run.hint")}</p>
        {queued ? <p className="ok mb-0 mt-2 ltr text-[12.5px]">{queued}</p> : null}
      </div>

      {state && !state.available ? (
        <div className="card">
          <p className="hint">{state.reason ?? t("security.empty")}</p>
        </div>
      ) : null}

      {state && state.available ? (
        <>
          <div className="card">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {counters.map((item) => (
                <div key={item.label}>
                  <div className="text-[12.5px] text-dim">{item.label}</div>
                  <div className="text-[22px]">{item.value}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            {state.integrity.ok ? (
              <p className="ok mt-0">{t("security.integrity.ok")}</p>
            ) : (
              <>
                <p className="err">{t("security.integrity.broken")}</p>
                <ul className="ltr text-[12.5px]">
                  {state.integrity.broken.map((item) => (
                    <li key={`${item.finding}-${item.version}-${item.evidence_id}`}>
                      {item.finding} v{item.version} → evidence {item.evidence_id}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>

          <div className="card">
            <table className="w-full text-[13px]">
              <thead>
                <tr className="text-left text-dim">
                  <th className="font-normal pb-2 w-[270px]">{t("security.verdict")}</th>
                  <th className="font-normal pb-2">{t("security.finding")}</th>
                  <th className="font-normal pb-2 w-[210px]">{t("security.weakness")}</th>
                  <th className="font-normal pb-2">{t("security.quote")}</th>
                </tr>
              </thead>
              <tbody>
                {[...state.findings]
                  .sort((a, b) => verdictRank(a) - verdictRank(b))
                  .map((finding) => (
                    <tr key={finding.id} className="align-top">
                      <td className="py-1.5 pe-3">
                        {finding.verdict ? (
                          <>
                            <div className="flex items-center gap-1.5">
                              <span className="pill">{finding.verdict.verdict}</span>
                              <span className="text-[11.5px] text-dim">
                                {finding.verdict.confidence}
                              </span>
                            </div>
                            {finding.verdict.reason ? (
                              <div className="text-[11.5px] text-dim">
                                {t("security.verdict.reason")}: {finding.verdict.reason}
                              </div>
                            ) : null}
                            <div className="text-[11.5px] text-dim">
                              {finding.verdict.reportable
                                ? t("security.reportable")
                                : t("security.notReportable")}
                            </div>
                          </>
                        ) : (
                          <span className="text-[11.5px] text-dim">{t("security.noVerdict")}</span>
                        )}
                      </td>
                      <td className="py-1.5 pe-3">
                        <div>{finding.title}</div>
                        {finding.url ? (
                          <div className="ltr text-[12px] text-dim">{finding.url}</div>
                        ) : null}
                        <div className="text-[11.5px] text-dim">
                          {t("security.severity")}: {finding.severity}
                        </div>
                      </td>
                      <td className="py-1.5 pe-3 ltr text-[12px]">
                        {finding.weakness?.cwe
                          ? `CWE-${finding.weakness.cwe.id} ${finding.weakness.cwe.name}`
                          : ""}
                      </td>
                      <td className="py-1.5 ltr text-[12px]">
                        {finding.quote ?? finding.no_traffic_reason ?? "—"}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </>
      ) : null}
    </div>
  );
}
