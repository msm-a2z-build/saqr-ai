"use client";

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, securityState, type SecurityState } from "@/lib/api";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export default function SecurityPage() {
  const { t } = useShell();
  const [state, setState] = useState<SecurityState | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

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

  const counters = state
    ? [
        { label: t("security.engagements"), value: state.counts.engagements },
        { label: t("security.findings"), value: state.counts.findings },
        { label: t("security.exchanges"), value: state.counts.exchanges },
        { label: t("security.pending"), value: state.counts.plans_pending },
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
                  <th className="font-normal pb-2 w-[92px]">{t("security.severity")}</th>
                  <th className="font-normal pb-2">{t("security.finding")}</th>
                  <th className="font-normal pb-2">{t("security.quote")}</th>
                </tr>
              </thead>
              <tbody>
                {[...state.findings]
                  .sort(
                    (a, b) =>
                      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
                  )
                  .map((finding) => (
                    <tr key={finding.id} className="align-top">
                      <td className="py-1.5">
                        <span className="pill">{finding.severity}</span>
                      </td>
                      <td className="py-1.5 pe-3">
                        <div>{finding.title}</div>
                        {finding.url ? (
                          <div className="ltr text-[12px] text-dim">{finding.url}</div>
                        ) : null}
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
