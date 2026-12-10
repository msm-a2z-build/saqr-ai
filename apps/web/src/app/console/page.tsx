"use client";

/* The console: assets and leads, and for every line whether the evidence store backs it.
   A lead that was recorded without traffic is not hidden and not dressed up: it is shown as
   unbacked, with the reason it was recorded, because that is what the reader has to weigh. */

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, consoleState, type ConsoleState } from "@/lib/api";

function Badge({ backed, label }: { backed: boolean; label: string }) {
  return (
    <span
      className={
        "rounded px-2 py-0.5 text-xs font-semibold " +
        (backed
          ? "bg-emerald-500/15 text-emerald-400"
          : "bg-amber-500/15 text-amber-400")
      }
    >
      {label}
    </span>
  );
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

  return (
    <div className="space-y-6">
      <header className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">{t("console.title")}</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted">{t("console.lead")}</p>
        </div>
        <button
          onClick={() => void load()}
          disabled={busy}
          className="rounded border border-line px-3 py-1.5 text-sm disabled:opacity-50"
        >
          {t("console.reload")}
        </button>
      </header>

      {error ? <p className="rounded bg-red-500/10 px-3 py-2 text-sm text-red-400">{error}</p> : null}

      {totals ? (
        <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            [t("console.runs"), `${totals.runs_completed} / ${totals.runs}`],
            [t("console.assets"), `${totals.assets_backed} / ${totals.assets}`],
            [t("console.leads"), `${totals.leads_backed} / ${totals.leads}`],
            [t("console.stores"), `${totals.stores_read} / ${totals.stores}`],
            [
              t("console.exchanges"),
              String(state?.stores.reduce((sum, row) => sum + row.exchanges, 0) ?? 0),
            ],
          ].map(([label, value]) => (
            <div key={label} className="rounded border border-line px-3 py-2">
              <div className="text-xs uppercase tracking-wide text-muted">{label}</div>
              <div className="mt-1 text-xl font-semibold">{value}</div>
            </div>
          ))}
        </section>
      ) : null}

      <section className="rounded border border-line">
        <h2 className="border-b border-line px-4 py-2 text-sm font-semibold">
          {t("console.runs")}
        </h2>
        <p className="border-b border-line px-4 py-2 text-xs text-muted">
          {t("console.runs_lead")}
        </p>
        {state?.runs_why ? (
          <p className="px-4 py-3 text-sm text-amber-400">{state.runs_why}</p>
        ) : null}
        {state && state.runs.length === 0 && !state.runs_why ? (
          <p className="px-4 py-3 text-sm text-muted">{t("console.empty")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {(state?.runs ?? []).map((run) => (
              <li key={run.id} className="px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    backed={run.status === "completed"}
                    label={run.status === "running" ? t("console.run_running") : run.status}
                  />
                  <span className="rounded bg-white/5 px-2 py-0.5 text-xs">{run.kind}</span>
                  {run.sensitive ? (
                    <span className="rounded bg-amber-500/15 px-2 py-0.5 text-xs font-semibold text-amber-400">
                      {t("console.sensitive")}
                    </span>
                  ) : null}
                  <span className="text-sm font-medium">{run.name}</span>
                  <span className="break-all font-mono text-xs text-muted">{run.target}</span>
                </div>
                <p className="mt-1 text-xs text-muted">
                  {run.findings} {t("console.run_findings")} · {run.records}{" "}
                  {t("console.run_records")} · {run.steps_ran}/{run.steps}{" "}
                  {t("console.run_entries")}
                  · {t("console.run_proof")}:{" "}
                  {run.proof_met === null ? "-" : run.proof_met ? "met" : "not met"}
                </p>
                <p className="mt-1 break-all font-mono text-xs text-muted">
                  {t("console.run_evidence")}: {run.store || "-"}
                  {run.store && !run.store_present ? (
                    <span className="text-amber-400"> ({t("console.run_gone")})</span>
                  ) : null}
                </p>
                {run.sensitive_why ? (
                  <p className="mt-1 text-xs text-amber-400">{run.sensitive_why}</p>
                ) : null}
                {run.note ? <p className="mt-1 text-xs text-muted">{run.note}</p> : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded border border-line">
        <h2 className="border-b border-line px-4 py-2 text-sm font-semibold">
          {t("console.assets")}
        </h2>
        {state && state.assets.length === 0 ? (
          <p className="px-4 py-3 text-sm text-muted">{t("console.empty")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {(state?.assets ?? []).map((asset) => (
              <li key={asset.store + asset.url} className="px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    backed={asset.backed}
                    label={asset.backed ? t("console.backed") : t("console.unbacked")}
                  />
                  <span className="font-mono text-xs text-muted">{asset.method}</span>
                  <span className="break-all font-mono text-sm">{asset.url}</span>
                </div>
                <p className="mt-1 text-xs text-muted">
                  {t("console.why")}: {asset.why}
                </p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded border border-line">
        <h2 className="border-b border-line px-4 py-2 text-sm font-semibold">
          {t("console.leads")}
        </h2>
        {state && state.leads.length === 0 ? (
          <p className="px-4 py-3 text-sm text-muted">{t("console.empty")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {(state?.leads ?? []).map((lead) => (
              <li key={lead.store + lead.id} className="px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    backed={lead.backed}
                    label={lead.backed ? t("console.backed") : t("console.unbacked")}
                  />
                  <span className="rounded bg-white/5 px-2 py-0.5 text-xs">{lead.severity}</span>
                  <span className="text-sm font-medium">{lead.title}</span>
                </div>
                <p className="mt-1 font-mono text-xs text-muted">
                  {lead.check_id}
                  {lead.url ? " · " + lead.url : ""}
                </p>
                <p className="mt-1 text-xs text-muted">
                  {t("console.why")}: {lead.why}
                </p>
                {lead.quote ? (
                  <p className="mt-1 border-l-2 border-line pl-2 text-xs italic text-muted">
                    {t("console.quote")}: {lead.quote}
                  </p>
                ) : null}
                {lead.quote_hidden ? (
                  <p className="mt-1 border-l-2 border-amber-500/40 pl-2 text-xs text-amber-400">
                    {t("console.quote_hidden")}: {lead.quote_why}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded border border-line">
        <h2 className="border-b border-line px-4 py-2 text-sm font-semibold">
          {t("console.stores")}
        </h2>
        <ul className="divide-y divide-line">
          {(state?.stores ?? []).map((store) => (
            <li key={store.path} className="flex flex-wrap items-center gap-3 px-4 py-2 text-xs">
              <Badge
                backed={store.read}
                label={store.read ? t("console.read") : t("console.unreadable")}
              />
              <span className="break-all font-mono">{store.path}</span>
              <span className="text-muted">
                {store.exchanges} {t("console.exchanges")} · {store.findings}{" "}
                {t("console.findings")}
              </span>
              {store.why ? <span className="text-amber-400">{store.why}</span> : null}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
