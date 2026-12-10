"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import type { Key } from "@/lib/i18n";
import {
  ApiError,
  executeRun,
  runAudit,
  runDetail,
  type AuditEntry,
  type Run,
  type RunItem,
} from "@/lib/api";

const KIND: Record<string, Key> = {
  "chat.question": "run.kind.chat.question",
  "chat.answer": "run.kind.chat.answer",
};

export default function RunPage() {
  return (
    <Suspense
      fallback={
        <div className="page narrow">
          <p className="hint">…</p>
        </div>
      }
    >
      <RunDetail />
    </Suspense>
  );
}

function RunDetail() {
  const { t } = useShell();
  const params = useSearchParams();
  const runId = params.get("id") ?? "";
  const [run, setRun] = useState<Run | null>(null);
  const [items, setItems] = useState<RunItem[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [error, setError] = useState("");
  const [queueing, setQueueing] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (!runId) {
      setError("no run id in the link");
      return;
    }
    let alive = true;
    (async () => {
      try {
        const detail = await runDetail(runId);
        if (!alive) return;
        setRun(detail.run);
        setItems(detail.items);
        const trail = await runAudit(runId);
        if (alive) setAudit(trail.audit);
      } catch (err) {
        if (alive) setError(err instanceof ApiError ? err.message : "could not read the run");
      }
    })();
    return () => {
      alive = false;
    };
  }, [runId, reload]);

  // while the worker has it, keep reading until the status settles
  useEffect(() => {
    if (!run || (run.status !== "queued" && run.status !== "running")) return;
    const timer = setTimeout(() => setReload((value) => value + 1), 2000);
    return () => clearTimeout(timer);
  }, [run]);

  const queue = async () => {
    setQueueing(true);
    setError("");
    try {
      await executeRun(runId);
      setReload((value) => value + 1);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the run was not queued");
    } finally {
      setQueueing(false);
    }
  };

  const summary = audit.find((entry) => typeof entry.chain_ok === "boolean");

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="hint" style={{ margin: "0 0 6px" }}>
            <Link href="/">{t("run.back")}</Link>
          </p>
          <h1 dir="auto">{run ? run.goal : "…"}</h1>
          <p>{t("page.run.sub")}</p>
        </div>
        <div className="actions">
          {run ? (
            <>
              <Status
                tone={
                  run.status === "completed" || run.status === "done"
                    ? "ok"
                    : run.status === "running" || run.status === "queued"
                      ? "acc"
                      : run.status === "failed"
                        ? "bad"
                        : "neutral"
                }
              >
                {run.status}
              </Status>
              <span className="pill mono" title={run.id}>
                {run.id.slice(0, 12)}
              </span>
              <span className="pill mono">{run.created_at}</span>
            </>
          ) : null}
          {run && run.status !== "running" ? (
            <button className="btn" onClick={queue} disabled={queueing}>
              {queueing ? "…" : "Run it on a worker"}
            </button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("run.items")}</h2>
          <span className="pill">{items.length}</span>
        </div>
        <div className="body">
          {items.length === 0 ? (
            <p className="hint" style={{ margin: 0 }}>{t("run.items.empty")}</p>
          ) : (
            items.map((item) => (
              <div key={item.id} style={{ marginBottom: 14 }}>
                <div className="flex items-center gap-2" style={{ marginBottom: 6 }}>
                  <span className="pill strong">{KIND[item.kind] ? t(KIND[item.kind]) : item.kind}</span>
                  {typeof item.payload.model === "string" ? (
                    <span className="pill mono">{item.payload.model}</span>
                  ) : null}
                  <span style={{ flex: 1 }} />
                  <span className="hint mono">{item.ts}</span>
                </div>
                <div className="out" style={{ marginTop: 0 }} dir="auto">
                  {String(item.payload.text ?? JSON.stringify(item.payload))}
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      <section className="panel">
        <div className="head">
          <h2>{t("run.audit")}</h2>
          {summary ? (
            <span className={"pill" + (summary.chain_ok ? " ok" : " bad")}>
              {summary.chain_ok ? t("run.chain.ok") : t("run.chain.bad")}
            </span>
          ) : null}
        </div>
        <div className="body tight">
          <p className="hint" style={{ padding: "8px 16px", margin: 0, borderBottom: "1px solid var(--line-soft)" }}>
            {t("run.audit.lead")}
          </p>
          {audit.filter((entry) => entry.action).length === 0 ? (
            <p className="empty">—</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>{t("run.audit")}</th>
                  <th style={{ width: 140 }}>hash</th>
                  <th style={{ width: 220 }}>{t("ui.time")}</th>
                </tr>
              </thead>
              <tbody>
                {audit
                  .filter((entry) => entry.action)
                  .map((entry, index) => (
                    <tr key={`${entry.hash ?? index}`}>
                      <td className="mono">{entry.action}</td>
                      <td className="mono" style={{ color: "var(--dim)" }}>
                        {(entry.hash ?? "").slice(0, 12)}
                      </td>
                      <td className="mono" style={{ color: "var(--dim)", whiteSpace: "nowrap" }}>
                        {entry.ts}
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
