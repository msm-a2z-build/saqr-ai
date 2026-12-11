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
  runStreamUrl,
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
  const [streamActive, setStreamActive] = useState(false);
  const [streamFailed, setStreamFailed] = useState(false);
  const [chainOk, setChainOk] = useState<boolean | null>(null);
  const [liveStatus, setLiveStatus] = useState("");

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
        setLiveStatus("");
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

  // the live push: one open connection carries the status, the items and the audit trail the
  // moment they land, from the worker, the brain loop or the orchestrator alike
  useEffect(() => {
    if (!runId) return;
    if (typeof EventSource === "undefined") {
      setStreamFailed(true);
      return;
    }
    const source = new EventSource(runStreamUrl(runId));
    const parse = (event: MessageEvent) => JSON.parse(String(event.data)) as Record<string, unknown>;
    source.onopen = () => {
      // the stream opens with a full snapshot of its own, so the first-paint REST copy is dropped
      setStreamActive(true);
      setStreamFailed(false);
      setItems([]);
      setAudit([]);
      setChainOk(null);
    };
    source.addEventListener("run.status", (event) => {
      const data = parse(event as MessageEvent);
      setLiveStatus(String(data.status ?? ""));
      setRun((prev) => (prev ? { ...prev, status: String(data.status ?? prev.status) } : prev));
    });
    source.addEventListener("run.item", (event) => {
      const item = parse(event as MessageEvent) as unknown as RunItem;
      setItems((prev) => (prev.some((x) => x.id === item.id) ? prev : [...prev, item]));
    });
    source.addEventListener("run.audit", (event) => {
      const entry = parse(event as MessageEvent) as unknown as AuditEntry;
      setAudit((prev) => [...prev, entry]);
    });
    source.addEventListener("run.chain", (event) => {
      const data = parse(event as MessageEvent);
      setChainOk(typeof data.chain_ok === "boolean" ? data.chain_ok : null);
    });
    source.addEventListener("run.end", () => {
      source.close();
      setStreamActive(false);
      // the settled truth comes from the record once more, so nothing the stream missed stays missed
      setReload((value) => value + 1);
    });
    source.addEventListener("run.gone", () => {
      source.close();
      setStreamActive(false);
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
  }, [runId]);

  // the fallback: only when no stream is running does the reader poll while the worker has the run
  useEffect(() => {
    if (!run || (run.status !== "queued" && run.status !== "running")) return;
    if (streamActive || !streamFailed) return;
    const timer = setTimeout(() => setReload((value) => value + 1), 2000);
    return () => clearTimeout(timer);
  }, [run, streamActive, streamFailed]);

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

  const status = run ? liveStatus || run.status : "";

  const summary = chainOk !== null
    ? { chain_ok: chainOk }
    : audit.find((entry) => typeof entry.chain_ok === "boolean");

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
                  status === "completed" || status === "done"
                    ? "ok"
                    : status === "running" || status === "queued"
                      ? "acc"
                      : status === "failed"
                        ? "bad"
                        : "neutral"
                }
              >
                {status}
              </Status>
              <span className="pill mono" title={run.id}>
                {run.id.slice(0, 12)}
              </span>
              <span className="pill mono">{run.created_at}</span>
            </>
          ) : null}
          {run && status !== "running" ? (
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
