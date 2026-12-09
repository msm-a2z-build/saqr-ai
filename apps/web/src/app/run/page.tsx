"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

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
        <div className="wrap">
          <p className="lead">…</p>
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
    <div className="wrap">
      <p className="mb-2">
        <Link href="/">{t("run.back")}</Link>
      </p>
      <h1>{run ? run.goal : "…"}</h1>
      <p className="lead">
        {run ? (
          <>
            <span className="pill">{run.status}</span>{" "}
            <span className="pill ltr">{run.id}</span>{" "}
            <span className="pill ltr">{run.created_at}</span>
          </>
        ) : null}
      </p>
      {run && run.status !== "running" ? (
        <p className="mt-2">
          <button className="btn mini" onClick={queue} disabled={queueing}>
            {queueing ? "…" : "Run it on a worker"}
          </button>
        </p>
      ) : null}
      {error ? <p className="err">{error}</p> : null}

      <div className="card">
        <h2 className="plain">{t("run.items")}</h2>
        {items.length === 0 ? (
          <p className="hint">{t("run.items.empty")}</p>
        ) : (
          items.map((item) => (
            <div key={item.id} className="mb-3">
              <div className="step">
                <span className="pill on">{KIND[item.kind] ? t(KIND[item.kind]) : item.kind}</span>
                {typeof item.payload.model === "string" ? (
                  <span className="pill ltr">{item.payload.model}</span>
                ) : null}
                <span className="flex-1" />
                <span className="pill ltr">{item.ts}</span>
              </div>
              <pre className="out">{String(item.payload.text ?? JSON.stringify(item.payload))}</pre>
            </div>
          ))
        )}
      </div>

      <div className="card">
        <h2 className="plain">{t("run.audit")}</h2>
        <p className="hint mt-0">{t("run.audit.lead")}</p>
        <ul className="list">
          {audit
            .filter((entry) => entry.action)
            .map((entry, index) => (
              <li key={`${entry.hash ?? index}`}>
                <span className="ltr font-semibold">{entry.action}</span>
                <span className="flex-1" />
                <span className="pill ltr">{(entry.hash ?? "").slice(0, 10)}</span>
                <span className="pill ltr">{entry.ts}</span>
              </li>
            ))}
        </ul>
        {summary ? (
          <p className={summary.chain_ok ? "ok" : "err"}>
            {summary.chain_ok ? t("run.chain.ok") : t("run.chain.bad")}
          </p>
        ) : null}
      </div>
    </div>
  );
}
