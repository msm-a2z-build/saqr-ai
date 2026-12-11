"use client";

/* Approvals: a run that needs permission stops here until a person answers.
   A decision is recorded with its note, so a later reader sees who allowed what and why. */

import { useCallback, useEffect, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import { ApiError, decideApproval, listApprovals, type Approval } from "@/lib/api";

export default function ApprovalsPage() {
  const { t } = useShell();
  const [pending, setPending] = useState<Approval[]>([]);
  const [recent, setRecent] = useState<Approval[]>([]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    try {
      const payload = await listApprovals();
      setPending(payload.pending);
      setRecent(payload.recent);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the approvals");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const decide = async (approval: Approval, decision: "allow" | "deny") => {
    setBusy(approval.id);
    setError("");
    try {
      await decideApproval(approval.id, decision, notes[approval.id] ?? "");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the decision was not recorded");
    } finally {
      setBusy("");
    }
  };

  const decided = recent.filter((approval) => approval.status !== "pending");

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("approvals.title")}</h1>
          <p>{t("page.approvals.sub")}</p>
        </div>
        <div className="actions">
          <span className={"pill" + (pending.length ? " warn" : " ok")}>{pending.length}</span>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("approvals.pending")}</h2>
          <span className="pill">{pending.length}</span>
        </div>
        <div className="body tight">
          {pending.length === 0 ? (
            <p className="empty">{t("approvals.empty")}</p>
          ) : (
            pending.map((approval) => (
              <div
                key={approval.id}
                style={{ padding: "14px 16px", borderBottom: "1px solid var(--line-soft)" }}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="pill strong mono">{approval.tool}</span>
                  <span className="pill mono">{approval.capability}</span>
                  <span style={{ flex: 1 }} />
                  <span className="hint mono">{approval.created_at}</span>
                </div>
                <p style={{ margin: "8px 0 0" }} dir="auto">
                  {approval.reason}
                </p>
                {approval.target ? (
                  <pre className="out" style={{ minHeight: 0, marginTop: 8 }}>
                    {approval.target}
                  </pre>
                ) : null}
                <div className="field" style={{ marginTop: 10 }}>
                  <label htmlFor={`note-${approval.id}`}>{t("approvals.note_ph")}</label>
                  <input
                    id={`note-${approval.id}`}
                    value={notes[approval.id] ?? ""}
                    onChange={(event) =>
                      setNotes((current) => ({ ...current, [approval.id]: event.target.value }))
                    }
                    placeholder={t("approvals.note_ph")}
                  />
                </div>
                <div className="flex gap-2" style={{ marginTop: 10 }}>
                  <button className="btn" disabled={busy === approval.id} onClick={() => decide(approval, "allow")}>
                    {t("approvals.allow")}
                  </button>
                  <button
                    className="btn ghost"
                    disabled={busy === approval.id}
                    onClick={() => decide(approval, "deny")}
                  >
                    {t("approvals.deny")}
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      <section className="panel">
        <div className="head">
          <h2>{t("approvals.recent")}</h2>
          <span className="pill">{decided.length}</span>
        </div>
        <div className="body tight">
          {decided.length === 0 ? (
            <p className="empty">{t("approvals.empty")}</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>{t("ui.status")}</th>
                  <th style={{ width: 130 }}>{t("approvals.tool")}</th>
                  <th>{t("approvals.reason")}</th>
                  <th style={{ width: 190 }}>{t("ui.time")}</th>
                </tr>
              </thead>
              <tbody>
                {decided.map((approval) => (
                  <tr key={approval.id}>
                    <td>
                      <Status tone={approval.status === "allowed" ? "ok" : "bad"}>
                        {approval.status}
                      </Status>
                    </td>
                    <td className="mono">{approval.tool}</td>
                    <td dir="auto">{approval.reason}</td>
                    <td className="mono" style={{ color: "var(--dim)", whiteSpace: "nowrap" }}>
                      {approval.decided_at ?? approval.created_at}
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
