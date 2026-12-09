"use client";

import { useCallback, useEffect, useState } from "react";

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

  return (
    <div className="wrap">
      <h1>{t("approvals.title")}</h1>
      <p className="lead">{t("approvals.lead")}</p>
      {error ? <p className="err">{error}</p> : null}

      <div className="card">
        <h2 className="plain">{t("approvals.pending")}</h2>
        {pending.length === 0 ? (
          <p className="hint">{t("approvals.empty")}</p>
        ) : (
          pending.map((approval) => (
            <div key={approval.id} className="card !mb-2.5">
              <div className="step">
                <span className="pill on">{approval.tool}</span>
                <span className="pill ltr">{approval.capability}</span>
                <span className="flex-1" />
                <span className="pill ltr">{approval.created_at}</span>
              </div>
              <p className="m-0 mb-2 text-sm">{approval.reason}</p>
              {approval.target ? <pre className="out !mt-0 !min-h-0">{approval.target}</pre> : null}
              <div className="mt-3">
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
              <div className="flex gap-2 mt-2.5">
                <button
                  className="btn"
                  disabled={busy === approval.id}
                  onClick={() => decide(approval, "allow")}
                >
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

      <div className="card">
        <h2 className="plain">{t("approvals.recent")}</h2>
        {recent.length === 0 ? (
          <p className="hint">{t("approvals.empty")}</p>
        ) : (
          <ul className="list">
            {recent.map((approval) => (
              <li key={approval.id}>
                <span className="ltr font-semibold">{approval.tool}</span>
                <span className="text-dim text-[13px]">{approval.reason}</span>
                <span className="flex-1" />
                <span className={"pill " + (approval.status === "allowed" ? "on" : "")}>
                  {approval.status}
                </span>
                <span className="pill ltr">{approval.decided_at ?? approval.created_at}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
