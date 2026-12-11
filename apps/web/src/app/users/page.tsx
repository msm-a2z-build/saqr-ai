"use client";

/* The accounts on this machine, and what each one may do.

   The screen decides nothing: who may change whom, the owner who cannot be demoted while they are
   the last one, and the account that cannot disable itself all live on the store. What the screen
   does is show the answer and the reason, so a refusal reads as a rule rather than a failure. */

import { useCallback, useEffect, useState } from "react";
import { useShell } from "@/components/Shell";
import { Status } from "@/components/Status";
import {
  Account,
  AccountsState,
  ApiError,
  changeAccount,
  listAccounts,
} from "@/lib/api";

export default function UsersPage() {
  const { t, user } = useShell();
  const [state, setState] = useState<AccountsState | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    try {
      setState(await listAccounts());
      setError("");
    } catch (err) {
      setState(null);
      setError(err instanceof ApiError ? err.message : "the account list was not read");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (account: Account, body: { role?: string; disabled?: boolean }) => {
    setBusy(account.id);
    setError("");
    try {
      await changeAccount(account.id, body);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the change was not saved");
    } finally {
      setBusy("");
    }
  };

  const mayManage = Boolean(user && (user.role === "owner" || user.role === "admin"));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("users.title")}</h1>
          <p>{t("users.lead")}</p>
        </div>
        <div className="actions">
          {state ? <span className="pill">{state.users.length}</span> : null}
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      {!mayManage ? (
        <div className="callout" style={{ marginBottom: 14 }}>
          {t("users.readonly")}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("users.list")}</h2>
          <span className="pill">{state?.users.length ?? 0}</span>
        </div>
        <div className="body tight">
          {state === null && !error ? (
            <p className="empty">…</p>
          ) : state && state.users.length === 0 ? (
            <p className="empty">—</p>
          ) : state ? (
            <table className="table">
              <thead>
                <tr>
                  <th>{t("users.account")}</th>
                  <th style={{ width: 150 }}>{t("users.role")}</th>
                  <th style={{ width: 130 }}>{t("users.state")}</th>
                  <th style={{ width: 230 }}>{t("users.created")}</th>
                  <th style={{ width: 120 }} />
                </tr>
              </thead>
              <tbody>
                {state.users.map((account) => {
                  const mine = account.id === state.you;
                  return (
                    <tr key={account.id}>
                      <td className="mono" dir="ltr">
                        {account.email}
                        {mine ? (
                          <span className="pill" style={{ marginInlineStart: 8 }}>
                            {t("users.you")}
                          </span>
                        ) : null}
                      </td>
                      <td>
                        {mayManage && !mine ? (
                          <select
                            aria-label={t("users.role")}
                            value={account.role}
                            disabled={busy === account.id}
                            onChange={(event) => void act(account, { role: event.target.value })}
                          >
                            {state.roles.map((role) => (
                              <option key={role} value={role}>
                                {role}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="pill mono">{account.role}</span>
                        )}
                      </td>
                      <td>
                        <Status tone={account.disabled ? "bad" : "ok"}>
                          {account.disabled ? t("users.disabled") : t("users.enabled")}
                        </Status>
                      </td>
                      <td className="mono" style={{ color: "var(--dim)" }} dir="ltr">
                        {account.created_at ?? "—"}
                      </td>
                      <td>
                        {mayManage && !mine && !account.disabled ? (
                          <button
                            className="btn ghost mini"
                            disabled={busy === account.id}
                            onClick={() => void act(account, { disabled: true })}
                          >
                            {t("users.disable")}
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : null}
        </div>
      </section>

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="head">
          <h2>{t("users.may")}</h2>
        </div>
        <div className="body tight">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 140 }}>{t("users.role")}</th>
                <th>{t("users.may")}</th>
              </tr>
            </thead>
            <tbody>
              {(state?.roles ?? []).map((role) => (
                <tr key={role}>
                  <td className="mono">{role}</td>
                  <td className="mono" dir="ltr" style={{ color: "var(--ink-2)" }}>
                    {(state?.permissions[role] ?? []).join("  ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="hint" style={{ padding: "8px 16px", margin: 0 }}>
            {t("users.note")}
          </p>
        </div>
      </section>
    </div>
  );
}
