"use client";

/* The scope registry: every authorization this machine holds, read from the scopes table.

   Nothing here is a copy of a copy. The rows come from /api/scopes, the hash beside each row is the
   hash stored with the row and is checked against the document stored with it, and the values are the
   ones the gate reads before every request. A field the record does not carry says so instead of
   showing a plausible default, because an empty field that looks filled is worse than an empty field. */

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import {
  ApiError,
  saveScope,
  scopesState,
  type ScopeDocument,
  type ScopeRow,
  type ScopeTarget,
} from "@/lib/api";

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

const when = (value?: string | null) => {
  if (!value) return "—";
  const at = new Date(/[+Z]/.test(value) ? value : value + "Z");
  if (Number.isNaN(at.getTime())) return value;
  return at.toISOString().slice(0, 16).replace("T", " ") + " UTC";
};

const split = (value: string) =>
  value
    .split(/[,\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="regfield">
      <span className="k">{label}</span>
      <span className="v">{children}</span>
    </div>
  );
}

export default function ScopesPage() {
  const { t } = useShell();
  const [rows, setRows] = useState<ScopeRow[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState("");

  const [form, setForm] = useState({
    name: "",
    project: "",
    signedBy: "",
    authorization: "",
    domains: "",
    ips: "",
    methods: "GET, HEAD",
    excluded: "",
    restricted: "PUT, PATCH, DELETE",
    rps: "",
    total: "",
    minutes: "120",
    days: "",
    start: "",
    end: "",
    timezone: "UTC",
    data: "",
    headers: "",
    approval: false,
  });

  const set = (key: keyof typeof form, value: string | boolean) =>
    setForm((current) => ({ ...current, [key]: value }));

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const payload = await scopesState();
      setRows(payload.scopes);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the scope registry");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const submit = async () => {
    setError("");
    setSaved("");
    const hosts = split(form.domains);
    const ips = split(form.ips);
    const methods = split(form.methods).map((item) => item.toUpperCase());
    if (!form.name.trim()) {
      setError(t("scopes.form.needsname"));
      return;
    }
    if (hosts.length === 0 && ips.length === 0) {
      setError(t("scopes.form.needsasset"));
      return;
    }
    const targets: ScopeTarget[] = [
      ...hosts.map((pattern) => ({ kind: "host", pattern, ports: [443, 80], methods })),
      ...ips.map((pattern) => ({ kind: "cidr", pattern, ports: [443, 80], methods })),
    ];
    const headers: Record<string, string> = {};
    for (const line of form.headers.split("\n")) {
      const at = line.indexOf(":");
      if (at > 0) headers[line.slice(0, at).trim()] = line.slice(at + 1).trim();
    }
    const days = split(form.days).map((day) => day.toLowerCase().slice(0, 3));
    const window =
      days.length || form.start || form.end
        ? { days, start: form.start, end: form.end, timezone: form.timezone || "UTC" }
        : null;
    const document: Partial<ScopeDocument> = {
      name: form.name.trim(),
      kind: "security_engagement",
      targets,
      expires_at: new Date(Date.now() + Number(form.minutes || 120) * 60000).toISOString(),
      project_id: form.project.trim() || null,
      signed_by: form.signedBy.trim() || undefined,
      authorization: form.authorization.trim(),
      excluded_assets: split(form.excluded),
      restricted_methods: split(form.restricted).map((item) => item.toUpperCase()),
      max_requests_per_second: form.rps ? Number(form.rps) : null,
      max_requests_total: form.total ? Number(form.total) : null,
      time_restrictions: window,
      data_handling_rules: form.data
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean),
      approval_required: form.approval,
      required_headers: headers,
    };
    setSaving(true);
    try {
      const created = await saveScope(document);
      setSaved(`${created.scope.id} · ${created.scope.content_hash}`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the scope was not recorded");
    } finally {
      setSaving(false);
    }
  };

  const list = (items?: string[] | null) => {
    if (!items || items.length === 0) return <span className="hint">{t("scopes.notrecorded")}</span>;
    return (
      <span className="flex flex-wrap gap-1.5">
        {items.map((item) => (
          <span key={item} className="pill mono">
            {item}
          </span>
        ))}
      </span>
    );
  };

  const targetsOf = (row: ScopeRow, kind: string) =>
    (row.document.targets ?? []).filter((item) => item.kind === kind).map((item) => item.pattern);

  const methodsOf = (row: ScopeRow) =>
    Array.from(new Set((row.document.targets ?? []).flatMap((item) => item.methods ?? [])));

  const portsOf = (row: ScopeRow) =>
    Array.from(new Set((row.document.targets ?? []).flatMap((item) => item.ports ?? [])));

  const rateOf = (row: ScopeRow) => {
    const doc = row.document;
    const parts: string[] = [];
    if (doc.max_requests_per_second != null) parts.push(`${doc.max_requests_per_second}/s`);
    if (doc.max_requests_per_minute != null) parts.push(`${doc.max_requests_per_minute}/min`);
    if (doc.max_requests_total != null) parts.push(`${doc.max_requests_total} total`);
    return parts.length ? parts.join(" · ") : null;
  };

  const windowOf = (row: ScopeRow) => {
    const rules = row.document.time_restrictions;
    if (!rules || (!rules.start && !rules.end && !(rules.days ?? []).length)) return null;
    const days = (rules.days ?? []).join(", ") || t("scopes.everyday");
    const hours = rules.start && rules.end ? `${rules.start}–${rules.end}` : t("scopes.allday");
    return `${days} · ${hours} · ${rules.timezone || "UTC"}`;
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("scopes.title")}</h1>
          <p>{t("page.scopes.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill">{rows.length}</span>
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("scopes.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      {rows.length === 0 && !busy ? <div className="callout warn">{t("scopes.empty")}</div> : null}

      {rows.map((row) => {
        const doc = row.document;
        const rate = rateOf(row);
        const window = windowOf(row);
        const expires = doc.expires_at || row.expires_at;
        return (
          <section className="panel" key={row.id}>
            <div className="head">
              <div className="scopehead">
                <h2 dir="auto">{doc.name || row.name}</h2>
                <span className={"pill " + (row.live === "active" ? "ok" : "bad")}>
                  {t(("scopes.live." + row.live) as "scopes.live.active")}
                </span>
                <span className="pill mono">{row.id}</span>
              </div>
              <span className="pill">{doc.kind || row.kind}</span>
            </div>
            <div className="body">
              <div className="reggrid">
                <Field label={t("scopes.f.project")}>
                  {doc.project_id ? (
                    <span className="mono">{doc.project_id}</span>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
                <Field label={t("scopes.f.authorization")}>
                  {doc.authorization ? (
                    <span dir="auto">{doc.authorization}</span>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
                <Field label={t("scopes.f.signed")}>
                  <span className="mono" dir="auto">
                    {doc.signed_by || row.signed_by || "—"}
                  </span>
                </Field>
                <Field label={t("scopes.f.recorded")}>
                  <span className="mono">{row.recorded_by}</span>
                </Field>
                <Field label={t("scopes.f.window")}>
                  <span className="mono" title={`${row.signed_at || ""} → ${expires || ""}`}>
                    {when(row.signed_at)} → {when(expires)}
                  </span>
                </Field>
                <Field label={t("scopes.f.domains")}>{list(targetsOf(row, "host"))}</Field>
                <Field label={t("scopes.f.ips")}>{list(targetsOf(row, "cidr"))}</Field>
                <Field label={t("scopes.f.methods")}>
                  {methodsOf(row).length ? list(methodsOf(row)) : <span className="hint">{t("scopes.notrecorded")}</span>}
                </Field>
                <Field label={t("scopes.f.ports")}>
                  {portsOf(row).length ? (
                    <span className="mono">{portsOf(row).join(", ")}</span>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
                <Field label={t("scopes.f.excluded")}>{list(doc.excluded_assets)}</Field>
                <Field label={t("scopes.f.restricted")}>{list(doc.restricted_methods)}</Field>
                <Field label={t("scopes.f.rate")}>
                  {rate ? <span className="mono">{rate}</span> : <span className="hint">{t("scopes.notrecorded")}</span>}
                </Field>
                <Field label={t("scopes.f.time")}>
                  {window ? <span className="mono">{window}</span> : <span className="hint">{t("scopes.notrecorded")}</span>}
                </Field>
                <Field label={t("scopes.f.approval")}>
                  {doc.approval_required ? (
                    <span className="pill warn">{t("scopes.approval.required")}</span>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
                <Field label={t("scopes.f.headers")}>
                  {doc.required_headers && Object.keys(doc.required_headers).length ? (
                    <span className="mono">
                      {Object.entries(doc.required_headers)
                        .map(([name]) => name)
                        .join(", ")}
                    </span>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
              </div>

              <div style={{ marginTop: 14 }}>
                <Field label={t("scopes.f.data")}>
                  {doc.data_handling_rules && doc.data_handling_rules.length ? (
                    <ul style={{ margin: 0, paddingInlineStart: 18 }}>
                      {doc.data_handling_rules.map((rule) => (
                        <li key={rule} dir="auto">
                          {rule}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <span className="hint">{t("scopes.notrecorded")}</span>
                  )}
                </Field>
              </div>

              <div
                className={"callout" + (row.hash_matches ? "" : " bad")}
                style={{ marginTop: 14, marginBottom: 0 }}
              >
                <span className="mono" style={{ wordBreak: "break-all" }}>
                  {row.content_hash}
                </span>
                <div className="hint" style={{ marginTop: 4 }}>
                  {row.hash_matches ? t("scopes.hash.ok") : t("scopes.hash.bad")}
                </div>
              </div>
            </div>
          </section>
        );
      })}

      <details className="panel">
        <summary
          style={{
            cursor: "pointer",
            padding: "13px 16px",
            fontSize: 13,
            fontWeight: 600,
            letterSpacing: "0.06em",
            textTransform: "uppercase",
          }}
        >
          {t("scopes.new")}
        </summary>
        <div className="body">
          <div className="regform">
            <div>
              <label htmlFor="scope-name">{t("scopes.form.name")}</label>
              <input id="scope-name" value={form.name} onChange={(event) => set("name", event.target.value)} />
            </div>
            <div>
              <label htmlFor="scope-project">{t("scopes.form.project")}</label>
              <input
                id="scope-project"
                className="ltr"
                value={form.project}
                onChange={(event) => set("project", event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="scope-signed">{t("scopes.form.signed")}</label>
              <input
                id="scope-signed"
                className="ltr"
                value={form.signedBy}
                onChange={(event) => set("signedBy", event.target.value)}
                placeholder="the holder of the authorization"
              />
            </div>
            <div className="wide">
              <label htmlFor="scope-auth">{t("scopes.form.authorization")}</label>
              <input
                id="scope-auth"
                dir="auto"
                value={form.authorization}
                onChange={(event) => set("authorization", event.target.value)}
              />
            </div>
            <div className="wide">
              <label htmlFor="scope-domains">{t("scopes.form.domains")}</label>
              <input
                id="scope-domains"
                className="ltr"
                value={form.domains}
                onChange={(event) => set("domains", event.target.value)}
                placeholder="console.example.com, *.api.example.com"
              />
            </div>
            <div>
              <label htmlFor="scope-ips">{t("scopes.form.ips")}</label>
              <input
                id="scope-ips"
                className="ltr"
                value={form.ips}
                onChange={(event) => set("ips", event.target.value)}
                placeholder="203.0.113.0/24"
              />
            </div>
            <div>
              <label htmlFor="scope-methods">{t("scopes.form.methods")}</label>
              <input
                id="scope-methods"
                className="ltr"
                value={form.methods}
                onChange={(event) => set("methods", event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="scope-excluded">{t("scopes.form.excluded")}</label>
              <input
                id="scope-excluded"
                className="ltr"
                value={form.excluded}
                onChange={(event) => set("excluded", event.target.value)}
                placeholder="billing.example.com"
              />
            </div>
            <div>
              <label htmlFor="scope-restricted">{t("scopes.form.restricted")}</label>
              <input
                id="scope-restricted"
                className="ltr"
                value={form.restricted}
                onChange={(event) => set("restricted", event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="scope-rps">{t("scopes.form.rps")}</label>
              <input
                id="scope-rps"
                className="ltr"
                value={form.rps}
                onChange={(event) => set("rps", event.target.value)}
                placeholder="5"
              />
            </div>
            <div>
              <label htmlFor="scope-total">{t("scopes.form.total")}</label>
              <input
                id="scope-total"
                className="ltr"
                value={form.total}
                onChange={(event) => set("total", event.target.value)}
                placeholder="200"
              />
            </div>
            <div>
              <label htmlFor="scope-days">{t("scopes.form.days")}</label>
              <input
                id="scope-days"
                className="ltr"
                value={form.days}
                onChange={(event) => set("days", event.target.value)}
                placeholder="mon, tue, wed"
              />
            </div>
            <div>
              <label htmlFor="scope-start">{t("scopes.form.start")}</label>
              <input
                id="scope-start"
                className="ltr"
                value={form.start}
                onChange={(event) => set("start", event.target.value)}
                placeholder="09:00"
              />
            </div>
            <div>
              <label htmlFor="scope-end">{t("scopes.form.end")}</label>
              <input
                id="scope-end"
                className="ltr"
                value={form.end}
                onChange={(event) => set("end", event.target.value)}
                placeholder="18:00"
              />
            </div>
            <div>
              <label htmlFor="scope-zone">{t("scopes.form.timezone")}</label>
              <input
                id="scope-zone"
                className="ltr"
                value={form.timezone}
                onChange={(event) => set("timezone", event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="scope-minutes">{t("scopes.form.minutes")}</label>
              <input
                id="scope-minutes"
                className="ltr"
                value={form.minutes}
                onChange={(event) => set("minutes", event.target.value)}
              />
            </div>
            <div className="wide">
              <label htmlFor="scope-headers">{t("scopes.form.headers")}</label>
              <textarea
                id="scope-headers"
                className="ltr"
                rows={2}
                value={form.headers}
                onChange={(event) => set("headers", event.target.value)}
                placeholder="X-Bug-Bounty: your-handle"
              />
            </div>
            <div className="wide">
              <label htmlFor="scope-data">{t("scopes.form.data")}</label>
              <textarea
                id="scope-data"
                dir="auto"
                rows={2}
                value={form.data}
                onChange={(event) => set("data", event.target.value)}
              />
            </div>
            <div className="wide flex items-center gap-2">
              <input
                id="scope-approval"
                type="checkbox"
                style={{ width: 16, height: 16 }}
                checked={form.approval}
                onChange={(event) => set("approval", event.target.checked)}
              />
              <label htmlFor="scope-approval" style={{ margin: 0 }}>
                {t("scopes.form.approval")}
              </label>
            </div>
          </div>
          <button className="btn block" onClick={() => void submit()} disabled={saving}>
            {saving ? t("scopes.saving") : t("scopes.save")}
          </button>
          <p className="hint">{t("scopes.form.hint")}</p>
          {saved ? <p className="ok mono">{saved}</p> : null}
        </div>
      </details>
    </div>
  );
}
