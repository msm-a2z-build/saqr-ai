"use client";

/* The knowledge base: the CVE and CWE mirror the engine cites as evidence.

   The counts are the store's own counts, a search hits the store's search, and a
   record shows exactly what NVD mirrored — a field the record does not carry is
   shown as missing instead of guessed. An empty mirror says so and points at the
   script that fills it, because a search screen over an empty store is a lie
   unless it admits the store is empty. */

import { useCallback, useEffect, useState } from "react";

import { severityClass } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  kbCve,
  kbCwe,
  kbKev,
  kbSearch,
  kbStatus,
  type KbCve,
  type KbCveDetail,
  type KbCwe,
  type KbStatus,
  type KevList,
} from "@/lib/api";

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

const score = (value: number | null | undefined) =>
  value == null || Number.isNaN(value) ? "—" : value.toFixed(1);

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="regfield">
      <span className="k">{label}</span>
      <span className="v">{children}</span>
    </div>
  );
}

export default function KnowledgePage() {
  const { t } = useShell();
  const [status, setStatus] = useState<KbStatus | null>(null);
  const [statusError, setStatusError] = useState("");
  const [busy, setBusy] = useState(false);

  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [cwe, setCwe] = useState("");
  const [results, setResults] = useState<KbCve[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState("");

  const [cve, setCve] = useState<KbCveDetail | null>(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveError, setCveError] = useState("");

  const [cweId, setCweId] = useState("");
  const [cweRecord, setCweRecord] = useState<KbCwe | null>(null);
  const [cweLoading, setCweLoading] = useState(false);
  const [cweError, setCweError] = useState("");

  const [kev, setKev] = useState<KevList | null>(null);

  const load = useCallback(async () => {
    setBusy(true);
    setStatusError("");
    try {
      const state = await kbStatus();
      setStatus(state);
      if ((state.kev_count ?? 0) > 0) {
        kbKev({ limit: 50 })
          .then((list) => setKev(list))
          .catch(() => setKev(null));
      } else {
        setKev(null);
      }
    } catch (err) {
      setStatus(null);
      setStatusError(
        err instanceof ApiError ? err.message : "could not read the knowledge base status",
      );
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runSearch = async () => {
    setSearchError("");
    setSearching(true);
    try {
      setResults(await kbSearch({ q, severity, cwe, limit: 20 }));
    } catch (err) {
      setResults(null);
      setSearchError(err instanceof ApiError ? err.message : "the search failed");
    } finally {
      setSearching(false);
    }
  };

  const openCve = async (id: string) => {
    setCveError("");
    setCveLoading(true);
    try {
      setCve(await kbCve(id));
    } catch (err) {
      setCve(null);
      setCveError(err instanceof ApiError ? err.message : "could not read the CVE record");
    } finally {
      setCveLoading(false);
    }
  };

  const openCwe = async (raw: string) => {
    const wanted = raw.trim().toUpperCase();
    if (!wanted) return;
    const id = wanted.startsWith("CWE-") ? wanted : `CWE-${wanted}`;
    setCweError("");
    setCweLoading(true);
    try {
      setCweRecord(await kbCwe(id));
    } catch (err) {
      setCweRecord(null);
      setCweError(err instanceof ApiError ? err.message : "could not read the CWE record");
    } finally {
      setCweLoading(false);
    }
  };

  const empty = status != null && status.cve_count === 0;

  const severityCounts = status
    ? Object.entries(status.by_severity ?? {}).filter(([, count]) => count > 0)
    : [];

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("kb.title")}</h1>
          <p>{t("page.knowledge.sub")}</p>
        </div>
        <div className="actions">
          {status ? (
            <span className={"pill " + (status.complete ? "ok" : "warn")}>
              {status.complete ? t("kb.status.complete") : t("kb.status.progress")}
            </span>
          ) : null}
          {status?.path ? (
            <span className="pill mono" title={status.path} style={{ maxWidth: 300, overflow: "hidden" }}>
              {status.path}
            </span>
          ) : null}
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("kb.reload")}
          </button>
        </div>
      </div>

      {statusError ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {statusError}
        </div>
      ) : null}

      {status ? (
        <>
          <div className="grid-4">
            <div className="stat">
              <div className="k">{t("kb.status.cves")}</div>
              <div className="v">{status.cve_count}</div>
            </div>
            <div className="stat">
              <div className="k">{t("kb.status.cwes")}</div>
              <div className="v">{status.cwe_count}</div>
            </div>
            <div className="stat">
              <div className="k">{t("kb.status.nvd")}</div>
              <div className="v">{status.nvd_total}</div>
            </div>
            <div className="stat">
              <div className="k">{t("kb.status.pages")}</div>
              <div className="v">{status.fetched_pages}</div>
            </div>
            <div className="stat">
              <div className="k">{t("kb.kev.count")}</div>
              <div className="v">{status.kev_count ?? 0}</div>
            </div>
          </div>
          {severityCounts.length ? (
            <div className="flex flex-wrap gap-1.5" style={{ marginTop: 12 }}>
              {severityCounts.map(([name, count]) => (
                <span key={name} className={severityClass(name)}>
                  {name} × {count}
                </span>
              ))}
            </div>
          ) : null}
        </>
      ) : null}

      {empty ? (
        <div className="callout warn" style={{ marginTop: 14 }}>
          {t("kb.empty.kb")}
        </div>
      ) : (
        <>
          <section className="panel" style={{ marginTop: 14 }}>
            <div className="head">
              <h2>{t("kb.search.title")}</h2>
            </div>
            <div className="body">
              <form
                className="flex flex-wrap items-end gap-2.5"
                onSubmit={(event) => {
                  event.preventDefault();
                  void runSearch();
                }}
              >
                <div style={{ flex: "1 1 260px" }}>
                  <label htmlFor="kb-q">{t("kb.search")}</label>
                  <input
                    id="kb-q"
                    className="ltr"
                    value={q}
                    onChange={(event) => setQ(event.target.value)}
                    placeholder={t("kb.search.placeholder")}
                  />
                </div>
                <div style={{ width: 170 }}>
                  <label htmlFor="kb-severity">{t("kb.col.severity")}</label>
                  <select
                    id="kb-severity"
                    value={severity}
                    onChange={(event) => setSeverity(event.target.value)}
                  >
                    <option value="">{t("kb.severity.all")}</option>
                    {SEVERITIES.map((value) => (
                      <option key={value} value={value}>
                        {value}
                      </option>
                    ))}
                  </select>
                </div>
                <div style={{ width: 160 }}>
                  <label htmlFor="kb-cwe">{t("kb.cwe.filter")}</label>
                  <input
                    id="kb-cwe"
                    className="ltr"
                    value={cwe}
                    onChange={(event) => setCwe(event.target.value)}
                    placeholder={t("kb.cwe.placeholder")}
                  />
                </div>
                <button className="btn" type="submit" disabled={searching}>
                  {searching ? t("kb.searching") : t("kb.search.run")}
                </button>
              </form>
            </div>
          </section>

          {searchError ? (
            <div className="callout bad" style={{ marginTop: 14 }}>
              {searchError}
            </div>
          ) : null}

          <section className="panel" style={{ marginTop: 14 }}>
            <div className="head">
              <h2>{t("kb.results")}</h2>
              {results ? <span className="pill">{results.length}</span> : null}
            </div>
            <div className="body tight">
              {results == null ? (
                <p className="empty">—</p>
              ) : results.length === 0 ? (
                <p className="empty">{t("kb.empty.results")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th style={{ width: 130 }}>{t("kb.col.id")}</th>
                      <th style={{ width: 110 }}>{t("kb.col.severity")}</th>
                      <th style={{ width: 80 }}>{t("kb.col.cvss")}</th>
                      <th style={{ width: 130 }}>{t("kb.col.published")}</th>
                      <th style={{ minWidth: 320 }}>{t("kb.col.description")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((item) => (
                      <tr
                        key={item.id}
                        role="button"
                        tabIndex={0}
                        aria-label={item.id}
                        style={{ cursor: "pointer" }}
                        onClick={() => void openCve(item.id)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            void openCve(item.id);
                          }
                        }}
                      >
                        <td className="mono">{item.id}</td>
                        <td>
                          <span className={severityClass(item.severity)}>{item.severity}</span>
                        </td>
                        <td className="mono">{score(item.cvss_score)}</td>
                        <td className="mono" style={{ color: "var(--dim)", whiteSpace: "nowrap" }}>
                          {item.published}
                        </td>
                        <td className="mono" style={{ color: "var(--ink-2)" }}>
                          <div
                            dir="auto"
                            style={{
                              display: "-webkit-box",
                              WebkitLineClamp: 2,
                              WebkitBoxOrient: "vertical",
                              overflow: "hidden",
                            }}
                          >
                            {item.description}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </section>

          {cveError ? (
            <div className="callout bad" style={{ marginTop: 14 }}>
              {cveError}
            </div>
          ) : null}
          {cveLoading ? <p className="hint" style={{ marginTop: 10 }}>{t("kb.searching")}</p> : null}

          {cve ? (
            <section className="panel" style={{ marginTop: 14 }}>
              <div className="head">
                <h2>
                  {t("kb.cve.title")} · <span className="mono">{cve.id}</span>
                </h2>
                <div className="flex items-center gap-2">
                  <span className={severityClass(cve.severity)}>{cve.severity}</span>
                  <button className="btn mini ghost" onClick={() => setCve(null)}>
                    {t("kb.cve.close")}
                  </button>
                </div>
              </div>
              <div className="body">
                <div className="reggrid">
                  <Field label={t("kb.col.cvss")}>
                    <span className="mono">{score(cve.cvss_score)}</span>
                  </Field>
                  <Field label={t("kb.cve.vector")}>
                    {cve.cvss_vector ? (
                      <span className="mono" style={{ wordBreak: "break-all" }}>
                        {cve.cvss_vector}
                      </span>
                    ) : (
                      <span className="hint">—</span>
                    )}
                  </Field>
                  <Field label={t("kb.cve.published")}>
                    <span className="mono">{cve.published || "—"}</span>
                  </Field>
                  <Field label={t("kb.cve.modified")}>
                    <span className="mono">{cve.modified || "—"}</span>
                  </Field>
                  <div style={{ gridColumn: "1 / -1" }}>
                    <Field label={t("kb.cve.cwes")}>
                      {cve.cwe_ids && cve.cwe_ids.length ? (
                        <span className="flex flex-wrap gap-1.5">
                          {cve.cwe_ids.map((id) => (
                            <button
                              key={id}
                              className="pill mono"
                              style={{ cursor: "pointer" }}
                              onClick={() => void openCwe(id)}
                            >
                              {id}
                            </button>
                          ))}
                        </span>
                      ) : (
                        <span className="hint">{t("kb.cve.none")}</span>
                      )}
                    </Field>
                  </div>
                  <div style={{ gridColumn: "1 / -1" }}>
                    <Field label={t("kb.cve.references")}>
                      {cve.references && cve.references.length ? (
                        <ul style={{ margin: 0, paddingInlineStart: 18 }}>
                          {cve.references.map((ref) => (
                            <li key={ref} style={{ wordBreak: "break-all" }}>
                              {/^https?:\/\//i.test(ref) ? (
                                <a className="mono ltr" href={ref} target="_blank" rel="noopener noreferrer">
                                  {ref}
                                </a>
                              ) : (
                                <span className="mono ltr">{ref}</span>
                              )}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="hint">{t("kb.cve.ref.none")}</span>
                      )}
                    </Field>
                  </div>
                </div>
                <div className="out" dir="auto" style={{ marginTop: 14 }}>
                  {cve.description}
                </div>
              </div>
            </section>
          ) : null}

          <section className="panel" style={{ marginTop: 14 }}>
            <div className="head">
              <h2>{t("kb.cwe.title")}</h2>
              {cweRecord ? <span className="pill mono">{cweRecord.id}</span> : null}
            </div>
            <div className="body">
              <form
                className="flex flex-wrap items-end gap-2.5"
                onSubmit={(event) => {
                  event.preventDefault();
                  void openCwe(cweId);
                }}
              >
                <div style={{ width: 200 }}>
                  <label htmlFor="kb-cwe-lookup">{t("kb.cwe.lookup")}</label>
                  <input
                    id="kb-cwe-lookup"
                    className="ltr"
                    value={cweId}
                    onChange={(event) => setCweId(event.target.value)}
                    placeholder={t("kb.cwe.placeholder")}
                  />
                </div>
                <button className="btn" type="submit" disabled={!cweId.trim() || cweLoading}>
                  {cweLoading ? t("kb.searching") : t("kb.cwe.open")}
                </button>
              </form>
              <p className="hint" style={{ marginTop: 10, marginBottom: 0 }}>
                {t("kb.cwe.hint")}
              </p>

              {cweError ? (
                <div className="callout bad" style={{ marginTop: 12 }}>
                  {cweError}
                </div>
              ) : null}

              {cweRecord ? (
                <div className="reggrid" style={{ marginTop: 12 }}>
                  <Field label={t("kb.cwe.name")}>
                    <span dir="auto">{cweRecord.name}</span>
                  </Field>
                  <Field label={t("kb.cwe.category")}>
                    <span>{cweRecord.category || "—"}</span>
                  </Field>
                  <Field label={t("kb.cwe.status")}>
                    <span className="mono">{cweRecord.status || "—"}</span>
                  </Field>
                  <Field label={t("kb.cwe.cvecount")}>
                    <span className="mono">{cweRecord.cve_count}</span>
                  </Field>
                  <div style={{ gridColumn: "1 / -1" }}>
                    <Field label={t("kb.cwe.description")}>
                      {cweRecord.description ? (
                        <span dir="auto">{cweRecord.description}</span>
                      ) : (
                        <span className="hint">—</span>
                      )}
                    </Field>
                  </div>
                </div>
              ) : null}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
