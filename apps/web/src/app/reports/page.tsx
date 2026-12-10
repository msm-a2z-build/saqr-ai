"use client";

/* The reports center: read what a run recorded, as the document the export path builds.

   The runs are the API's runs and the report is the API's report — nothing is
   re-generated here. A refusal is shown with the exact reason the export gave,
   because an export that refuses (an Arabic PDF without a font, evidence that is
   not there yet) has to explain itself in place, not as a generic failure. */

import { useCallback, useEffect, useState } from "react";

import { Status } from "@/components/Status";
import { useShell } from "@/components/Shell";
import {
  ApiError,
  listRuns,
  reportUrl,
  runReportText,
  type ReportFormat,
  type ReportLang,
  type Run,
} from "@/lib/api";

const runTone = (status: string) =>
  status === "completed" || status === "done"
    ? "ok"
    : status === "running" || status === "queued"
      ? "acc"
      : status === "failed"
        ? "bad"
        : "neutral";

export default function ReportsPage() {
  const { t } = useShell();
  const [runs, setRuns] = useState<Run[]>([]);
  const [runsError, setRunsError] = useState("");
  const [busy, setBusy] = useState(false);

  const [selected, setSelected] = useState("");
  const [format, setFormat] = useState<Exclude<ReportFormat, "pdf">>("md");
  const [lang, setLang] = useState<ReportLang>("en");
  const [report, setReport] = useState("");
  const [loading, setLoading] = useState(false);
  const [reportError, setReportError] = useState("");
  const [refused, setRefused] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setRunsError("");
    try {
      const payload = await listRuns();
      setRuns(payload.runs);
    } catch (err) {
      setRuns([]);
      setRunsError(err instanceof ApiError ? err.message : "could not read the runs");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const openReport = async () => {
    if (!selected) return;
    setLoading(true);
    setReportError("");
    setRefused(false);
    try {
      const text = await runReportText(selected, format, lang);
      setReport(text);
    } catch (err) {
      setReport("");
      if (err instanceof ApiError) {
        setReportError(err.message);
        setRefused(err.status === 409);
      } else {
        setReportError("the report could not be read");
      }
    } finally {
      setLoading(false);
    }
  };

  const downloadPdf = () => {
    if (!selected) return;
    // the PDF is a document, not JSON: the browser gets it straight from the export path
    window.open(reportUrl(selected, "pdf", lang), "_blank", "noopener");
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("reports.title")}</h1>
          <p>{t("page.reports.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill">{runs.length}</span>
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("reports.reload")}
          </button>
        </div>
      </div>

      {runsError ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {runsError}
        </div>
      ) : null}

      <section className="panel">
        <div className="head">
          <h2>{t("reports.runs")}</h2>
        </div>
        <div className="body tight">
          {runs.length === 0 && !busy ? (
            <p className="empty">{t("reports.runs.empty")}</p>
          ) : (
            runs.map((run) => (
              <div
                key={run.id}
                className={"row-item" + (run.id === selected ? " on" : "")}
                role="button"
                tabIndex={0}
                aria-label={run.id}
                onClick={() => setSelected(run.id)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    setSelected(run.id);
                  }
                }}
              >
                <span className="mono">{run.id.length > 22 ? run.id.slice(0, 22) + "…" : run.id}</span>
                <Status tone={runTone(run.status)}>{run.status}</Status>
                <span className="hint" dir="auto" style={{ flex: 1, overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis" }}>
                  {run.goal}
                </span>
                <span className="hint mono">{run.created_at}</span>
              </div>
            ))
          )}
        </div>
      </section>

      {selected ? (
        <section className="panel" style={{ marginTop: 14 }}>
          <div className="head">
            <h2>
              {t("reports.title")} · <span className="mono">{selected}</span>
            </h2>
          </div>
          <div className="body">
            <div className="flex flex-wrap items-end gap-2.5">
              <div style={{ width: 160 }}>
                <label htmlFor="report-format">{t("reports.format")}</label>
                <select
                  id="report-format"
                  value={format}
                  onChange={(event) => setFormat(event.target.value as Exclude<ReportFormat, "pdf">)}
                >
                  <option value="md">{t("reports.f.md")}</option>
                  <option value="html">{t("reports.f.html")}</option>
                </select>
              </div>
              <div style={{ width: 160 }}>
                <label htmlFor="report-lang">{t("reports.lang")}</label>
                <select
                  id="report-lang"
                  value={lang}
                  onChange={(event) => setLang(event.target.value as ReportLang)}
                >
                  <option value="en">{t("reports.l.en")}</option>
                  <option value="ar">{t("reports.l.ar")}</option>
                </select>
              </div>
              <button className="btn" onClick={() => void openReport()} disabled={loading}>
                {loading ? t("reports.loading") : t("reports.open")}
              </button>
              <button className="btn ghost" onClick={downloadPdf} disabled={loading}>
                {t("reports.pdf")}
              </button>
            </div>
            <p className="hint" style={{ marginTop: 10, marginBottom: 0 }}>
              {t("reports.pdf.hint")}
            </p>

            {reportError ? (
              <div className="callout bad" style={{ marginTop: 14 }}>
                {refused ? (
                  <>
                    <strong>{t("reports.refused")}</strong>
                    <div dir="auto" style={{ marginTop: 4 }}>{reportError}</div>
                  </>
                ) : (
                  reportError
                )}
              </div>
            ) : null}

            {report ? (
              format === "md" ? (
                <pre
                  className="out"
                  dir="auto"
                  style={{
                    marginTop: 14,
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                    maxHeight: 560,
                    overflowY: "auto",
                  }}
                >
                  {report}
                </pre>
              ) : (
                /* The HTML the export path builds is rendered inside a sandboxed frame with
                   no script and no same-origin access, so the document cannot run anything. */
                <div className="out" style={{ marginTop: 14, padding: 0, overflow: "hidden" }}>
                  <iframe
                    title={t("reports.title")}
                    sandbox=""
                    srcDoc={report}
                    style={{ border: "none", display: "block", width: "100%", height: 560, background: "#ffffff" }}
                  />
                </div>
              )
            ) : !reportError && !loading ? (
              <p className="hint" style={{ marginTop: 14, marginBottom: 0 }}>
                {t("reports.none")}
              </p>
            ) : null}
          </div>
        </section>
      ) : (
        <p className="hint" style={{ marginTop: 14 }}>
          {t("reports.pick")}
        </p>
      )}
    </div>
  );
}
