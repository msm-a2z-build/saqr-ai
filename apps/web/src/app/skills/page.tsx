"use client";

/* The skills center: the runnable skills installed on this machine.

   A skill card states what the skill itself declares — the tools it needs, the
   inputs it takes, the status it carries — and the linter's problems are shown
   as warnings, verbatim, next to the skill they are about. An empty directory
   says it is empty instead of showing a placeholder. */

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, listSkills, type Skill } from "@/lib/api";

/* the manifest may name a tool as a string or as a record; both render as a chip */
const chipText = (item: string | Record<string, unknown>) =>
  typeof item === "string"
    ? item
    : String(
        (item as { name?: unknown }).name ??
          (item as { id?: unknown }).id ??
          JSON.stringify(item),
      );

/* a lint finding may be a plain string or a record with a message inside it */
const lintText = (item: string | Record<string, unknown>) =>
  typeof item === "string"
    ? item
    : String(
        (item as { message?: unknown }).message ??
          (item as { detail?: unknown }).detail ??
          (item as { error?: unknown }).error ??
          JSON.stringify(item),
      );

export default function SkillsPage() {
  const { t } = useShell();
  const [skills, setSkills] = useState<Skill[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const payload = await listSkills();
      setSkills(payload.skills);
    } catch (err) {
      setSkills([]);
      setError(err instanceof ApiError ? err.message : "could not read the skills");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const chips = (items: (string | Record<string, unknown>)[]) => (
    <span className="flex flex-wrap gap-1.5">
      {items.map((item, index) => (
        <span key={`${typeof item === "string" ? item : index}`} className="pill mono" dir="auto">
          {chipText(item)}
        </span>
      ))}
    </span>
  );

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("skills.title")}</h1>
          <p>{t("page.skills.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill">{skills.length}</span>
          <button className="btn ghost" onClick={() => void load()} disabled={busy}>
            {t("skills.reload")}
          </button>
        </div>
      </div>

      {error ? (
        <div className="callout bad" style={{ marginBottom: 14 }}>
          {error}
        </div>
      ) : null}

      {skills.length === 0 && !busy ? (
        <div className="callout warn">{t("skills.empty")}</div>
      ) : null}

      {skills.map((skill) => (
        <section className="panel" key={skill.id}>
          <div className="head">
            <div className="flex items-center gap-2">
              <h2 dir="auto">{skill.name}</h2>
              <span className="pill mono">{skill.id}</span>
            </div>
            <span className="pill strong">{skill.status}</span>
          </div>
          <div className="body">
            {skill.description ? (
              <p dir="auto" style={{ marginTop: 0, marginBottom: 14 }}>
                {skill.description}
              </p>
            ) : (
              <p className="hint" style={{ marginTop: 0, marginBottom: 14 }}>—</p>
            )}

            <div className="reggrid">
              <div className="regfield" style={{ display: "block" }}>
                <span className="k">{t("skills.tools")}</span>
                <span className="v" style={{ display: "block", marginTop: 6 }}>
                  {skill.tools && skill.tools.length ? (
                    chips(skill.tools)
                  ) : (
                    <span className="hint">{t("skills.none.tools")}</span>
                  )}
                </span>
              </div>
              <div className="regfield" style={{ display: "block" }}>
                <span className="k">{t("skills.inputs")}</span>
                <span className="v" style={{ display: "block", marginTop: 6 }}>
                  {skill.inputs && skill.inputs.length ? (
                    chips(skill.inputs)
                  ) : (
                    <span className="hint">{t("skills.none.inputs")}</span>
                  )}
                </span>
              </div>
            </div>

            <div style={{ marginTop: 14 }}>
              {skill.lint && skill.lint.length ? (
                <div className="callout warn">
                  <strong>{t("skills.lint")}</strong>
                  <ul style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
                    {skill.lint.map((item, index) => (
                      <li key={index} dir="auto">
                        {lintText(item)}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <span className="ok">{t("skills.lint.ok")}</span>
              )}
            </div>
          </div>
        </section>
      ))}
    </div>
  );
}
