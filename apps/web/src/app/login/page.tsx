"use client";

/* The sign-in screen. It is the only page outside the app shell, so it carries the mark itself:
   one card, two fields, one button, and the command that creates an account on this machine. */

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, signIn } from "@/lib/api";
import { PRODUCT } from "@/lib/i18n";

export default function LoginPage() {
  const { t, lang, theme, setLang, setTheme, user, reloadUser } = useShell();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (user) router.replace("/");
  }, [user, router]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await signIn(email, password);
      await reloadUser();
      router.replace("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("auth.failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page narrow">
      <div className="flex items-center gap-2.5" style={{ marginBottom: 22 }}>
        <span
          className="grid place-items-center"
          style={{
            width: 30,
            height: 30,
            borderRadius: 8,
            background: "var(--acc)",
            color: "var(--acc-ink)",
            fontWeight: 700,
          }}
        >
          S
        </span>
        <span className="flex flex-col leading-tight">
          <span style={{ fontWeight: 650, fontSize: 15 }}>{PRODUCT[lang]}</span>
          <span style={{ fontSize: 10.5, color: "var(--dim)", letterSpacing: "0.06em", textTransform: "uppercase" }}>
            scope proof
          </span>
        </span>
        <span style={{ flex: 1 }} />
        <button className="toggle" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
          {theme === "dark" ? t("theme.to.light") : t("theme.to")}
        </button>
        <button className="toggle" onClick={() => setLang(lang === "en" ? "ar" : "en")}>
          {t("lang.to")}
        </button>
      </div>

      <section className="panel">
        <div className="body" style={{ padding: 22 }}>
          <h1 style={{ fontSize: 17 }}>{t("auth.title")}</h1>
          <p className="hint" style={{ margin: "4px 0 18px" }}>
            {t("page.dashboard.sub")}
          </p>
          <form onSubmit={submit}>
            <div className="field">
              <label htmlFor="email">{t("auth.email")}</label>
              <input
                id="email"
                type="email"
                autoComplete="username"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="password">{t("auth.password")}</label>
              <input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
            </div>
            <button className="btn block" type="submit" disabled={busy}>
              {busy ? "…" : t("auth.submit")}
            </button>
          </form>
          {error ? <p className="err">{error}</p> : null}
        </div>
        <div className="head" style={{ borderBottom: 0, borderTop: "1px solid var(--line)" }}>
          <span className="hint">
            {t("auth.hint")}{" "}
            <span className="mono ltr">--create-owner you@example.com "a long password"</span>
          </span>
        </div>
      </section>
    </div>
  );
}
