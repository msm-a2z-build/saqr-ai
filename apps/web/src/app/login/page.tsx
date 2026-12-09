"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import { ApiError, signIn } from "@/lib/api";
import { PRODUCT } from "@/lib/i18n";

export default function LoginPage() {
  const { t, lang, user, reloadUser } = useShell();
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
    <div className="wrap narrow">
      <header className="top -mx-4 -mt-5 mb-6 rounded-none">
        <span className="brand">{PRODUCT[lang]}</span>
      </header>
      <div className="card">
        <h1>{t("auth.title")}</h1>
        <p className="lead">{t("nav.dashboard")}</p>
        <form onSubmit={submit}>
          <label htmlFor="email">{t("auth.email")}</label>
          <input
            id="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
          <div className="h-3" />
          <label htmlFor="password">{t("auth.password")}</label>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
          <button className="btn block" type="submit" disabled={busy}>
            {t("auth.submit")}
          </button>
        </form>
        {error ? <p className="err">{error}</p> : null}
        <p className="hint">
          {t("auth.hint")} <span className="ltr">--create-owner you@example.com "a long password"</span>
        </p>
      </div>
    </div>
  );
}
