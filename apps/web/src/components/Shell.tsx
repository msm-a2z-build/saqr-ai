"use client";

/* The shell every page shares: the session, the language, the theme, the header.
   English is the default, Arabic is one click, dark is the default, light is one click. */

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { ApiError, me as fetchMe, signOut, type User } from "@/lib/api";
import { PRODUCT, translate, type Key, type Lang } from "@/lib/i18n";

type Theme = "dark" | "light";

type Shell = {
  lang: Lang;
  theme: Theme;
  user: User | null;
  t: (key: Key) => string;
  setLang: (lang: Lang) => void;
  setTheme: (theme: Theme) => void;
  reloadUser: () => Promise<void>;
};

const ShellContext = createContext<Shell | null>(null);

export function useShell(): Shell {
  const value = useContext(ShellContext);
  if (!value) throw new Error("useShell must be used inside AppProvider");
  return value;
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>("en");
  const [theme, setThemeState] = useState<Theme>("dark");
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const pathname = usePathname();
  const router = useRouter();
  const onLoginPage = pathname?.startsWith("/login") ?? false;

  // the stored choices win over the defaults, so a reload does not flip the screen back
  useEffect(() => {
    const storedLang = window.localStorage.getItem("saqr.lang") as Lang | null;
    const storedTheme = window.localStorage.getItem("saqr.theme") as Theme | null;
    if (storedLang === "en" || storedLang === "ar") setLangState(storedLang);
    if (storedTheme === "dark" || storedTheme === "light") setThemeState(storedTheme);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    window.localStorage.setItem("saqr.theme", theme);
    window.localStorage.setItem("saqr.lang", lang);
  }, [theme, lang]);

  const reloadUser = useCallback(async () => {
    try {
      const payload = await fetchMe();
      setUser(payload.user);
    } catch (error) {
      setUser(null);
      if (!(error instanceof ApiError) || error.status !== 401) {
        // a network or server error is not a reason to bounce someone to the login page
      }
    } finally {
      setReady(true);
    }
  }, []);

  useEffect(() => {
    void reloadUser();
  }, [reloadUser]);

  useEffect(() => {
    if (ready && !user && !onLoginPage) router.replace("/login/");
  }, [ready, user, onLoginPage, router]);

  const t = useCallback((key: Key) => translate(lang, key), [lang]);
  const setLang = useCallback((next: Lang) => setLangState(next), []);
  const setTheme = useCallback((next: Theme) => setThemeState(next), []);

  const value = useMemo<Shell>(
    () => ({ lang, theme, user, t, setLang, setTheme, reloadUser }),
    [lang, theme, user, t, setLang, setTheme, reloadUser],
  );

  return (
    <ShellContext.Provider value={value}>
      {onLoginPage ? (
        children
      ) : !ready ? (
        <div className="wrap">
          <p className="lead">…</p>
        </div>
      ) : !user ? (
        <div className="wrap">
          <p className="lead">{t("auth.title")}</p>
        </div>
      ) : (
        <>
          <Header />
          {children}
        </>
      )}
    </ShellContext.Provider>
  );
}

function Header() {
  const { lang, theme, setLang, setTheme, t, user } = useShell();
  const pathname = usePathname();
  const router = useRouter();

  const link = (href: string, key: Key) => {
    const active = href === "/" ? pathname === "/" : pathname?.startsWith(href);
    return (
      <Link href={href} className={active ? "on" : ""}>
        {t(key)}
      </Link>
    );
  };

  const leave = async () => {
    try {
      await signOut();
    } catch {
      // signing out of a session that is already gone is not an error worth showing
    }
    router.replace("/login/");
  };

  return (
    <header className="top">
      <span className="brand">{PRODUCT[lang]}</span>
      <nav className="nav">
        {link("/", "nav.dashboard")}
        {link("/models", "nav.models")}
        {link("/approvals", "nav.approvals")}
        {link("/security", "nav.security")}
        {link("/console", "nav.console")}
        {link("/chat", "nav.chat")}
        {link("/terminal", "nav.terminal")}
        {link("/shell", "nav.shell")}
      </nav>
      <span className="flex-1" />
      <div className="flex items-center gap-1.5">
        <button className="toggle" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
          {theme === "dark" ? t("theme.to.light") : t("theme.to")}
        </button>
        <button className="toggle" onClick={() => setLang(lang === "en" ? "ar" : "en")}>
          {t("lang.to")}
        </button>
        <button className="toggle" onClick={leave} title={user?.email ?? ""}>
          {t("auth.signout")}
        </button>
      </div>
    </header>
  );
}
