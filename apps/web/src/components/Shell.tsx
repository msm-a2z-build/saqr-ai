"use client";

/* The shell every page shares: the session, the language, the theme, the sidebar.
   English is the default, Arabic is one click, dark is the default, light is one click.
   The sidebar is fixed and grouped by what the reader is doing (work, product, machine) so the
   product reads as one instrument rather than a set of pages that happen to share a header. */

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
        <div className="page narrow">
          <p className="hint">…</p>
        </div>
      ) : !user ? (
        <div className="page narrow">
          <p className="hint">{t("auth.title")}</p>
        </div>
      ) : (
        <div className="app">
          <Sidebar />
          <div className="main">{children}</div>
        </div>
      )}
    </ShellContext.Provider>
  );
}

function Sidebar() {
  const { lang, theme, setLang, setTheme, t, user } = useShell();
  const pathname = usePathname();
  const router = useRouter();

  const link = (href: string, key: Key) => {
    const active = href === "/" ? pathname === "/" : pathname?.startsWith(href);
    return (
      <Link href={href} className={`navlink${active ? " on" : ""}`}>
        <span className="dot" aria-hidden />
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
    <aside className="sidebar">
      <div className="mark">
        <span className="glyph">S</span>
        <span className="flex flex-col leading-tight">
          <span className="name">{PRODUCT[lang]}</span>
          <span className="ver">scope proof</span>
        </span>
      </div>

      <nav className="navgroup">
        <span className="label">{t("nav.group.work")}</span>
        {link("/", "nav.dashboard")}
        {link("/chain", "nav.chain")}
        {link("/approvals", "nav.approvals")}
      </nav>

      <nav className="navgroup">
        <span className="label">{t("nav.group.product")}</span>
        {link("/models", "nav.models")}
        {link("/security", "nav.security")}
        {link("/scopes", "nav.scopes")}
        {link("/bugbounty", "nav.bugbounty")}
        {link("/console", "nav.console")}
        {link("/knowledge", "nav.knowledge")}
        {link("/reports", "nav.reports")}
        {link("/skills", "nav.skills")}
        {link("/agents", "nav.agents")}
        {link("/tools", "nav.tools")}
        {link("/users", "nav.users")}
      </nav>

      <nav className="navgroup">
        <span className="label">{t("nav.group.machine")}</span>
        {link("/recon", "nav.recon")}
        {link("/chat", "nav.chat")}
        {link("/terminal", "nav.terminal")}
        {link("/shell", "nav.shell")}
      </nav>

      <div className="foot">
        <span className="who" title={user?.email ?? ""}>
          {t("shell.signed")} · <span className="ltr">{user?.email ?? ""}</span>
        </span>
        <div className="toolrow">
          <button className="toggle" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
            {theme === "dark" ? t("theme.to.light") : t("theme.to")}
          </button>
          <button className="toggle" onClick={() => setLang(lang === "en" ? "ar" : "en")}>
            {t("lang.to")}
          </button>
          <button className="toggle" onClick={leave}>
            {t("auth.signout")}
          </button>
        </div>
      </div>
    </aside>
  );
}
