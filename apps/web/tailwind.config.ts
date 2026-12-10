import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  darkMode: ["class", '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        bg: "var(--bg)",
        panel: "var(--panel)",
        card: "var(--panel)",
        raise: "var(--raise)",
        sunk: "var(--sunk)",
        ink: "var(--ink)",
        ink2: "var(--ink-2)",
        dim: "var(--dim)",
        muted: "var(--dim)",
        line: "var(--line)",
        linesoft: "var(--line-soft)",
        acc: "var(--acc)",
        accink: "var(--acc-ink)",
        accsoft: "var(--acc-soft)",
        ok: "var(--ok)",
        warn: "var(--warn)",
        bad: "var(--bad)",
        err: "var(--bad)",
      },
      borderRadius: { card: "10px" },
    },
  },
  plugins: [],
};
export default config;
