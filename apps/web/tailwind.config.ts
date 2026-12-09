import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  darkMode: ["class", '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        bg: "var(--bg)",
        card: "var(--card)",
        ink: "var(--ink)",
        dim: "var(--dim)",
        line: "var(--line)",
        acc: "var(--acc)",
        accink: "var(--accink)",
        accsoft: "var(--accsoft)",
        chip: "var(--chip)",
        ok: "var(--ok)",
        err: "var(--err)",
      },
      borderRadius: { card: "16px" },
    },
  },
  plugins: [],
};
export default config;
