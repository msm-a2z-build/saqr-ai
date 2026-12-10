/* One shape for a state, in every table and every header.

   A state is a dot and a word: the shape never changes, the colour is the only thing that differs, so
   a column of states reads as a column instead of a list of exceptions. */

import type { ReactNode } from "react";

export type Tone = "ok" | "acc" | "bad" | "neutral";

export function Status({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`status ${tone}`}>{children}</span>;
}


/* One shape for a severity, at every level.

   Every level is the same badge. Weight and border carry the level: high is bold with a brighter
   border, medium normal, low soft. Colour never changes, so the severity column reads down. */
export function severityClass(severity: string) {
  const value = (severity || "").toLowerCase();
  if (value === "critical" || value === "high") return "sev high";
  if (value === "medium") return "sev med";
  return "sev low";
}
