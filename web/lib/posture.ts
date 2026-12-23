import type { Overview } from "./types";

export type Posture = { level: "critical" | "elevated" | "waiting" | "guarded" | "watching"; word: string; why: string };

/** The state of things in one word, and the reason for it. The worst comes first. */
export function postureOf(data: Overview): Posture {
  const { critical, high } = data.open_detections;
  const some = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;
  if (critical) return { level: "critical", word: "Critical", why: `${some(critical, "critical detection is", "critical detections are")} open. Settle ${critical === 1 ? "it" : "them"} first.` };
  if (high) return { level: "elevated", word: "Elevated", why: `${some(high, "high detection is", "high detections are")} open.` };
  if (data.pending_approvals) return { level: "waiting", word: "Waiting for you", why: `${some(data.pending_approvals, "action waits", "actions wait")} for a person.` };
  if (data.mode === "monitor") return { level: "watching", word: "Watching", why: "Nothing serious is open. Calls are recorded, and no policy blocks them." };
  return { level: "guarded", word: "Guarded", why: "Nothing serious is open, and policies can block calls." };
}

export const TONE: Record<Posture["level"], string> = {
  critical: "text-severity-critical",
  elevated: "text-severity-high",
  waiting: "text-decision-alert",
  watching: "text-info",
  guarded: "text-success",
};
