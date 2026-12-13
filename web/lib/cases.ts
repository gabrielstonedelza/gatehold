import type { CaseStatus } from "./types";

/** The server's rules, so that only steps that it accepts are offered. */
export function mayFollow(before: CaseStatus, after: CaseStatus): boolean {
  if (after === "new") return before === "new";
  if (after === "closed") return before === "resolved" || before === "closed";
  return before !== "closed" || after === "investigating";
}
