import type { PolicyList } from "./types";

/** Whether a policy is enforced that depends on what was read before, and something that is
 * connected is not covered in full. */
export function notEverywhere({ policies, coverage }: PolicyList): boolean {
  return coverage?.everywhere === false && policies.some(({ policy }) => policy.enabled && policy.mode === "enforce" && ("after" in policy.conditions || "sends" in policy.conditions));
}
