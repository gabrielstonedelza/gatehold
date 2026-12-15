import type { ArgRule, Effect, ProfileMode, ProfileRule } from "./types";

export const EFFECTS: Record<Effect, string> = {
  allow: "Allow",
  require_approval: "Ask a person before",
  deny: "Deny",
};

export const MODES: Record<ProfileMode, { name: string; about: string }> = {
  learning: { name: "Learning", about: "Records what the agent does, and blocks nothing." },
  monitor: { name: "Monitor", about: "Reports calls that the rules would refuse, and blocks nothing." },
  enforce: { name: "Enforce", about: "Refuses every call that no rule allows." },
};

function list(values: string[]): string {
  if (values.length <= 1) return values.join("");
  return `${values.slice(0, -1).join(", ")} or ${values.at(-1)}`;
}

function condition(name: string, rule: ArgRule): string[] {
  const parts: string[] = [];
  if (rule.path_prefix) parts.push(`${name} is under ${list(rule.path_prefix)}`);
  if (rule.domain) parts.push(`${name} points to ${list(rule.domain)}`);
  if (rule.one_of) parts.push(`${name} is ${list(rule.one_of.map(String))}`);
  if (rule.matches) parts.push(`${name} matches ${rule.matches}`);
  if (rule.max_length !== undefined) parts.push(`${name} has at most ${rule.max_length} characters`);
  return parts;
}

/** A rule as a sentence, in parts: plain words, and the names that matter, which are emphasised. */
export function sentence(rule: ProfileRule): { text: string; strong?: boolean }[] {
  const tools = rule.tools.length === 0 || rule.tools.includes("*") ? null : rule.tools;
  const parts: { text: string; strong?: boolean }[] = [{ text: `${EFFECTS[rule.effect]} ` }];
  if (tools) {
    tools.forEach((tool, at) => {
      if (at) parts.push({ text: at === tools.length - 1 ? " or " : ", " });
      parts.push({ text: tool, strong: true });
    });
  } else {
    parts.push({ text: "every tool" });
  }
  parts.push({ text: " on " });
  parts.push(rule.server === "*" ? { text: "any server" } : { text: rule.server, strong: true });
  const conditions = [
    ...Object.entries(rule.args ?? {}).flatMap(([name, arg]) => condition(name, arg)),
    ...(rule.destinations ? [`it sends only to ${list(rule.destinations)}`] : []),
    ...(rule.data_scopes ? [`it touches ${list(rule.data_scopes)} data`] : []),
  ];
  if (conditions.length) parts.push({ text: `, ${rule.effect === "allow" ? "if" : "when"} ${conditions.join(" and ")}` });
  if (rule.approval_timeout_s) parts.push({ text: `, waiting at most ${rule.approval_timeout_s} seconds` });
  return parts;
}

/** JSON with the keys of every object in order, so that equal values give equal text. */
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value).filter(([, one]) => one !== undefined && one !== null).sort(([a], [b]) => a.localeCompare(b));
    return `{${entries.map(([key, one]) => `${JSON.stringify(key)}:${stable(one)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** The same rule, whatever its id. */
export function sameRule(a: ProfileRule, b: ProfileRule): boolean {
  return stable({ ...a, id: undefined }) === stable({ ...b, id: undefined });
}
