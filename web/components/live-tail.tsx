"use client";

import { useEffect, useMemo, useState } from "react";

import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { time, visible } from "@/lib/format";
import { useLive } from "@/lib/live";
import { useNames } from "@/lib/me";
import type { Call, Case, CodeChange, McpEvent, Repo } from "@/lib/types";

type Word = "ALLOW" | "ALERT" | "BLOCK" | "QUARNT" | "APPRV" | "CASE";
type Line = { id: string; ts: string; word: Word; agent: string; tool: string; target: string };

const TONE: Record<Word, string> = {
  ALLOW: "text-decision-allow",
  ALERT: "text-decision-alert",
  BLOCK: "text-decision-block",
  QUARNT: "text-severity-high",
  APPRV: "text-severity-medium",
  CASE: "text-accent",
};
/** What the short words say, for those who listen. */
const SPOKEN: Record<Word, string> = { ALLOW: "Allowed", ALERT: "Alert", BLOCK: "Blocked", QUARNT: "Quarantined", APPRV: "Asked a person", CASE: "Case opened" };
const LATEST = 60;

function wordOf(event: McpEvent): Word {
  if (event.quarantine_action) return "QUARNT";
  if (event.policy_decision === "block") return "BLOCK";
  if (event.approval_request_id) return "APPRV";
  return event.policy_decision === "alert" ? "ALERT" : "ALLOW";
}
const counts = (event: McpEvent) => event.method === "tools/call" && (event.direction === "request" || Boolean(event.quarantine_action));
const CHANGE: Record<CodeChange["decision"], Word> = { allowed: "ALLOW", approved: "ALLOW", overridden: "ALLOW", waiting: "APPRV", blocked: "BLOCK" };

/** The last things that happened, as in a terminal. It stands still under the mouse, so that it can be read. */
export function LiveTail({ lines: most }: { lines: number }) {
  const { listen, connected } = useLive();
  const names = useNames();
  const calls = useApi<Call[]>(`calls?limit=${LATEST}`, { refresh: 120_000 }).data;
  const changes = useApi<CodeChange[]>(`code/changes?limit=${LATEST}`, { refresh: 15_000 }).data;
  const repos = useApi<Repo[]>("code/repos").data;
  const cases = useApi<Case[]>("cases").data;
  const [heard, setHeard] = useState<McpEvent[]>([]);
  const [held, setHeld] = useState<Line[] | null>(null);
  useEffect(() => listen((event) => counts(event) && setHeard((before) => [event, ...before].slice(0, LATEST))), [listen]);

  const { agent, server } = names;
  const now = useMemo(() => {
    const all: Line[] = [
      ...[...(calls ?? []), ...heard].map((event) => ({ id: event.id, ts: event.ts, word: wordOf(event), agent: agent(event.agent_id), tool: event.tool_name ?? "unknown", target: server(event.server_id) })),
      ...(changes ?? []).map((one) => ({ id: one.id, ts: one.ts, word: CHANGE[one.decision], agent: agent(one.agent_id), tool: "edit", target: `${repos?.find(({ id }) => id === one.repo_id)?.name ?? "code"}/${one.file_path}` })),
      ...(cases ?? []).map((one) => ({ id: one.id, ts: one.created_at, word: "CASE" as const, agent: "", tool: "", target: one.title })),
    ];
    return [...new Map(all.map((one) => [one.id, one])).values()].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts)).slice(-most);
  }, [calls, changes, repos, cases, heard, agent, server, most]);
  const lines = held ?? now;
  if (!calls || !now.length) return null;

  return (
    <section
      aria-label="Live feed"
      className="panel relative min-w-0 rounded-card border border-subtle bg-base"
      onPointerEnter={() => setHeld(now)}
      onPointerLeave={() => setHeld(null)}
    >
      <div className="flex h-9 items-center gap-3 border-b border-subtle px-4">
        <span aria-hidden className="flex gap-1.5">
          {[0, 1, 2].map((dot) => <span key={dot} className="size-2.5 rounded-full border border-strong bg-hover" />)}
        </span>
        <h2 className="eyebrow text-secondary">Live feed</h2>
        <span className="ml-auto font-mono text-[11px] text-muted">{held ? "paused" : connected ? "streaming" : "connecting"}</span>
      </div>
      <ol tabIndex={0} aria-label="What happened last, newest at the end" className="overflow-x-auto px-4 py-3 font-mono text-[11.5px] leading-[1.85] whitespace-pre text-secondary">
        {lines.map((line, at) => (
          <li key={line.id} className="tail-line">
            <time dateTime={line.ts} className="text-muted">{time(line.ts)}</time>{" "}
            <span className="sr-only">{SPOKEN[line.word]}</span>
            <span aria-hidden className={cn("font-bold", TONE[line.word])}>{line.word.padEnd(6)}</span>{" "}
            {line.agent && <span className="text-primary">{visible(line.agent)}</span>}{line.agent && " "}
            {line.tool && <span>{visible(line.tool)} </span>}
            <span className="text-muted">{visible(line.target)}</span>
            {at === lines.length - 1 && <span aria-hidden className="cursor ml-2" />}
          </li>
        ))}
      </ol>
    </section>
  );
}
