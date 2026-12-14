"use client";

import { Ban, CircleCheck } from "lucide-react";
import { useCallback, useRef, useState } from "react";

import { type Feed, Flow } from "@/components/flow";
import { cn } from "@/lib/cn";

import { useMoving } from "./stage";

const AGENTS = ["claude-code", "cursor", "ops-bot", "research"].map((name) => ({ id: name, name }));
const SERVERS = ["github", "files", "database", "mail"].map((name) => ({ id: name, name }));

type Call = { from: number; to: number; tool: string; detail: string; blocked?: boolean };
const CALLS: Call[] = [
  { from: 0, to: 1, tool: "read_file", detail: "src/server.ts" },
  { from: 1, to: 0, tool: "create_issue", detail: "Crash on start" },
  { from: 2, to: 2, tool: "query", detail: "DROP TABLE customers", blocked: true },
  { from: 3, to: 0, tool: "search_code", detail: "rate limit" },
  { from: 0, to: 1, tool: "write_file", detail: "README.md" },
  { from: 1, to: 3, tool: "send_email", detail: "to x@evil.example", blocked: true },
  { from: 2, to: 2, tool: "query", detail: "SELECT count(*) FROM orders" },
  { from: 3, to: 1, tool: "list_directory", detail: "docs/" },
  { from: 0, to: 0, tool: "get_pull_request", detail: "#128" },
];
const EVERY_MS = 1100;
const ROW_AFTER_MS = 900;
const SHOWN = 3;
const at = (index: number) => CALLS[index % CALLS.length] as Call;

/** An illustration with made-up calls. */
export function HeroFlow() {
  const moving = useMoving();
  const [count, setCount] = useState(SHOWN);
  const next = useRef(SHOWN);
  const feed = useCallback<Feed>((send) => {
    let row: ReturnType<typeof setTimeout>;
    const timer = setInterval(() => {
      const { from, to, blocked } = at(next.current++);
      send({ from, to, outcome: blocked ? "block" : "allow" });
      // The row follows when the call has reached the gate.
      row = setTimeout(() => setCount(next.current), ROW_AFTER_MS);
    }, EVERY_MS);
    return () => {
      clearInterval(timer);
      clearTimeout(row);
    };
  }, []);

  return (
    <figure aria-label="Example: calls from four agents reach Gatehold, which lets them through to their servers or blocks them" className="overflow-hidden rounded-card border border-strong bg-surface/80 shadow-overlay backdrop-blur">
      <Flow agents={AGENTS} servers={SERVERS} feed={feed} moving={moving} className="h-80 px-6 py-5 max-sm:h-64 max-sm:px-3" />
      <ul aria-hidden className="border-t border-subtle">
        {Array.from({ length: SHOWN }, (_, back) => count - 1 - back).map((index) => {
          const { from, to, tool, detail, blocked } = at(index);
          return (
            <li key={index} className={cn("flex h-10 items-center gap-4 border-b border-subtle px-6 font-mono text-xs last:border-b-0 max-sm:px-3", moving && index === count - 1 && "arrive")}>
              <span className="w-40 shrink-0 truncate max-sm:hidden">{AGENTS[from]?.name} → {SERVERS[to]?.name}</span>
              <span className="shrink-0 text-primary">{tool}</span>
              <span className="min-w-0 flex-1 truncate text-muted">{detail}</span>
              {blocked ? <span className="flex items-center gap-1.5 text-decision-block"><Ban size={14} /> Blocked</span> : <span className="flex items-center gap-1.5 text-decision-allow"><CircleCheck size={14} /> Allowed</span>}
            </li>
          );
        })}
      </ul>
    </figure>
  );
}
