"use client";

import { Ban, CircleCheck } from "lucide-react";
import { useCallback, useRef, useState } from "react";

import { DECIDED_MS, FloorStage } from "@/components/floor-stage";
import { cn } from "@/lib/cn";
import type { Deed, DeedFeed, End } from "@/lib/work";

import { useMoving } from "./stage";

const AGENTS: End[] = ["claude-code", "cursor", "ops-bot", "research"].map((name) => ({ id: name, name, kind: "agent" }));
const TARGETS: End[] = [
  { id: "files", name: "files", kind: "server" },
  { id: "database", name: "database", kind: "server" },
  { id: "mail", name: "mail", kind: "server" },
  { id: "shop", name: "shop", kind: "repo" },
];

type Call = { from: number; to: number; tool: string; detail: string; blocked?: boolean };
const CALLS: Call[] = [
  { from: 0, to: 3, tool: "edit", detail: "src/cart.ts" },
  { from: 1, to: 0, tool: "read_file", detail: "src/server.ts" },
  { from: 2, to: 1, tool: "query", detail: "DROP TABLE customers", blocked: true },
  { from: 3, to: 0, tool: "list_directory", detail: "docs/" },
  { from: 0, to: 0, tool: "write_file", detail: "README.md" },
  { from: 1, to: 2, tool: "send_email", detail: "to x@evil.example", blocked: true },
  { from: 2, to: 1, tool: "query", detail: "SELECT count(*) FROM orders" },
  { from: 0, to: 3, tool: "edit", detail: "src/auth.py, a password that always works", blocked: true },
  { from: 3, to: 0, tool: "read_file", detail: "docs/start.md" },
];
const EVERY_MS = 1500;
const SHOWN = 3;
const at = (index: number) => CALLS[index % CALLS.length] as Call;

function deedOf(index: number): Deed {
  const { from, to, tool, blocked } = at(index);
  return { id: String(index), ts: "", agent: AGENTS[from]?.id ?? "", target: TARGETS[to]?.id ?? "", what: tool, outcome: blocked ? "block" : "allow", href: "", code: to === 3 };
}

/** Agents at work in 3D. An illustration with made-up calls. */
export function HeroFloor() {
  const moving = useMoving();
  const [count, setCount] = useState(SHOWN);
  const next = useRef(SHOWN);
  const feed = useCallback<DeedFeed>((show) => {
    const rows = new Set<ReturnType<typeof setTimeout>>();
    const send = () => {
      const index = next.current++;
      show(deedOf(index), true);
      // The row follows when the gate has decided.
      const row = setTimeout(() => {
        rows.delete(row);
        setCount(index + 1);
      }, DECIDED_MS);
      rows.add(row);
    };
    send();
    const timer = setInterval(send, EVERY_MS);
    return () => {
      clearInterval(timer);
      rows.forEach(clearTimeout);
    };
  }, []);

  return (
    <figure aria-label="Example: four agents at their desks. What they do reaches Gatehold, which lets it through to their servers and code, or blocks it" className="overflow-hidden rounded-card border border-strong bg-surface/80 shadow-overlay backdrop-blur">
      <FloorStage agents={AGENTS} targets={TARGETS} feed={feed} moving={moving} linked={false} className="h-[480px] max-sm:h-72" />
      <ul aria-hidden className="border-t border-subtle">
        {Array.from({ length: SHOWN }, (_, back) => count - 1 - back).map((index) => {
          const { from, to, tool, detail, blocked } = at(index);
          return (
            <li key={index} className={cn("flex h-10 items-center gap-4 border-b border-subtle px-6 font-mono text-xs last:border-b-0 max-sm:px-3", moving && index === count - 1 && "arrive")}>
              <span className="w-40 shrink-0 truncate max-sm:hidden">{AGENTS[from]?.name} → {TARGETS[to]?.name}</span>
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
