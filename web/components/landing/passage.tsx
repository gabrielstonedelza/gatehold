"use client";

import { Ban, CircleCheck, Pause, Play } from "lucide-react";
import { useEffect, useState } from "react";

import { useStill } from "@/components/motion";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";

type Step = { agent: string; tool: string; detail: string; blocked?: string };

const CALLS: Step[] = [
  { agent: "claude-code", tool: "read_file", detail: "src/server.ts" },
  { agent: "cursor", tool: "create_issue", detail: "Crash on start" },
  { agent: "ops-bot", tool: "query", detail: "DROP TABLE customers", blocked: "no-destruction" },
  { agent: "claude-code", tool: "list_directory", detail: "src/" },
  { agent: "cursor", tool: "send_email", detail: "to: x@evil.example", blocked: "no-external-email" },
  { agent: "claude-code", tool: "write_file", detail: "README.md" },
];
const EVERY_MS = 2200;
const SHOWN = 4;

/** An illustration with made-up calls: they reach the gate, and go through or do not. */
export function Passage() {
  const still = useStill();
  const [playing, setPlaying] = useState(true);
  const [count, setCount] = useState(SHOWN);
  const moving = playing && !still;

  useEffect(() => {
    if (!moving) return;
    const timer = setInterval(() => setCount((before) => before + 1), EVERY_MS);
    return () => clearInterval(timer);
  }, [moving]);

  const at = (index: number) => CALLS[index % CALLS.length] as Step;
  const current = at(count - 1);
  const rows = Array.from({ length: SHOWN }, (_, back) => count - 1 - back);
  return (
    <figure aria-label="Example: calls reach Gatehold, which lets them through or blocks them" className="overflow-hidden rounded-card border border-strong bg-surface shadow-overlay">
      <div className="flex items-center gap-3 border-b border-subtle px-5 py-3 text-xs text-muted">
        <span className="font-medium text-primary">Example activity</span>
        {!still && (
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setPlaying(!playing)}>
            {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "Pause" : "Play"}
          </Button>
        )}
      </div>
      <div aria-hidden className="relative h-44 max-sm:h-36">
        <span className="absolute top-1/2 right-0 left-0 h-px bg-strong" />
        <End side="left" name={current.agent} about="Agent" />
        <End side="right" name={current.tool} about="Tool" />
        <svg viewBox="0 0 80 96" className="absolute top-1/2 left-1/2 h-32 -translate-x-1/2 -translate-y-1/2 max-sm:h-24" fill="none">
          <rect x="14" y="18" width="52" height="78" className="fill-surface" />
          <path d="M4 14h72M14 14v82M66 14v82" strokeWidth="5" className="stroke-accent" />
        </svg>
        <span
          key={count}
          className={cn(
            "absolute top-1/2 -mt-2 size-4 rounded-full",
            still ? "left-1/2 -ml-2 bg-accent" : current.blocked ? "stopped bg-decision-block" : "passes bg-accent",
          )}
        />
      </div>
      <ul className="border-t border-subtle">
        {rows.map((index) => {
          const { agent, tool, detail, blocked } = at(index);
          return (
            <li key={index} className={cn("flex h-11 items-center gap-3 border-b border-subtle px-5 text-table last:border-b-0", !still && index === count - 1 && "arrive")}>
              <span className="w-24 shrink-0 truncate max-sm:hidden">{agent}</span>
              <code className="shrink-0 font-mono text-xs text-primary">{tool}</code>
              <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted">{detail}</span>
              {blocked ? (
                <span className="flex shrink-0 items-center gap-1.5 text-xs font-medium text-decision-block"><Ban size={14} strokeWidth={1.75} /> Blocked</span>
              ) : (
                <span className="flex shrink-0 items-center gap-1.5 text-xs font-medium text-decision-allow"><CircleCheck size={14} strokeWidth={1.75} /> Allowed</span>
              )}
            </li>
          );
        })}
      </ul>
    </figure>
  );
}

function End({ side, name, about }: { side: "left" | "right"; name: string; about: string }) {
  return (
    <span className={cn("absolute top-1/2 z-10 w-28 -translate-y-1/2 rounded-control border border-strong bg-elevated px-2 py-2 text-center max-sm:w-24", side === "left" ? "left-5 max-sm:left-3" : "right-5 max-sm:right-3")}>
      <span className="block text-xs text-muted">{about}</span>
      <span key={name} className="fade-in block truncate font-mono text-xs text-primary">{name}</span>
    </span>
  );
}
