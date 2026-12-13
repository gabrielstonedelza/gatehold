"use client";

import { CopyButton } from "@/components/layout";
import { useSeen } from "@/components/motion";
import { cn } from "@/lib/cn";

const COMMAND = ["claude mcp add files -- ", "gatehold wrap", " npx -y @modelcontextprotocol/server-filesystem ~/code"] as const;

/** The two words slide into a command that people already know. */
export function Install() {
  const { ref, seen } = useSeen<HTMLDivElement>();
  return (
    <div ref={ref} className="overflow-hidden rounded-card border border-strong bg-base shadow-overlay">
      <div className="flex items-center gap-2 border-b border-subtle px-4 py-2.5">
        <span className="text-xs text-muted">Terminal</span>
        <span className="ml-auto"><CopyButton text={COMMAND.join("")} /></span>
      </div>
      <p className="overflow-x-auto px-5 py-7 font-mono text-sm whitespace-nowrap text-secondary" tabIndex={0}>
        <span aria-hidden className="mr-3 text-accent">$</span>{COMMAND[0]}
        <span className={cn("rounded-control bg-accent-subtle py-1 font-semibold text-primary", seen && "insert")}>{COMMAND[1]}</span>
        {COMMAND[2]}
      </p>
    </div>
  );
}
