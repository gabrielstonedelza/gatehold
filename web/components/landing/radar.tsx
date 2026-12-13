"use client";

import { useState } from "react";

import { cn } from "@/lib/cn";

import { useSequence } from "./stage";

const CLASSES = [
  ["GH-01", "Injected instructions", "Text in a tool's answer that tries to steer the agent"],
  ["GH-02", "Tool poisoning", "Hidden orders in a tool's description, or a change after approval"],
  ["GH-03", "Exfiltration", "Sensitive data that was read and then sent out"],
  ["GH-04", "Secrets in flight", "Credentials in calls and answers"],
  ["GH-05", "Excessive agency", "Dangerous actions, such as dropping a database"],
  ["GH-06", "Unusual behavior", "Loops, bursts and activity unlike the last week"],
  ["GH-07", "Shadow MCP", "Servers and tools that nobody approved"],
  ["GH-08", "Tool shadowing", "Tools that imitate those of another server"],
] as const;
const EVERY_MS = 1500;
const RADII = [62, 88, 70, 96, 58, 84, 72, 92];
const STEP = 360 / CLASSES.length;

/** The beam turns by one eighth for each class, and lights it up. */
export function Radar() {
  const { ref, index, choose, moving } = useSequence<HTMLDivElement>(CLASSES.length, EVERY_MS);
  return (
    <div ref={ref} className="grid grid-cols-1 items-center gap-10 lg:grid-cols-[1fr_1.35fr]">
      <svg viewBox="-110 -110 220 220" aria-hidden className="mx-auto w-full max-w-md" fill="none">
        {[35, 70, 105].map((radius) => <circle key={radius} r={radius} className="stroke-strong" strokeWidth="0.6" />)}
        <path d="M-105 0H105M0-105V105" className="stroke-subtle" strokeWidth="0.6" />
        {moving && (
          <Beam from={index} />
        )}
        {CLASSES.map(([code], at) => {
          const angle = ((at * STEP - 90) * Math.PI) / 180;
          // Rounded, because the server and the browser may differ in the last digit.
          const [x, y] = [Math.cos(angle), Math.sin(angle)].map((part) => Number((part * (RADII[at] ?? 80)).toFixed(2)));
          const lit = at === index;
          return (
            <g key={code} transform={`translate(${x} ${y})`}>
              {lit && <circle key={index} r="4" className="blip stroke-accent" strokeWidth="1" />}
              <circle r={lit ? 4 : 2.5} className={cn("transition-all duration-500", lit ? "fill-accent" : "fill-secondary")} />
              <text y="-8" textAnchor="middle" fontSize="7" className={cn("font-mono transition-colors duration-500", lit ? "fill-primary" : "fill-muted")}>{code}</text>
            </g>
          );
        })}
      </svg>
      <ul className="grid gap-2 sm:grid-cols-2">
        {CLASSES.map(([code, name, about], at) => (
          <li key={code}>
            <button onClick={() => choose(at)} aria-pressed={at === index} className={cn("h-full w-full rounded-card border p-4 text-left transition-colors duration-500", at === index ? "border-accent bg-elevated" : "border-subtle hover:bg-hover")}>
              <span className="flex items-baseline gap-3 font-medium text-primary"><span className="font-mono text-xs text-accent">{code}</span>{name}</span>
              <span className="mt-1 block text-sm">{about}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Begins at the class that is lit, also when it goes on after a pause. */
function Beam({ from }: { from: number }) {
  const [start] = useState(from);
  return (
    <g transform={`rotate(${start * STEP})`}>
      <g className="beam">
        <path d="M0 0 L0 -105 A105 105 0 0 0 -74.2 -74.2 Z" className="fill-accent" opacity="0.14" />
        <path d="M0 0V-105" className="stroke-accent" strokeWidth="1.2" />
      </g>
    </g>
  );
}
