"use client";

import { Activity, Boxes, FolderKanban, type LucideIcon, ScrollText, ShieldAlert } from "lucide-react";
import Image from "next/image";

import { cn } from "@/lib/cn";
import { BASE } from "@/lib/site";

import { useSequence } from "./stage";

const VIEWS: [LucideIcon, string, string, string, string][] = [
  [Activity, "Live activity", "activity-drawer", "Every call, as it happens", "Who called what, with which arguments, and what came back."],
  [ShieldAlert, "Detections", "detections-drawer", "Evidence, not just alarms", "What happened in plain words, the calls that prove it, and what to do."],
  [FolderKanban, "Cases", "case", "From alarm to answer", "Detections, notes and a timeline in one place, until it is settled."],
  [Boxes, "Inventory", "inventory-diff", "Notice when a tool changes", "Compare what you approved with what the tool says now."],
  [ScrollText, "Policies", "policy-test", "Know before you block", "See what a policy would have done to the calls of the last week."],
];

/** The console itself, with the made-up data of its tests. */
export function Showcase() {
  const { ref, index, choose, moving } = useSequence<HTMLDivElement>(VIEWS.length, 5200);
  const [, name, , title, text] = VIEWS[index] as (typeof VIEWS)[number];
  return (
    <div ref={ref} className="space-y-6">
      <div role="group" aria-label="Show a page of the console" className="flex flex-wrap justify-center gap-2">
        {VIEWS.map(([Icon, label], at) => (
          <button
            key={label}
            aria-pressed={at === index}
            onClick={() => choose(at)}
            className={cn("relative flex h-10 items-center gap-2 overflow-hidden rounded-full border px-4 text-sm font-medium transition-colors duration-300", at === index ? "border-accent bg-accent-subtle text-primary" : "border-subtle hover:bg-hover hover:text-primary")}
          >
            <Icon size={16} strokeWidth={1.75} aria-hidden /> {label}
            {at === index && moving && <span aria-hidden className="progress slow absolute inset-x-0 bottom-0 h-0.5 bg-accent" />}
          </button>
        ))}
      </div>
      <div className="mx-auto max-w-5xl">
        <div key={name} className="land mb-5 text-center">
          <h3 className="text-lg font-semibold text-primary">{title}</h3>
          <p>{text}</p>
        </div>
        <div className="tilt relative aspect-[16/10] overflow-hidden rounded-card border border-strong bg-base shadow-overlay">
          {VIEWS.map(([, label, file], at) => (
            <Image
              key={label}
              src={`${BASE}/docs-images/${file}.png`}
              alt={at === index ? `The page ${label} of the console` : ""}
              aria-hidden={at !== index}
              width={1440}
              height={900}
              unoptimized
              className={cn("absolute inset-0 size-full transition-[opacity,scale] duration-700", at === index ? "scale-100 opacity-100" : "scale-105 opacity-0")}
            />
          ))}
        </div>
      </div>
    </div>
  );
}
