"use client";

import { Check, ChevronRight, X } from "lucide-react";
import Link from "next/link";

import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { useCan } from "@/lib/me";
import { useStored } from "@/lib/stored";
import type { Agent, Detection, PolicyList, Server } from "@/lib/types";

import { useTour } from "./tour";
import { Button } from "./ui/button";

/** The first things to do, ticked off by what is really there. */
export function GettingStarted() {
  const [hidden, setHidden] = useStored("started", "");
  const admin = useCan("admin");
  return hidden || !admin ? null : <Checklist hide={() => setHidden("hidden")} />;
}

function Checklist({ hide }: { hide: () => void }) {
  const tour = useTour();
  const agents = useApi<Agent[]>("agents?limit=1").data;
  const approved = useApi<Server[]>("servers?status=approved&limit=1").data;
  const resolved = useApi<Detection[]>("detections?status=resolved&limit=1").data;
  const harmless = useApi<Detection[]>("detections?status=false_positive&limit=1").data;
  const policies = useApi<PolicyList>("policies").data;
  // Not before it is known, or the list would change under the reader's eyes.
  if (!agents || !approved || !resolved || !harmless || !policies) return null;

  const steps = [
    { name: "Take the tour", about: "See what each page is for.", done: tour.taken, start: tour.start },
    { name: "Connect a server", about: "Put gatehold wrap in front of it.", done: agents.length > 0, href: "/docs/connect" },
    { name: "Approve a server", about: "Read what its tools say first.", done: approved.length > 0, href: "/inventory?tab=servers" },
    { name: "Settle a detection", about: "Resolve it, or mark it as harmless.", done: resolved.length + harmless.length > 0, href: "/detections" },
    { name: "Write a policy", about: "Begin with one that only reports.", done: policies.policies.length > 0, href: "/policies" },
  ];
  const done = steps.filter((step) => step.done).length;
  const next = steps.findIndex((step) => !step.done);
  return (
    <section aria-labelledby="started" className="rise rounded-card border border-subtle bg-surface p-5 max-sm:p-4">
      <div className="mb-4 flex items-center gap-4">
        <div className="min-w-0 flex-1">
          <h2 id="started" className="font-semibold text-primary">{next < 0 ? "You are ready" : "Getting started"}</h2>
          <p className="text-xs text-muted">{done} of {steps.length} done</p>
        </div>
        <div aria-hidden className="h-1.5 w-40 overflow-hidden rounded-full bg-hover max-sm:hidden">
          <div className="grow-x h-full rounded-full bg-accent transition-[width] duration-500" style={{ width: `${(done / steps.length) * 100}%` }} />
        </div>
        <Button variant="ghost" size="icon" aria-label="Hide getting started" onClick={hide}>
          <X size={18} strokeWidth={1.75} />
        </Button>
      </div>
      <ol className="stagger grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {steps.map(({ name, about, done: ticked, href, start }, index) => {
          const look = cn(
            "lift flex h-full w-full items-start gap-3 rounded-control border p-3 text-left hover:bg-hover",
            index === next ? "border-accent bg-accent-subtle" : "border-subtle",
          );
          const content = (
            <>
              <span className={cn("mt-px flex size-5 shrink-0 items-center justify-center rounded-full border text-xs", ticked ? "border-success text-success" : "border-strong text-secondary")}>
                {ticked ? <Check size={12} strokeWidth={2.5} className="check" aria-label="Done" /> : index + 1}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block font-medium text-primary">{name}</span>
                <span className="block text-xs text-secondary">{about}</span>
              </span>
              <ChevronRight size={14} aria-hidden className="mt-1 shrink-0 text-muted" />
            </>
          );
          return <li key={name}>{start ? <button className={look} onClick={start}>{content}</button> : <Link className={look} href={href ?? "/overview"}>{content}</Link>}</li>;
        })}
      </ol>
    </section>
  );
}
