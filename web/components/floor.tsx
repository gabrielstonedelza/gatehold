"use client";

import { ArrowRight, Pause, Play } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { cn } from "@/lib/cn";
import { plural } from "@/lib/format";
import { useWork } from "@/lib/work";

import { DecisionChip } from "./chips";
import { FloorStage, type Shown } from "./floor-stage";
import { Age } from "./layout";
import { useStill } from "./motion";
import { Button } from "./ui/button";

/** Agents at work, as robots at their desks. Every packet is a call or code change that was recorded. */
export function Floor({ most = 6, className }: { most?: number; className?: string }) {
  const { agents, targets, deeds, feed, loading, more, names } = useWork(most);
  const still = useStill();
  const [playing, setPlaying] = useState(true);
  const [current, setCurrent] = useState<Shown | null>(null);
  if (loading) return <div aria-hidden className={cn("box-content rounded-card border border-subtle bg-surface pb-12", className)} />;
  if (!deeds[0] || !agents.length) return null;
  const { deed, fresh } = current ?? { deed: deeds[0], fresh: false };
  const nameOf = (id: string) => names.get(id) ?? "another";
  return (
    <section aria-label="Agents at work" className="panel relative min-w-0 overflow-hidden rounded-card border border-subtle bg-surface">
      <FloorStage agents={agents} targets={targets} feed={feed} moving={playing} seen={setCurrent} className={className} />
      {!still && (
        <Button size="sm" variant="ghost" className="absolute top-3 right-3" onClick={() => setPlaying(!playing)}>
          {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "Pause" : "Play"}
        </Button>
      )}
      {more > 0 && <Link href="/agents" className="absolute top-3 left-4 rounded-control text-xs text-muted underline underline-offset-4 hover:text-primary">and {plural(more, "more agent")}</Link>}
      <div className="relative flex min-h-12 flex-wrap items-center gap-x-4 gap-y-2 border-t border-subtle bg-surface px-5 py-2.5 text-table">
        <span className={cn("eyebrow", fresh ? "text-success" : "text-muted")}>{fresh ? "Now" : `Replay of the last ${plural(deeds.length, "action")}`}</span>
        <Link href={deed.href} className="group flex min-w-0 items-center gap-2 rounded-control hover:text-primary">
          <span className="truncate">{nameOf(deed.agent)}</span>
          <ArrowRight size={14} aria-label="to" className="shrink-0 text-muted" />
          <span className="truncate">{nameOf(deed.target)}</span>
          <code className="truncate font-mono text-primary">{deed.what}</code>
        </Link>
        <DecisionChip decision={deed.outcome} />
        <span className="ml-auto text-xs text-muted"><Age ts={deed.ts} /></span>
      </div>
    </section>
  );
}
