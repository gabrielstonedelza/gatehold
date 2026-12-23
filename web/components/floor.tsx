"use client";

import { ArrowRight, Pause, Play } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { cn } from "@/lib/cn";
import type { Floor as Scene } from "@/lib/floor";
import { plural } from "@/lib/format";
import { useTheme } from "@/lib/theme";
import { type Deed, type DeedFeed, type End, useWork } from "@/lib/work";

import { DecisionChip } from "./chips";
import { type Feed, Flow } from "./flow";
import { Age } from "./layout";
import { useStill } from "./motion";
import { Button } from "./ui/button";

type Shown = { deed: Deed; fresh: boolean };

/** Agents at work, as robots at their desks. Every packet is a call or code change that was recorded. */
export function Floor({ most = 6, className }: { most?: number; className?: string }) {
  const { agents, targets, deeds, feed, loading } = useWork(most);
  const still = useStill();
  const [playing, setPlaying] = useState(true);
  const [current, setCurrent] = useState<Shown | null>(null);
  if (loading) return <div aria-hidden className={cn("box-content rounded-card border border-subtle bg-surface pb-12", className)} />;
  if (!deeds[0] || !agents.length) return null;
  const { deed, fresh } = current ?? { deed: deeds[0], fresh: false };
  const nameOf = (id: string) => [...agents, ...targets].find((one) => one.id === id)?.name ?? "another";
  return (
    <section aria-label="Agents at work" className="panel relative min-w-0 overflow-hidden rounded-card border border-subtle bg-surface">
      <Stage agents={agents} targets={targets} feed={feed} moving={playing} seen={setCurrent} className={className} />
      {!still && (
        <Button size="sm" variant="ghost" className="absolute top-3 right-3" onClick={() => setPlaying(!playing)}>
          {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "Pause" : "Play"}
        </Button>
      )}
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

type StageProps = { agents: End[]; targets: End[]; feed: DeedFeed; moving: boolean; seen: (shown: Shown) => void; className?: string };

function Stage({ agents, targets, feed, moving, seen, className }: StageProps) {
  const holder = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const labels = useRef<(HTMLElement | null)[]>([]);
  const scene = useRef<Scene | null>(null);
  const [theme] = useTheme();
  const still = useStill();
  // "flat": this browser cannot draw in 3D.
  const [state, setState] = useState<"loading" | "ready" | "flat">("loading");
  const [doing, setDoing] = useState<Record<string, Deed>>({});
  const runs = moving && !still;

  useEffect(() => {
    let gone = false;
    let made: Scene | null = null;
    let resized: ResizeObserver | null = null;
    import("@/lib/floor")
      .then(({ Floor: Scene }) => {
        const [box, element] = [holder.current, canvas.current];
        if (gone || !box || !element) return;
        const style = getComputedStyle(document.documentElement);
        const colour = (name: string) => style.getPropertyValue(`--${name}`).trim();
        made = new Scene(element, {
          agents: agents.length,
          targets: targets.map(({ kind }) => (kind === "repo" ? "repo" : "server")),
          colours: {
            accent: colour("accent"),
            line: colour("border-strong"),
            surface: colour("bg-surface"),
            allow: colour("decision-allow"),
            alert: colour("decision-alert"),
            block: colour("decision-block"),
          },
          still,
          place: (index, x, y) => {
            const label = labels.current[index];
            if (label) label.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -100%)`;
          },
        });
        const drawn = made;
        resized = new ResizeObserver(() => drawn.resize(box.clientWidth, box.clientHeight));
        resized.observe(box);
        scene.current = drawn;
        setState("ready");
      })
      .catch(() => !gone && setState("flat"));
    return () => {
      gone = true;
      resized?.disconnect();
      made?.dispose();
      scene.current = null;
      setState("loading");
    };
  }, [agents, targets, still, theme]);

  // It rests while nobody can see it.
  useEffect(() => {
    const [box, drawn] = [holder.current, scene.current];
    if (state !== "ready" || !runs || !box || !drawn) return;
    const watched = new IntersectionObserver(([entry]) => (entry?.isIntersecting ? drawn.start() : drawn.stop()));
    watched.observe(box);
    return () => {
      watched.disconnect();
      drawn.stop();
    };
  }, [state, runs]);

  const deal = useCallback(
    (deed: Deed, fresh: boolean, send?: Parameters<Feed>[0]) => {
      const call = { from: agents.findIndex(({ id }) => id === deed.agent), to: targets.findIndex(({ id }) => id === deed.target), outcome: deed.outcome };
      if (call.from < 0 || call.to < 0 || document.hidden) return;
      if (send) send(call);
      else scene.current?.send(call);
      setDoing((before) => ({ ...before, [deed.agent]: deed }));
      seen({ deed, fresh });
    },
    [agents, targets, seen],
  );
  useEffect(() => (state === "ready" && runs ? feed((deed, fresh) => deal(deed, fresh)) : undefined), [state, runs, feed, deal]);
  const flat = useCallback<Feed>((send) => feed((deed, fresh) => deal(deed, fresh, send)), [feed, deal]);

  if (state === "flat") return <Flow agents={agents} servers={targets} feed={flat} moving={moving} className={cn("px-5 pt-14 pb-5", className)} />;
  return (
    <div
      ref={holder}
      className={cn("relative overflow-hidden", className)}
      onPointerMove={(event) => {
        const box = event.currentTarget.getBoundingClientRect();
        scene.current?.aim(((event.clientX - box.left) / box.width) * -2 + 1);
      }}
      onPointerLeave={() => scene.current?.aim(0)}
    >
      <canvas ref={canvas} aria-hidden className={cn("absolute inset-0 size-full transition-opacity duration-700", state === "ready" ? "opacity-100" : "opacity-0")} />
      <ul className={cn("max-sm:hidden transition-opacity duration-700", state === "ready" ? "opacity-100" : "opacity-0")}>
        {[...agents, ...targets].map((one, index) => {
          const deed = doing[one.id];
          return (
            <li key={one.id} ref={(element) => void (labels.current[index] = element)} className="absolute top-0 left-0 will-change-transform">
              <Link
                href={one.kind === "agent" ? `/agents/${one.id}` : one.kind === "repo" ? `/code?tab=repos&repo=${one.id}` : `/inventory?tab=servers&open=${one.id}`}
                className="flex max-w-40 flex-col items-center rounded-control border border-strong bg-base/85 px-2 py-1 text-center hover:border-accent"
              >
                <span className="max-w-full truncate text-xs font-medium text-primary">{one.name}</span>
                {one.kind !== "agent" && <span className="text-[11px] leading-4 text-muted">{one.kind === "repo" ? "Repository" : "Server"}</span>}
                {deed && (
                  <span className={cn("max-w-full truncate font-mono text-[11px] leading-4", deed.outcome === "block" ? "text-decision-block" : deed.outcome === "alert" ? "text-decision-alert" : "text-secondary")}>
                    {deed.outcome === "block" ? "Blocked: " : ""}{deed.what.split("/").at(-1)}
                  </span>
                )}
              </Link>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
