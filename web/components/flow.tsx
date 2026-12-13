"use client";

import { useEffect, useRef } from "react";

import { cn } from "@/lib/cn";

import { useStill } from "./motion";

export type Passing = { from: number; to: number; outcome: "allow" | "alert" | "block" };
/** Calls ``send`` for each call to show, and returns what ends that. */
export type Feed = (send: (call: Passing) => void) => () => void;
type Side = { id: string; name: string; about?: string }[];
type Point = [number, number];

const TO_GATE_MS = 900;
const AT_GATE_MS = 160;
const TO_TOOL_MS = 800;
const BURST_MS = 900;
const TRAIL = 16;
const SHARDS = 12;

const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);

/** A point of the curve from ``a`` to ``b``, which leaves and arrives level. */
function along([ax, ay]: Point, [bx, by]: Point, t: number): Point {
  const middle = (ax + bx) / 2;
  const u = 1 - t;
  return [
    u ** 3 * ax + 3 * u * u * t * middle + 3 * u * t * t * middle + t ** 3 * bx,
    u ** 3 * ay + 3 * u * u * t * ay + 3 * u * t * t * by + t ** 3 * by,
  ];
}

/** Calls on their way from agents, through the gate, to servers. What it shows is also said in text nearby. */
export function Flow({ agents, servers, feed, moving, className }: { agents: Side; servers: Side; feed: Feed; moving: boolean; className?: string }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const still = useStill();
  const runs = moving && !still;
  const [left, right] = [agents.length, servers.length];

  useEffect(() => {
    const element = canvas.current;
    const context = element?.getContext("2d");
    if (!element || !context) return;
    const style = getComputedStyle(document.documentElement);
    const colour = (name: string) => style.getPropertyValue(`--${name}`).trim();
    const [accent, line, surface] = [colour("accent"), colour("border-strong"), colour("bg-surface")];
    const outcomes = { allow: colour("decision-allow"), alert: colour("decision-alert"), block: colour("decision-block") };

    let [width, height] = [0, 0];
    let calls: (Passing & { at: number })[] = [];
    let frame = 0;
    let visible = true;

    const draw = (now: number) => {
      context.clearRect(0, 0, width, height);
      const gate: Point = [width / 2, height / 2];
      const size = Math.min(height * 0.5, width * 0.2, 150);
      const starts = Array.from({ length: left }, (_, n): Point => [0, (height * (n + 0.5)) / left]);
      const ends = Array.from({ length: right }, (_, n): Point => [width, (height * (n + 0.5)) / right]);

      context.lineWidth = 1;
      context.strokeStyle = line;
      context.setLineDash([3, 7]);
      context.lineDashOffset = runs ? -now / 45 : 0;
      for (const [a, b] of [...starts.map((one) => [one, gate]), ...ends.map((one) => [gate, one])] as [Point, Point][]) {
        const middle = (a[0] + b[0]) / 2;
        context.beginPath();
        context.moveTo(...a);
        context.bezierCurveTo(middle, a[1], middle, b[1], ...b);
        context.stroke();
      }
      context.setLineDash([]);

      // The gate glows when something arrives.
      let hit = 0;
      let hitColour = accent;
      for (const call of calls) {
        const since = now - call.at - TO_GATE_MS;
        if (since > 0 && since < BURST_MS) {
          hit = Math.max(hit, 1 - since / BURST_MS);
          hitColour = call.outcome === "allow" ? accent : outcomes[call.outcome];
        }
      }
      const breath = runs ? 0.14 + 0.05 * Math.sin(now / 900) : 0.14;
      const glow = context.createRadialGradient(...gate, 0, ...gate, size * 1.5);
      glow.addColorStop(0, hit > 0.05 ? hitColour : accent);
      glow.addColorStop(1, "transparent");
      context.globalAlpha = breath + hit * 0.3;
      context.fillStyle = glow;
      context.fillRect(gate[0] - size * 1.5, gate[1] - size * 1.5, size * 3, size * 3);
      context.globalAlpha = 1;

      const [x, y, half] = [gate[0] - size / 2, gate[1] - size / 2, size * 0.36];
      context.fillStyle = surface;
      context.globalAlpha = 0.8;
      context.fillRect(gate[0] - half, y, half * 2, size);
      context.globalAlpha = 1;
      context.strokeStyle = accent;
      context.lineWidth = Math.max(size * 0.055, 3);
      context.shadowColor = hitColour;
      context.shadowBlur = 8 + hit * 26;
      context.beginPath();
      context.moveTo(x, y);
      context.lineTo(x + size, y);
      context.moveTo(gate[0] - half, y);
      context.lineTo(gate[0] - half, y + size);
      context.moveTo(gate[0] + half, y);
      context.lineTo(gate[0] + half, y + size);
      context.stroke();

      for (const call of calls) {
        const [start, end] = [starts[call.from], ends[call.to]];
        if (!start || !end) continue;
        const age = now - call.at;
        const after = age - TO_GATE_MS - AT_GATE_MS;
        const tint = outcomes[call.outcome];
        for (let n = TRAIL; n >= 0; n--) {
          const then = age - n * 14;
          let place: Point | null = null;
          if (then >= 0 && then < TO_GATE_MS + AT_GATE_MS) place = along(start, gate, ease(Math.min(then / TO_GATE_MS, 1)));
          else if (then >= 0 && call.outcome !== "block") {
            const part = (then - TO_GATE_MS - AT_GATE_MS) / TO_TOOL_MS;
            if (part <= 1) place = along(gate, end, ease(part));
          }
          if (!place) continue;
          context.fillStyle = after > 0 ? tint : accent;
          context.shadowColor = context.fillStyle;
          context.shadowBlur = n === 0 ? 16 : 0;
          context.globalAlpha = n === 0 ? 1 : 0.4 * (1 - n / TRAIL);
          context.beginPath();
          context.arc(...place, n === 0 ? 5 : 4 * (1 - n / (TRAIL + 4)), 0, 7);
          context.fill();
        }
        context.shadowBlur = 0;

        // A ring where it ends: at the tool, or at the gate if it was blocked.
        const blocked = call.outcome === "block";
        const burst = (blocked ? age - TO_GATE_MS : after - TO_TOOL_MS) / BURST_MS;
        if (burst > 0 && burst < 1) {
          const [cx, cy] = blocked ? gate : end;
          context.globalAlpha = 1 - burst;
          context.strokeStyle = tint;
          context.fillStyle = tint;
          context.lineWidth = 2;
          context.beginPath();
          context.arc(cx, cy, 6 + ease(burst) * (blocked ? size * 0.75 : 26), 0, 7);
          context.stroke();
          if (blocked) {
            for (let n = 0; n < SHARDS; n++) {
              const angle = (n / SHARDS) * Math.PI * 2 + call.at;
              const far = ease(burst) * size * (0.45 + 0.3 * ((n * 7) % 3));
              context.beginPath();
              context.arc(cx + Math.cos(angle) * far, cy + Math.sin(angle) * far, 2.5 * (1 - burst), 0, 7);
              context.fill();
            }
          }
        }
        context.globalAlpha = 1;
      }
      context.shadowBlur = 0;
      calls = calls.filter((call) => now - call.at < TO_GATE_MS + AT_GATE_MS + TO_TOOL_MS + BURST_MS);
    };

    const loop = (now: number) => {
      draw(now);
      frame = requestAnimationFrame(loop);
    };
    const resized = new ResizeObserver(() => {
      const scale = Math.min(devicePixelRatio, 2);
      [width, height] = [element.clientWidth, element.clientHeight];
      element.width = width * scale;
      element.height = height * scale;
      context.setTransform(scale, 0, 0, scale, 0, 0);
      draw(performance.now());
    });
    resized.observe(element);
    if (!runs) return () => resized.disconnect();

    const watched = new IntersectionObserver(([entry]) => {
      visible = Boolean(entry?.isIntersecting);
      cancelAnimationFrame(frame);
      if (visible) frame = requestAnimationFrame(loop);
    });
    watched.observe(element);
    const end = feed((call) => {
      if (visible && !document.hidden) calls.push({ ...call, at: performance.now() });
    });
    return () => {
      end();
      resized.disconnect();
      watched.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [feed, left, right, runs]);

  return (
    <div className={cn("flex items-stretch", className)}>
      <Ends side={agents} />
      <canvas ref={canvas} aria-hidden className="min-w-0 flex-1 self-stretch" />
      <Ends side={servers} />
    </div>
  );
}

function Ends({ side }: { side: Side }) {
  return (
    <ul className="flex w-36 shrink-0 flex-col justify-around max-lg:w-28 max-sm:w-22">
      {side.map(({ id, name, about }) => (
        <li key={id} className="rounded-control border border-strong bg-elevated px-3 py-2 max-sm:px-2">
          <span className="block truncate font-mono text-xs text-primary">{name}</span>
          {about && <span className="block truncate text-xs text-secondary">{about}</span>}
        </li>
      ))}
    </ul>
  );
}
