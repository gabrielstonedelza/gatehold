"use client";

import { X } from "lucide-react";
import { useRouter } from "next/navigation";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";

import { useStored } from "@/lib/stored";

import { Button } from "./ui/button";

type Stop = { href: string; target?: string; title: string; text: ReactNode; attempt?: string };

const STOPS: Stop[] = [
  {
    href: "/overview",
    title: "Welcome to Gatehold",
    text: "Your agents call tools, and Gatehold sees every call. This tour shows where to look and what to do, in about three minutes.",
  },
  {
    href: "/overview",
    target: "numbers",
    title: "Overview: is anything wrong?",
    text: "Start your day here. The four numbers say whether something serious is open, and how busy your agents were.",
    attempt: "Select a number to see what is behind it.",
  },
  {
    href: "/activity",
    target: "/activity",
    title: "Live activity: what is happening?",
    text: "Every tool call appears here as it happens, with its agent, server, arguments and answer. Secrets are removed before anything is saved.",
    attempt: "Select a row for details. Pause the list with p.",
  },
  {
    href: "/detections",
    target: "/detections",
    title: "Detections: what looks dangerous?",
    text: "Each one says what happened, shows the calls that prove it, and advises what to do. Work from the top: the list starts with what matters most.",
    attempt: "Go through them with j and k. Mark what was fine as a false positive.",
  },
  {
    href: "/cases",
    target: "/cases",
    title: "Cases: work on it",
    text: "A case collects detections, notes and a timeline until the matter is settled. Serious detections open one by themselves.",
    attempt: "Drag a case to the next column, or open it and write down what you found.",
  },
  {
    href: "/inventory",
    target: "/inventory",
    title: "Inventory: what do agents use?",
    text: "All agents, servers and tools that Gatehold has seen. Approve the servers you trust. If a tool changes afterwards, you are told, and can compare the versions.",
    attempt: "Open a server, read what its tools say, then approve or block it.",
  },
  {
    href: "/policies",
    target: "/policies",
    title: "Policies: what may they do?",
    text: "A policy allows, reports or blocks calls. Nothing is blocked until you say so. Test a policy on past calls first, then let it block.",
    attempt: "Select New policy, and test it on the last seven days.",
  },
  {
    href: "/integrations",
    target: "/integrations",
    title: "Integrations: tell other systems",
    text: "Send detections and cases to Splunk, a webhook, syslog or a file. Programs on this computer work at once. For others, the server has to be unlocked first.",
  },
  {
    href: "/privacy",
    target: "/privacy",
    title: "Privacy: who gets your data?",
    text: "Nobody. The record stays on this computer, and Gatehold refuses to send it elsewhere until the person who runs the server takes the lock off.",
  },
  {
    href: "/overview",
    target: "mode",
    title: "Monitor or enforce",
    text: "This always shows whether any policy can block calls. MONITOR means that Gatehold only watches.",
  },
  {
    href: "/overview",
    target: "search",
    title: "Find anything",
    text: "Search for agents, servers, tools, detections and cases, or jump to a page. The same works with ⌘K, Ctrl+K or a slash.",
    attempt: "Press g, then d, to go to detections.",
  },
  {
    href: "/overview",
    title: "That is the tour",
    text: "The checklist on this page has the next steps. You can repeat the tour, or open the documentation, from the menu with your name.",
  },
];

const WIDTH = 360;
const GAP = 16;

/** The stop is kept in this browser, so that a reload does not end the tour. */
export function useTour() {
  const [state, setState] = useStored("tour", "");
  const start = useCallback(() => setState("0"), [setState]);
  return { state, setState, start, taken: state === "done" };
}

export function Tour() {
  const { state, setState } = useTour();
  const at = /^\d+$/.test(state) ? Math.min(Number(state), STOPS.length - 1) : -1;
  const stop = STOPS[at];
  return stop ? <Guide key="guide" at={at} stop={stop} go={(to) => setState(to < STOPS.length ? String(Math.max(to, 0)) : "done")} end={() => setState("done")} /> : null;
}

type Box = { top: number; left: number; width: number; height: number };

function same(a: Box | null, b: Box | null): boolean {
  return a === b || (!!a && !!b && a.top === b.top && a.left === b.left && a.width === b.width && a.height === b.height);
}

function Guide({ at, stop, go, end }: { at: number; stop: Stop; go: (to: number) => void; end: () => void }) {
  const router = useRouter();
  const card = useRef<HTMLDivElement>(null);
  const [box, setBox] = useState<Box | null>(null);
  const { href, target } = stop;

  useEffect(() => {
    if (location.pathname !== href) router.push(href);
  }, [href, router]);

  // What is pointed at can load, move or disappear at any time.
  useEffect(() => {
    const measure = () => {
      const found = target ? document.querySelector(`[data-tour="${target}"]`)?.getBoundingClientRect() : undefined;
      const next = found?.width ? { top: found.top - 6, left: found.left - 6, width: found.width + 12, height: found.height + 12 } : null;
      setBox((before) => (same(before, next) ? before : next));
    };
    const first = requestAnimationFrame(measure);
    const timer = setInterval(measure, 200);
    return () => {
      cancelAnimationFrame(first);
      clearInterval(timer);
    };
  }, [target]);

  useEffect(() => card.current?.focus({ preventScroll: true }), [at]);

  const last = at === STOPS.length - 1;
  return (
    <div className="no-print">
      <div
        aria-hidden
        className="fade-in pointer-events-none fixed z-40 rounded-card ring-2 ring-accent transition-all duration-300 ease-out"
        style={{
          ...(box ?? { top: "50%", left: "50%", width: 0, height: 0 }),
          boxShadow: `0 0 0 2px var(--accent), 0 0 0 200vmax color-mix(in srgb, var(--bg-base) ${box ? 65 : 75}%, transparent)`,
        }}
      />
      <div
        ref={card}
        role="dialog"
        aria-label="Tour"
        aria-describedby="tour-text"
        tabIndex={-1}
        onKeyDown={(event) => {
          if (event.key === "Escape") end();
          else if (event.key === "ArrowRight") go(at + 1);
          else if (event.key === "ArrowLeft") go(at - 1);
          else return;
          event.stopPropagation();
        }}
        className="dialog-in fixed z-50 max-w-[calc(100vw-32px)] rounded-card border border-strong bg-elevated p-5 shadow-overlay transition-[top,left] duration-300 ease-out outline-none"
        style={{ width: WIDTH, ...place(box) }}
      >
        <div key={at} className="rise">
          <div className="mb-2 flex items-start gap-3">
            <h2 className="flex-1 text-base font-semibold text-primary">{stop.title}</h2>
            <Button variant="ghost" size="icon" className="-mt-1 -mr-2" aria-label="End the tour" onClick={end}>
              <X size={18} strokeWidth={1.75} />
            </Button>
          </div>
          <div id="tour-text" className="space-y-3" aria-live="polite">
            <p>{stop.text}</p>
            {stop.attempt && (
              <p className="rounded-control border border-subtle bg-base px-3 py-2 text-table">
                <span className="font-medium text-primary">Try it: </span>{stop.attempt}
              </p>
            )}
          </div>
        </div>
        <div aria-hidden className="mt-5 h-1 overflow-hidden rounded-full bg-hover">
          <div className="h-full rounded-full bg-accent transition-[width] duration-300" style={{ width: `${((at + 1) / STOPS.length) * 100}%` }} />
        </div>
        <div className="mt-4 flex items-center gap-2">
          <span className="mr-auto text-xs text-muted tabular-nums">{at + 1} of {STOPS.length}</span>
          {at > 0 && <Button size="sm" onClick={() => go(at - 1)}>Back</Button>}
          <Button size="sm" variant="primary" onClick={() => go(at + 1)}>{at === 0 ? "Show me" : last ? "Finish" : "Next"}</Button>
        </div>
      </div>
    </div>
  );
}

/** Beside what is pointed at if there is room, else below it, else in the middle. */
function place(box: Box | null): { top: number | string; left: number | string } {
  if (!box || typeof window === "undefined") return { top: "max(16px, calc(50dvh - 140px))", left: `max(16px, calc(50vw - ${WIDTH / 2}px))` };
  const height = 280;
  const width = Math.min(WIDTH, innerWidth - 2 * GAP);
  const beside = box.left + box.width + GAP;
  const fits = beside + width + GAP <= innerWidth;
  const top = fits ? box.top : box.top + box.height + GAP;
  const left = fits ? beside : Math.min(box.left, innerWidth - width - GAP);
  return { top: Math.max(GAP, Math.min(top, innerHeight - height - GAP)), left: Math.max(GAP, left) };
}
