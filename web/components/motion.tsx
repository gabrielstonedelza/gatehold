"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";

import { count } from "@/lib/format";

const REDUCED = "(prefers-reduced-motion: reduce)";

/** Whether the person asked for less motion. CSS takes care of itself, scripts have to ask. */
export function useStill(): boolean {
  return useSyncExternalStore(
    (changed) => {
      const found = matchMedia(REDUCED);
      found.addEventListener("change", changed);
      return () => found.removeEventListener("change", changed);
    },
    () => matchMedia(REDUCED).matches,
    () => true,
  );
}

const COUNT_MS = 1200;

/** A number that runs to its new value. Screen readers only get that value. */
export function CountUp({ value }: { value: number }) {
  const [shown, setShown] = useState(0);
  const last = useRef(0);
  useEffect(() => {
    const from = last.current;
    const started = performance.now();
    const still = matchMedia(REDUCED).matches;
    let frame = requestAnimationFrame(function step(now) {
      const part = still ? 1 : Math.min(Math.max(now - started, 0) / COUNT_MS, 1);
      last.current = Math.round(from + (value - from) * (1 - (1 - part) ** 3));
      setShown(last.current);
      if (part < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return (
    <>
      <span aria-hidden className="tabular-nums">{count(shown)}</span>
      <span className="sr-only">{count(value)}</span>
    </>
  );
}

/** Whether the element has been on the screen, and whether it is now. */
export function useSeen<T extends Element>() {
  const ref = useRef<T>(null);
  const [state, setState] = useState({ seen: false, here: false });
  useEffect(() => {
    if (!ref.current) return;
    const observer = new IntersectionObserver(
      ([entry]) => setState((before) => ({ here: Boolean(entry?.isIntersecting), seen: before.seen || Boolean(entry?.isIntersecting) })),
      { threshold: 0.25 },
    );
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return { ref, ...state };
}
