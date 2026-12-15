"use client";

import { useEffect, useState } from "react";

import { cn } from "@/lib/cn";

/** The current time, once a second. */
export function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, []);
  return now;
}

/** Time left until then. Below ``urgent`` seconds it is shown in red. */
export function Countdown({ until, title, urgent = 30, done = "Expiring" }: { until: string; title?: string; urgent?: number; done?: string }) {
  const now = useNow();
  const left = Math.max(0, Math.round((new Date(until).getTime() - now) / 1000));
  const days = Math.floor(left / 86_400);
  const text =
    days > 0
      ? `${days} d ${Math.floor((left % 86_400) / 3600)} h`
      : left >= 3600
        ? `${Math.floor(left / 3600)} h ${Math.floor((left % 3600) / 60)} min`
        : `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  return (
    <span className={cn("font-mono tabular-nums", left < urgent ? "font-semibold text-severity-high" : "text-primary")} title={title}>
      {left === 0 ? done : text}
    </span>
  );
}
