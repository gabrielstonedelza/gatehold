"use client";

import { useEffect, useState } from "react";

/** In UTC, as logs are, so that times can be compared between places. */
export function Clock() {
  const [now, setNow] = useState<string | null>(null);
  useEffect(() => {
    const tick = () => setNow(new Date().toISOString().slice(11, 19));
    const first = setTimeout(tick, 0);
    const timer = setInterval(tick, 1000);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, []);
  return <span className="tabular-nums">{now ?? "--:--:--"} UTC</span>;
}
