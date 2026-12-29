"use client";

import { usePathname } from "next/navigation";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef } from "react";

import { useToast } from "@/components/ui/toast";

import { useApi } from "./api";
import { useStored } from "./stored";
import type { Detection } from "./types";

/** More are shown as "99+". */
export const MOST = 99;
const REFRESH_MS = 30_000;
const REMEMBERED = 1000;

type Unseen = {
  /** Open detections that arrived after the last look, newest first. */
  detections: Detection[];
  serious: boolean;
  markSeen: () => void;
};

const Alerts = createContext<Unseen>({ detections: [], serious: false, markSeen: () => {} });

export const count = (n: number) => (n > MOST ? `${MOST}+` : String(n));

/**
 * New detections, announced where they are seen without looking for them: a count on the
 * sidebar and on the bell, a message as they arrive, and in the tab's title. Looking at the
 * detections page, or opening the bell, counts as seeing them. Kept in this browser.
 */
export function AlertsProvider({ children }: { children: ReactNode }) {
  const path = usePathname();
  const toast = useToast();
  const [stored, setStored] = useStored("detections-seen", "");
  // By id, not by time: a detection's time is that of the call, which can reach Gatehold late.
  const seen = useMemo(() => new Set(stored.split(" ").filter(Boolean)), [stored]);
  // The live stream refreshes this at once when a detection is made; the timer is for when it is down.
  const found = useApi<Detection[]>(`detections?status=open&limit=${MOST + 1}`, {
    refresh: REFRESH_MS,
  }).data;
  const detections = useMemo(() => (found ?? []).filter((one) => !seen.has(one.id)), [found, seen]);
  const serious = detections.some((one) => one.severity === "critical" || one.severity === "high");
  const looking = path.startsWith("/detections");

  const markSeen = useCallback(() => {
    if (!detections.length) return;
    // The newest are kept; older ones have long left the list.
    const ids = [...detections.map((one) => one.id), ...seen].slice(0, REMEMBERED);
    setStored(ids.join(" "));
  }, [detections, seen, setStored]);

  useEffect(() => {
    if (looking && detections.length) markSeen();
  }, [looking, detections.length, markSeen]);

  // Say so as they arrive, but not for those there when the console was opened.
  const known = useRef<Set<string> | null>(null);
  useEffect(() => {
    if (!found) return;
    if (known.current === null) {
      known.current = new Set(found.map((one) => one.id));
      return;
    }
    const arrived = detections.filter((one) => !known.current?.has(one.id));
    found.forEach((one) => known.current?.add(one.id));
    if (!arrived.length || looking) return;
    const [first] = arrived;
    toast(
      arrived.length === 1 && first
        ? `New ${first.severity} detection: ${first.title}`
        : `${arrived.length} new detections`,
      "alert",
      { href: arrived.length === 1 && first ? `/detections?open=${first.id}` : "/detections", label: "Open" },
    );
  }, [found, detections, looking, toast]);

  const title = detections.length ? `(${count(detections.length)}) ` : "";
  useEffect(() => {
    const set = () => {
      // For a moment there is none, while one page follows another.
      if (!document.querySelector("head title")) return;
      const plain = document.title.replace(/^\(\d+\+?\) /, "");
      if (document.title !== title + plain) document.title = title + plain;
    };
    set();
    // Each page sets its own title.
    const head = document.querySelector("head");
    const watch = new MutationObserver(set);
    if (head) watch.observe(head, { subtree: true, childList: true, characterData: true });
    return () => watch.disconnect();
  }, [title]);

  return <Alerts value={{ detections, serious, markSeen }}>{children}</Alerts>;
}

export const useAlerts = () => useContext(Alerts);
