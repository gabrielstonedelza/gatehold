"use client";

import { usePathname, useRouter } from "next/navigation";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { useApi } from "./api";
import { useLive } from "./live";
import { hush, play, ring, unlock, useAudible } from "./siren";
import { useStorage } from "./storage";
import { useStored } from "./stored";
import type { Agent, Detection } from "./types";

const REFRESH_MS = 30_000;
const FLASH_MS = 3000;
/** Whoever left the Overview to look into blocked calls is not taken back there by the next of them. */
const QUIET_MS = 60_000;

type Blocked = { id: string; agent: string; tool: string; times: number };
type State = {
  /** Critical and high detections that nobody has answered yet: critical ones first, then the newest. */
  ringing: Detection[];
  /** What happens cannot be saved, and nobody has answered that yet. */
  unsaved: boolean;
  /** Counts up with each blocked call, and is 0 when none was just now. */
  flash: number;
  /** The last blocked call, and how many there were, until somebody has seen it. */
  blocked: Blocked | null;
  stop: () => void;
  dismiss: () => void;
};

const Alarm = createContext<State>({ ringing: [], unsaved: false, flash: 0, blocked: null, stop: () => {}, dismiss: () => {} });

export const useAlarm = () => useContext(Alarm);
export const useSound = () => useStored("alarm-sound", "on");
export const useBlockedSound = () => useStored("alarm-blocked", "on");
export const useShown = () => useStored("alarm-overview", "on");

/** Leaving the page now could lose what somebody is writing. */
function writing(): boolean {
  const field = ":is(input, textarea, select, [contenteditable=true])";
  return Boolean(document.activeElement?.matches(field) || document.querySelector(`[role=dialog] ${field}`));
}

/**
 * For people who are not at their computer: each new critical or high detection, and each time one
 * happens again, sounds an alarm until somebody stops it or the detection is settled. So does it
 * when Gatehold can no longer save what happens. A blocked call sounds once. All lead to the
 * Overview, which shows what happened. What rings is kept in this browser, so that it goes on after
 * a reload, and stopping it in one tab stops it in all.
 */
export function AlarmProvider({ children }: { children: ReactNode }) {
  const { listen } = useLive();
  const [sound] = useSound();
  const [blockedSound] = useBlockedSound();
  const [stored, setStored] = useStored("alarm", "");
  const audible = useAudible();
  const [shown] = useShown();
  const router = useRouter();
  const path = usePathname();
  const show = useCallback(() => {
    if (shown === "on" && path !== "/overview" && !writing()) router.push("/overview");
  }, [shown, path, router]);
  const found = useApi<Detection[]>("detections?status=open&severity=critical&severity=high&limit=100", { refresh: REFRESH_MS }).data;
  const agents = useApi<Agent[]>("agents?limit=500").data;

  const ringing = useMemo(() => {
    const ids = new Set(stored.split(" "));
    const rank = (one: Detection) => (one.severity === "critical" ? 0 : 1);
    return (found ?? []).filter((one) => ids.has(one.id)).sort((a, b) => rank(a) - rank(b));
  }, [found, stored]);

  const storage = useStorage();
  const [answered, setAnswered] = useStored("alarm-storage", "");
  const unsaved = storage === "error" && !answered;
  useEffect(() => {
    // The next time, it rings again.
    if (answered && storage && storage !== "error") setAnswered("");
  }, [answered, storage, setAnswered]);
  const led = useRef(false);
  useEffect(() => {
    if (unsaved && !led.current) show();
    led.current = unsaved;
  }, [unsaved, show]);

  const stop = useCallback(() => {
    setStored("");
    if (unsaved) setAnswered("yes");
  }, [setStored, setAnswered, unsaved]);

  // How often each had happened when it was last looked at. What was there at the start does not ring.
  const known = useRef<Map<string, number> | null>(null);
  useEffect(() => {
    if (!found) return;
    const before = known.current;
    known.current = new Map([...(before ?? []), ...found.map((one) => [one.id, one.occurrences] as const)]);
    if (!before) return;
    const again = found.filter((one) => one.occurrences > (before.get(one.id) ?? 0)).map((one) => one.id);
    if (!again.length) return;
    setStored([...new Set([...again, ...ringing.map((one) => one.id)])].join(" "));
    if (!ringing.length) show();
  }, [found, ringing, setStored, show]);

  // A browser wants a click or a key before it plays anything.
  useEffect(() => {
    if (audible) return;
    unlock();
    const kinds = ["pointerdown", "keydown"] as const;
    kinds.forEach((kind) => window.addEventListener(kind, unlock));
    return () => kinds.forEach((kind) => window.removeEventListener(kind, unlock));
  }, [audible]);

  const worst = unsaved ? "critical" : ringing[0] ? (ringing[0].severity === "critical" ? "critical" : "high") : null;
  useEffect(() => {
    if (!worst || sound !== "on" || !audible) return;
    ring(worst);
    return hush;
  }, [worst, sound, audible]);

  const [flash, setFlash] = useState(0);
  const [blocked, setBlocked] = useState<Blocked | null>(null);
  const dismiss = useCallback(() => setBlocked(null), []);
  const last = useRef(-QUIET_MS);
  const over = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(
    () =>
      listen((event) => {
        if (event.direction !== "request" || event.policy_decision !== "block") return;
        const agent = agents?.find((one) => one.id === event.agent_id)?.name ?? "an agent";
        setBlocked((before) => ({ id: event.id, agent, tool: event.tool_name ?? event.method, times: (before?.times ?? 0) + 1 }));
        if (sound === "on" && blockedSound === "on") play("blocked");
        if (performance.now() - last.current >= QUIET_MS) show();
        last.current = performance.now();
        setFlash((n) => n + 1);
        clearTimeout(over.current);
        over.current = setTimeout(() => setFlash(0), FLASH_MS);
      }),
    [listen, agents, sound, blockedSound, show],
  );
  useEffect(() => () => clearTimeout(over.current), []);

  return <Alarm value={{ ringing, unsaved, flash, blocked, stop, dismiss }}>{children}</Alarm>;
}
