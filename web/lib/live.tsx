"use client";

import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useContext, useEffect, useRef, useState } from "react";

import type { McpEvent } from "./types";

type Listener = (event: McpEvent) => void;
type LiveState = { connected: boolean; listen: (listener: Listener) => () => void };

const Live = createContext<LiveState>({ connected: false, listen: () => () => {} });

/** What to load again when something of this kind happens. */
const AFFECTED = {
  event: ["overview", "agents", "servers", "tools", "windows"],
  detection: ["overview", "detections", "cases", "events"],
  case: ["cases", "detections"],
  approval: ["approvals", "overview"],
  switch: ["kill-switches", "agents", "overview"],
  grant: ["agents"],
  storage: ["health"],
  report: ["reports"],
} as const;
const REFRESH_MS = 2000;
const RETRY_MS = 10_000;

/** Keeps the pages up to date with what the server announces. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [connected, setConnected] = useState(false);
  const listeners = useRef(new Set<Listener>());

  useEffect(() => {
    let source: EventSource;
    let retry: ReturnType<typeof setTimeout>;
    let interrupted = false;
    const stale = new Set<string>();
    let next = 0;
    const refresh = setInterval(() => {
      for (const kind of stale) void client.invalidateQueries({ queryKey: [kind] });
      stale.clear();
    }, REFRESH_MS);

    const connect = () => {
      source = new EventSource("/api/live");
      source.onopen = () => {
        setConnected(true);
        // Whatever happened in the meantime was not announced to this page.
        if (interrupted) void client.invalidateQueries();
        interrupted = false;
      };
      source.onerror = () => {
        setConnected(false);
        interrupted = true;
        if (source.readyState === EventSource.CLOSED) {
          // Refused, perhaps because the login has ended. If so, this leads to the login page.
          void client.invalidateQueries({ queryKey: ["auth"] });
          retry = setTimeout(connect, RETRY_MS);
        }
      };
      source.addEventListener("missed", () => void client.invalidateQueries());
      for (const [kind, affected] of Object.entries(AFFECTED)) {
        source.addEventListener(kind, (message: MessageEvent<string>) => {
          affected.forEach((one) => stale.add(one));
          // An alarm cannot wait for the timer, which browsers slow down to once a minute in a hidden tab.
          if (kind === "storage") void client.invalidateQueries({ queryKey: ["health"] });
          if (kind === "detection" && Date.now() >= next) {
            next = Date.now() + REFRESH_MS;
            void client.invalidateQueries({ queryKey: ["detections"] });
          }
          if (kind === "event") {
            const event = JSON.parse(message.data) as McpEvent;
            listeners.current.forEach((listener) => listener(event));
          }
        });
      }
    };
    connect();
    return () => {
      clearInterval(refresh);
      clearTimeout(retry);
      source.close();
    };
  }, [client]);

  const [listen] = useState(() => (listener: Listener) => {
    listeners.current.add(listener);
    return () => void listeners.current.delete(listener);
  });
  return <Live value={{ connected, listen }}>{children}</Live>;
}

export const useLive = () => useContext(Live);
