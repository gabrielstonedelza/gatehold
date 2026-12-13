"use client";

import { useCallback, useSyncExternalStore } from "react";

const CHANGED = "gatehold-stored";

/** A preference kept in this browser. */
export function useStored(key: string, initial: string): [string, (value: string) => void] {
  const subscribe = useCallback((changed: () => void) => {
    window.addEventListener(CHANGED, changed);
    window.addEventListener("storage", changed);
    return () => {
      window.removeEventListener(CHANGED, changed);
      window.removeEventListener("storage", changed);
    };
  }, []);
  const value = useSyncExternalStore(
    subscribe,
    () => localStorage.getItem(`gatehold.${key}`) ?? initial,
    () => initial,
  );
  const set = useCallback(
    (next: string) => {
      localStorage.setItem(`gatehold.${key}`, next);
      window.dispatchEvent(new Event(CHANGED));
    },
    [key],
  );
  return [value, set];
}
