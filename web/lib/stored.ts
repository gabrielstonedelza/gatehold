"use client";

import { useCallback, useSyncExternalStore } from "react";

const CHANGED = "gatehold-stored";

export function read(key: string): string | null {
  try {
    return localStorage.getItem(`gatehold.${key}`);
  } catch {
    // Some browsers can be set to keep nothing.
    return null;
  }
}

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
    () => read(key) ?? initial,
    () => initial,
  );
  const set = useCallback(
    (next: string) => {
      try {
        localStorage.setItem(`gatehold.${key}`, next);
      } catch {
        return;
      }
      window.dispatchEvent(new Event(CHANGED));
    },
    [key],
  );
  return [value, set];
}
