"use client";

import { usePathname, useSearchParams } from "next/navigation";

import { query } from "./api";

/** Filters and open details live in the address, so that links and the back button work. */
export function useUrl() {
  const path = usePathname();
  const parameters = useSearchParams();
  return {
    get: (name: string) => parameters.get(name),
    all: (name: string) => parameters.getAll(name),
    set: (changes: Record<string, string | string[] | null>) => {
      const values: Record<string, string | string[] | null> = {};
      for (const name of new Set(parameters.keys())) values[name] = parameters.getAll(name);
      // The page has all it needs: the router would ask the server for it again.
      history.replaceState(null, "", `${path}${query({ ...values, ...changes })}`);
    },
  };
}
