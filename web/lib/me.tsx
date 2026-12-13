"use client";

import { createContext, type ReactNode, useContext } from "react";

import { useApi } from "./api";
import type { Agent, Me, Role, Server } from "./types";

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };
const Current = createContext<Me | null>(null);

export function MeProvider({ me, children }: { me: Me; children: ReactNode }) {
  return <Current value={me}>{children}</Current>;
}

export function useMe(): Me {
  const me = useContext(Current);
  if (!me) throw new Error("useMe is only for pages that need a login");
  return me;
}

/** Whether to offer what this role may do. The server decides whether it is allowed. */
export function useCan(role: Role): boolean {
  return RANK[useMe().role] >= RANK[role];
}

/** Names for the ids in events and detections. */
export function useNames() {
  const agents = useApi<Agent[]>("agents?limit=500").data;
  const servers = useApi<Server[]>("servers?limit=500").data;
  return {
    agent: (id: string | null) => agents?.find((agent) => agent.id === id)?.name ?? id ?? "",
    server: (id: string | null) => servers?.find((server) => server.id === id)?.name ?? id ?? "",
    agents: agents ?? [],
    servers: servers ?? [],
  };
}
