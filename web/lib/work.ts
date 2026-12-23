import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useApi } from "./api";
import { useLive } from "./live";
import type { Agent, Call, CodeChange, McpEvent, Repo, Server } from "./types";

/** One thing that an agent did: a tool call, or a change to code. */
export type Deed = { id: string; ts: string; agent: string; target: string; what: string; outcome: "allow" | "alert" | "block"; href: string; code: boolean };
export type End = { id: string; name: string; kind: "agent" | "server" | "repo" };
/** Calls ``show`` for each deed, and returns what ends that. ``fresh``: it happens now. */
export type DeedFeed = (show: (deed: Deed, fresh: boolean) => void) => () => void;

const LATEST = 60;
const EVERY_MS = 1700;
/** How long something new keeps the replay waiting. */
const QUIET_MS = 5000;

const isCall = (event: McpEvent) => event.method === "tools/call" && event.direction === "request";
const ofCall = (call: McpEvent): Deed => ({
  id: call.id,
  ts: call.ts,
  agent: call.agent_id,
  target: call.server_id,
  what: call.tool_name ?? call.method,
  outcome: call.policy_decision,
  href: `/activity?open=${call.id}`,
  code: false,
});
const ofChange = (change: CodeChange): Deed => ({
  id: change.id,
  ts: change.ts,
  agent: change.agent_id ?? "",
  target: change.repo_id,
  what: change.file_path,
  outcome: change.decision === "blocked" ? "block" : change.decision === "waiting" ? "alert" : "allow",
  href: `/code?tab=changes&change=${change.reference}`,
  code: true,
});

const sides = (text: string) => (text ? JSON.parse(text) : [[], []]) as [End[], End[]];

/** What agents did last, and what they do now. Null while loading, and if they did nothing yet. */
export function useWork(most: number) {
  const { listen } = useLive();
  // What happens from now on is announced, so the list, which is slow to make, is asked for rarely.
  const calls = useApi<Call[]>(`calls?limit=${LATEST}`, { refresh: 120_000 }).data;
  const [heard, setHeard] = useState<Deed[]>([]);
  useEffect(
    () => listen((event) => isCall(event) && setHeard((before) => [ofCall(event), ...before].slice(0, LATEST))),
    [listen],
  );
  // The server does not announce changes that nothing was found in, so ask often.
  const changes = useApi<CodeChange[]>(`code/changes?limit=${LATEST}`, { refresh: 3000 }).data;
  const agents = useApi<Agent[]>("agents").data;
  const servers = useApi<Server[]>("servers").data;
  const repos = useApi<Repo[]>("code/repos", { refresh: 15_000 }).data;

  const deeds = useMemo(
    () => {
      if (!calls || !changes) return null;
      const all = [...heard, ...calls.map(ofCall), ...changes.filter((one) => one.agent_id).map(ofChange)];
      return [...new Map(all.map((one) => [one.id, one])).values()].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, LATEST);
    },
    [heard, calls, changes],
  );
  // As text, so that the picture only begins anew when somebody else is in it.
  const [ends, setEnds] = useState("");
  const next = useMemo(() => {
    if (!deeds?.length || !agents || !servers || !repos) return "";
    const names = new Map<string, End>([
      ...agents.map((one) => [one.id, { id: one.id, name: one.name, kind: "agent" }] as const),
      ...servers.map((one) => [one.id, { id: one.id, name: one.name, kind: "server" }] as const),
      ...repos.map((one) => [one.id, { id: one.id, name: one.name, kind: "repo" }] as const),
    ]);
    const before = sides(ends);
    // Whoever is there stays while there is something to show of them, and the rest is who came last.
    const side = (ids: string[], shown: End[]) => {
      const active = new Set(ids.filter((id) => names.has(id)));
      const staying = shown.map(({ id }) => id).filter((id) => active.has(id));
      return [...new Set([...staying, ...active])].slice(0, most).sort().map((id) => names.get(id));
    };
    return JSON.stringify([side(deeds.map((one) => one.agent), before[0]), side(deeds.map((one) => one.target), before[1])]);
  }, [deeds, agents, servers, repos, most, ends]);
  if (next !== ends && next) setEnds(next);
  const [left, right] = useMemo(() => sides(ends), [ends]);

  const latest = useRef<Deed[]>([]);
  const known = useRef<Set<string> | null>(null);
  const audience = useRef(new Set<(deed: Deed, fresh: boolean) => void>());
  useEffect(() => {
    if (!deeds) return;
    latest.current = [...deeds].reverse();
    const before = known.current;
    known.current = new Set([...(before ?? []), ...deeds.map((one) => one.id)]);
    if (before) for (const deed of latest.current) if (deed.code && !before.has(deed.id)) audience.current.forEach((show) => show(deed, true));
  }, [deeds]);

  const feed = useCallback<DeedFeed>(
    (show) => {
      let next = 0;
      let quietUntil = 0;
      const now = (deed: Deed) => {
        quietUntil = performance.now() + QUIET_MS;
        show(deed, true);
      };
      const timer = setInterval(() => {
        const deed = latest.current[next++ % Math.max(latest.current.length, 1)];
        if (deed && performance.now() > quietUntil) show(deed, false);
      }, EVERY_MS);
      audience.current.add(now);
      const end = listen((event) => {
        if (isCall(event)) now(ofCall(event));
      });
      const all = audience.current;
      return () => {
        clearInterval(timer);
        all.delete(now);
        end();
      };
    },
    [listen],
  );
  return { loading: !deeds || (deeds.length > 0 && !ends), agents: left, targets: right, deeds: deeds ?? [], feed };
}
