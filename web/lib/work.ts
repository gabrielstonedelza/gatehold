import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useApi } from "./api";
import { useLive } from "./live";
import type { Agent, AgentWindow, Call, CodeChange, McpEvent, Repo, Server } from "./types";

/** One thing that an agent did: a tool call, or a change to code. */
export type Deed = { id: string; ts: string; agent: string; session?: string; target: string; what: string; outcome: "allow" | "alert" | "block"; href: string; code: boolean };
export type End = {
  id: string;
  name: string;
  kind: "agent" | "server" | "repo";
  /** For one of several copies of an agent: what the agent is called, and its id. */
  about?: string;
  agent?: string;
};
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
  session: call.session_id,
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

/** What a window is called: after its folder, with a number if another one works there too. */
function endsOf(windows: AgentWindow[]): End[] {
  const seen = new Map<string, number>();
  return [...windows].sort((a, b) => a.id.localeCompare(b.id)).map(({ id, agent_id, name, workspace }) => {
    const number = (seen.get(`${name} ${workspace ?? ""}`) ?? 0) + 1;
    seen.set(`${name} ${workspace ?? ""}`, number);
    return { id, name: `${workspace ?? name}${number > 1 ? ` ${number}` : ""}`, about: workspace ? name : undefined, kind: "agent", agent: agent_id };
  });
}

/** Gives what an agent did to the window that did it, if that is known. */
function placer(windows: AgentWindow[], repos: Repo[]) {
  const bySession = new Map(windows.flatMap(({ id, sessions }) => sessions.map((session) => [session, id] as const)));
  const names = new Map(repos.map(({ id, name }) => [id, name]));
  return (deed: Deed): Deed => {
    let window = deed.session && bySession.get(deed.session);
    if (deed.code) {
      // Hooks do not say which window they ran in, but a window has the name of its folder.
      const own = windows.filter(({ agent_id }) => agent_id === deed.agent);
      window = (own.find(({ workspace }) => workspace === names.get(deed.target)) ?? own[0])?.id;
    }
    return window ? { ...deed, agent: window } : deed;
  };
}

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
  const windows = useApi<AgentWindow[]>("windows", { refresh: 60_000 }).data;
  const servers = useApi<Server[]>("servers").data;
  const repos = useApi<Repo[]>("code/repos", { refresh: 15_000 }).data;

  const place = useMemo(() => placer(windows ?? [], repos ?? []), [windows, repos]);
  const deeds = useMemo(
    () => {
      if (!calls || !changes || !windows) return null;
      const all = [...heard, ...calls.map(ofCall), ...changes.filter((one) => one.agent_id).map(ofChange)];
      return [...new Map(all.map((one) => [one.id, one])).values()].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, LATEST).map(place);
    },
    [heard, calls, changes, windows, place],
  );
  // As text, so that the picture only begins anew when somebody else is in it.
  const [ends, setEnds] = useState("");
  const [next, more] = useMemo(() => {
    if (!deeds?.length || !agents || !windows || !servers || !repos) return ["", 0] as const;
    const names = new Map<string, End>([
      ...agents.map((one) => [one.id, { id: one.id, name: one.name, kind: "agent" }] as const),
      ...endsOf(windows).map((one) => [one.id, one] as const),
      ...servers.map((one) => [one.id, { id: one.id, name: one.name, kind: "server" }] as const),
      ...repos.map((one) => [one.id, { id: one.id, name: one.name, kind: "repo" }] as const),
    ]);
    const before = sides(ends);
    // Whoever is there stays while there is something to show of them, and the rest is who came last.
    const active = (ids: string[]) => new Set(ids.filter((id) => names.has(id)));
    const side = (active: Set<string>, shown: End[]) => {
      const staying = shown.map(({ id }) => id).filter((id) => active.has(id));
      return [...new Set([...staying, ...active])].slice(0, most).sort().map((id) => names.get(id));
    };
    // A window that is open belongs here also while it is quiet, however busy the others are.
    const working = active([...windows.filter(({ open }) => open).map(({ id }) => id), ...deeds.map((one) => one.agent)]);
    const used = active(deeds.map((one) => one.target));
    return [JSON.stringify([side(working, before[0]), side(used, before[1])]), Math.max(0, working.size - most)] as const;
  }, [deeds, agents, windows, servers, repos, most, ends]);
  if (next !== ends && next) setEnds(next);
  const [left, right] = useMemo(() => sides(ends), [ends]);

  const latest = useRef<Deed[]>([]);
  const known = useRef<Set<string> | null>(null);
  const audience = useRef(new Set<(deed: Deed, fresh: boolean) => void>());
  useEffect(() => {
    if (!deeds) return;
    const shown = new Set([...left, ...right].map(({ id }) => id));
    latest.current = deeds.filter((one) => shown.has(one.agent) && shown.has(one.target)).reverse();
    const all = [...deeds].reverse();
    const before = known.current;
    known.current = new Set([...(before ?? []), ...deeds.map((one) => one.id)]);
    if (before) for (const deed of all) if (deed.code && !before.has(deed.id)) audience.current.forEach((show) => show(deed, true));
  }, [deeds, left, right]);
  const names = useMemo(
    () => new Map([...(agents ?? []), ...endsOf(windows ?? []), ...(servers ?? []), ...(repos ?? [])].map(({ id, name }) => [id, name])),
    [agents, windows, servers, repos],
  );
  const placing = useRef(place);
  useEffect(() => {
    placing.current = place;
  }, [place]);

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
        if (isCall(event)) now(placing.current(ofCall(event)));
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
  return { loading: !deeds || (deeds.length > 0 && !ends), agents: left, targets: right, deeds: deeds ?? [], feed, more, names };
}
