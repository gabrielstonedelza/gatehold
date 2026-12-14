"use client";

import { ArrowRight, Pause, Play } from "lucide-react";
import Link from "next/link";
import { useCallback, useMemo, useState } from "react";

import { useApi } from "@/lib/api";
import { plural } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Agent, Call, McpEvent, Server } from "@/lib/types";

import { DecisionChip } from "./chips";
import { type Feed, Flow } from "./flow";
import { Age, Card } from "./layout";
import { useStill } from "./motion";
import { Button } from "./ui/button";

const SHOWN = 5;
const LATEST = 60;
const EVERY_MS = 1300;
/** How long a new call keeps the replay waiting. */
const QUIET_MS = 4000;

const unique = (ids: string[]) => [...new Set(ids)].slice(0, SHOWN);

/** New calls as they happen. Until one comes, the latest ones again, and it says so. */
export function Traffic() {
  const { listen } = useLive();
  const still = useStill();
  const [playing, setPlaying] = useState(true);
  const [current, setCurrent] = useState<{ call: McpEvent; fresh: boolean } | null>(null);
  const calls = useApi<Call[]>(`calls?limit=${LATEST}`, { refresh: 10_000 }).data;
  const agents = useApi<Agent[]>("agents").data;
  const servers = useApi<Server[]>("servers").data;

  // As text, so that the picture only begins anew when there is something new in it.
  const from = unique((calls ?? []).map((call) => call.agent_id)).sort().join(" ");
  const to = unique((calls ?? []).map((call) => call.server_id)).sort().join(" ");
  const replay = JSON.stringify((calls ?? []).map(({ id }) => id));
  // eslint-disable-next-line react-hooks/exhaustive-deps -- the ids say whether the calls are others
  const latest = useMemo(() => [...(calls ?? [])].reverse(), [replay]);

  const feed = useCallback<Feed>((send) => {
    const [left, right] = [from.split(" "), to.split(" ")];
    let next = 0;
    let quietUntil = 0;
    const show = (call: McpEvent, fresh: boolean) => {
      const ends = { from: left.indexOf(call.agent_id), to: right.indexOf(call.server_id) };
      if (ends.from < 0 || ends.to < 0) return;
      send({ ...ends, outcome: call.policy_decision });
      setCurrent({ call, fresh });
    };
    const timer = setInterval(() => {
      const call = latest[next++ % latest.length];
      if (call && performance.now() > quietUntil) show(call, false);
    }, EVERY_MS);
    const end = listen((event) => {
      if (event.method !== "tools/call" || event.direction !== "request") return;
      quietUntil = performance.now() + QUIET_MS;
      show(event, true);
    });
    return () => {
      clearInterval(timer);
      end();
    };
  }, [from, to, latest, listen]);

  if (!calls?.length || !agents || !servers) return null;
  const nameOf = (list: { id: string; name: string }[], id: string) => list.find((one) => one.id === id)?.name ?? id;
  const side = (list: { id: string; name: string }[], ids: string) => ids.split(" ").map((id) => ({ id, name: nameOf(list, id) }));
  const shown = current ?? { call: calls[0] as Call, fresh: false };
  return (
    <Card
      title="Traffic through the gate"
      className="rise"
      actions={!still && (
        <Button size="sm" variant="ghost" onClick={() => setPlaying(!playing)}>
          {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "Pause" : "Play"}
        </Button>
      )}
    >
      <Flow agents={side(agents, from)} servers={side(servers, to)} feed={feed} moving={playing} className="h-64 max-sm:h-52" />
      <div className="mt-4 flex min-h-10 flex-wrap items-center gap-x-4 gap-y-2 border-t border-subtle pt-4 text-table">
        <span className={shown.fresh ? "font-medium text-success" : "text-muted"}>{shown.fresh ? "New call" : `Replaying the latest ${plural(calls.length, "call")}`}</span>
        <Link href={`/activity?open=${shown.call.id}`} className="group flex min-w-0 items-center gap-2 rounded-control hover:text-primary">
          <span className="truncate">{nameOf(agents, shown.call.agent_id)}</span>
          <ArrowRight size={14} aria-label="to" className="shrink-0 text-muted" />
          <span className="truncate">{nameOf(servers, shown.call.server_id)}</span>
          <code className="truncate font-mono text-primary">{shown.call.tool_name}</code>
        </Link>
        <DecisionChip decision={shown.call.policy_decision} />
        <span className="ml-auto text-xs text-muted"><Age ts={shown.call.ts} /></span>
      </div>
    </Card>
  );
}
