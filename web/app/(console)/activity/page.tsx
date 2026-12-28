"use client";

import { KillButton } from "@/components/kill";
import { type InfiniteData, keepPreviousData, useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";

import { AnalystButton } from "@/components/analyst";
import { DecisionChip, SeverityChip, Tags } from "@/components/chips";
import { Connect } from "@/components/connect";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { LiveTail } from "@/components/live-tail";
import { Content, Empty, Fact, Facts, Loaded, Page, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { Drawer } from "@/components/ui/overlay";
import { call, keyOf, query, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { bytes, fullTime, latency, plural, time } from "@/lib/format";
import { useKeys } from "@/lib/keys";
import { useLive } from "@/lib/live";
import { useNames } from "@/lib/me";
import type { Call, EventDetail, McpEvent } from "@/lib/types";
import { useUrl } from "@/lib/url";

const PAGE = 100;
const MOST_KEPT = 500;
const FLUSH_MS = 400;
const FILTERS = ["agent_id", "server_id", "decision", "session_id", "tool_name", "since"] as const;
type Filters = Partial<Record<(typeof FILTERS)[number], string>>;
type Pages = InfiniteData<Call[]>;

function matches(event: McpEvent, filters: Filters): boolean {
  return (
    (!filters.agent_id || event.agent_id === filters.agent_id) &&
    (!filters.server_id || event.server_id === filters.server_id) &&
    (!filters.decision || event.policy_decision === filters.decision) &&
    (!filters.session_id || event.session_id === filters.session_id) &&
    (!filters.tool_name || event.tool_name === filters.tool_name)
  );
}

/** Puts new calls on top, and completes those whose answers have come. */
function merge(pages: Pages, events: McpEvent[], filters: Filters): Pages {
  const [first = [], ...older] = pages.pages;
  const known = new Set(pages.pages.flat().map(({ id }) => id));
  const fresh: Call[] = [];
  const answers = new Map<string, McpEvent>();
  for (const event of events) {
    if (event.method !== "tools/call") continue;
    if (event.direction === "response") answers.set(event.id.replace(/\.r$/, ""), event);
    else if (!known.has(event.id) && matches(event, filters)) {
      fresh.unshift({ ...event, answer: null, arrived: true });
    }
  }
  const complete = (one: Call): Call => {
    const answer = answers.get(one.id);
    return answer ? { ...one, answer } : one;
  };
  const newest = [...fresh, ...first].map(complete);
  return {
    ...pages,
    pages: [older.length ? newest : newest.slice(0, MOST_KEPT), ...older.map((page) => page.map(complete))],
  };
}

export default function Activity() {
  const url = useUrl();
  const names = useNames();
  const client = useQueryClient();
  const { listen } = useLive();
  const [paused, setPaused] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const buffer = useRef<McpEvent[]>([]);

  const filters: Filters = Object.fromEntries(
    FILTERS.flatMap((name) => (url.get(name) ? [[name, url.get(name)]] : [])),
  );
  const path = `calls${query({ ...filters, limit: PAGE })}`;
  const key = [...keyOf(path), "pages"];
  const calls = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam }) => call<Call[]>(pageParam ? `${path}&${pageParam}` : path),
    initialPageParam: "",
    placeholderData: keepPreviousData,
    getNextPageParam: (page) => {
      const last = page.at(-1);
      return last && page.length >= PAGE
        ? query({ before_ts: last.ts, before_id: last.id }).slice(1)
        : undefined;
    },
  });

  const flush = useEffectEvent(() => {
    const events = buffer.current;
    if (!events.length) return;
    buffer.current = [];
    if (paused) {
      const missed = events.filter((event) => event.method === "tools/call" && event.direction === "request" && matches(event, filters));
      setWaiting((count) => count + missed.length);
      return;
    }
    client.setQueryData<Pages>(key, (pages) => pages && merge(pages, events, filters));
  });
  useEffect(() => {
    const stop = listen((event) => void buffer.current.push(event));
    // Busy agents make many calls a second, and redrawing for each would be slow.
    const timer = setInterval(() => flush(), FLUSH_MS);
    return () => {
      stop();
      clearInterval(timer);
    };
  }, [listen]);

  const toggle = () => {
    if (paused) void client.invalidateQueries({ queryKey: ["calls"] });
    setWaiting(0);
    setPaused(!paused);
  };
  useKeys((key) => {
    if (key !== "p") return false;
    toggle();
    return true;
  });

  const rows = useMemo(() => calls.data?.pages.flat() ?? [], [calls.data]);
  const { agent, server } = names;
  const columns = useMemo<Columns<Call>>(() => {
    const column = columnsOf<Call>();
    return column.columns([
      column.accessor("ts", {
        header: "Time",
        cell: ({ row }) => <time dateTime={row.original.ts} title={fullTime(row.original.ts)} className="whitespace-nowrap tabular-nums">{time(row.original.ts)}</time>,
      }),
      column.accessor("agent_id", { header: "Agent", cell: ({ row }) => agent(row.original.agent_id) }),
      column.accessor("server_id", { header: "Server", cell: ({ row }) => server(row.original.server_id) }),
      column.accessor("tool_name", { header: "Tool", cell: ({ row }) => <RowButton className="font-mono">{row.original.tool_name ?? "unknown"}</RowButton> }),
      column.accessor("policy_decision", { header: "Decision", cell: ({ row }) => <DecisionChip decision={row.original.policy_decision} /> }),
      column.accessor("answer", {
        header: "Answered in",
        cell: ({ row }) => {
          const { answer, policy_decision } = row.original;
          if (answer?.latency_ms != null) return <span className="whitespace-nowrap tabular-nums">{latency(answer.latency_ms)}</span>;
          return <span className="text-muted">{policy_decision === "block" ? "Not sent" : "No answer"}</span>;
        },
      }),
      column.accessor("sensitivity_tags", {
        header: "Tags",
        cell: ({ row }) => <Tags most={2} tags={[...new Set([...row.original.sensitivity_tags, ...(row.original.answer?.sensitivity_tags ?? [])])]} />,
      }),
    ]);
  }, [agent, server]);

  const filtered = Object.keys(filters).length > 0;
  const narrow = filters.session_id ?? filters.tool_name ?? filters.since;
  return (
    <Page
      title="Live activity"
      about="Tool calls as your agents make them."
      actions={
        <>
          <AnalystButton task="ask" about="" size="md" label="Ask a question" title="Ask a question" />
          <Button onClick={toggle}>
            {paused ? <Play size={16} strokeWidth={1.75} /> : <Pause size={16} strokeWidth={1.75} />}
            {paused ? (waiting ? `Resume, ${plural(waiting, "new call")}` : "Resume") : "Pause"}
          </Button>
        </>
      }
    >
      <LiveTail lines={6} />
      <Loaded query={calls}>
        {() => (
          <DataTable
            label="Tool calls"
            rows={rows}
            columns={columns}
            edge={(row) => (row.policy_decision === "allow" ? undefined : `var(--decision-${row.policy_decision})`)}
            openId={url.get("open")}
            onOpen={(row) => url.set({ open: row.id })}
            arrived={(row) => row.arrived === true}
            toolbar={
              <>
                <Select aria-label="Agent" value={filters.agent_id ?? ""} onChange={(event) => url.set({ agent_id: event.target.value })}>
                  <option value="">All agents</option>
                  {names.agents.map((one) => <option key={one.id} value={one.id}>{one.name} on {one.host}</option>)}
                </Select>
                <Select aria-label="Server" value={filters.server_id ?? ""} onChange={(event) => url.set({ server_id: event.target.value })}>
                  <option value="">All servers</option>
                  {names.servers.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
                </Select>
                <Select aria-label="Decision" value={filters.decision ?? ""} onChange={(event) => url.set({ decision: event.target.value })}>
                  <option value="">All decisions</option>
                  <option value="allow">Allowed</option>
                  <option value="alert">Alert</option>
                  <option value="block">Blocked</option>
                </Select>
                {narrow && (
                  <Button size="sm" className={cn(filters.tool_name && !filters.session_id && "[--order-case:none]")} onClick={() => url.set({ session_id: null, tool_name: null, since: null })}>
                    {filters.session_id ? "One session" : filters.tool_name ? filters.tool_name : `Since ${time(filters.since ?? "")}`}
                    <X size={14} aria-label="Remove this filter" />
                  </Button>
                )}
              </>
            }
            empty={
              filtered ? (
                <Empty title="No calls match"><Button onClick={() => url.set(Object.fromEntries(FILTERS.map((name) => [name, null])))}>Remove the filters</Button></Empty>
              ) : (
                <Empty title="No calls yet"><p>Wrap a server, then ask your agent to use it.</p><Connect /></Empty>
              )
            }
            footer={
              calls.hasNextPage && (
                <Button size="sm" disabled={calls.isFetchingNextPage} onClick={() => void calls.fetchNextPage()}>Show older calls</Button>
              )
            }
          />
        )}
      </Loaded>
      <CallDrawer id={url.get("open")} onClose={() => url.set({ open: null })} />
    </Page>
  );
}

function CallDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const detail = useApi<EventDetail>(id && `events/${encodeURIComponent(id)}`);
  return (
    <Drawer open={id !== null} onClose={onClose} title={<span className="font-mono">{detail.data?.event.tool_name ?? detail.data?.event.method ?? "Call"}</span>}>
      <Loaded query={detail}>{(data) => <CallDetail {...data} />}</Loaded>
    </Drawer>
  );
}

function CallDetail({ event, answer, detections }: EventDetail) {
  const names = useNames();
  const url = useUrl();
  const session = useApi<Call[]>(`calls${query({ session_id: event.session_id, limit: 50 })}`).data ?? [];
  const tags = [...new Set([...event.sensitivity_tags, ...(answer?.sensitivity_tags ?? [])])];
  return (
    <>
      <Facts>
        <Fact name="Decision"><DecisionChip decision={event.policy_decision} /></Fact>
        <Fact name="Time">{fullTime(event.ts)}</Fact>
        <Fact name="Agent"><Link href={`/agents/${event.agent_id}`} className="rounded-control text-accent hover:underline">{names.agent(event.agent_id)}</Link></Fact>
        <Fact name="Server">{names.server(event.server_id)}</Fact>
        {answer?.latency_ms != null && <Fact name="Answered in">{latency(answer.latency_ms)}</Fact>}
        <Fact name="Size">{bytes(event.bytes_out)} sent{answer && `, ${bytes(answer.bytes_in)} received`}</Fact>
        {tags.length > 0 && <Fact name="Tags"><Tags tags={tags} /></Fact>}
      </Facts>
      {detections.length > 0 && (
        <Section title="Related detections">
          <ul>
            {detections.map((one) => (
              <li key={one.id}>
                <Link href={`/detections?status=all&open=${one.id}`} className="-mx-2 flex items-center gap-3 rounded-control p-2 hover:bg-hover">
                  <SeverityChip severity={one.severity} />
                  <span className="min-w-0 flex-1 text-primary">{one.title}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {event.args_redacted && <Section title="Request, without secrets"><Content label="Request" text={event.args_redacted} /></Section>}
      {answer?.result_redacted ? (
        <Section title="Answer, without secrets"><Content label="Answer" text={answer.result_redacted} /></Section>
      ) : (
        <p>{event.policy_decision === "block" ? "The call was blocked, so the server never saw it." : "No answer was recorded."}</p>
      )}
      <Section title="Session">
        <ol className="border-l border-strong pl-3">
          {[...session].reverse().map((one) => (
            <li key={one.id}>
              <button
                aria-current={one.id === event.id ? "true" : undefined}
                onClick={() => url.set({ open: one.id })}
                className="flex w-full items-center gap-3 rounded-control px-2 py-1 text-left text-table hover:bg-hover aria-[current]:bg-accent-subtle"
              >
                <span className="text-muted tabular-nums">{time(one.ts)}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-primary">{one.tool_name}</span>
                {one.policy_decision !== "allow" && <DecisionChip decision={one.policy_decision} />}
              </button>
            </li>
          ))}
        </ol>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => url.set({ session_id: event.session_id, open: null })}>Show only this session</Button>
          <KillButton scope="session" target={event.session_id} name={`this session of ${names.agent(event.agent_id)}`} />
        </div>
      </Section>
    </>
  );
}
