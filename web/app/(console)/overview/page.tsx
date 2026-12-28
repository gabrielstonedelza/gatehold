"use client";

import { ChevronRight, Eye, Hand, HardDrive, RefreshCw, ServerCog, ShieldAlert, ShieldCheck, UserX } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

import { SeverityChip } from "@/components/chips";
import { FirstCall } from "@/components/first-call";
import { DailyLine } from "@/components/daily-report";
import { Floor } from "@/components/floor";
import { GettingStarted } from "@/components/getting-started";
import { KillButton } from "@/components/kill";
import { LiveTail } from "@/components/live-tail";
import { Age, Card, Empty, Loaded, Page } from "@/components/layout";
import { CountUp } from "@/components/motion";
import { SeverityChart } from "@/components/severity-chart";
import { useAlarm } from "@/lib/alarm";
import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count, plural } from "@/lib/format";
import { postureOf, TONE } from "@/lib/posture";
import { useStorage } from "@/lib/storage";
import type { Agent, AgentRow, Call, Overview } from "@/lib/types";

export default function OverviewPage() {
  // Until the first call, look often: someone is waiting for it to appear here.
  const waiting = useApi<Call[]>("calls?limit=1", { refresh: (found) => (found?.length === 0 ? 3000 : false) }).data?.length === 0;
  const overview = useApi<Overview>("overview", { refresh: waiting ? 3000 : 60_000 });
  const unused = useApi<Agent[]>("agents?limit=1", { refresh: waiting ? 3000 : undefined }).data?.length === 0;
  return (
    <Page title="Overview" actions={!unused && <KillButton scope="global" target={null} name="everything" size="md" />}>
      <GettingStarted />
      {waiting && <FirstCall connected={!unused} />}
      {!unused && <Loaded query={overview}>{(data) => <Content data={data} />}</Loaded>}
    </Page>
  );
}

type NumberProps = { className?: string; name: string; value: number; about?: ReactNode; href: string; trend?: number[]; lit?: boolean; tone?: string | false };

function Number({ className, name, value, about, href, trend, lit, tone }: NumberProps) {
  return (
    <Link href={href} className={cn("panel relative block overflow-hidden bg-surface px-5 py-4 transition-colors hover:bg-hover", className)}>
      {trend && <Trend values={trend} />}
      <span className="block text-table">{name}</span>
      <span className={cn("mt-1 block font-heading text-2xl font-semibold", lit && "lit-text", tone || "text-primary")}><CountUp value={value} /></span>
      <span className="mt-1 block text-xs text-muted">{about}</span>
    </Link>
  );
}

/** The first thing to read: how things are, and why. */
function State({ data }: { data: Overview }) {
  const { level, word, why } = postureOf(data, useStorage());
  const serious = level === "critical" || level === "elevated";
  const { ringing, unsaved } = useAlarm();
  const Icon = level === "blind" ? HardDrive : serious ? ShieldAlert : level === "waiting" ? Hand : level === "watching" ? Eye : ShieldCheck;
  return (
    <section aria-label="State" className={cn("relative flex flex-col justify-center gap-1.5 bg-surface p-5", TONE[level])}>
      {(ringing.length > 0 || unsaved) && <span aria-hidden className="alarm-panel" />}
      <span aria-hidden className="absolute inset-y-0 left-0 w-1 bg-current" />
      <span className="flex items-center gap-2.5 font-heading text-xl font-semibold"><Icon size={26} strokeWidth={1.75} aria-hidden />{word}</span>
      <p className="text-secondary">{why}</p>
      {serious && (
        <Link href={`/detections?severity=${level === "critical" ? "critical" : "high"}`} className="mt-2 flex w-fit items-center gap-1 rounded-control font-medium text-accent hover:text-accent-hover">
          Open {level === "critical" ? "critical" : "high"} detections <ChevronRight size={14} />
        </Link>
      )}
    </section>
  );
}

/** The last 24 hours as a line behind the number, which says the same in words. */
function Trend({ values }: { values: number[] }) {
  const most = Math.max(...values);
  if (most === 0) return null;
  const line = values.map((value, at) => `${at ? "L" : "M"}${at} ${(1 - value / most) * 10}`).join("");
  return (
    <svg aria-hidden viewBox="0 -0.5 23 11" preserveAspectRatio="none" className="trace absolute right-0 bottom-0 h-3/5 w-1/2" fill="none">
      <path d={`${line}V10.5H0Z`} className="fill-accent-subtle" />
      <path d={line} vectorEffect="non-scaling-stroke" strokeWidth="1.5" className="stroke-accent" />
    </svg>
  );
}

const ROW = "-mx-2 flex min-h-10 items-center gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-hover";

function Content({ data }: { data: Overview }) {
  const { critical, high } = data.open_detections;
  const recent = `since=${encodeURIComponent(data.since)}`;
  const most = Math.max(...data.agents.map((agent) => agent.calls), 1);
  return (
    <>
      <div data-tour="numbers" className="rise grid gap-px overflow-hidden rounded-card border border-subtle bg-subtle lg:grid-cols-[minmax(15rem,1fr)_3fr]">
        <State data={data} />
        <div className="grid gap-px sm:grid-cols-2 lg:grid-cols-3">
        <Number
          name="Open critical and high detections"
          lit
          value={critical + high}
          about={critical + high ? `${critical} critical, ${high} high` : "Nothing serious is open"}
          href="/detections?severity=critical&severity=high"
          tone={critical ? "text-severity-critical" : high > 0 && "text-severity-high"}
        />
        <Number
          name="Pending approvals"
          value={data.pending_approvals}
          about={data.pending_approvals ? "Calls wait for a person now" : "Nothing waits for a person"}
          href="/approvals"
          tone={data.pending_approvals > 0 && "text-decision-alert"}
        />
        <Number name="Active agents" value={data.active_agents} about="Last 24 hours" href="/agents" />
        <Number name="Tool calls" value={data.calls} trend={data.hours.map((hour) => hour.calls)} about="Last 24 hours" href={`/activity?${recent}`} />
        <Number
          // The last one fills its row.
          className={cn(data.blocked_code === null && "sm:col-span-2")}
          name="Blocked calls"
          value={data.blocked}
          trend={data.hours.map((hour) => hour.blocked)}
          about={data.mode === "monitor" ? "Last 24 hours. Nothing blocks calls now." : "Last 24 hours"}
          href={`/activity?decision=block&${recent}`}
        />
        {data.blocked_code !== null && (
          <Number
            name="Blocked code changes"
            value={data.blocked_code}
            about="Last 24 hours, by Code Guard"
            href="/code?tab=changes&decision=blocked"
          />
        )}
        </div>
      </div>
      <DailyLine />
      <Floor className="h-[26rem] max-sm:h-72" />
      <LiveTail lines={8} />
      <div className="stagger grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SeverityChart days={data.days} />
        <Card title="Busiest agents, last 24 hours">
          {data.agents.length === 0 && <Empty title="No calls in the last 24 hours" />}
          <ul className="space-y-1">
            {data.agents.map((agent) => (
              <li key={agent.id}>
                <Link href={`/activity?agent_id=${agent.id}&${recent}`} className={cn(ROW, "block")}>
                  <span className="flex justify-between gap-3">
                    <span className="truncate font-medium text-primary">{agent.name}</span>
                    <span className="shrink-0 text-table tabular-nums">
                      {plural(agent.calls, "call")}{agent.blocked > 0 && `, ${count(agent.blocked)} blocked`}
                    </span>
                  </span>
                  <span className="mt-1.5 block h-1.5 rounded-full bg-accent-subtle">
                    <span className="grow-x block h-full rounded-full bg-accent transition-[width] duration-500" style={{ width: `${(agent.calls / most) * 100}%` }} />
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Needs attention" className="lg:col-span-2" actions={<More href="/detections" />}>
          {data.attention.length === 0 && <Empty title="No open detections" />}
          <ul className="stagger">
            {data.attention.map((one) => (
              <li key={one.id}>
                <Link href={`/detections?open=${one.id}`} className={ROW}>
                  <SeverityChip severity={one.severity} />
                  <span className="min-w-0 flex-1 truncate text-primary">{one.title}</span>
                  <span className="text-xs text-muted"><Age ts={one.updated_at} /></span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
        <Owners count={data.agents_without_owner} />
        <Card title="Inventory to review" actions={<More href="/inventory?tab=tools" />}>
          {data.changes.length === 0 && <Empty title="Nothing to review" />}
          <ul className="stagger">
            {data.changes.map((change) => {
              const tool = change.kind === "tool_changed";
              const Icon = tool ? RefreshCw : ServerCog;
              return (
                <li key={`${change.kind} ${change.id}`}>
                  <Link href={`/inventory?tab=${tool ? "tools" : "servers"}&open=${change.id}`} className={ROW}>
                    <Icon size={16} strokeWidth={1.75} className="shrink-0 text-muted" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-primary">{change.name}</span>
                      <span className="block truncate text-xs text-muted">
                        {tool ? `Definition changed, on ${change.server}` : "Server not approved yet"}
                      </span>
                    </span>
                    <span className="text-xs text-muted"><Age ts={change.ts} /></span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </Card>
      </div>
    </>
  );
}

/** Agents that nobody answers for (addendum 01, A7). */
function Owners({ count: number }: { count: number }) {
  const agents = useApi<AgentRow[]>(number > 0 ? "agents?needs_owner=true&limit=5" : null).data ?? [];
  return (
    <Card title="Agents without an owner" actions={number > 0 && <More href="/agents?owner=none" />}>
      {number === 0 ? <Empty title="Every agent has an owner" /> : (
        <>
          <p className="mb-2">{plural(number, "agent")} without anyone who answers for {number === 1 ? "it" : "them"}.</p>
          <ul className="stagger">
            {agents.map((agent) => (
              <li key={agent.id}>
                <Link href={`/agents/${agent.id}?tab=register`} className={ROW}>
                  <UserX size={16} strokeWidth={1.75} className="shrink-0 text-severity-medium" />
                  <span className="min-w-0 flex-1 truncate text-primary">{agent.name}</span>
                  <span className="text-xs text-muted"><Age ts={agent.last_seen} /></span>
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

function More({ href }: { href: string }) {
  return (
    <Link href={href} className="flex items-center gap-1 rounded-control text-table text-accent hover:text-accent-hover">
      Show all <ChevronRight size={14} />
    </Link>
  );
}
