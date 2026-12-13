"use client";

import { ChevronRight, RefreshCw, ServerCog } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

import { SeverityChip } from "@/components/chips";
import { Connect } from "@/components/connect";
import { GettingStarted } from "@/components/getting-started";
import { Age, Card, Empty, Loaded, Page } from "@/components/layout";
import { CountUp } from "@/components/motion";
import { SeverityChart } from "@/components/severity-chart";
import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count, plural } from "@/lib/format";
import type { Agent, Overview } from "@/lib/types";

export default function OverviewPage() {
  const overview = useApi<Overview>("overview", { refresh: 60_000 });
  const agents = useApi<Agent[]>("agents?limit=1").data;
  const unused = agents?.length === 0;
  return (
    <Page title="Overview">
      <GettingStarted />
      {unused ? (
        <Card className="mx-auto max-w-3xl">
          <Empty title="Wrap your first MCP server">
            <p>Gatehold shows what your agents do once one of their servers runs through it.</p>
          </Empty>
          <Connect />
        </Card>
      ) : (
        <Loaded query={overview}>{(data) => <Content data={data} />}</Loaded>
      )}
    </Page>
  );
}

function Number({ name, value, about, href }: { name: string; value: number; about?: ReactNode; href: string }) {
  return (
    <Link href={href} className="lift block rounded-card border border-subtle bg-surface p-5 hover:bg-hover">
      <span className="block">{name}</span>
      <span className="mt-2 block text-2xl font-semibold text-primary"><CountUp value={value} /></span>
      <span className="mt-1 block text-xs text-muted">{about}</span>
    </Link>
  );
}

const ROW = "-mx-2 flex min-h-10 items-center gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-hover";

function Content({ data }: { data: Overview }) {
  const { critical, high } = data.open_detections;
  const recent = `since=${encodeURIComponent(data.since)}`;
  const most = Math.max(...data.agents.map((agent) => agent.calls), 1);
  return (
    <>
      <div data-tour="numbers" className="stagger grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Number
          name="Open critical and high detections"
          value={critical + high}
          about={critical + high ? `${critical} critical, ${high} high` : "Nothing serious is open"}
          href="/detections?severity=critical&severity=high"
        />
        <Number name="Active agents" value={data.active_agents} about="Last 24 hours" href="/inventory?tab=agents" />
        <Number name="Tool calls" value={data.calls} about="Last 24 hours" href={`/activity?${recent}`} />
        <Number
          name="Blocked calls"
          value={data.blocked}
          about={data.mode === "monitor" ? "Last 24 hours. No policy blocks calls now." : "Last 24 hours"}
          href={`/activity?decision=block&${recent}`}
        />
      </div>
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
          <ul>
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
        <Card title="Inventory to review" actions={<More href="/inventory?tab=tools" />}>
          {data.changes.length === 0 && <Empty title="Nothing to review" />}
          <ul>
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

function More({ href }: { href: string }) {
  return (
    <Link href={href} className="flex items-center gap-1 rounded-control text-table text-accent hover:text-accent-hover">
      Show all <ChevronRight size={14} />
    </Link>
  );
}
