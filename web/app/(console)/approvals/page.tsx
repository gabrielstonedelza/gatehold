"use client";

import { Check, CheckCheck, Power, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

import { DecisionChip, Tag } from "@/components/chips";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Age, Content, Empty, Fact, Facts, Loaded, Page, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { Confirm, Drawer } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, query, useAction, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { fullTime, time, visible, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { ApprovalDecision, ApprovalRequest, ApprovalState } from "@/lib/types";
import { useUrl } from "@/lib/url";

const SAID: Record<ApprovalDecision, string> = {
  approve_once: "Approved once.",
  approve_session: "Approved for this session.",
  deny: "Denied.",
  deny_and_kill: "Denied, and the session is stopped.",
};
const URGENT_S = 30;

/** The current time, once a second. */
function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, []);
  return now;
}

function Countdown({ until }: { until: string }) {
  const now = useNow();
  const left = Math.max(0, Math.round((new Date(until).getTime() - now) / 1000));
  const text = left >= 3600 ? `${Math.floor(left / 3600)} h ${Math.floor((left % 3600) / 60)} min` : `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  return (
    <span className={cn("font-mono tabular-nums", left < URGENT_S ? "font-semibold text-severity-high" : "text-primary")} title={`Denied at ${fullTime(until)} unless someone decides`}>
      {left === 0 ? "Expiring" : text}
    </span>
  );
}

function StateChip({ request }: { request: ApprovalRequest }) {
  const shown: Record<ApprovalState, string> = {
    pending: "Waiting",
    approved: request.for_session ? "Approved for session" : "Approved",
    denied: "Denied",
    expired: "Expired, denied",
  };
  return <Tag>{shown[request.state]}</Tag>;
}

export default function Approvals() {
  const url = useUrl();
  const state = url.get("state") ?? "pending";
  const open = url.get("open");
  const canDecide = useCan("analyst");
  const requests = useApi<ApprovalRequest[]>(`approvals${query({ state })}`, { list: true, refresh: 15_000 });
  const [killing, setKilling] = useState<ApprovalRequest | null>(null);
  const toast = useToast();
  const decide = useAction(
    ({ id, decision }: { id: string; decision: ApprovalDecision }) => call(`approvals/${id}/decide`, { method: "POST", json: { decision } }),
    { done: (_, { decision }) => { setKilling(null); toast(SAID[decision]); } },
  );
  const act = (request: ApprovalRequest, decision: ApprovalDecision) => {
    if (!canDecide || request.state !== "pending" || decide.isPending) return false;
    if (decision === "deny_and_kill") setKilling(request);
    else decide.mutate({ id: request.id, decision });
    return true;
  };

  const columns = useMemo<Columns<ApprovalRequest>>(() => {
    const column = columnsOf<ApprovalRequest>();
    return column.columns([
      column.accessor("tool_name", { header: "Tool", cell: ({ row }) => <RowButton className="font-mono">{row.original.tool_name}</RowButton> }),
      column.accessor("agent", { header: "Agent" }),
      column.accessor("server", { header: "Server" }),
      column.accessor("reason", { header: "Why", cell: ({ row }) => <span className="block max-w-md truncate">{visible(row.original.reason)}</span> }),
      column.accessor("expires_at", {
        header: state === "pending" ? "Time left" : "Outcome",
        cell: ({ row }) => (row.original.state === "pending" ? <Countdown until={row.original.expires_at} /> : <StateChip request={row.original} />),
      }),
      column.accessor("ts", { header: "Asked", cell: ({ row }) => <Age ts={row.original.ts} /> }),
    ]);
  }, [state]);

  return (
    <Page
      title="Approvals"
      about={
        <>
          Calls that wait for a person, because a profile or policy says so. Nobody deciding in time denies them.
          {canDecide && <> Press <kbd className="font-mono">a</kbd> to approve the current one once, <kbd className="font-mono">d</kbd> to deny it.</>}
        </>
      }
    >
      <Loaded query={requests}>
        {(rows) => (
          <DataTable
            label="Approval requests"
            rows={rows}
            columns={columns}
            openId={open}
            onOpen={(row) => url.set({ open: row.id })}
            onKey={(key, row) => (key === "a" ? act(row, "approve_once") : key === "d" ? act(row, "deny") : false)}
            toolbar={
              <Select aria-label="Show" value={state} onChange={(event) => url.set({ state: event.target.value, open: null })}>
                <option value="pending">Waiting</option>
                <option value="approved">Approved</option>
                <option value="denied">Denied</option>
                <option value="expired">Expired</option>
              </Select>
            }
            empty={
              state === "pending" ? (
                <Empty title="Nothing waits for you">
                  <p>Calls appear here when a rule says <span className="font-mono">require_approval</span>.</p>
                </Empty>
              ) : (
                <Empty title={`Nothing ${words(state).toLowerCase()} yet`} />
              )
            }
          />
        )}
      </Loaded>
      <RequestDrawer id={open} onClose={() => url.set({ open: null })} act={act} pending={decide.isPending} />
      {killing && (
        <Confirm
          open
          onClose={() => setKilling(null)}
          title="Deny and stop this session?"
          description={`The call to ${killing.tool_name} is denied, and a kill switch stops every further call of this session of ${killing.agent}, until an administrator releases it.`}
          action="Deny and stop"
          danger
          pending={decide.isPending}
          onConfirm={() => decide.mutate({ id: killing.id, decision: "deny_and_kill" })}
        />
      )}
    </Page>
  );
}

type DrawerProps = {
  id: string | null;
  onClose: () => void;
  act: (request: ApprovalRequest, decision: ApprovalDecision) => boolean;
  pending: boolean;
};

function RequestDrawer({ id, onClose, act, pending }: DrawerProps) {
  const canDecide = useCan("analyst");
  const found = useApi<ApprovalRequest>(id && `approvals/${encodeURIComponent(id)}`);
  const request = found.data;
  // The keys a and d act on the open request through the table.
  const waiting = request?.state === "pending" && canDecide;
  return (
    <Drawer
      open={id !== null}
      onClose={onClose}
      title={<span className="font-mono">{request?.tool_name ?? "Approval request"}</span>}
      footer={
        request && waiting && (
          <>
            <Button variant="primary" disabled={pending} onClick={() => act(request, "approve_once")}><Check size={16} strokeWidth={1.75} /> Approve once</Button>
            <Button disabled={pending} onClick={() => act(request, "approve_session")}><CheckCheck size={16} strokeWidth={1.75} /> Approve for session</Button>
            <Button variant="danger" disabled={pending} onClick={() => act(request, "deny")}><X size={16} strokeWidth={1.75} /> Deny</Button>
            <Button variant="danger" disabled={pending} onClick={() => act(request, "deny_and_kill")}><Power size={16} strokeWidth={1.75} /> Deny and kill session</Button>
          </>
        )
      }
    >
      <Loaded query={found}>
        {(data) => (
          <>
            <Facts>
              <Fact name="Reference"><span className="font-mono">APR-{data.id}</span></Fact>
              <Fact name={data.state === "pending" ? "Time left" : "Outcome"}>
                {data.state === "pending" ? <Countdown until={data.expires_at} /> : <StateChip request={data} />}
              </Fact>
              <Fact name="Agent"><Link href={`/agents/${data.agent_id}`} className="rounded-control text-accent hover:underline">{data.agent}</Link></Fact>
              <Fact name="Server">{data.server}</Fact>
              <Fact name="Asked">{fullTime(data.ts)}</Fact>
              {data.decided_by && <Fact name="Decided by">{data.decided_by}{data.decided_at && `, ${fullTime(data.decided_at)}`}</Fact>}
            </Facts>
            <Section title="Why it waits">
              <p className="break-words text-primary">{visible(data.reason)}</p>
              {(data.rule_id || data.policy) && (
                <p className="mt-1 text-xs text-muted">{data.policy ? `Policy ${data.policy}` : `Profile rule ${data.rule_id}`}</p>
              )}
            </Section>
            {data.risk_summary && (
              <Section title="Risk">
                <p className="break-words">{visible(data.risk_summary)}</p>
              </Section>
            )}
            <Section title="Arguments, with secrets removed">
              <Content label="Arguments" text={data.args_redacted || "{}"} />
            </Section>
            <Section title="Earlier in this session">
              {data.recent.length === 0 ? <p>No other calls.</p> : (
                <ul className="space-y-1">
                  {data.recent.map((call_) => (
                    <li key={call_.id}>
                      <Link href={`/activity?open=${call_.id}`} className="-mx-2 flex items-center gap-3 rounded-control px-2 py-1 text-table hover:bg-hover">
                        <span className="w-20 shrink-0 text-muted tabular-nums">{time(call_.ts)}</span>
                        <span className="min-w-0 flex-1 truncate font-mono text-primary">{call_.tool ?? "—"}</span>
                        {call_.decision && <DecisionChip decision={call_.decision} />}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          </>
        )}
      </Loaded>
    </Drawer>
  );
}
