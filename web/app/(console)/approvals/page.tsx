"use client";

import { Check, CheckCheck, Clock, Power, X } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";

import { DecisionChip, Tag } from "@/components/chips";
import { BlockedChanges, ChangeDrawer } from "@/components/code-change";
import { Countdown } from "@/components/countdown";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Age, Content, Empty, Fact, Facts, Loaded, Page, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { Confirm, Drawer } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, query, useAction, useApi } from "@/lib/api";
import { fullTime, time, visible, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { ApprovalDecision, ApprovalRequest, ApprovalState } from "@/lib/types";
import { useUrl } from "@/lib/url";

const SAID: Record<ApprovalDecision, string> = {
  approve_once: "Approved once.",
  approve_session: "Approved for this session.",
  approve_hour: "Approved for an hour: the agent has a temporary grant for this tool.",
  deny: "Denied.",
  deny_and_kill: "Denied, and the session is stopped.",
};
const URGENT_S = 30;

function Expires({ until }: { until: string }) {
  return <Countdown until={until} urgent={URGENT_S} title={`Denied at ${fullTime(until)} unless someone decides`} />;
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
  const blocked = state === "blocked";
  const requests = useApi<ApprovalRequest[]>(blocked ? null : `approvals${query({ state })}`, { list: true, refresh: 15_000 });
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
      column.accessor("tool_name", { header: "Tool or file", cell: ({ row }) => <RowButton className="font-mono">{visible(row.original.tool_name)}</RowButton> }),
      column.accessor("agent", { header: "Agent" }),
      column.accessor("server", { header: "Server or repository" }),
      column.accessor("reason", { header: "Why", cell: ({ row }) => <span className="block max-w-md truncate">{visible(row.original.reason)}</span> }),
      column.accessor("expires_at", {
        header: state === "pending" ? "Time left" : "Outcome",
        cell: ({ row }) => (row.original.state === "pending" ? <Expires until={row.original.expires_at} /> : <StateChip request={row.original} />),
      }),
      column.accessor("ts", { header: "Asked", cell: ({ row }) => <Age ts={row.original.ts} /> }),
    ]);
  }, [state]);

  return (
    <Page
      title="Approvals"
      about={
        <>
          Calls and changes to code that wait for a person. Nobody deciding in time denies them.
          {canDecide && <> Press <kbd className="font-mono">a</kbd> to approve the current one once, <kbd className="font-mono">d</kbd> to deny it.</>}
        </>
      }
    >
      {blocked && (
        <div className="space-y-4">
          <Show state={state} onChange={(value) => url.set({ state: value, open: null })} />
          <BlockedChanges open={url.get("change")} onOpen={(change) => url.set({ change })} />
        </div>
      )}
      <ChangeDrawer reference={url.get("change")} reason={url.get("reason") ?? ""} onClose={() => url.set({ change: null, reason: null })} />
      {!blocked && <Loaded query={requests}>
        {(rows) => (
          <DataTable
            label="Approval requests"
            rows={rows}
            columns={columns}
            openId={open}
            onOpen={(row) => url.set({ open: row.id })}
            onKey={(key, row) => (key === "a" ? act(row, "approve_once") : key === "d" ? act(row, "deny") : false)}
            toolbar={<Show state={state} onChange={(value) => url.set({ state: value, open: null })} />}
            empty={
              state === "pending" ? (
                <Empty title="Nothing waits for you">
                  <p>Calls appear here when a rule says <span className="font-mono">require_approval</span>, or when Code Guard wants a person to look at a change.</p>
                </Empty>
              ) : (
                <Empty title={`Nothing ${words(state).toLowerCase()} yet`} />
              )
            }
          />
        )}
      </Loaded>}
      <RequestDrawer id={open} onClose={() => url.set({ open: null })} act={act} pending={decide.isPending} />
      {killing && (
        <Confirm
          open
          onClose={() => setKilling(null)}
          title="Deny and stop this session?"
          description={`${killing.code_change_id ? `The change to ${killing.tool_name}` : `The call to ${killing.tool_name}`} is denied, and a kill switch stops everything else in this session of ${killing.agent}, until an administrator releases it.`}
          action="Deny and stop"
          danger
          pending={decide.isPending}
          onConfirm={() => decide.mutate({ id: killing.id, decision: "deny_and_kill" })}
        />
      )}
    </Page>
  );
}

function Show({ state, onChange }: { state: string; onChange: (state: string) => void }) {
  return (
    <Select aria-label="Show" value={state} onChange={(event) => onChange(event.target.value)}>
      <option value="pending">Waiting</option>
      <option value="approved">Approved</option>
      <option value="denied">Denied</option>
      <option value="expired">Expired</option>
      <option value="blocked">Blocked code</option>
    </Select>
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
  const isCode = Boolean(request?.code_change_id);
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
            <Button disabled={pending} onClick={() => act(request, "approve_session")}><CheckCheck size={16} strokeWidth={1.75} /> {isCode && !request.bound ? "Approve file for session" : request.bound ? (request.sends_to.length > 0 ? "Approve recipient for session" : "Approve this call for session") : "Approve for session"}</Button>
            {!isCode && !request.bound && <Button disabled={pending} onClick={() => act(request, "approve_hour")}><Clock size={16} strokeWidth={1.75} /> Approve for 1 hour</Button>}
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
                {data.state === "pending" ? <Expires until={data.expires_at} /> : <StateChip request={data} />}
              </Fact>
              <Fact name="Agent"><Link href={`/agents/${data.agent_id}`} className="rounded-control text-accent hover:underline">{data.agent}</Link></Fact>
              {data.server_id && <Fact name="Server">{data.server}</Fact>}
              <Fact name="Asked">{fullTime(data.ts)}</Fact>
              {data.decided_by && <Fact name="Decided by">{data.decided_by}{data.decided_at && `, ${fullTime(data.decided_at)}`}</Fact>}
            </Facts>
            <Section title="Why it waits">
              <p className="break-words text-primary">{visible(data.reason)}</p>
              {(data.rule_id || data.policy) && (
                <p className="mt-1 text-xs text-muted">{data.policy ? `Policy ${data.policy}` : `${data.code_change_id ? "Rule" : "Profile rule"} ${data.rule_id}`}</p>
              )}
            </Section>
            {data.earlier.length > 0 && (
              <Section title="What the agent read before">
                <ul className="space-y-1">
                  {data.earlier.map((read) => (
                    <li key={`${read.ts}${read.tool}${read.event_id}`} className="break-words">
                      At {fullTime(new Date(read.ts * 1000).toISOString())} with{" "}
                      {read.event_id ? (
                        <Link href={`/activity?open=${read.event_id}`} className="rounded-control font-mono text-accent hover:underline">{visible(read.tool)}</Link>
                      ) : <span className="font-mono">{visible(read.tool)}</span>}
                      {" "}on {visible(read.server)}{read.tags.length > 0 && <>: <span className="font-mono">{read.tags.join(", ")}</span></>}
                    </li>
                  ))}
                </ul>
              </Section>
            )}
            {data.bound && (
              <Section title="Where it goes">
                {data.sends_to.length > 0 ? (
                  <ul>{data.sends_to.map((place) => <li key={place} className="break-all font-mono text-primary">{visible(place)}</li>)}</ul>
                ) : <p>Gatehold cannot tell. Read the arguments. An approval covers only this exact call.</p>}
              </Section>
            )}
            {data.risk_summary && (
              <Section title="Risk">
                <p className="break-words">{visible(data.risk_summary)}</p>
              </Section>
            )}
            <Section title={data.code_change_id ? "The change, with secrets removed" : "Arguments, with secrets removed"}>
              {data.left_out > 0 && <p className="mb-2 text-primary">Too long to show: {data.left_out.toLocaleString("en")} characters are left out, and may hold anything.</p>}
              <Content label={data.code_change_id ? "Change" : "Arguments"} text={data.args_redacted || "{}"} />
            </Section>
            {data.code_change_id && <p>After you approve it, the agent has to do exactly the same again. Tell it to go on.</p>}
            {!data.code_change_id && <Section title="Earlier in this session">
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
            </Section>}
          </>
        )}
      </Loaded>
    </Drawer>
  );
}
