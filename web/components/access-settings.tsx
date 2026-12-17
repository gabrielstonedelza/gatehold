"use client";

import { Plus, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";

import { Tag } from "@/components/chips";
import { KillButton, stopped } from "@/components/kill";
import { Card, Empty, Loaded } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select } from "@/components/ui/field";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import type { Access, CapMetric, CapScope, KillSwitch, QuarantineSetting, ToolApprovalMode, UsageCap } from "@/lib/types";

const APPROVAL: Record<ToolApprovalMode, string> = {
  off: "Off: tools are used without anyone approving them.",
  monitor: "Monitor: tools nobody approved are reported, and used.",
  enforce: "Enforce: agents cannot use tools until an administrator approves them.",
};
const QUARANTINE: Record<QuarantineSetting, string> = {
  off: "Off: agents get tool results as they are",
  label: "Label: mark instruction-like text as untrusted",
  strip: "Strip: remove instruction-like text",
  block: "Block: replace the whole result with an error",
};

/** What decides about calls besides profiles and policies (addendum 01, A2, A4, A5). */
export function AccessSettings() {
  return (
    <div className="space-y-4">
      <ToolApproval />
      <Quarantine />
      <GlobalCaps />
      <Switches />
    </div>
  );
}

function useAccess() {
  const access = useApi<Access>("access");
  const save = useAction((change: Partial<Access>) => call("access", { method: "PUT", json: { ...access.data, ...change } }), { said: "Saved." });
  return { access, save };
}

function ToolApproval() {
  const isAdmin = useCan("admin");
  const { access, save } = useAccess();
  return (
    <Card title="Tool approval">
      <Loaded query={access}>
        {(data) => (
          <fieldset disabled={!isAdmin || save.isPending} className="space-y-2">
            <legend className="sr-only">Tool approval mode</legend>
            {(Object.keys(APPROVAL) as ToolApprovalMode[]).map((mode) => (
              <label key={mode} className="flex items-start gap-3">
                <input type="radio" name="tool-approval" className="mt-1 accent-accent" checked={data.tool_approval_mode === mode} onChange={() => save.mutate({ tool_approval_mode: mode })} />
                <span>{APPROVAL[mode]}</span>
              </label>
            ))}
            <p className="text-xs text-muted">Enforcing asks you to confirm who you are. Waiting tools are under Inventory, Tool approval.</p>
          </fieldset>
        )}
      </Loaded>
    </Card>
  );
}

function Quarantine() {
  const isAdmin = useCan("admin");
  const names = useNames();
  const { access, save } = useAccess();
  const [server, setServer] = useState("");
  return (
    <Card title="Quarantine of tool results">
      <Loaded query={access}>
        {(data) => {
          const servers = Object.entries(data.quarantine_servers);
          return (
            <div className="space-y-4">
              <p>When a tool&apos;s answer certainly contains instructions for the agent, Gatehold changes it before the agent sees it. Only a hash of the original is kept.</p>
              <Field label="For every server">
                {(props) => (
                  <Select {...props} disabled={!isAdmin || save.isPending} value={data.quarantine_action} onChange={(event) => save.mutate({ quarantine_action: event.target.value as QuarantineSetting })}>
                    {(Object.keys(QUARANTINE) as QuarantineSetting[]).map((one) => <option key={one} value={one}>{QUARANTINE[one]}</option>)}
                  </Select>
                )}
              </Field>
              {servers.length > 0 && (
                <ul className="divide-y divide-subtle rounded-control border border-subtle">
                  {servers.map(([id, action]) => (
                    <li key={id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                      <span className="min-w-0 flex-1 text-primary">{names.server(id)}</span>
                      <Select aria-label={`For ${names.server(id)}`} disabled={!isAdmin || save.isPending} value={action} onChange={(event) => save.mutate({ quarantine_servers: { ...data.quarantine_servers, [id]: event.target.value as QuarantineSetting } })}>
                        {(Object.keys(QUARANTINE) as QuarantineSetting[]).map((one) => <option key={one} value={one}>{QUARANTINE[one]}</option>)}
                      </Select>
                      {isAdmin && (
                        <Button variant="ghost" size="icon" aria-label={`Use the setting for every server for ${names.server(id)}`} onClick={() => {
                          const rest = { ...data.quarantine_servers };
                          delete rest[id];
                          save.mutate({ quarantine_servers: rest });
                        }}>
                          <Trash2 size={16} strokeWidth={1.75} />
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {isAdmin && (
                <div className="flex flex-wrap items-end gap-3">
                  <Field label="Another setting for one server">
                    {(props) => (
                      <Select {...props} value={server} onChange={(event) => setServer(event.target.value)}>
                        <option value="">Choose a server</option>
                        {names.servers.filter((one) => !(one.id in data.quarantine_servers)).map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
                      </Select>
                    )}
                  </Field>
                  <Button disabled={!server || save.isPending} onClick={() => {
                    save.mutate({ quarantine_servers: { ...data.quarantine_servers, [server]: "block" } });
                    setServer("");
                  }}><Plus size={16} strokeWidth={1.75} /> Add</Button>
                </div>
              )}
            </div>
          );
        }}
      </Loaded>
    </Card>
  );
}

const METRICS: Record<CapMetric, string> = { calls: "Tool calls", bytes_out: "Bytes sent", distinct_tools: "Different tools" };

function GlobalCaps() {
  const isAdmin = useCan("admin");
  const names = useNames();
  const caps = useApi<UsageCap[]>("caps");
  const remove = useAction((id: string) => call(`caps/${id}`, { method: "DELETE" }), { said: "Cap removed." });
  const [scope, setScope] = useState<CapScope>("session");
  const [metric, setMetric] = useState<CapMetric>("calls");
  const [limit, setLimit] = useState("100");
  const [window, setWindow] = useState("60");
  const [action, setAction] = useState("alert");
  const add = useAction(() => call("caps", { method: "POST", json: { scope, metric, limit: Number(limit), window_s: Number(window), action } }), { said: "Cap added." });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    add.mutate();
  };
  return (
    <Card title="Usage caps">
      <p className="mb-3">Caps for one agent are on its page under Agents.</p>
      <Loaded query={caps}>
        {(rows) => (rows.length === 0 ? <Empty title="No caps" /> : (
          <ul className="divide-y divide-subtle rounded-control border border-subtle">
            {rows.map((cap) => (
              <li key={cap.id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                <span className="min-w-0 flex-1 text-primary">
                  {cap.description}, {cap.scope === "agent" ? `for ${names.agent(cap.agent_id)}` : cap.scope === "session" ? "per session" : "for all agents together"}
                </span>
                <Tag>{cap.action === "block" ? "blocks" : "alerts"}</Tag>
                {isAdmin && (
                  <Button variant="ghost" size="icon" aria-label={`Remove the cap of ${cap.description}`} disabled={remove.isPending} onClick={() => remove.mutate(cap.id)}>
                    <Trash2 size={16} strokeWidth={1.75} />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        ))}
      </Loaded>
      {isAdmin && (
        <form onSubmit={submit} className="mt-5 grid gap-3 border-t border-subtle pt-4 sm:grid-cols-3 lg:grid-cols-[1fr_1fr_110px_1fr_1fr_auto] lg:items-end">
          <Field label="For">
            {(props) => (
              <Select {...props} value={scope} onChange={(event) => setScope(event.target.value as CapScope)}>
                <option value="session">Each session</option>
                <option value="global">All agents together</option>
              </Select>
            )}
          </Field>
          <Field label="Count">
            {(props) => <Select {...props} value={metric} onChange={(event) => setMetric(event.target.value as CapMetric)}>{(Object.keys(METRICS) as CapMetric[]).map((one) => <option key={one} value={one}>{METRICS[one]}</option>)}</Select>}
          </Field>
          <Field label="At most">{(props) => <Input {...props} type="number" min={1} required value={limit} onChange={(event) => setLimit(event.target.value)} />}</Field>
          <Field label="In">
            {(props) => (
              <Select {...props} value={window} onChange={(event) => setWindow(event.target.value)}>
                <option value="60">a minute</option>
                <option value="600">10 minutes</option>
                <option value="3600">an hour</option>
                <option value="86400">a day</option>
              </Select>
            )}
          </Field>
          <Field label="Then">
            {(props) => (
              <Select {...props} value={action} onChange={(event) => setAction(event.target.value)}>
                <option value="alert">Alert</option>
                <option value="block">Block calls</option>
              </Select>
            )}
          </Field>
          <Button type="submit" disabled={add.isPending}><Plus size={16} strokeWidth={1.75} /> Add cap</Button>
        </form>
      )}
    </Card>
  );
}

function Switches() {
  const names = useNames();
  const all = useApi<KillSwitch[]>("kill-switches?engaged=false");
  return (
    <Card title="Kill switches" actions={<KillButton scope="global" target={null} name="everything" />}>
      <p className="mb-3">Engaged switches show at the top of every page. Releasing one needs an administrator, who confirms who they are.</p>
      <Loaded query={all}>
        {(rows) => (rows.length === 0 ? <Empty title="No kill switch was ever engaged" /> : (
          <ul className="divide-y divide-subtle rounded-control border border-subtle">
            {rows.slice(0, 20).map((one) => (
              <li key={one.id} className="px-3 py-2">
                <p className="text-primary">{stopped(one, names)}{one.reason && `: “${one.reason}”`}</p>
                <p className="text-xs text-muted">
                  Engaged by {one.engaged_by}, {fullTime(one.engaged_at)}
                  {one.released_at ? `. Released by ${one.released_by}, ${fullTime(one.released_at)}` : ". Engaged now"}
                </p>
              </li>
            ))}
          </ul>
        ))}
      </Loaded>
    </Card>
  );
}
