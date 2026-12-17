"use client";

import { ChevronRight, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { type FormEvent, useState } from "react";

import { DecisionChip, ProfileModeChip, Tag } from "@/components/chips";
import { Grants } from "@/components/grants";
import { KillButton } from "@/components/kill";
import { Card, Empty, Fact, Facts, Loaded, Page } from "@/components/layout";
import { ProfileEditor } from "@/components/profile-editor";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea } from "@/components/ui/field";
import { Tabs } from "@/components/ui/tabs";
import { call, query, useAction, useApi } from "@/lib/api";
import { fullTime, time, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { AgentRow, Call, CapMetric, RegisterEntry, RiskLevel, UsageCap, User } from "@/lib/types";
import { useUrl } from "@/lib/url";

export default function AgentPage() {
  const { id } = useParams<{ id: string }>();
  const agents = useApi<AgentRow[]>("agents?limit=500");
  return (
    <Loaded query={agents}>
      {(rows) => {
        const agent = rows.find((one) => one.id === id);
        return agent ? <AgentView agent={agent} /> : <Page title="Agent"><Empty title="Gatehold does not know this agent" /></Page>;
      }}
    </Loaded>
  );
}

function AgentView({ agent }: { agent: AgentRow }) {
  const url = useUrl();
  return (
    <Page
      title={agent.name}
      about={
        <span className="flex flex-wrap items-center gap-2">
          <Link href="/agents" className="flex items-center gap-1 rounded-control text-accent hover:underline">Agents <ChevronRight size={14} /></Link>
          {agent.profile_mode && <ProfileModeChip mode={agent.profile_mode} />}
          <span>On {agent.host}, last seen {fullTime(agent.last_seen)}</span>
        </span>
      }
      actions={!agent.switch_id && <KillButton scope="agent" target={agent.id} name={agent.name} size="md" />}
    >
      <Tabs
        label="Agent"
        value={url.get("tab") ?? "profile"}
        onChange={(tab) => url.set({ tab })}
        tabs={[
          { id: "profile", name: "Profile", content: <ProfileEditor agentId={agent.id} /> },
          { id: "activity", name: "Activity", content: <Activity agent={agent} /> },
          { id: "grants", name: "Grants", content: <Grants agentId={agent.id} /> },
          { id: "register", name: "Register", content: <Register agentId={agent.id} /> },
          { id: "caps", name: "Caps", content: <Caps agent={agent} /> },
        ]}
      />
    </Page>
  );
}

function Activity({ agent }: { agent: AgentRow }) {
  const calls = useApi<Call[]>(`calls${query({ agent_id: agent.id, limit: 25 })}`);
  return (
    <Card title="Latest tool calls" actions={<Link href={`/activity?agent_id=${agent.id}`} className="rounded-control text-table text-accent hover:underline">Open in Live activity</Link>}>
      <p className="mb-3">{agent.denials_24h ? `Its profile denied ${agent.denials_24h} calls in the last 24 hours.` : "Its profile denied nothing in the last 24 hours."}</p>
      <Loaded query={calls}>
        {(rows) => (rows.length === 0 ? <Empty title="No calls yet" /> : (
          <ul className="divide-y divide-subtle rounded-control border border-subtle">
            {rows.map((one) => (
              <li key={one.id}>
                <Link href={`/activity?open=${one.id}`} className="flex items-center gap-3 px-3 py-2 text-table hover:bg-hover">
                  <span className="w-20 shrink-0 text-muted tabular-nums">{time(one.ts)}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-primary">{one.tool_name ?? one.method}</span>
                  {one.profile_decision && one.profile_decision !== "allow" && <Tag>profile: {one.profile_decision === "require_approval" ? "approval" : one.profile_decision}</Tag>}
                  <DecisionChip decision={one.policy_decision} />
                </Link>
              </li>
            ))}
          </ul>
        ))}
      </Loaded>
    </Card>
  );
}

const RISKS: RiskLevel[] = ["low", "medium", "high", "critical"];

function Register({ agentId }: { agentId: string }) {
  const found = useApi<RegisterEntry>(`agents/${agentId}/register`);
  return <Loaded query={found}>{(entry) => <RegisterForm key={`${entry.agent_id} ${entry.last_reviewed_at}`} entry={entry} />}</Loaded>;
}

function RegisterForm({ entry }: { entry: RegisterEntry }) {
  const isAdmin = useCan("admin");
  const users = useApi<User[]>(isAdmin ? "users" : null).data ?? [];
  const [owner, setOwner] = useState(entry.owner_user_id ?? "");
  const [purpose, setPurpose] = useState(entry.purpose);
  const [unit, setUnit] = useState(entry.business_unit);
  const [risk, setRisk] = useState(entry.risk_level ?? "");
  const [categories, setCategories] = useState(entry.data_categories.join(", "));
  const save = useAction(
    () => call(`agents/${entry.agent_id}/register`, {
      method: "PUT",
      json: {
        owner_user_id: owner || null,
        purpose,
        business_unit: unit,
        risk_level: risk || null,
        data_categories: categories.split(",").map((one) => one.trim()).filter(Boolean),
      },
    }),
    { said: "Register saved." },
  );
  const reviewed = useAction(() => call(`agents/${entry.agent_id}/register/reviewed`, { method: "POST" }), { said: "Marked as reviewed today." });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate();
  };
  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_minmax(0,320px)]">
      <Card title="Who answers for it">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Owner">
            {(props) => (isAdmin ? (
              <Select {...props} value={owner} onChange={(event) => setOwner(event.target.value)}>
                <option value="">Nobody</option>
                {users.filter((one) => one.active).map((one) => <option key={one.id} value={one.id}>{one.email}</option>)}
              </Select>
            ) : <Input {...props} readOnly value={entry.owner_email ?? "Nobody"} />)}
          </Field>
          <Field label="Purpose">{(props) => <Textarea {...props} readOnly={!isAdmin} maxLength={2000} value={purpose} onChange={(event) => setPurpose(event.target.value)} />}</Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Business unit">{(props) => <Input {...props} readOnly={!isAdmin} maxLength={200} value={unit} onChange={(event) => setUnit(event.target.value)} />}</Field>
            <Field label="Risk">
              {(props) => (
                <Select {...props} disabled={!isAdmin} value={risk} onChange={(event) => setRisk(event.target.value)}>
                  <option value="">Not set</option>
                  {RISKS.map((one) => <option key={one} value={one}>{words(one)}</option>)}
                </Select>
              )}
            </Field>
          </div>
          <Field label="Data it handles" hint="Comma separated, such as customer records, source code.">
            {(props) => <Input {...props} readOnly={!isAdmin} value={categories} onChange={(event) => setCategories(event.target.value)} />}
          </Field>
          {isAdmin && <Button type="submit" variant="primary" disabled={save.isPending}>Save</Button>}
        </form>
      </Card>
      <Card title="Review">
        <Facts>
          <Fact name="Last reviewed">{entry.last_reviewed_at ? fullTime(entry.last_reviewed_at) : "Never"}</Fact>
          <Fact name="Next review">
            {entry.review_due_at ? <span className={entry.review_overdue ? "font-medium text-severity-high" : undefined}>{fullTime(entry.review_due_at)}{entry.review_overdue && ", overdue"}</span> : "Not planned"}
          </Fact>
        </Facts>
        {entry.needs_owner && <p className="mt-3 text-severity-medium">This agent has no owner.</p>}
        {isAdmin && <Button className="mt-4" disabled={reviewed.isPending} onClick={() => reviewed.mutate()}>Mark as reviewed today</Button>}
      </Card>
    </div>
  );
}

const METRICS: Record<CapMetric, string> = { calls: "Tool calls", bytes_out: "Bytes sent", distinct_tools: "Different tools" };
const WINDOWS = [[60, "a minute"], [600, "10 minutes"], [3600, "an hour"], [86_400, "a day"]] as const;

function Caps({ agent }: { agent: AgentRow }) {
  const isAdmin = useCan("admin");
  const caps = useApi<UsageCap[]>("caps");
  const remove = useAction((id: string) => call(`caps/${id}`, { method: "DELETE" }), { said: "Cap removed." });
  return (
    <Card title="Usage caps">
      <p className="mb-3">Limits over a rolling window. Going over opens a detection and, if the cap blocks, refuses calls until the window has room again.</p>
      <Loaded query={caps}>
        {(rows) => {
          const mine = rows.filter((cap) => cap.scope !== "agent" || cap.agent_id === agent.id);
          return mine.length === 0 ? <Empty title="No caps apply to this agent" /> : (
            <ul className="divide-y divide-subtle rounded-control border border-subtle">
              {mine.map((cap) => (
                <li key={cap.id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                  <span className="min-w-0 flex-1 text-primary">{cap.description}, {cap.scope === "agent" ? "for this agent" : cap.scope === "session" ? "per session" : "for all agents together"}</span>
                  <Tag>{cap.action === "block" ? "blocks" : "alerts"}</Tag>
                  {cap.exceeded_until && new Date(cap.exceeded_until) > new Date() && <span className="text-table font-medium text-severity-high">Over until {time(cap.exceeded_until)}</span>}
                  {isAdmin && (
                    <Button variant="ghost" size="icon" aria-label={`Remove the cap of ${cap.description}`} disabled={remove.isPending} onClick={() => remove.mutate(cap.id)}>
                      <Trash2 size={16} strokeWidth={1.75} />
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          );
        }}
      </Loaded>
      {isAdmin && <AddCap agentId={agent.id} />}
    </Card>
  );
}

function AddCap({ agentId }: { agentId: string }) {
  const [metric, setMetric] = useState<CapMetric>("calls");
  const [limit, setLimit] = useState("100");
  const [window, setWindow] = useState("60");
  const [action, setAction] = useState("alert");
  const add = useAction(
    () => call("caps", { method: "POST", json: { scope: "agent", agent_id: agentId, metric, limit: Number(limit), window_s: Number(window), action } }),
    { said: "Cap added." },
  );
  const submit = (event: FormEvent) => {
    event.preventDefault();
    add.mutate();
  };
  return (
    <form onSubmit={submit} className="mt-5 grid gap-3 border-t border-subtle pt-4 sm:grid-cols-[1fr_120px_1fr_1fr_auto] sm:items-end">
      <Field label="Count">
        {(props) => <Select {...props} value={metric} onChange={(event) => setMetric(event.target.value as CapMetric)}>{(Object.keys(METRICS) as CapMetric[]).map((one) => <option key={one} value={one}>{METRICS[one]}</option>)}</Select>}
      </Field>
      <Field label="At most">{(props) => <Input {...props} type="number" min={1} required value={limit} onChange={(event) => setLimit(event.target.value)} />}</Field>
      <Field label="In">
        {(props) => <Select {...props} value={window} onChange={(event) => setWindow(event.target.value)}>{WINDOWS.map(([seconds, name]) => <option key={seconds} value={seconds}>{name}</option>)}</Select>}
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
  );
}
