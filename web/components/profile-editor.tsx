"use client";

import { useQuery } from "@tanstack/react-query";
import { FlaskConical, Plus, ShieldCheck, Sparkles, Trash2, X } from "lucide-react";
import Link from "next/link";
import { type FormEvent, useEffect, useState } from "react";

import { ProfileModeChip, Tag } from "@/components/chips";
import { AiDraft, Templates } from "@/components/profile-extras";
import { Card, Empty, Loaded, Problem } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea } from "@/components/ui/field";
import { Dialog } from "@/components/ui/overlay";
import { Tabs } from "@/components/ui/tabs";
import { ApiError, call, useAction, useApi } from "@/lib/api";
import { count, fullTime, plural, time } from "@/lib/format";
import { useCan } from "@/lib/me";
import { EFFECTS, MODES, sameRule, sentence } from "@/lib/profiles";
import type { AgentProfile, Effect, ProfileMode, ProfileReplay, ProfileRule } from "@/lib/types";

function Sentence({ rule }: { rule: ProfileRule }) {
  return (
    <span className="break-words">
      {sentence(rule).map((part, at) => (part.strong ? <strong key={at} className="font-mono font-semibold text-primary">{part.text}</strong> : <span key={at}>{part.text}</span>))}
    </span>
  );
}

/** The profile of one agent: its rules as sentences, its YAML, and what it learned. */
export function ProfileEditor({ agentId }: { agentId: string }) {
  const found = useApi<AgentProfile>(`agents/${agentId}/profile`);
  return <Loaded query={found}>{(profile) => <Editor profile={profile} />}</Loaded>;
}

function Editor({ profile }: { profile: AgentProfile }) {
  const isAdmin = useCan("admin");
  const canEdit = isAdmin && !profile.from_file;
  const [trying, setTrying] = useState<{ rules: ProfileRule[]; enforce: boolean } | null>(null);
  const save = useAction(
    (change: { mode: ProfileMode; rules: ProfileRule[] }) => call(`agents/${profile.agent_id}/profile`, { method: "PUT", json: change }),
    { said: "Profile saved." },
  );
  /** In enforce mode, new rules are tried on recorded calls first, as for switching to it. */
  const change = (rules: ProfileRule[]) => (profile.mode === "enforce" ? setTrying({ rules, enforce: true }) : save.mutate({ mode: profile.mode, rules }));
  return (
    <div className="space-y-4">
      <Card
        title={<span className="flex items-center gap-3">Profile <ProfileModeChip mode={profile.mode} /></span>}
        actions={
          canEdit && (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={() => setTrying({ rules: profile.rules, enforce: false })}><FlaskConical size={14} strokeWidth={1.75} /> Try on recorded calls</Button>
              {profile.mode !== "enforce" ? (
                <>
                  <Select aria-label="Mode" value={profile.mode} disabled={save.isPending} onChange={(event) => save.mutate({ mode: event.target.value as ProfileMode, rules: profile.rules })}>
                    <option value="learning">Learning</option>
                    <option value="monitor">Monitor</option>
                  </Select>
                  <Button variant="primary" size="sm" disabled={profile.rules.length === 0} onClick={() => setTrying({ rules: profile.rules, enforce: true })}>
                    <ShieldCheck size={14} strokeWidth={1.75} /> Switch to enforce
                  </Button>
                </>
              ) : (
                <Button size="sm" disabled={save.isPending} onClick={() => save.mutate({ mode: "monitor", rules: profile.rules })}>Back to monitor</Button>
              )}
            </div>
          )
        }
      >
        <p>{MODES[profile.mode].about} {profile.mode !== "learning" && "A call that no rule allows is denied; when several apply, the strictest decides."}</p>
        <p className="mt-1 text-xs text-muted">
          Version {profile.version}, changed {fullTime(profile.updated_at)}.
          {profile.template_id && ` Started from the ${profile.template_id} template.`}
          {profile.from_file && " Defined in a file on the server, so it can only be changed there."}
        </p>
      </Card>
      <Tabs
        label="Profile"
        tabs={[
          {
            id: "rules",
            name: "Rules",
            content: (
              <div className="grid gap-4 lg:grid-cols-[1fr_minmax(0,360px)]">
                <Rules profile={profile} canEdit={canEdit} change={change} pending={save.isPending} />
                <Suggestions profile={profile} canEdit={canEdit} change={change} />
              </div>
            ),
          },
          { id: "yaml", name: "YAML", content: <Yaml key={profile.version} profile={profile} canEdit={canEdit} /> },
          { id: "templates", name: "Templates", content: <Templates profile={profile} canEdit={canEdit} /> },
          { id: "ai", name: "AI draft", content: <AiDraft profile={profile} canEdit={canEdit} change={change} /> },
        ]}
      />
      {trying && (
        <Replay
          agentId={profile.agent_id}
          rules={trying.rules}
          enforce={trying.enforce}
          onClose={() => setTrying(null)}
          onEnforce={() => save.mutate({ mode: "enforce", rules: trying.rules }, { onSuccess: () => setTrying(null) })}
          pending={save.isPending}
        />
      )}
    </div>
  );
}

type Change = (rules: ProfileRule[]) => void;

function Rules({ profile, canEdit, change, pending }: { profile: AgentProfile; canEdit: boolean; change: Change; pending: boolean }) {
  const servers = new Map<string, ProfileRule[]>();
  for (const rule of profile.rules) servers.set(rule.server, [...(servers.get(rule.server) ?? []), rule]);
  const remove = (rule: ProfileRule) => change(profile.rules.filter((one) => one !== rule));
  return (
    <Card title={plural(profile.rules.length, "rule")}>
      {profile.rules.length === 0 && (
        <Empty title="No rules yet">
          <p>Accept rules suggested from what the agent did, or add your own.</p>
        </Empty>
      )}
      <div className="space-y-5">
        {[...servers].map(([server, rules]) => (
          <section key={server}>
            <h3 className="mb-2 text-xs font-medium tracking-wide text-muted uppercase">{server === "*" ? "Any server" : server}</h3>
            <ul className="divide-y divide-subtle rounded-control border border-subtle">
              {rules.map((rule, at) => (
                <li key={rule.id ?? at} className="flex items-start gap-3 px-3 py-2">
                  <Tag>{rule.effect === "require_approval" ? "approval" : rule.effect}</Tag>
                  <span className="min-w-0 flex-1"><Sentence rule={rule} /></span>
                  {canEdit && (
                    <Button variant="ghost" size="icon" aria-label="Remove this rule" disabled={pending} onClick={() => remove(rule)}>
                      <Trash2 size={16} strokeWidth={1.75} />
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      {canEdit && <AddRule add={(rule) => change([...profile.rules, rule])} pending={pending} />}
    </Card>
  );
}

function AddRule({ add, pending }: { add: (rule: ProfileRule) => void; pending: boolean }) {
  const [effect, setEffect] = useState<Effect>("allow");
  const [server, setServer] = useState("");
  const [tools, setTools] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const names = tools.split(",").map((one) => one.trim()).filter(Boolean);
    add({ effect, server: server.trim() || "*", tools: names.length ? names : ["*"] });
    setServer("");
    setTools("");
  };
  return (
    <form onSubmit={submit} className="mt-5 grid gap-3 border-t border-subtle pt-4 sm:grid-cols-[auto_1fr_1fr_auto] sm:items-end">
      <Field label="Effect">
        {(props) => (
          <Select {...props} value={effect} onChange={(event) => setEffect(event.target.value as Effect)}>
            {(Object.keys(EFFECTS) as Effect[]).map((one) => <option key={one} value={one}>{EFFECTS[one]}</option>)}
          </Select>
        )}
      </Field>
      <Field label="Server">{(props) => <Input {...props} placeholder="* for any" value={server} onChange={(event) => setServer(event.target.value)} />}</Field>
      <Field label="Tools">{(props) => <Input {...props} placeholder="get_ticket, search_*" value={tools} onChange={(event) => setTools(event.target.value)} />}</Field>
      <Button type="submit" disabled={pending}><Plus size={16} strokeWidth={1.75} /> Add rule</Button>
    </form>
  );
}

function Suggestions({ profile, canEdit, change }: { profile: AgentProfile; canEdit: boolean; change: Change }) {
  const found = useApi<ProfileRule[]>(`agents/${profile.agent_id}/profile/suggestions`);
  const [rejected, setRejected] = useState<ProfileRule[]>([]);
  const open = (found.data ?? []).filter((rule) => !profile.rules.some((one) => sameRule(one, rule)) && !rejected.some((one) => sameRule(one, rule)));
  return (
    <Card title={<span className="flex items-center gap-2"><Sparkles size={16} strokeWidth={1.75} className="text-accent" /> Suggested from learning</span>}>
      <p className="mb-3 text-xs text-muted">Rules that allow what the agent has done so far.</p>
      {found.error && <Problem error={found.error} />}
      {found.data && open.length === 0 && <p>Nothing new to suggest.</p>}
      <ul className="space-y-2">
        {open.map((rule, at) => (
          <li key={at} className="rounded-control border border-subtle p-3">
            <Sentence rule={rule} />
            {canEdit && (
              <div className="mt-2 flex gap-2">
                <Button size="sm" variant="primary" onClick={() => change([...profile.rules, rule])}>Accept</Button>
                <Button size="sm" onClick={() => setRejected([...rejected, rule])}><X size={14} strokeWidth={1.75} /> Reject</Button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Yaml({ profile, canEdit }: { profile: AgentProfile; canEdit: boolean }) {
  const path = `agents/${profile.agent_id}/profile.yaml`;
  const yaml = useQuery({
    queryKey: ["agents", path, profile.version],
    queryFn: async () => {
      const response = await fetch(`/api/${path}`, { headers: { "X-Gatehold": "1" } });
      if (!response.ok) throw new ApiError(response.status, "The profile cannot be loaded.");
      return response.text();
    },
  });
  const [text, setText] = useState<string | null>(null);
  const save = useAction(() => call(path, { method: "PUT", text: text ?? "" }), { said: "Profile saved.", done: () => setText(null) });
  return (
    <Card
      title="As YAML"
      actions={canEdit && text !== null && <Button variant="primary" size="sm" disabled={save.isPending} onClick={() => save.mutate()}>Save</Button>}
    >
      <p className="mb-3 text-xs text-muted">The same profile as a file, which <span className="font-mono">GATEHOLD_PROFILES</span> can load. To enforce changed rules, use <strong>Switch to enforce</strong> on the rules.</p>
      {yaml.error ? <Problem error={yaml.error} /> : (
        <Textarea
          aria-label="Profile as YAML"
          className="min-h-80 font-mono text-table"
          spellCheck={false}
          readOnly={!canEdit}
          value={text ?? yaml.data ?? ""}
          onChange={(event) => setText(event.target.value)}
        />
      )}
    </Card>
  );
}

type ReplayProps = { agentId: string; rules: ProfileRule[]; enforce: boolean; onClose: () => void; onEnforce: () => void; pending: boolean };

/** What the rules would have done to the agent's calls of the last week. Enforcing waits for it. */
function Replay({ agentId, rules, enforce, onClose, onEnforce, pending }: ReplayProps) {
  const run = useAction((given: ProfileRule[]) => call<ProfileReplay>(`agents/${agentId}/profile/replay`, { method: "POST", json: { rules: given } }), { quiet: true });
  const { mutate } = run;
  useEffect(() => mutate(rules), [mutate, rules]);
  const result = run.data;
  return (
    <Dialog
      open
      wide
      onClose={onClose}
      title={enforce ? "Enforce these rules?" : "These rules on recorded calls"}
      description="What the rules would have done to the agent's calls of the last 7 days."
      footer={
        <>
          <Button onClick={onClose}>{enforce ? "Cancel" : "Close"}</Button>
          {enforce && <Button variant="primary" disabled={!result || pending} onClick={onEnforce}>Enforce</Button>}
        </>
      }
    >
      {run.isPending && <p role="status">Trying the rules…</p>}
      {run.error && <Problem error={run.error} />}
      {result && (
        <>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              ["Calls", result.calls],
              ["Allowed", result.allowed],
              ["Would be denied", result.denied],
              ["Would wait for approval", result.approval],
            ].map(([name, value]) => (
              <div key={name} className="rounded-control border border-subtle p-3">
                <dt className="text-xs text-muted">{name}</dt>
                <dd className="text-lg font-semibold text-primary tabular-nums">{count(Number(value))}</dd>
              </div>
            ))}
          </dl>
          {result.not_checked > 0 && <p className="text-xs text-muted">{plural(result.not_checked, "call")} could not be checked.</p>}
          {result.truncated && <p className="text-xs text-muted">Only the newest calls were tried.</p>}
          {result.samples.length > 0 ? (
            <section>
              <h3 className="mb-2 font-medium text-primary">Calls it would have stopped</h3>
              <ul className="divide-y divide-subtle rounded-control border border-subtle">
                {result.samples.map((sample) => (
                  <li key={sample.event_id}>
                    <Link href={`/activity?open=${sample.event_id}`} target="_blank" className="flex items-center gap-3 px-3 py-2 text-table hover:bg-hover">
                      <span className="w-20 shrink-0 text-muted tabular-nums">{time(sample.ts)}</span>
                      <span className="min-w-0 flex-1 truncate font-mono text-primary">{sample.tool} <span className="text-muted">on {sample.server}</span></span>
                      <Tag>{sample.effect === "require_approval" ? "approval" : sample.effect}</Tag>
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          ) : (
            <p>None of these calls would have been stopped.</p>
          )}
          {enforce && <p className="text-xs text-muted">Enforcing asks you to confirm who you are.</p>}
        </>
      )}
    </Dialog>
  );
}
