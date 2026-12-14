"use client";

import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, MoreHorizontal, Trash2, UserPlus } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { Tag } from "@/components/chips";
import { EntryForm } from "@/components/credentials";
import { Card, Empty, Fact, Facts, Loaded, Page, Snippet } from "@/components/layout";
import { Toggle } from "@/components/exporter-form";
import { PasskeyForm } from "@/components/passkey-form";
import { Button } from "@/components/ui/button";
import { Field, Input, Select } from "@/components/ui/field";
import { Confirm, Dialog, Menu, MenuItem } from "@/components/ui/overlay";
import { Tabs } from "@/components/ui/tabs";
import { useToast } from "@/components/ui/toast";
import { call, query, useAction, useApi } from "@/lib/api";
import { fullTime, plural, words } from "@/lib/format";
import { useCan, useMe } from "@/lib/me";
import type { AnalystProvider, AnalystState, AuditEntry, AuthState, Invited, Passkey, Role, ServerSettings, User, Verification } from "@/lib/types";
import { useUrl } from "@/lib/url";

export default function Settings() {
  const url = useUrl();
  const isAdmin = useCan("admin");
  const tabs = [
    { id: "account", name: "Your account", content: <Account /> },
    ...(isAdmin
      ? [
          { id: "people", name: "People", content: <People /> },
          { id: "server", name: "Server", content: <Server /> },
          { id: "audit", name: "Audit log", content: <Audit /> },
        ]
      : []),
    { id: "analyst", name: "AI analyst", content: <Analyst /> },
  ];
  const tab = tabs.find(({ id }) => id === url.get("tab"))?.id ?? "account";
  return (
    <Page title="Settings">
      <Tabs label="Settings" value={tab} onChange={(id) => url.set({ tab: id })} tabs={tabs} />
    </Page>
  );
}

function Account() {
  const me = useMe();
  const toast = useToast();
  const possible = useApi<AuthState>("auth/state").data?.passkeys_possible;
  const passkeys = useApi<Passkey[]>("auth/passkeys");
  const [adding, setAdding] = useState(false);
  const [removed, setRemoved] = useState<Passkey | null>(null);
  const remove = useAction((one: Passkey) => call(`auth/passkeys/${encodeURIComponent(one.id)}`, { method: "DELETE" }), { said: "Passkey removed." });
  return (
    <div className="grid max-w-5xl grid-cols-1 items-start gap-4 lg:grid-cols-2">
      <Card title="Passkeys" actions={possible && <Button size="sm" onClick={() => setAdding(true)}>Add passkey</Button>}>
        {possible === false && <p>Passkeys need a host name. Set GATEHOLD_CONSOLE_URL to the address at which people open the console.</p>}
        <Loaded query={passkeys}>
          {(found) =>
            found.length === 0 ? (
              possible !== false && <p>You have none. A passkey is safer than a password, and quicker.</p>
            ) : (
              <ul className="divide-y divide-subtle">
                {found.map((one) => (
                  <li key={one.id} className="flex items-center gap-3 py-2">
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-primary">{one.name}</p>
                      <p className="text-xs text-muted">{one.used_at ? `Last used ${fullTime(one.used_at)}` : `Added ${fullTime(one.created_at)}`}</p>
                    </div>
                    <Button variant="ghost" size="icon" aria-label={`Remove ${one.name}`} onClick={() => setRemoved(one)}><Trash2 size={16} strokeWidth={1.75} /></Button>
                  </li>
                ))}
              </ul>
            )
          }
        </Loaded>
      </Card>
      <Card title={me.has_password ? "Change password" : "Set a password"}>
        <EntryForm
          action={me.has_password ? "Change password" : "Set password"}
          onSubmit={async (values) => {
            await call("auth/password", { method: "POST", json: values });
            toast("Password changed. You are logged out everywhere else.");
          }}
        >
          {/* So that password managers know whose password this is. */}
          <input type="email" autoComplete="username" value={me.email ?? ""} readOnly hidden />
          {me.has_password && (
            <Field label="Current password">{(props) => <Input {...props} name="current_password" type="password" autoComplete="current-password" required />}</Field>
          )}
          <Field label="New password" hint="At least 12 characters.">
            {(props) => <Input {...props} name="new_password" type="password" autoComplete="new-password" minLength={12} required />}
          </Field>
        </EntryForm>
      </Card>
      <Dialog open={adding} onClose={() => setAdding(false)} title="Add a passkey"><PasskeyForm done={() => setAdding(false)} /></Dialog>
      {removed && (
        <Confirm
          open
          danger
          onClose={() => setRemoved(null)}
          title={`Remove ${removed.name}?`}
          description="You can no longer log in with it."
          action="Remove"
          pending={remove.isPending}
          onConfirm={() => remove.mutate(removed, { onSettled: () => setRemoved(null) })}
        />
      )}
    </div>
  );
}

const ROLES: { role: Role; about: string }[] = [
  { role: "viewer", about: "Sees everything except accounts and the audit log" },
  { role: "analyst", about: "Also works on detections and cases, and tests policies" },
  { role: "admin", about: "Also approves and blocks servers and tools, and manages policies and people" },
];

function People() {
  const me = useMe();
  const users = useApi<User[]>("users");
  const [inviting, setInviting] = useState(false);
  const [invited, setInvited] = useState<Invited | null>(null);
  const [asked, setAsked] = useState<User | null>(null);
  const change = useAction(({ id, ...json }: { id: string; role?: Role; active?: boolean }) => call(`users/${id}`, { method: "PATCH", json }));
  const again = useAction((user: User) => call<Invited>(`users/${user.id}/invite`, { method: "POST" }), { done: setInvited });
  return (
    <>
      <Card title="People" actions={<Button size="sm" variant="primary" onClick={() => setInviting(true)}><UserPlus size={14} strokeWidth={1.75} /> Invite</Button>} className="max-w-5xl">
        <Loaded query={users}>
          {(found) => (
            <ul className="divide-y divide-subtle">
              {found.map((user) => (
                <li key={user.id} className="flex flex-wrap items-center gap-3 py-2">
                  <div className="min-w-48 flex-1">
                    <p className="truncate text-primary">{user.email}{user.id === me.id && <span className="text-muted"> (you)</span>}</p>
                    <p className="text-xs text-muted">{user.invite_expires ? `Invited, code valid until ${fullTime(user.invite_expires)}` : `Since ${fullTime(user.created_at)}`}</p>
                  </div>
                  {!user.active && <Tag>off</Tag>}
                  <Select aria-label={`Role of ${user.email}`} value={user.role} disabled={change.isPending} onChange={(event) => change.mutate({ id: user.id, role: event.target.value as Role })}>
                    {ROLES.map(({ role }) => <option key={role} value={role}>{words(role)}</option>)}
                  </Select>
                  <Menu align="end" trigger={<Button variant="ghost" size="icon" aria-label={`More for ${user.email}`}><MoreHorizontal size={16} /></Button>}>
                    <MenuItem disabled={!user.active} onSelect={() => again.mutate(user)}>Make a new code</MenuItem>
                    <MenuItem danger={user.active} onSelect={() => (user.active ? setAsked(user) : change.mutate({ id: user.id, active: true }))}>{user.active ? "Switch account off" : "Switch account on"}</MenuItem>
                  </Menu>
                </li>
              ))}
            </ul>
          )}
        </Loaded>
      </Card>
      <Dialog open={inviting} onClose={() => setInviting(false)} title="Invite someone">
        <EntryForm
          action="Make a code"
          onSubmit={async (values) => {
            setInvited(await call<Invited>("users", { method: "POST", json: values }));
            setInviting(false);
            void users.refetch();
          }}
        >
          <Field label="Email">{(props) => <Input {...props} name="email" type="email" autoComplete="off" required />}</Field>
          <Field label="Role">
            {(props) => (
              <Select {...props} name="role" className="w-full" defaultValue="analyst">
                {ROLES.map(({ role, about }) => <option key={role} value={role}>{words(role)}: {about}</option>)}
              </Select>
            )}
          </Field>
        </EntryForm>
      </Dialog>
      {invited && (
        <Dialog
          open
          onClose={() => setInvited(null)}
          title={`Code for ${invited.user.email}`}
          description="Send this link to them in a safe way. It is shown only once, works only once, and is valid for 7 days. Whoever has it can set the password."
        >
          <Snippet label="Invitation link" text={`${location.origin}/invite#${invited.invite_code}`} />
        </Dialog>
      )}
      {asked && (
        <Confirm
          open
          danger
          onClose={() => setAsked(null)}
          title={`Switch off the account of ${asked.email}?`}
          description="They are logged out at once, and cannot log in until you switch it on again."
          action="Switch off"
          pending={change.isPending}
          onConfirm={() => change.mutate({ id: asked.id, active: false }, { onSettled: () => setAsked(null) })}
        />
      )}
    </>
  );
}

function Server() {
  const found = useApi<ServerSettings>("settings");
  return (
    <Card title="Server" className="max-w-3xl">
      <Loaded query={found}>
        {(data) => (
          <>
            <Facts>
              <Fact name="Version">{data.version}</Fact>
              <Fact name="Keeps messages for">{plural(data.retention_days, "day")}. Detections, cases and the audit log stay.</Fact>
              <Fact name="Policy files"><span className="font-mono">{data.policies_path ?? "None"}</span></Fact>
              <Fact name="If policies cannot be checked">
                {{ auto: "Calls go through, unless a policy was blocking calls", open: "Calls go through", closed: "Calls are blocked" }[data.policy_on_failure] ?? data.policy_on_failure}
              </Fact>
              <Fact name="Console address"><span className="font-mono">{data.console_url}</span></Fact>
              <Fact name="Remote servers"><span className="font-mono">{data.remote_servers.join(", ") || "None"}</span></Fact>
            </Facts>
            <p className="mt-5 border-t border-subtle pt-4 text-xs text-muted">These are set in the configuration file or the environment of the server, for example GATEHOLD_RETENTION_DAYS, and apply after a restart.</p>
          </>
        )}
      </Loaded>
    </Card>
  );
}

const PAGE = 100;

function Audit() {
  const entries = useInfiniteQuery({
    queryKey: ["audit", "pages"],
    queryFn: ({ pageParam }) => call<AuditEntry[]>(`audit${query({ limit: PAGE, before: pageParam })}`),
    initialPageParam: null as number | null,
    getNextPageParam: (page) => (page.length >= PAGE ? page.at(-1)?.id : undefined),
  });
  const verify = useAction(() => call<Verification>("audit/verify"));
  const checked = verify.data;
  return (
    <Card title="Audit log" actions={<Button size="sm" disabled={verify.isPending} onClick={() => verify.mutate()}>Verify</Button>}>
      <p className="mb-4 max-w-3xl">Every login and change. Each entry contains the hash of the one before it, so a change to an old entry shows.</p>
      {checked && (
        <div role="status" className="mb-4 flex items-start gap-3 rounded-control border border-strong bg-base p-4">
          {checked.ok ? <CircleCheck size={18} strokeWidth={1.75} className="shrink-0 text-success" /> : <CircleAlert size={18} strokeWidth={1.75} className="shrink-0 text-decision-block" />}
          <div className="min-w-0 space-y-1">
            <p className="text-primary">{checked.ok ? `All ${plural(checked.entries, "entry", "entries")} are intact.` : `The log was tampered with, at or before entry ${checked.broken_at}.`}</p>
            <p className="text-xs break-words text-muted">To notice if the whole log is ever replaced, keep the last hash somewhere else: <span className="font-mono break-all">{checked.last_hash}</span></p>
          </div>
        </div>
      )}
      <Loaded query={entries}>
        {({ pages }) => (
          <div tabIndex={0} role="region" aria-label="Audit log" className="max-h-[60dvh] overflow-auto">
            <table className="w-full text-left text-table">
              <thead className="sticky top-0 bg-surface text-xs text-muted"><tr>{["Entry", "Time", "Who", "Action", "What", "Details"].map((name) => <th key={name} scope="col" className="h-9 pr-4 font-medium">{name}</th>)}</tr></thead>
              <tbody>
                {pages.flat().map((entry) => (
                  <tr key={entry.id} className="border-t border-subtle hover:bg-hover">
                    <td className="h-10 pr-4 text-muted tabular-nums">{entry.id}</td>
                    <td className="pr-4 whitespace-nowrap tabular-nums">{fullTime(entry.ts)}</td>
                    <td className="pr-4 text-primary">{entry.actor}</td>
                    <td className="pr-4 font-mono text-primary">{entry.action}</td>
                    <td className="pr-4"><span title={entry.target} className="block max-w-56 truncate font-mono text-xs">{entry.target}</span></td>
                    <td><span title={JSON.stringify(entry.detail)} className="block max-w-sm truncate font-mono text-xs">{JSON.stringify(entry.detail)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {pages[0]?.length === 0 && <Empty title="Nothing yet" />}
          </div>
        )}
      </Loaded>
      {entries.hasNextPage && <Button size="sm" className="mt-4" disabled={entries.isFetchingNextPage} onClick={() => void entries.fetchNextPage()}>Show older entries</Button>}
    </Card>
  );
}

const MODELS: Record<AnalystProvider, { name: string; models: string[] }> = {
  anthropic: { name: "Anthropic", models: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"] },
  openai: { name: "OpenAI", models: ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-luna"] },
};

function Analyst() {
  const found = useApi<AnalystState>("analyst");
  const isAdmin = useCan("admin");
  return (
    <div className="grid max-w-5xl grid-cols-1 items-start gap-4 lg:grid-cols-2">
      <Card title="AI analyst">
        <Loaded query={found}>
          {(state) =>
            state.locked ? (
              <div className="space-y-3">
                <p className="text-primary">Off. This server keeps everything on this computer, and an AI provider is on another one.</p>
                <p>Whoever runs the server can allow it with GATEHOLD_LOCAL_ONLY=false. <Link href="/privacy" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">What that means</Link></p>
                {isAdmin && state.configured && <AnalystKey />}
              </div>
            ) : isAdmin ? (
              // Starts again after a change, so that it always shows what is stored.
              <AnalystForm key={JSON.stringify(state)} state={state} />
            ) : (
              <p className="text-primary">{state.enabled ? `On, with ${state.model} of ${MODELS[state.provider ?? "anthropic"].name}.` : "Off. An administrator can switch it on."}</p>
            )
          }
        </Loaded>
      </Card>
      <Card title="What is sent">
        <div className="space-y-3">
          <p>Nothing, until someone asks for a summary, an explanation or a search. They first see the whole request, and then decide whether to send it. The audit log notes who did.</p>
          <p>For a case or a detection: its title, explanation and times, the names of the agent, server and tool, and the decisions. Secrets that Gatehold recognizes are removed. The accounts of your people and the names of computers are left out.</p>
          <p>For a search: only the question.</p>
          <p>The answers never allow, block or close anything.</p>
        </div>
      </Card>
    </div>
  );
}

function AnalystKey() {
  const [removing, setRemoving] = useState(false);
  const remove = useAction(() => call("analyst", { method: "DELETE" }), { said: "Key deleted. The AI analyst is off." });
  return (
    <>
      <Button size="sm" className="mt-4" onClick={() => setRemoving(true)}>Delete the key</Button>
      {removing && (
        <Confirm
          open
          danger
          onClose={() => setRemoving(false)}
          title="Delete the key?"
          description="The AI analyst is off until somebody adds a key again. Summaries that were written stay."
          action="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate(undefined, { onSettled: () => setRemoving(false) })}
        />
      )}
    </>
  );
}

function AnalystForm({ state }: { state: AnalystState }) {
  const toast = useToast();
  const client = useQueryClient();
  const [provider, setProvider] = useState<AnalystProvider>(state.provider ?? "anthropic");
  const same = state.configured && provider === state.provider;
  return (
    <>
      <p className="mb-4 text-primary">{state.enabled ? `On. Requests go to ${state.address}.` : state.configured ? "Off. A key is stored." : "Off. It needs a key of your own, and you pay the provider for what you use."}</p>
      <EntryForm
        action="Save"
        onSubmit={async (values) => {
          await call("analyst", {
            method: "PUT",
            json: {
              provider,
              model: values.model?.trim(),
              ...(values.key?.trim() ? { key: values.key.trim() } : {}),
              enabled: values.enabled === "on",
              include_content: values.include_content === "on",
            },
          });
          toast("Saved.");
          void client.invalidateQueries();
        }}
      >
        <Toggle name="enabled" label="Use the AI analyst" defaultChecked={state.enabled || !state.configured} />
        <Field label="Provider">
          {(props) => (
            <Select {...props} className="w-full" value={provider} onChange={(event) => setProvider(event.target.value as AnalystProvider)}>
              {Object.entries(MODELS).map(([id, { name }]) => <option key={id} value={id}>{name}</option>)}
            </Select>
          )}
        </Field>
        <Field label="Model" hint={provider === "anthropic" ? "If the model declines, Anthropic may let another Claude model answer. The answer names the one that did." : undefined}>
          {(props) => <Input key={provider} {...props} name="model" list="models" required autoComplete="off" defaultValue={same ? (state.model ?? "") : MODELS[provider].models[0]} />}
        </Field>
        <datalist id="models">{MODELS[provider].models.map((model) => <option key={model} value={model} />)}</datalist>
        <Field label="API key" hint={same ? "One is stored. Leave this empty to keep it." : "Stored encrypted, and never shown again."}>
          {(props) => <Input {...props} name="key" type="password" autoComplete="off" required={!same} />}
        </Field>
        <Toggle name="include_content" label="Send recorded content as well" hint="Arguments and results of calls, excerpts and notes. Answers are better with it, but it may hold private text." defaultChecked={state.include_content} />
      </EntryForm>
      {state.configured && <AnalystKey />}
    </>
  );
}
