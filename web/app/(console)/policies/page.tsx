"use client";

import { CircleAlert, CircleCheck, MoreHorizontal, Plus } from "lucide-react";
import { useState } from "react";

import { ModeChip, Tag } from "@/components/chips";
import { Card, Empty, Loaded, Page } from "@/components/layout";
import { blocks, EnforceDialog, looksBack, PolicyEditor, save } from "@/components/policy-editor";
import { Button } from "@/components/ui/button";
import { Field, Input, Switch } from "@/components/ui/field";
import { Confirm, Menu, MenuItem } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime, plural } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { LostNotes, Policy, PolicyList, PolicyView, PrivateRepository } from "@/lib/types";
import { useUrl } from "@/lib/url";

const ACTIONS = { block: "Blocks", require_approval: "Asks a person about", alert: "Raises an alert for", allow: "Always allows" };

function about({ action, scope, conditions }: Policy): string {
  const list = (value: unknown) => (Array.isArray(value) ? value.join(", ") : String(value));
  const tools = scope.tools ? `calls to ${list(scope.tools)}` : "calls";
  const servers = scope.servers ? ` on ${list(scope.servers)}` : "";
  const agents = scope.agents ? ` by ${list(scope.agents)}` : "";
  const wanted = Object.keys(conditions).length ? ", under conditions" : "";
  return `${ACTIONS[action]} ${tools}${servers}${agents}${wanted}`;
}

export default function Policies() {
  const url = useUrl();
  const canWrite = useCan("admin");
  const found = useApi<PolicyList>("policies");
  const [edited, setEdited] = useState<PolicyView | null>(null);
  const [enforced, setEnforced] = useState<Policy | null>(null);
  const [removed, setRemoved] = useState<Policy | null>(null);
  const store = useAction((policy: Policy) => save(policy));
  const remove = useAction((policy: Policy) => call(`policies/${policy.name}`, { method: "DELETE" }), { said: "Policy deleted." });

  // Whatever starts to block calls shows first what it would have blocked.
  const apply = (view: PolicyView, changes: Partial<Policy>) => {
    const policy = { ...view.policy, ...changes };
    if (blocks(policy) && !blocks(view.policy)) setEnforced(policy);
    else store.mutate(policy);
  };

  const add = <Button variant="primary" onClick={() => url.set({ new: "1" })}><Plus size={16} /> New policy</Button>;
  return (
    <Page
      title="Policies"
      about="Rules about what agents may do. In monitor mode, a policy only records what it would have blocked."
      actions={canWrite && add}
    >
      <Loaded query={found}>
        {(list) => { const { policies, outdated } = list; return (
          policies.length === 0 ? (
            <Card><Empty title="No policies yet"><p>Gatehold reports what it finds suspicious without any. Write a policy to block or allow calls.</p>{canWrite && add}</Empty></Card>
          ) : (
            <>
            {outdated && outdated.length > 0 && (
              <p role="status" className="mb-3 flex items-start gap-2 rounded-card border border-subtle bg-surface p-4">
                <CircleAlert size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-info" />
                <span className="min-w-0 break-words text-primary">Restart the agents that use {outdated.join(", ")}. They still run an older Gatehold, which does not know policies about what was read before or what is sent.</span>
              </p>
            )}
            <ul className="space-y-3">
              {policies.map((view) => {
                const { policy, from_file, tested } = view;
                const fixed = !canWrite || from_file;
                return (
                  <li key={policy.name} className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-card border border-subtle bg-surface p-5">
                    <div className="min-w-60 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button onClick={() => setEdited(view)} className="rounded-control text-left font-mono text-table font-medium break-all text-primary hover:underline">{policy.name}</button>
                        {from_file && <Tag>from a file</Tag>}
                        {!policy.enabled && <Tag>off</Tag>}
                        {(policy.action === "block" || policy.action === "require_approval") && !tested && <Tag>not tested</Tag>}
                      </div>
                      <p className="break-words">{about(policy)}</p>
                    </div>
                    <ModeChip mode={policy.mode} partly={policy.enabled && looksBack(policy) && list.coverage?.everywhere === false} />
                    <label className="flex items-center gap-2.5">
                      <Switch
                        aria-label={`Enforce ${policy.name}`}
                        disabled={fixed || store.isPending}
                        checked={policy.mode === "enforce"}
                        onCheckedChange={(on) => apply(view, { mode: on ? "enforce" : "monitor" })}
                      />
                      Enforce
                    </label>
                    <Menu align="end" trigger={<Button variant="ghost" size="icon" aria-label={`More for ${policy.name}`}><MoreHorizontal size={16} /></Button>}>
                      <MenuItem onSelect={() => setEdited(view)}>{fixed ? "Open" : "Edit"}</MenuItem>
                      {!fixed && <MenuItem onSelect={() => apply(view, { enabled: !policy.enabled })}>{policy.enabled ? "Switch off" : "Switch on"}</MenuItem>}
                      {!fixed && <MenuItem danger onSelect={() => setRemoved(policy)}>Delete</MenuItem>}
                    </Menu>
                  </li>
                );
              })}
            </ul>
            <Reached list={list} />
            <LostWindows />
            <Repositories unclear={list.unclear_remotes ?? []} />
            </>
          )
        ); }}
      </Loaded>
      {(edited || (url.get("new") && canWrite)) && (
        <PolicyEditor key={edited?.policy.name ?? ""} view={edited} onClose={() => { setEdited(null); if (url.get("new")) url.set({ new: null }); }} />
      )}
      {enforced && <EnforceDialog policy={enforced} onClose={() => setEnforced(null)} />}
      {removed && (
        <Confirm
          open
          danger
          onClose={() => setRemoved(null)}
          title={`Delete ${removed.name}?`}
          description="It stops applying within seconds, and cannot be brought back."
          action="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate(removed, { onSettled: () => setRemoved(null) })}
        />
      )}
    </Page>
  );
}

/** For policies that look at what was read before: which of the connected agents they see in full. */
function Reached({ list: { coverage } }: { list: PolicyList }) {
  if (!coverage) return null;
  return (
    <section aria-labelledby="reached" className="mt-6 space-y-3 rounded-card border border-subtle bg-surface p-5">
      <h2 id="reached" className="font-medium text-primary">What policies about earlier reads see</h2>
      {coverage.agents.length === 0 ? <p>No agent is connected now. Open one, and it appears here.</p> : (
        <ul className="space-y-2">
          {coverage.agents.map((one) => {
            const Icon = one.covered ? CircleCheck : CircleAlert;
            return (
              <li key={`${one.name} ${one.host} ${one.says}`} className="flex items-start gap-2">
                <Icon size={16} strokeWidth={1.75} aria-hidden className={`mt-0.5 shrink-0 ${one.covered ? "text-success" : "text-info"}`} />
                <span className="min-w-0 break-words"><span className="text-primary">{one.name} on {one.host}.</span> {one.says}</span>
              </li>
            );
          })}
        </ul>
      )}
      {coverage.strange_tools.length > 0 && <p className="break-words">Gatehold does not know these tools of Claude Code: <span className="font-mono text-primary">{coverage.strange_tools.join(", ")}</span>. Only policies with <span className="font-mono">sends: possible</span> count them as sends.</p>}
    </section>
  );
}

/** Windows of which notes are missing. Everything that they send counts as if they had read something sensitive. */
function LostWindows() {
  const isAdmin = useCan("admin");
  const lost = useApi<LostNotes[]>("policies/notes").data ?? [];
  const [asked, setAsked] = useState<LostNotes | null>(null);
  const clear = useAction((one: LostNotes) => call(`policies/notes/${encodeURIComponent(one.id)}/clear`, { method: "POST" }), { said: "Cleared." });
  if (lost.length === 0) return null;
  return (
    <section aria-labelledby="lost" className="mt-6 space-y-3 rounded-card border border-subtle bg-surface p-5">
      <h2 id="lost" className="font-medium text-primary">Windows with missing notes</h2>
      <p>Somebody changed the notes about what these windows read, or they could not be written. Until you clear them, everything that these windows send counts as if they had read something sensitive.</p>
      <ul className="space-y-2">
        {lost.map((one) => (
          <li key={one.id} className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-primary">{one.agent ?? "An agent"}, last changed {fullTime(one.changed_at)}. {plural(one.reads, "note")} left.</span>
            {isAdmin && <Button onClick={() => setAsked(one)}>Clear</Button>}
          </li>
        ))}
      </ul>
      {asked && (
        <Confirm
          open
          danger
          onClose={() => setAsked(null)}
          title="Let this window send again?"
          description="Do this only if you know why the notes are missing, for example because the disk was full. What is still noted keeps counting. This goes into the audit log."
          action="Clear"
          pending={clear.isPending}
          onConfirm={() => clear.mutate(asked, { onSettled: () => setAsked(null) })}
        />
      )}
    </section>
  );
}

/** Pushes to these do not count as sends. */
function Repositories({ unclear }: { unclear: string[] }) {
  const isAdmin = useCan("admin");
  const listed = useApi<PrivateRepository[]>("policies/repositories");
  const [address, setAddress] = useState("");
  const [asked, setAsked] = useState("");
  // As it was when the page was opened: what is over then is shown as over.
  const [opened] = useState(() => Date.now());
  const change = useAction(
    (one: { address: string; private: boolean }) => call("policies/repositories", { method: "PUT", json: one }),
    { said: "Saved.", done: (_, one) => { if (one.private) setAddress(""); } },
  );
  return (
    <section aria-labelledby="repositories" className="mt-6 space-y-3 rounded-card border border-subtle bg-surface p-5">
      <h2 id="repositories" className="font-medium text-primary">Your private repositories</h2>
      <p>Policies about what an agent sends let pushes to these through. Pushes to any other repository count as sends. After 90 days, you are asked again.</p>
      {unclear.length > 0 && <p role="status" className="break-words text-primary">These entries of <span className="font-mono">internal_remotes</span> in your settings name no address, so pushes to them count as sends: <span className="font-mono">{unclear.join(", ")}</span>. Write host and owner, such as github.com/acme.</p>}
      {(listed.data ?? []).length > 0 && (
        <ul className="space-y-2">
          {listed.data!.map((one) => {
            const over = Date.parse(one.until) < opened;
            return (
              <li key={one.address} className="flex flex-wrap items-center justify-between gap-3">
                <span className="min-w-0"><span className="font-mono break-all text-primary">{one.address}</span>, {over ? "over: pushes to it count as sends" : `until ${fullTime(one.until)}`}</span>
                {isAdmin && (
                  <span className="flex gap-2">
                    <Button aria-label={`Confirm again: ${one.address}`} onClick={() => setAsked(one.address)}>Confirm again</Button>
                    <Button aria-label={`Remove ${one.address}`} disabled={change.isPending} onClick={() => change.mutate({ address: one.address, private: false })}>Remove</Button>
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {isAdmin && (
        <form onSubmit={(event) => { event.preventDefault(); if (address.trim()) setAsked(address.trim()); }}>
          <Field label="Address of a repository">
            {(props) => (
              <div className="flex gap-2">
                <Input {...props} className="max-w-md" value={address} placeholder="github.com/acme/app" spellCheck={false} onChange={(event) => setAddress(event.target.value)} />
                <Button type="submit" disabled={!address.trim()}>Add</Button>
              </div>
            )}
          </Field>
        </form>
      )}
      {asked && (
        <Confirm
          open
          onClose={() => setAsked("")}
          title="Does this repository belong to you, and is it private?"
          description={<><span className="font-mono break-all">{asked}</span>. Gatehold does not check it. If strangers can read it, an agent can leak what it read by pushing there.</>}
          action="Yes, it is mine and private"
          pending={change.isPending}
          onConfirm={() => change.mutate({ address: asked, private: true }, { onSettled: () => setAsked("") })}
        />
      )}
    </section>
  );
}
