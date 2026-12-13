"use client";

import { MoreHorizontal, Plus } from "lucide-react";
import { useState } from "react";

import { ModeChip, Tag } from "@/components/chips";
import { Card, Empty, Loaded, Page } from "@/components/layout";
import { blocks, EnforceDialog, PolicyEditor, save } from "@/components/policy-editor";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/field";
import { Confirm, Menu, MenuItem } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { useCan } from "@/lib/me";
import type { Policy, PolicyList, PolicyView } from "@/lib/types";
import { useUrl } from "@/lib/url";

const ACTIONS = { block: "Blocks", alert: "Raises an alert for", allow: "Always allows" };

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
        {({ policies }) =>
          policies.length === 0 ? (
            <Card><Empty title="No policies yet"><p>Gatehold reports what it finds suspicious without any. Write a policy to block or allow calls.</p>{canWrite && add}</Empty></Card>
          ) : (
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
                        {policy.action === "block" && !tested && <Tag>not tested</Tag>}
                      </div>
                      <p className="break-words">{about(policy)}</p>
                    </div>
                    <ModeChip mode={policy.mode} />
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
          )
        }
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
