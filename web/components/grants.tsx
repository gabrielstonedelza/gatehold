"use client";

import { Clock, Plus } from "lucide-react";
import { type FormEvent, useState } from "react";

import { Tag } from "@/components/chips";
import { Countdown } from "@/components/countdown";
import { Card, Empty, Loaded } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select } from "@/components/ui/field";
import { Confirm } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime } from "@/lib/format";
import { useCan } from "@/lib/me";
import { sentence } from "@/lib/profiles";
import type { Grant } from "@/lib/types";

const LASTS = [
  [15, "15 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  [1440, "1 day"],
  [10_080, "7 days"],
] as const;

/** Temporary access: extra rules for the agent that expire by themselves. */
export function Grants({ agentId }: { agentId: string }) {
  const canGrant = useCan("analyst");
  const [past, setPast] = useState(false);
  const [revoking, setRevoking] = useState<Grant | null>(null);
  const grants = useApi<Grant[]>(`agents/${agentId}/grants${past ? "?past=true" : ""}`);
  const revoke = useAction((id: string) => call(`grants/${id}/revoke`, { method: "POST" }), {
    said: "Grant revoked.",
    done: () => setRevoking(null),
  });
  return (
    <Card
      title="Temporary access"
      actions={
        <label className="flex items-center gap-2 text-table">
          <input type="checkbox" checked={past} onChange={(event) => setPast(event.target.checked)} /> Show expired and revoked
        </label>
      }
    >
      <p className="mb-3">
        A grant allows calls beyond the agent&apos;s profile until it expires. Policies, caps and kill switches still apply. &ldquo;Approve for 1 hour&rdquo; on a held call makes one.
      </p>
      <Loaded query={grants}>
        {(rows) =>
          rows.length === 0 ? (
            <Empty title={past ? "No grants" : "No grants in force"} />
          ) : (
            <ul className="divide-y divide-subtle rounded-control border border-subtle">
              {rows.map((grant) => (
                <li key={grant.id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <p className="text-primary">{sentence(grant.rule).map((part) => part.text).join("")}</p>
                    <p className="text-xs text-muted">
                      {grant.reason}. By {grant.approved_by}, {fullTime(grant.starts_at)}.
                    </p>
                  </div>
                  {grant.revoked_at ? (
                    <Tag>Revoked by {grant.revoked_by}</Tag>
                  ) : grant.active ? (
                    <span className="flex items-center gap-1 text-table">
                      <Clock size={14} strokeWidth={1.75} aria-hidden /> <span className="sr-only">Expires in</span>
                      <Countdown until={grant.expires_at} urgent={300} done="Expired" title={`Expires at ${fullTime(grant.expires_at)}`} />
                    </span>
                  ) : (
                    <Tag>{new Date(grant.expires_at) <= new Date() ? "Expired" : "Not yet"}</Tag>
                  )}
                  {canGrant && grant.active && (
                    <Button size="sm" variant="danger" onClick={() => setRevoking(grant)}>Revoke</Button>
                  )}
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
      {canGrant && <AddGrant agentId={agentId} />}
      {revoking && (
        <Confirm
          open
          danger
          title="Revoke this grant?"
          description="The agent loses this access at once."
          action="Revoke"
          pending={revoke.isPending}
          onConfirm={() => revoke.mutate(revoking.id)}
          onClose={() => setRevoking(null)}
        />
      )}
    </Card>
  );
}

function AddGrant({ agentId }: { agentId: string }) {
  const [server, setServer] = useState("*");
  const [tools, setTools] = useState("");
  const [minutes, setMinutes] = useState("60");
  const [reason, setReason] = useState("");
  const add = useAction(
    () =>
      call(`agents/${agentId}/grants`, {
        method: "POST",
        json: {
          rule: { effect: "allow", server: server.trim() || "*", tools: tools.split(",").map((one) => one.trim()).filter(Boolean) },
          minutes: Number(minutes),
          reason,
        },
      }),
    {
      said: "Access granted.",
      done: () => {
        setTools("");
        setReason("");
      },
    },
  );
  const submit = (event: FormEvent) => {
    event.preventDefault();
    add.mutate();
  };
  return (
    <form onSubmit={submit} className="mt-5 grid gap-3 border-t border-subtle pt-4 sm:grid-cols-2 lg:grid-cols-[1fr_1.5fr_140px]">
      <Field label="Server" hint="Its name, or * for any.">{(props) => <Input {...props} required maxLength={300} value={server} onChange={(event) => setServer(event.target.value)} />}</Field>
      <Field label="Tools" hint="Comma separated. * matches any part.">{(props) => <Input {...props} required value={tools} onChange={(event) => setTools(event.target.value)} />}</Field>
      <Field label="For">
        {(props) => (
          <Select {...props} value={minutes} onChange={(event) => setMinutes(event.target.value)}>
            {LASTS.map(([value, name]) => <option key={value} value={value}>{name}</option>)}
          </Select>
        )}
      </Field>
      <div className="sm:col-span-2 lg:col-span-3">
        <Field label="Reason" hint="Required. It is in the audit log.">{(props) => <Input {...props} required maxLength={500} value={reason} onChange={(event) => setReason(event.target.value)} />}</Field>
      </div>
      <div><Button type="submit" disabled={add.isPending || !reason.trim() || !tools.trim()}><Plus size={16} strokeWidth={1.75} /> Grant access</Button></div>
    </form>
  );
}
