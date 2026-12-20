"use client";

import { Unlock } from "lucide-react";
import { useState } from "react";

import { SeverityChip, Tag, Tags } from "@/components/chips";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Age, Content, Empty, Fact, Facts, Loaded, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Select, Textarea } from "@/components/ui/field";
import { Drawer } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime, visible } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { CodeChange, CodeChangeDetail, OverrideScope } from "@/lib/types";

const DECISIONS: Record<CodeChange["decision"], string> = {
  allowed: "Allowed",
  blocked: "Blocked",
  waiting: "Waits for approval",
  approved: "Approved",
  overridden: "Allowed by a person",
};
const SCOPES: Record<OverrideScope, string> = {
  once: "Once: exactly this change",
  session: "This file, for the rest of the session",
  always: "Always: add an exception to the repository",
};

const column = columnsOf<CodeChange>();
const COLUMNS: Columns<CodeChange> = column.columns([
  column.accessor("file_path", { header: "File or program", cell: ({ row }) => <RowButton className="font-mono">{visible(row.original.file_path)}</RowButton> }),
  column.accessor("reference", { header: "Reference", cell: ({ row }) => <span className="font-mono">{row.original.reference}</span> }),
  column.accessor("kind", { header: "Change", cell: ({ row }) => (row.original.kind === "command" ? "Shell command" : `+${row.original.lines_added} −${row.original.lines_removed}`) }),
  column.accessor("ts", { header: "Blocked", cell: ({ row }) => <Age ts={row.original.ts} /> }),
]);

export function BlockedChanges({ open, onOpen }: { open: string | null; onOpen: (reference: string) => void }) {
  const blocked = useApi<CodeChange[]>("code/changes?decision=blocked&limit=200", { refresh: 15_000 });
  return (
    <Loaded query={blocked}>
      {(rows) => (
        <DataTable
          label="Blocked changes to code"
          rows={rows}
          columns={COLUMNS}
          openId={rows.find((row) => row.reference === open)?.id ?? null}
          onOpen={(row) => onOpen(row.reference)}
          empty={
            <Empty title="Nothing was blocked">
              <p>Changes to code that Code Guard blocked appear here. A person can let them happen.</p>
            </Empty>
          }
        />
      )}
    </Loaded>
  );
}

/** One change, with a way to let it happen. ``reason`` comes from ``gatehold override``. */
export function ChangeDrawer({ reference, reason, onClose }: { reference: string | null; reason: string; onClose: () => void }) {
  const found = useApi<CodeChangeDetail>(reference && `code/changes/${encodeURIComponent(reference)}`);
  return (
    <Drawer open={reference !== null} onClose={onClose} title={<span className="font-mono">{visible(found.data?.file_path ?? reference ?? "Change")}</span>}>
      <Loaded query={found}>
        {(change) => (
          <>
            <Facts>
              <Fact name="Reference"><span className="font-mono">{change.reference}</span></Fact>
              <Fact name="Decision"><Tag>{DECISIONS[change.decision]}</Tag></Fact>
              <Fact name="When">{fullTime(change.ts)}</Fact>
              {change.zones.length > 0 && <Fact name="Part of the project"><Tags tags={change.zones} /></Fact>}
              {change.commit_sha && <Fact name="Commit"><span className="font-mono">{change.commit_sha.slice(0, 12)}</span></Fact>}
            </Facts>
            <Section title="What was found">
              <ul className="space-y-3">
                {change.findings.map((finding) => (
                  <li key={finding.id} className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2"><SeverityChip severity={finding.severity} /><span className="font-mono text-xs text-muted">{finding.rule_id}</span></div>
                    <p className="break-words text-primary">{visible(finding.explanation)}</p>
                    {finding.fix_hint && <p className="text-table">{finding.fix_hint}</p>}
                  </li>
                ))}
              </ul>
            </Section>
            {change.task_prompt && (
              <Section title="What the agent was asked to do"><Content label="Task" text={change.task_prompt} /></Section>
            )}
            <Section title={change.kind === "command" ? "The command, with secrets removed" : "The change, with secrets removed"}>
              <Content label="Change" text={change.diff_redacted || "Deleted, because the retention time has passed."} />
            </Section>
            {change.overrides.length > 0 && (
              <Section title="Allowed by a person">
                <ul className="space-y-1">
                  {change.overrides.map((one) => (
                    <li key={one.id} className="break-words">{one.actor}, {fullTime(one.ts)}: {visible(one.reason)} <span className="text-muted">({SCOPES[one.scope].toLowerCase()})</span></li>
                  ))}
                </ul>
              </Section>
            )}
            {(change.decision === "blocked" || (change.commit_sha && change.decision === "allowed" && change.findings.length > 0)) && (
              <Override key={change.id} change={change} given={reason} />
            )}
          </>
        )}
      </Loaded>
    </Drawer>
  );
}

function Override({ change, given }: { change: CodeChangeDetail; given: string }) {
  const canDecide = useCan("analyst");
  const isAdmin = useCan("admin");
  const [scope, setScope] = useState<OverrideScope>("once");
  const [reason, setReason] = useState(given);
  const toast = useToast();
  const override = useAction(
    () => call(`code/changes/${change.reference}/override`, { method: "POST", json: { scope, reason } }),
    { done: () => toast(change.commit_sha ? "Allowed. The commit can be pushed." : "Allowed. Tell the agent to do exactly the same again.") },
  );
  if (!canDecide) return null;
  return (
    <Section title="Let it happen">
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); override.mutate(undefined); }}>
        <p>Read the change first. If it is right, the agent or person has an hour to do exactly the same again.</p>
        <Field label="For how long">
          {(field) => <Select {...field} value={scope} onChange={(event) => setScope(event.target.value as OverrideScope)}>
            {(Object.keys(SCOPES) as OverrideScope[]).filter((one) => one !== "always" || isAdmin).map((one) => <option key={one} value={one}>{SCOPES[one]}</option>)}
          </Select>}
        </Field>
        <Field label="Why it is right" hint="Kept in the audit log and in compliance reports.">
          {(field) => <Textarea {...field} required minLength={3} maxLength={1000} rows={3} value={reason} onChange={(event) => setReason(event.target.value)} />}
        </Field>
        <Button type="submit" variant="danger" disabled={override.isPending || reason.trim().length < 3}><Unlock size={16} strokeWidth={1.75} /> Allow this change</Button>
      </form>
    </Section>
  );
}
