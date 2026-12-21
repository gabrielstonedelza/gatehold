"use client";

import { Check, CheckCheck, FolderPlus, Sparkles, Unlock, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { CodeDecisionChip, SeverityChip, Tag, Tags } from "@/components/chips";
import { CodeDiff } from "@/components/code-diff";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Escalate } from "@/components/escalate";
import { Age, Content, Empty, Fact, Facts, Loaded, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Select, Textarea } from "@/components/ui/field";
import { Drawer } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime, plural, visible } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import type { ApprovalDecision, CapturePoint, CodeChange, CodeChangeDetail, CodeFinding, FindingSource, OverrideScope, Repo } from "@/lib/types";

const SCOPES: Record<OverrideScope, string> = {
  once: "Once: exactly this change",
  session: "This file, for the rest of the session",
  always: "Always: add an exception to the repository",
};
export const CAPTURE_POINTS: Record<CapturePoint, string> = {
  C1: "Claude Code, before the change",
  C2: "Git hook, at a commit or push",
  C3: "Claude Code, after a shell command",
  C4: "Pull request",
};
export const SOURCES: Record<FindingSource, string> = {
  rules: "Rules",
  "engine:semgrep": "Semgrep",
  "engine:osv": "OSV-Scanner",
  "engine:gitleaks": "Gitleaks",
  ai_reviewer: "AI reviewer",
};
const DECIDED: Record<string, string> = {
  approve_once: "Approved once. Tell the agent to do exactly the same again.",
  approve_session: "Approved for this file in this session. Tell the agent to go on.",
  deny: "Denied.",
};

export function lines(finding: Pick<CodeFinding, "line_start" | "line_end">): string | null {
  const { line_start: first, line_end: last } = finding;
  if (first === null) return null;
  return last && last > first ? `lines ${first} to ${last}` : `line ${first}`;
}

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

/** One change, with what can be done about it. ``reason`` comes from ``gatehold override``. */
export function ChangeDrawer({ reference, reason, onClose }: { reference: string | null; reason: string; onClose: () => void }) {
  const found = useApi<CodeChangeDetail>(reference && `code/changes/${encodeURIComponent(reference)}`, { refresh: 15_000 });
  const repos = useApi<Repo[]>("code/repos").data ?? [];
  const names = useNames();
  const canWork = useCan("analyst");
  const toast = useToast();
  const [escalating, setEscalating] = useState(false);
  // The change waits until the agent tries again, so the request decided here is remembered here.
  const [decided, setDecided] = useState<string | null>(null);
  const decide = useAction(
    (decision: ApprovalDecision) => call(`approvals/${found.data?.approval_request_id}/decide`, { method: "POST", json: { decision } }),
    {
      done: (_, decision) => {
        setDecided(found.data?.approval_request_id ?? null);
        toast(DECIDED[decision] ?? "Decided.");
        // The buttons are gone, and with them the focus, which Escape needs to close the details.
        document.querySelector<HTMLElement>("[role=dialog][data-state=open]")?.focus();
      },
    },
  );
  const change = found.data;
  const raised = (change?.findings ?? []).filter((one) => one.detection_id).map((one) => ({ id: one.detection_id as string, title: `${one.rule_id} in ${change?.file_path}` }));
  const waiting = change?.decision === "waiting" && change.approval_request_id && change.approval_request_id !== decided && canWork;
  return (
    <Drawer
      wide
      open={reference !== null}
      onClose={onClose}
      title={<span className="font-mono">{visible(change?.file_path ?? reference ?? "Change")}</span>}
      footer={
        change && (waiting || (canWork && raised.length > 0)) && (
          <>
            {waiting && (
              <>
                <Button variant="primary" disabled={decide.isPending} onClick={() => decide.mutate("approve_once")}><Check size={16} strokeWidth={1.75} /> Approve once</Button>
                <Button disabled={decide.isPending} onClick={() => decide.mutate("approve_session")}><CheckCheck size={16} strokeWidth={1.75} /> Approve file for session</Button>
                <Button variant="danger" disabled={decide.isPending} onClick={() => decide.mutate("deny")}><X size={16} strokeWidth={1.75} /> Deny</Button>
              </>
            )}
            {canWork && raised.length > 0 && <Button onClick={() => setEscalating(true)}><FolderPlus size={16} strokeWidth={1.75} /> Open case</Button>}
          </>
        )
      }
    >
      <Loaded query={found}>
        {(change) => {
          const repo = repos.find((one) => one.id === change.repo_id);
          const fromReviewer = change.findings.filter((one) => one.source === "ai_reviewer");
          return (
            <>
              <Facts>
                <Fact name="Reference"><span className="font-mono">{change.reference}</span></Fact>
                <Fact name="Decision"><CodeDecisionChip decision={change.decision} /></Fact>
                <Fact name="When">{fullTime(change.ts)}</Fact>
                <Fact name="Repository">{repo ? `${repo.name} on ${repo.host}` : "—"}{change.branch && <span className="text-muted"> ({visible(change.branch)})</span>}</Fact>
                <Fact name="Agent">
                  {change.agent_id ? <Link href={`/agents/${change.agent_id}`} className="rounded-control text-accent hover:underline">{names.agent(change.agent_id)}</Link> : "A person"}
                </Fact>
                <Fact name="Seen by">{CAPTURE_POINTS[change.capture_point]}</Fact>
                {change.commit_sha && <Fact name="Commit"><Link href={`/code?tab=ledger&commit_sha=${change.commit_sha}`} className="rounded-control font-mono text-accent hover:underline">{change.commit_sha.slice(0, 12)}</Link></Fact>}
                {change.session_id && <Fact name="Session"><Link href={`/code?tab=ledger&session_id=${change.session_id}`} className="rounded-control text-accent hover:underline">All changes of this session</Link></Fact>}
              </Facts>
              {change.decision === "waiting" && <p className="text-primary">After you approve it, the agent has to do exactly the same again. Tell it to go on.</p>}
              <Section title="What was found">
                {change.findings.length === 0 ? <p>Nothing.</p> : (
                  <ul className="space-y-3">
                    {change.findings.map((finding) => (
                      <li key={finding.id} className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityChip severity={finding.severity} />
                          <span className="font-mono text-xs text-muted">{finding.rule_id}</span>
                          <Tag>{SOURCES[finding.source]}</Tag>
                          {lines(finding) && <span className="text-xs text-muted">{lines(finding)}</span>}
                        </div>
                        <p className="break-words text-primary">{visible(finding.explanation)}</p>
                        {finding.fix_hint && <p className="text-table">{finding.fix_hint}</p>}
                        {finding.ai_note && finding.source !== "ai_reviewer" && <p className="text-table"><Sparkles size={14} strokeWidth={1.75} className="mr-1 inline align-[-2px]" aria-hidden />The AI reviewer adds: {visible(finding.ai_note)}</p>}
                      </li>
                    ))}
                  </ul>
                )}
              </Section>
              <Section title="Asked for, and changed">
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="min-w-0">
                    <h4 className="mb-1 text-xs font-medium text-muted">What the agent was asked to do</h4>
                    {change.task_prompt ? <Content label="Task" text={change.task_prompt} /> : <p>Not known. Only Claude Code says it, and only for its own changes.</p>}
                  </div>
                  <div className="min-w-0 space-y-2">
                    <h4 className="mb-1 text-xs font-medium text-muted">What the change touched</h4>
                    <p className="font-mono break-all text-primary">{visible(change.old_path ? `${change.old_path} → ${change.file_path}` : change.file_path)}</p>
                    <p>{change.kind === "command" ? "A shell command" : `${plural(change.lines_added, "line")} added, ${change.lines_removed} removed`}</p>
                    {change.zones.length > 0 ? <div className="flex flex-wrap items-center gap-2"><span>Sensitive parts:</span><Tags tags={change.zones} /></div> : <p>No sensitive part of the project.</p>}
                  </div>
                </div>
              </Section>
              {change.review && (
                <Section title="AI reviewer">
                  {change.review.problem ? (
                    <p>No answer: {visible(change.review.problem)}</p>
                  ) : (
                    <div className="space-y-2">
                      <p className="text-primary">
                        {change.review.in_scope ? "Says the changes are what the task asked for" : "Says that some changes were not asked for"}
                        {change.review.confidence && `, with ${change.review.confidence} confidence`}.
                      </p>
                      {fromReviewer.length > 0 && (
                        <ul className="flex flex-wrap gap-2" aria-label="What the AI reviewer points at">
                          {fromReviewer.map((one) => <li key={one.id}><Tag>{lines(one) ?? "the file"}: {one.class_code}</Tag></li>)}
                        </ul>
                      )}
                      {change.review.discarded > 0 && <p className="text-table">{plural(change.review.discarded, "claim")} about lines that did not change were left out.</p>}
                    </div>
                  )}
                  <p className="mt-2 text-xs text-muted">{change.review.model}, {fullTime(change.review.ts)}. It advises, and decides nothing.</p>
                </Section>
              )}
              <Section title={change.kind === "command" ? "The command, with secrets removed" : "The change, with secrets removed"}>
                {!change.diff_redacted ? <p>Deleted, because the retention time has passed.</p>
                  : change.kind === "command" ? <Content label="Command" text={change.diff_redacted} />
                  : <CodeDiff diff={change.diff_redacted} path={change.file_path} findings={change.findings} />}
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
              {(change.decision === "blocked" || (change.commit_sha && change.capture_point === "C2" && change.decision === "allowed" && change.findings.length > 0)) && (
                <Override key={change.id} change={change} given={reason} />
              )}
            </>
          );
        }}
      </Loaded>
      {escalating && <Escalate detections={raised} onClose={() => setEscalating(false)} />}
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
        <p>Read the change first. If it is right, the agent or person has an hour to do exactly the same again. You confirm that it is you.</p>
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

