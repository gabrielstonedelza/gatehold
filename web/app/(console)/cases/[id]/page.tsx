"use client";

import { Bell, CirclePlus, Download, MessageSquare, MoreHorizontal, PencilLine, Printer, ShieldAlert, Wrench } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";

import { AnalystButton, useAnalystOn } from "@/components/analyst";
import { SeverityChip, StatusChip, Tag } from "@/components/chips";
import { Card, Empty, Fact, Facts, Loaded, Page } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select, Textarea } from "@/components/ui/field";
import { Menu, MenuItem } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { mayFollow } from "@/lib/cases";
import { fullTime, time, visible, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import { CASE_STATUSES, type CaseDetail, type Detection, type Moment, type Person, SEVERITIES } from "@/lib/types";

export default function CasePage() {
  const { id } = useParams<{ id: string }>();
  const found = useApi<CaseDetail>(`cases/${id}`);
  return (
    <Loaded query={found}>{(data) => <CaseView key={data.id} data={data} />}</Loaded>
  );
}

function CaseView({ data }: { data: CaseDetail }) {
  const canWork = useCan("analyst");
  const people = useApi<Person[]>("cases/assignees").data ?? [];
  const change = useAction((changes: Record<string, unknown>) =>
    call(`cases/${data.id}`, { method: "PATCH", json: changes }),
  );
  const report = `/api/cases/${data.id}/report`;
  return (
    <Page
      title={data.title}
      about={<span className="flex flex-wrap items-center gap-2"><SeverityChip severity={data.severity} /><StatusChip status={data.status} /><span>Opened {fullTime(data.created_at)}</span></span>}
      actions={
        <Menu align="end" trigger={<Button><Download size={16} strokeWidth={1.75} /> Export report</Button>}>
          <MenuItem asChild><a href={report} download><Download size={16} strokeWidth={1.75} /> Markdown</a></MenuItem>
          {/* The menu has to be gone first, or it would be on the paper. */}
          <MenuItem onSelect={() => setTimeout(() => window.print(), 300)}><Printer size={16} strokeWidth={1.75} /> Print or save as PDF</MenuItem>
        </Menu>
      }
    >
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[1fr_360px] print:block print:space-y-4">
        <div className="min-w-0 space-y-4">
          <Summary data={data} canWork={canWork} save={(summary) => change.mutateAsync({ summary })} />
          <AiSummary data={data} canWork={canWork} />
          <Evidence data={data} canWork={canWork} />
          <Timeline id={data.id} />
        </div>
        <div className="space-y-4">
          <Card title="Case">
            <Facts>
              <Fact name="Status">
                <Select aria-label="Status" className="w-full" disabled={!canWork} value={data.status} onChange={(event) => change.mutate({ status: event.target.value })}>
                  {CASE_STATUSES.filter((next) => mayFollow(data.status, next)).map((next) => <option key={next} value={next}>{words(next)}</option>)}
                </Select>
              </Fact>
              <Fact name="Assigned to">
                <Select aria-label="Assigned to" className="w-full" disabled={!canWork} value={data.assignee?.id ?? ""} onChange={(event) => change.mutate({ assignee: event.target.value || null })}>
                  <option value="">Nobody</option>
                  {data.assignee && !people.some(({ id }) => id === data.assignee?.id) && <option value={data.assignee.id}>{data.assignee.email}</option>}
                  {people.map((one) => <option key={one.id} value={one.id}>{one.email}</option>)}
                </Select>
              </Fact>
              <Fact name="Severity">
                <Select aria-label="Severity" className="w-full" disabled={!canWork} value={data.severity} onChange={(event) => change.mutate({ severity: event.target.value })}>
                  {SEVERITIES.map((one) => <option key={one} value={one}>{words(one)}</option>)}
                </Select>
              </Fact>
              <Fact name="Last change">{fullTime(data.updated_at)}</Fact>
              <Fact name="Id"><span className="font-mono text-xs break-all">{data.id}</span></Fact>
            </Facts>
            {data.status !== "resolved" && data.status !== "closed" && (
              <p className="no-print mt-4 text-xs text-muted">Resolving the case also resolves its open detections.</p>
            )}
          </Card>
          <Notes data={data} canWork={canWork} />
        </div>
      </div>
    </Page>
  );
}

function Summary({ data, canWork, save }: { data: CaseDetail; canWork: boolean; save: (text: string) => Promise<unknown> }) {
  const [draft, setDraft] = useState<string | null>(null);
  return (
    <Card title="Summary" actions={canWork && draft === null && <Button size="sm" className="no-print" onClick={() => setDraft(data.summary)}>{data.summary ? "Edit" : "Write"}</Button>}>
      {draft === null ? (
        <p className="break-words whitespace-pre-wrap text-primary">{data.summary || <span className="text-muted">Nothing written yet.</span>}</p>
      ) : (
        <div className="space-y-3">
          <Textarea aria-label="Summary" autoFocus rows={5} maxLength={20_000} value={draft} onChange={(event) => setDraft(event.target.value)} />
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => void save(draft).then(() => setDraft(null), () => {})}>Save</Button>
            <Button onClick={() => setDraft(null)}>Cancel</Button>
          </div>
        </div>
      )}
    </Card>
  );
}

/** Only there if it was asked for, and never in place of what people write. */
function AiSummary({ data, canWork }: { data: CaseDetail; canWork: boolean }) {
  const on = useAnalystOn();
  const remove = useAction(() => call(`cases/${data.id}/ai-summary`, { method: "DELETE" }), { said: "AI summary deleted." });
  if (!data.ai_summary && !on) return null;
  return (
    <Card
      title="AI summary"
      actions={
        <div className="no-print flex gap-2">
          {data.ai_summary && canWork && <Button size="sm" disabled={remove.isPending} onClick={() => remove.mutate()}>Delete</Button>}
          <AnalystButton task="summarize_case" about={data.id} label={data.ai_summary ? "Write again" : "Summarize with AI"} title="Summarize this case" />
        </div>
      }
    >
      {data.ai_summary ? (
        <>
          <p className="break-words whitespace-pre-wrap text-primary">{visible(data.ai_summary)}</p>
          <p className="mt-3 text-xs text-muted">Written by {data.ai_summary_model ?? "a model"}{data.ai_summary_at && `, ${fullTime(data.ai_summary_at)}`}. It can be wrong, so check it against the evidence.</p>
        </>
      ) : (
        <p>You see what would be sent before anything is.</p>
      )}
    </Card>
  );
}

function Evidence({ data, canWork }: { data: CaseDetail; canWork: boolean }) {
  const remove = useAction((one: Detection) => call(`cases/${data.id}/detections/${one.id}`, { method: "DELETE" }), { said: "Detection removed from the case." });
  return (
    <Card title="Detections">
      {data.detection_list.length === 0 && <Empty title="No detections"><p>Escalate one from the detections list to add it.</p></Empty>}
      <ul>
        {data.detection_list.map((one) => (
          <li key={one.id} className="flex items-center gap-3 border-t border-subtle py-2 first:border-t-0">
            <SeverityChip severity={one.severity} />
            <Link href={`/detections?status=all&open=${one.id}`} className="min-w-0 flex-1 rounded-control break-words text-primary hover:underline">{one.title}</Link>
            <Tag>{one.class_code}</Tag>
            <StatusChip status={one.status} />
            {canWork && (
              <Menu align="end" trigger={<Button variant="ghost" size="icon" className="no-print" aria-label={`More for ${one.title}`}><MoreHorizontal size={16} /></Button>}>
                <MenuItem onSelect={() => remove.mutate(one)}>Remove from this case</MenuItem>
              </Menu>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Notes({ data, canWork }: { data: CaseDetail; canWork: boolean }) {
  const [body, setBody] = useState("");
  const add = useAction(() => call(`cases/${data.id}/notes`, { method: "POST", json: { body } }), { done: () => setBody("") });
  return (
    <Card title="Notes">
      <ul className="space-y-4">
        {data.notes.map((note) => (
          <li key={note.id}>
            <p className="text-xs text-muted">{note.author}, {time(note.created_at)}</p>
            <p className="mt-1 break-words whitespace-pre-wrap text-primary">{note.body}</p>
          </li>
        ))}
      </ul>
      {data.notes.length === 0 && <p className="text-muted">No notes yet.</p>}
      {canWork && (
        <div className="no-print mt-4 space-y-3 border-t border-subtle pt-4">
          <Textarea aria-label="New note" rows={3} maxLength={20_000} placeholder="What you found or did" value={body} onChange={(event) => setBody(event.target.value)} />
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-muted">Notes cannot be changed later.</p>
            <Button size="sm" disabled={!body.trim() || add.isPending} onClick={() => add.mutate()}>Add note</Button>
          </div>
        </div>
      )}
    </Card>
  );
}

const ICONS = { opened: CirclePlus, detection: ShieldAlert, event: Wrench, note: MessageSquare, change: PencilLine };

function describe({ kind, data }: Moment): string {
  const text = (name: string) => String(data[name] ?? "");
  if (kind === "opened") return "Case opened";
  if (kind === "detection") return text("title");
  if (kind === "note") return visible(text("body"));
  if (kind === "event") {
    const what = text("tool_name") || text("method");
    const decision = { alert: ", with an alert", block: ", blocked" }[text("policy_decision")] ?? "";
    return data.direction === "response" ? `${what} answered` : `${what} called${decision}`;
  }
  const { status, severity, assignee, title, summary } = data;
  if (data.action === "case.add_detections") return "Added detections";
  if (data.action === "case.remove_detection") return "Removed a detection";
  if (data.action === "analyst.send") return "Asked the AI analyst for a summary";
  if (data.action === "case.remove_ai_summary") return "Deleted the AI summary";
  return [
    status && `Status set to ${words(String(status)).toLowerCase()}`,
    severity && `Severity set to ${String(severity)}`,
    assignee !== undefined && (assignee ? "Assigned the case" : "Made the case unassigned"),
    title && "Changed the title",
    summary && "Changed the summary",
  ].filter(Boolean).join(". ") || words(String(data.action));
}

function Timeline({ id }: { id: string }) {
  const moments = useApi<Moment[]>(`cases/${id}/timeline`);
  return (
    <Card title="Timeline">
      <Loaded query={moments}>
        {(found) => (
          <ol className="space-y-3">
            {found.map((moment, index) => {
              const Icon = moment.kind === "event" && moment.data.policy_decision === "alert" ? Bell : ICONS[moment.kind];
              const event = moment.kind === "event" && String(moment.data.id).replace(/\.r$/, "");
              return (
                <li key={index} className="flex gap-3">
                  <Icon size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-muted" aria-hidden />
                  <div className="min-w-0 flex-1">
                    {event ? (
                      <Link href={`/activity?open=${encodeURIComponent(event)}`} className="rounded-control font-mono text-table text-primary hover:underline">{describe(moment)}</Link>
                    ) : (
                      <p className="break-words whitespace-pre-wrap text-primary">{describe(moment)}</p>
                    )}
                    <p className="text-xs text-muted">{fullTime(moment.ts)}{moment.actor && `, ${moment.actor}`}</p>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </Loaded>
    </Card>
  );
}
