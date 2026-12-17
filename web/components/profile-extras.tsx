"use client";

import { LayoutTemplate, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";

import { Sent, useAnalystOn } from "@/components/analyst";
import { Tag } from "@/components/chips";
import { AiLabel } from "@/components/cited";
import { Card, Empty, Loaded, Loading, Problem } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Select } from "@/components/ui/field";
import { Confirm, Dialog } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan } from "@/lib/me";
import { sameRule, sentence } from "@/lib/profiles";
import type { AgentProfile, AnalystPreview, AnalystReply, ProfileRule, ProfileTemplate } from "@/lib/types";

function Text({ rule }: { rule: ProfileRule }) {
  return <span className="break-words">{sentence(rule).map((part) => part.text).join("")}</span>;
}

const METRIC: Record<string, string> = { calls: "tool calls", bytes_out: "bytes sent", distinct_tools: "different tools" };

function window(seconds: number): string {
  return seconds >= 86_400 ? `${seconds / 86_400} d` : seconds >= 3600 ? `${seconds / 3600} h` : seconds >= 60 ? `${seconds / 60} min` : `${seconds} s`;
}

/** Start from a template: its rules replace the profile's, in learning mode. */
export function Templates({ profile, canEdit }: { profile: AgentProfile; canEdit: boolean }) {
  const isAdmin = useCan("admin");
  const all = useApi<ProfileTemplate[]>("templates");
  const suggested = useApi<{ template_id: string; reason: string }>(`agents/${profile.agent_id}/template`);
  const [chosen, setChosen] = useState<ProfileTemplate | null>(null);
  const [caps, setCaps] = useState(true);
  const apply = useAction(
    (template: ProfileTemplate) => call(`agents/${profile.agent_id}/template`, { method: "POST", json: { template_id: template.id, caps } }),
    { said: "Template applied, in learning mode.", done: () => setChosen(null) },
  );
  const enforced = profile.mode === "enforce";
  return (
    <Card title={<span className="flex items-center gap-2"><LayoutTemplate size={16} strokeWidth={1.75} className="text-accent" /> Templates</span>}>
      <p className="mb-3">
        A starting point, with recommended caps and the calls that wait for a person. Applying one replaces the rules and puts the profile in learning mode, so nothing is blocked until you try it on recorded calls and enforce it.
        {suggested.data && <> Suggested for this agent: <strong className="text-primary">{suggested.data.template_id}</strong>. {suggested.data.reason}</>}
      </p>
      {enforced && canEdit && <p className="mb-3 text-severity-medium">This profile is enforced. Switch it back to monitor before applying a template.</p>}
      <Loaded query={all}>
        {(templates) => (
          <ul className="grid gap-3 lg:grid-cols-2">
            {templates.map((template) => (
              <li key={template.id} className="flex flex-col gap-2 rounded-control border border-subtle p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="font-medium text-primary">{template.name}</h3>
                  {template.id === suggested.data?.template_id && <Tag>Suggested</Tag>}
                  {template.id === profile.template_id && <Tag>In use</Tag>}
                </div>
                <p className="text-table">{template.description}</p>
                <p className="text-xs text-muted">
                  {plural(template.rules.length, "rule")}, {plural(template.approvals, "approval rule")}. Caps:{" "}
                  {template.caps.map((cap) => `${cap.limit} ${METRIC[cap.metric]} in ${window(cap.window_s)}`).join("; ")}.
                </p>
                {isAdmin && canEdit && !enforced && (
                  <div><Button size="sm" onClick={() => setChosen(template)}>Use this template</Button></div>
                )}
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {chosen && (
        <Confirm
          open
          wide
          title={`Use the ${chosen.name} template?`}
          description={`Its ${plural(chosen.rules.length, "rule")} replace the ${plural(profile.rules.length, "rule")} of this profile, which goes into learning mode.`}
          action="Use template"
          pending={apply.isPending}
          onConfirm={() => apply.mutate(chosen)}
          onClose={() => setChosen(null)}
        >
          <ul className="mb-3 space-y-1 text-table">
            {chosen.rules.map((rule, at) => (
              <li key={at} className="flex gap-2"><Tag>{rule.effect === "require_approval" ? "approval" : rule.effect}</Tag><Text rule={rule} /></li>
            ))}
          </ul>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={caps} onChange={(event) => setCaps(event.target.checked)} /> Also add its caps for this agent (they alert, and block nothing)
          </label>
        </Confirm>
      )}
    </Card>
  );
}

/** A least-privilege draft from the AI analyst, next to what learning suggests. Never applied by itself. */
export function AiDraft({ profile, canEdit, change }: { profile: AgentProfile; canEdit: boolean; change: (rules: ProfileRule[]) => void }) {
  const on = useAnalystOn();
  const [days, setDays] = useState("14");
  const [open, setOpen] = useState(false);
  return (
    <Card title={<span className="flex items-center gap-2"><Sparkles size={16} strokeWidth={1.75} className="text-accent" /> Draft with AI</span>}>
      {!on ? (
        <Empty title="The AI analyst is off">
          <p>An administrator can add a key in Settings. The suggestions from learning work without it.</p>
        </Empty>
      ) : (
        <>
          <p className="mb-3">
            The AI analyst drafts the fewest rules that cover what the agent did, with a reason for each. You see everything that is sent first, and nothing changes until you add rules yourself.
          </p>
          <div className="flex flex-wrap items-end gap-3">
            <Field label="From its calls of the last">
              {(props) => (
                <Select {...props} value={days} onChange={(event) => setDays(event.target.value)}>
                  <option value="7">7 days</option>
                  <option value="14">14 days</option>
                  <option value="30">30 days</option>
                </Select>
              )}
            </Field>
            <Button onClick={() => setOpen(true)}><Sparkles size={14} strokeWidth={1.75} /> Draft a profile</Button>
          </div>
        </>
      )}
      {open && <DraftDialog profile={profile} days={Number(days)} canEdit={canEdit} change={change} onClose={() => setOpen(false)} />}
    </Card>
  );
}

type DraftProps = { profile: AgentProfile; days: number; canEdit: boolean; change: (rules: ProfileRule[]) => void; onClose: () => void };

function DraftDialog({ profile, days, canEdit, change, onClose }: DraftProps) {
  const [preview, setPreview] = useState<AnalystPreview | null>(null);
  const [failed, setFailed] = useState<Error | null>(null);
  const [added, setAdded] = useState<ProfileRule[]>([]);
  const send = useAction((id: string) => call<AnalystReply>("analyst/send", { method: "POST", json: { id } }), { quiet: true });
  useEffect(() => {
    let wanted = true;
    call<AnalystPreview>("analyst/preview", { method: "POST", json: { task: "suggest_profile", about: profile.agent_id, days } }).then(
      (found) => wanted && setPreview(found),
      (error: Error) => wanted && setFailed(error),
    );
    return () => {
      wanted = false;
    };
  }, [profile.agent_id, days]);

  const reply = send.data;
  if (reply?.draft) {
    const learned = reply.suggestion ?? [];
    const has = (rule: ProfileRule) => [...profile.rules, ...added].some((one) => sameRule(one, rule));
    const missing = learned.filter((rule) => !reply.draft!.some((one) => sameRule(one.rule, rule)));
    const add = (rule: ProfileRule) => {
      setAdded([...added, rule]);
      change([...profile.rules, ...added, rule]);
    };
    return (
      <Dialog open wide onClose={onClose} title="Draft profile" description="Compared with what learning suggests. + is only in the draft, − only in the suggestion." footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
        {reply.draft.length === 0 && <p>The draft has no rules.</p>}
        <ul className="space-y-2" aria-label="Draft rules">
          {reply.draft.map(({ rule, rationale }, at) => {
            const known = learned.some((one) => sameRule(one, rule));
            return (
              <li key={at} className="rounded-control border border-subtle p-3">
                <div className="flex flex-wrap items-start gap-2">
                  <span className="font-mono text-primary" aria-label={known ? "In both" : "Only in the draft"}>{known ? "=" : "+"}</span>
                  <Tag>{rule.effect === "require_approval" ? "approval" : rule.effect}</Tag>
                  <span className="min-w-0 flex-1 text-primary"><Text rule={rule} /></span>
                  {canEdit && (has(rule) ? <Tag>In the profile</Tag> : <Button size="sm" onClick={() => add(rule)}>Add to profile</Button>)}
                </div>
                <p className="mt-1 text-xs text-muted">{rationale}</p>
              </li>
            );
          })}
          {missing.map((rule, at) => (
            <li key={`missing-${at}`} className="flex flex-wrap items-start gap-2 rounded-control border border-dashed border-subtle p-3">
              <span className="font-mono text-primary" aria-label="Only in the suggestion">−</span>
              <span className="min-w-0 flex-1"><Text rule={rule} /></span>
            </li>
          ))}
        </ul>
        <AiLabel model={reply.model} extra={reply.dropped ? `${plural(reply.dropped, "rule")} that a profile cannot hold left out.` : undefined} />
      </Dialog>
    );
  }
  return (
    <Dialog
      open
      wide
      onClose={onClose}
      title="Draft a profile with AI"
      description={preview && <p>This is everything that will be sent to <span className="font-mono break-all text-primary">{preview.url}</span>. Nothing has been sent yet.</p>}
      footer={
        preview && (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" disabled={send.isPending} onClick={() => send.mutate(preview.id)}>{send.isPending ? "Waiting for the answer" : "Send"}</Button>
          </>
        )
      }
    >
      {failed && <Problem error={failed} />}
      {!preview && !failed && <Loading />}
      {send.error && <Problem error={send.error} />}
      {preview && <Sent body={preview.body} />}
    </Dialog>
  );
}
