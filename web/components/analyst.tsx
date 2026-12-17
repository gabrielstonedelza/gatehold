"use client";

import { Sparkles } from "lucide-react";
import Link from "next/link";
import { type FormEvent, useEffect, useState } from "react";

import { Tags } from "@/components/chips";
import { AiLabel, CitedText } from "@/components/cited";
import { Content, Empty, Loading, Problem, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/field";
import { Dialog } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { count, plural, time, visible, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { AnalystPreview, AnalystReply, AnalystResult, AnalystState, AnalystTask } from "@/lib/types";

/** Whether to offer it at all. It is off unless an administrator has added a key. */
export function useAnalystOn(): boolean {
  const canUse = useCan("analyst");
  return useApi<AnalystState>(canUse ? "analyst" : null).data?.enabled ?? false;
}

type Props = { task: AnalystTask; about: string; label: string; title: string };

export function AnalystButton({ label, size = "sm", ...props }: Props & { size?: "sm" | "md" }) {
  const on = useAnalystOn();
  const [open, setOpen] = useState(false);
  if (!on) return null;
  return (
    <>
      <Button size={size} className="no-print" onClick={() => setOpen(true)}><Sparkles size={14} strokeWidth={1.75} /> {label}</Button>
      {open && <AnalystDialog {...props} onClose={() => setOpen(false)} />}
    </>
  );
}

/** Asks for a question first, if there is none. Then shows what will be sent, and then the answer. */
function AnalystDialog({ task, about: given, title, onClose }: Omit<Props, "label"> & { onClose: () => void }) {
  const [about, setAbout] = useState(given);
  const [draft, setDraft] = useState("");
  const [preview, setPreview] = useState<AnalystPreview | null>(null);
  const [failed, setFailed] = useState<Error | null>(null);
  const [attempt, setAttempt] = useState(0);
  const send = useAction((id: string) => call<AnalystReply>("analyst/send", { method: "POST", json: { id } }), { quiet: true });

  useEffect(() => {
    if (!about) return;
    let wanted = true;
    call<AnalystPreview>("analyst/preview", { method: "POST", json: { task, about } }).then(
      (found) => wanted && setPreview(found),
      (error: Error) => wanted && setFailed(error),
    );
    return () => {
      wanted = false;
    };
  }, [task, about, attempt]);

  const again = () => {
    setPreview(null);
    setFailed(null);
    send.reset();
  };
  const ask = (event: FormEvent) => {
    event.preventDefault();
    if (draft.trim()) setAbout(draft.trim());
  };

  const reply = send.data;
  if (reply) {
    return (
      <Dialog
        open
        wide={reply.result !== null}
        onClose={onClose}
        title={task === "ask" ? about : title}
        footer={
          <>
            {task === "ask" && <Button onClick={() => { again(); setAbout(""); }}>Ask something else</Button>}
            <Button variant="primary" onClick={onClose}>Done</Button>
          </>
        }
      >
        {reply.text && <CitedText text={reply.text} />}
        {reply.result && <Result result={reply.result} onFollow={onClose} />}
        <AiLabel
          model={reply.model}
          extra={
            reply.result
              ? "The model wrote the search; Gatehold ran it. Each row links to its evidence."
              : reply.dropped
                ? `${plural(reply.dropped, "claim")} without evidence left out.`
                : undefined
          }
        />
      </Dialog>
    );
  }
  if (!about) {
    return (
      <Dialog open onClose={onClose} title={title} description="The AI provider gets your question, and nothing that was recorded. It answers with a search, which runs here.">
        <form onSubmit={ask} className="space-y-4">
          <Field label="Question" hint="For example: Which agents read secrets this week?">
            {(props) => <Input {...props} autoFocus required maxLength={1000} value={draft} onChange={(event) => setDraft(event.target.value)} />}
          </Field>
          <Button type="submit" variant="primary" disabled={!draft.trim()}>Continue</Button>
        </form>
      </Dialog>
    );
  }
  return (
    <Dialog
      open
      wide
      onClose={onClose}
      title={title}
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
      {send.error && (
        <div role="alert" className="flex flex-wrap items-center gap-3 rounded-control border border-strong bg-base p-3">
          <p className="min-w-0 flex-1 break-words text-primary">{send.error.message}</p>
          <Button size="sm" onClick={() => { again(); setAttempt(attempt + 1); }}>Prepare again</Button>
        </div>
      )}
      {preview && <Sent body={preview.body} />}
    </Dialog>
  );
}

/** The request of either provider, split into parts that can be read. Together they are all of it. */
export function Sent({ body }: { body: Record<string, unknown> }) {
  const { system, messages, instructions, input, ...rest } = body;
  const data = typeof input === "string" ? input : (messages as { content: string }[])[0]?.content;
  return (
    <>
      <Section title="Data"><Content label="Data" text={data ?? ""} /></Section>
      <Section title="Instructions"><Content label="Instructions" text={String(system ?? instructions)} /></Section>
      <Section title="Settings"><Content label="Settings" text={JSON.stringify(rest)} /></Section>
      <details>
        <summary className="cursor-pointer rounded-control text-xs font-medium text-muted">The request as it is sent</summary>
        <div className="mt-2"><Content label="Request" text={JSON.stringify(body)} /></div>
      </details>
    </>
  );
}

const DECIDED: Record<string, string> = { allow: "Allowed", block: "Blocked" };
const NOT_A_LIMIT = ["about", "answerable", "reason"];
const UNSET = ["", "any", "none"];

function Result({ result, onFollow }: { result: AnalystResult; onFollow: () => void }) {
  const { about } = result.query;
  const used = Object.entries(result.query).flatMap(([name, value]) =>
    NOT_A_LIMIT.includes(name) || UNSET.includes(String(value)) ? [] : [`${words(name)}: ${Array.isArray(value) ? value.join(", ") : String(value)}`],
  );
  const address = (id: string) =>
    about === "calls" ? `/activity?open=${encodeURIComponent(id)}` : `/detections?status=all&open=${encodeURIComponent(id)}`;
  const most = Math.max(1, ...result.groups.map((group) => group.count));
  return (
    <>
      <p className="text-base font-semibold text-primary">{plural(result.total, about === "calls" ? "call" : "detection")}</p>
      <Section title="What was searched for"><Tags tags={[words(about), ...used]} /></Section>
      {result.notes.map((note) => <p key={note}>{note}</p>)}
      {result.groups.length > 0 && (
        <Section title={words(String(result.query.group_by))}>
          <ul className="space-y-1.5">
            {result.groups.map((group) => (
              <li key={group.name} className="grid grid-cols-[minmax(0,220px)_1fr_64px] items-center gap-3 text-table">
                <span className="truncate text-primary" title={group.name}>{visible(group.name)}</span>
                <span className="h-2 rounded-full bg-accent" style={{ width: `${(group.count / most) * 100}%` }} aria-hidden />
                <span className="text-right tabular-nums">{count(group.count)}</span>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {result.total === 0 && <Empty title="Nothing matches" />}
      {result.rows.length > 0 && (
        <Section title={result.total > result.rows.length ? `The newest ${result.rows.length}` : "All of them"}>
          <ul className="divide-y divide-subtle">
            {result.rows.map((row) => (
              <li key={row.id}>
                <Link href={address(row.id)} onClick={onFollow} className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-control px-2 py-1.5 text-table hover:bg-hover">
                  <span className="text-muted tabular-nums">{time(row.ts)}</span>
                  <span className="min-w-40 flex-1 truncate text-primary">{visible(row.title)}</span>
                  <span>{[row.agent, row.server].filter(Boolean).join(", ")}</span>
                  <span className="w-16 text-muted">{DECIDED[row.label] ?? words(row.label)}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Section>
      )}
    </>
  );
}
