"use client";

import { useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { stringify } from "yaml";

import { call, useAction, useApi } from "@/lib/api";
import { count, fullTime, plural, time, visible } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { Policy, PolicyView, TestResult, TestSample, Trial } from "@/lib/types";

import { Button } from "./ui/button";
import { Select, Textarea } from "./ui/field";
import { Confirm, Dialog } from "./ui/overlay";

const STARTS = {
  "Block email to other domains": `name: block-external-email
mode: monitor        # monitor or enforce
scope:
  tools: ["*send*email*"]
conditions:
  destination:
    not_domain: [example.com]
action: block        # allow, alert, require_approval or block
message: "External recipients need approval."
`,
  "Ask before sending after a sensitive read": `name: ask-before-sends-after-sensitive-reads
mode: monitor        # monitor or enforce
conditions:
  sends: likely      # likely: known to send something outside. possible: also whatever could
  after:             # what the agent read before, in the same window
    tags: ["source:*"]
action: require_approval
message: "This agent read something sensitive before. Check what it sends, and to whom."
`,
};
const TEMPLATE = STARTS["Block email to other domains"];

/** Blocks or holds calls, now or as soon as it is saved. */
export function blocks({ enabled, mode, action }: Policy): boolean {
  return enabled && mode === "enforce" && (action === "block" || action === "require_approval");
}

/** Depends on what was read before or on what is sent, so it needs to see all that an agent does. */
export function looksBack({ conditions }: Policy): boolean {
  return "after" in conditions || "sends" in conditions;
}

export function toYaml(policy: Policy): string {
  const { name, enabled, mode, scope, conditions, action, message } = policy;
  return stringify({
    name,
    ...(enabled ? {} : { enabled }),
    mode,
    ...(Object.keys(scope).length ? { scope } : {}),
    ...(Object.keys(conditions).length ? { conditions } : {}),
    action,
    ...(message ? { message } : {}),
  });
}

export function test(text: string): Promise<TestResult> {
  return call<TestResult>("policies/test?days=7", { method: "POST", text });
}

export function save(policy: Policy, text = toYaml(policy)) {
  return call(`policies/${policy.name}`, { method: "PUT", text });
}

export function TestResults({ result }: { result: TestResult }) {
  return (
    <div className="space-y-3 rounded-control border border-subtle bg-base p-4">
      {result.calls === 0 ? (
        <p className="text-primary">There were no calls in the last 7 days, so this shows nothing about what the policy would do.</p>
      ) : (
        <p className="text-primary">
          Of {plural(result.calls, "call")} in the last 7 days, it would have blocked {count(result.blocked)} and raised an alert for {count(result.alerted)}.
          {result.held > 0 && ` It would have asked a person about ${count(result.held)}, or about ${result.held_per_day < 1 ? "less than one" : count(Math.round(result.held_per_day))} a day.`}
        </p>
      )}
      {result.unclear.length > 0 && (
        <p className="break-words">
          These tools were used after a sensitive read, and Gatehold does not know whether they send anything: <span className="font-mono text-primary">{result.unclear.map((one) => `${one.tool} on ${one.server}`).join(", ")}</span>. Say where their servers reach in the <Link href="/inventory" target="_blank" className="rounded-control text-accent underline">inventory</Link>.
        </p>
      )}
      {result.not_checked > 0 && <p>{plural(result.not_checked, "call was", "calls were")} too long to have been recorded completely, and could not be checked.</p>}
      {result.truncated && <p>There were more calls than can be tested at once. Only the newest were.</p>}
      <Samples label="Calls that would have been blocked" rows={result.samples} />
      <Samples label="Calls that would have waited for a person" rows={result.held_samples} />
    </div>
  );
}

function Samples({ label, rows }: { label: string; rows: TestSample[] }) {
  const looksBack = rows.some((one) => one.earlier.length > 0);
  if (rows.length === 0) return null;
  return (
        <div tabIndex={0} role="region" aria-label={label} className="max-h-56 overflow-auto">
          <table className="w-full text-left text-table">
            <thead className="text-xs text-muted"><tr>{["Time", "Agent", "Tool", ...(looksBack ? ["After reading"] : []), "Arguments"].map((name) => <th key={name} scope="col" className="pr-4 pb-1 font-medium">{name}</th>)}</tr></thead>
            <tbody>
              {rows.map((one) => (
                <tr key={one.event_id} className="border-t border-subtle">
                  <td className="py-1 pr-4 whitespace-nowrap tabular-nums">{time(one.ts)}</td>
                  <td className="pr-4">{one.agent}</td>
                  <td className="pr-4"><Link href={`/activity?open=${one.event_id}`} target="_blank" className="rounded-control font-mono text-primary hover:underline">{one.tool}</Link></td>
                  {looksBack && <td className="pr-4"><span className="block max-w-48 truncate" title={one.earlier.map(readBefore).join("\n")}>{one.earlier[0] ? readBefore(one.earlier[0]) : ""}</span></td>}
                  <td><span className="block max-w-sm truncate font-mono text-xs">{visible(one.arguments)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
  );
}

function readBefore({ tool, server, tags }: TestSample["earlier"][number]): string {
  return visible(`${tool} on ${server}${tags.length ? `: ${tags.join(", ")}` : ""}`);
}

/** Shows what a policy would have blocked before it is allowed to. */
export function EnforceDialog({ policy, onClose }: { policy: Policy; onClose: () => void }) {
  const wanted: Policy = { ...policy, enabled: true, mode: "enforce" };
  const holds = policy.action === "require_approval";
  const result = useQuery({
    queryKey: ["policy-test", toYaml(wanted)],
    queryFn: () => test(toYaml(wanted)),
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const watches = "after" in policy.conditions;
  const trial = useApi<Trial>(watches ? `policies/${policy.name}/trial` : null);
  const waits = watches && !trial.data?.ready;
  const enforce = useAction(() => save(wanted), { said: `${policy.name} ${holds ? "now holds calls for a person" : "now blocks calls"}.`, done: onClose });
  return (
    <Confirm
      open
      onClose={onClose}
      wide
      title={holds ? `Let ${policy.name} hold calls for a person?` : `Let ${policy.name} block calls?`}
      description="This is what it would have done."
      action="Enforce"
      pending={!result.data || waits || enforce.isPending}
      onConfirm={() => enforce.mutate()}
    >
      {trial.data && <TrialResult trial={trial.data} holds={holds} />}
      {trial.error && <p role="alert" className="text-primary">{trial.error.message}</p>}
      {result.data && <TestResults result={result.data} />}
      {result.isLoading && <p role="status">Testing on the calls of the last 7 days</p>}
      {result.error && <p role="alert" className="text-primary">{result.error.message}</p>}
    </Confirm>
  );
}

/** What really happened while it watched. Recorded calls do not have what agents do with their own tools. */
function TrialResult({ trial, holds }: { trial: Trial; holds: boolean }) {
  const none = holds ? "You would not have been asked once" : "It would not have blocked anything";
  const some = holds ? "You would have been asked" : "It would have blocked calls";
  const often = trial.asked_per_day < 1 ? "less than once a day" : `${plural(Math.round(trial.asked_per_day), "time")} a day`;
  return (
    <div className="space-y-1 rounded-control border border-subtle bg-base p-4">
      {trial.since && <p className="font-medium text-primary">{trial.asked === 0 ? none : `${some} ${often}`}{trial.ready ? "" : " so far"}.</p>}
      {trial.since && <p>It has watched since {fullTime(trial.since)}, also what Claude Code does with its own tools.</p>}
      {!trial.ready && <p className="text-primary">Let it watch for a day in monitor mode first, while you work as usual. Then you can enforce it.</p>}
    </div>
  );
}

/** For a new policy if none is given. */
export function PolicyEditor({ view, onClose }: { view: PolicyView | null; onClose: () => void }) {
  const canWrite = useCan("admin") && !view?.from_file;
  const canTest = useCan("analyst");
  const [text, setText] = useState(() => (view ? toYaml(view.policy) : TEMPLATE));
  const [settled, setSettled] = useState(text);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(text), 300);
    return () => clearTimeout(timer);
  }, [text]);
  const checked = useQuery({
    queryKey: ["policy-check", settled],
    queryFn: () => call<Policy[]>("policies/validate", { method: "POST", text: settled }),
    retry: false,
    staleTime: Infinity,
  });
  const [tested, setTested] = useState<{ text: string; result: TestResult } | null>(null);
  const run = useAction(() => test(text).then((result) => ({ text, result })), { done: setTested });
  const policy = settled === text && checked.data?.length === 1 ? checked.data[0] : undefined;
  const store = useAction((one: Policy) => save(one, text), { said: "Policy saved.", done: onClose });

  let problem = settled === text ? checked.error?.message : undefined;
  if (checked.data && checked.data.length !== 1) problem = "Write one policy here.";
  if (policy && view && policy.name !== view.policy.name) problem = "The name stays the same. For another name, write a new policy.";
  const untested = policy !== undefined && blocks(policy) && tested?.text !== text && !(view?.tested && text === toYaml(view.policy));

  return (
    <Dialog
      open
      wide
      onClose={onClose}
      title={view ? view.policy.name : "New policy"}
      description={view?.from_file ? "This policy comes from a file, and can only be changed there." : undefined}
      footer={
        <>
          <Button onClick={onClose}>{canWrite ? "Cancel" : "Close"}</Button>
          {canTest && <Button disabled={!policy || run.isPending} onClick={() => run.mutate()}>Test on the last 7 days</Button>}
          {canWrite && <Button variant="primary" disabled={!policy || !!problem || untested || store.isPending} onClick={() => policy && store.mutate(policy)}>Save</Button>}
        </>
      }
    >
      {!view && (
        <Select aria-label="Start from" value={Object.keys(STARTS).find((name) => STARTS[name as keyof typeof STARTS] === text) ?? ""} onChange={(event) => event.target.value && setText(STARTS[event.target.value as keyof typeof STARTS])}>
          <option value="">Your own policy</option>
          {Object.keys(STARTS).map((name) => <option key={name} value={name}>{name}</option>)}
        </Select>
      )}
      <Textarea
        aria-label="Policy as YAML"
        aria-invalid={problem ? true : undefined}
        readOnly={!canWrite}
        spellCheck={false}
        rows={14}
        value={text}
        onChange={(event) => setText(event.target.value)}
        className="resize-y font-mono text-table leading-5"
      />
      <div role="status" className="flex min-h-5 items-start gap-2">
        {problem ? (
          <><CircleAlert size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-info" /><span className="min-w-0 break-words text-primary">{problem}</span></>
        ) : policy && untested ? (
          <><CircleAlert size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-info" /><span>This would {policy.action === "block" ? "block" : "hold"} calls. Test it first, then save.</span></>
        ) : policy ? (
          <><CircleCheck size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-success" /><span>Valid</span></>
        ) : (
          <span>Checking</span>
        )}
      </div>
      {tested && tested.text === text && <TestResults result={tested.result} />}
    </Dialog>
  );
}
