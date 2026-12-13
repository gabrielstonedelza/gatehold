"use client";

import { useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { stringify } from "yaml";

import { call, useAction } from "@/lib/api";
import { count, plural, time, visible } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { Policy, PolicyView, TestResult } from "@/lib/types";

import { Button } from "./ui/button";
import { Textarea } from "./ui/field";
import { Confirm, Dialog } from "./ui/overlay";

const TEMPLATE = `name: block-external-email
mode: monitor        # monitor or enforce
scope:
  tools: ["*send*email*"]
conditions:
  destination:
    not_domain: [example.com]
action: block        # allow, alert or block
message: "External recipients need approval."
`;

/** Blocks calls, now or as soon as it is saved. */
export function blocks({ enabled, mode, action }: Policy): boolean {
  return enabled && mode === "enforce" && action === "block";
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
        </p>
      )}
      {result.not_checked > 0 && <p>{plural(result.not_checked, "call was", "calls were")} too long to have been recorded completely, and could not be checked.</p>}
      {result.truncated && <p>There were more calls than can be tested at once. Only the newest were.</p>}
      {result.samples.length > 0 && (
        <div tabIndex={0} role="region" aria-label="Calls that would have been blocked" className="max-h-56 overflow-auto">
          <table className="w-full text-left text-table">
            <thead className="text-xs text-muted"><tr>{["Time", "Agent", "Tool", "Arguments"].map((name) => <th key={name} scope="col" className="pr-4 pb-1 font-medium">{name}</th>)}</tr></thead>
            <tbody>
              {result.samples.map((one) => (
                <tr key={one.event_id} className="border-t border-subtle">
                  <td className="py-1 pr-4 whitespace-nowrap tabular-nums">{time(one.ts)}</td>
                  <td className="pr-4">{one.agent}</td>
                  <td className="pr-4"><Link href={`/activity?open=${one.event_id}`} target="_blank" className="rounded-control font-mono text-primary hover:underline">{one.tool}</Link></td>
                  <td><span className="block max-w-sm truncate font-mono text-xs">{visible(one.arguments)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** Shows what a policy would have blocked before it is allowed to. */
export function EnforceDialog({ policy, onClose }: { policy: Policy; onClose: () => void }) {
  const wanted: Policy = { ...policy, enabled: true, mode: "enforce" };
  const result = useQuery({
    queryKey: ["policy-test", toYaml(wanted)],
    queryFn: () => test(toYaml(wanted)),
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const enforce = useAction(() => save(wanted), { said: `${policy.name} now blocks calls.`, done: onClose });
  return (
    <Confirm
      open
      onClose={onClose}
      wide
      title={`Let ${policy.name} block calls?`}
      description="This is what it would have done."
      action="Enforce"
      pending={!result.data || enforce.isPending}
      onConfirm={() => enforce.mutate()}
    >
      {result.data && <TestResults result={result.data} />}
      {result.isLoading && <p role="status">Testing on the calls of the last 7 days</p>}
      {result.error && <p role="alert" className="text-primary">{result.error.message}</p>}
    </Confirm>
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
          <><CircleAlert size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-info" /><span>This would block calls. Test it first, then save.</span></>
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
