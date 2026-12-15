"use client";

import { OctagonX, Power } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/field";
import { Confirm } from "@/components/ui/overlay";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import type { KillSwitch, SwitchScope } from "@/lib/types";

/** What a switch stops, in words. */
export function stopped(switch_: KillSwitch, names: ReturnType<typeof useNames>): string {
  switch (switch_.scope) {
    case "global":
      return "All tool calls are refused";
    case "agent":
      return `${names.agent(switch_.target_id)} is stopped`;
    case "server":
      return `Calls to ${names.server(switch_.target_id)} are refused`;
    case "session":
      return `A session of ${switch_.target_id} is stopped`;
  }
}

/** Loud on purpose, on every page, for as long as a switch is engaged (addendum 01, A5). */
export function KillBanner() {
  const switches = useApi<KillSwitch[]>("kill-switches", { refresh: 30_000 }).data ?? [];
  const names = useNames();
  const isAdmin = useCan("admin");
  const release = useAction((id: string) => call(`kill-switches/${id}/release`, { method: "POST" }), { said: "Kill switch released." });
  if (switches.length === 0) return null;
  return (
    <div role="alert" className="border-b-2 border-severity-critical bg-severity-critical-chip px-6 py-3 text-primary">
      <ul className="space-y-2">
        {switches.map((one) => (
          <li key={one.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <OctagonX size={18} strokeWidth={1.75} className="shrink-0 text-severity-critical" aria-hidden />
            <span className="font-semibold">Kill switch engaged:</span>
            <span className="min-w-0 break-words">{stopped(one, names)}.</span>
            <span className="text-secondary">
              {one.reason && `“${one.reason}”, `}by {one.engaged_by}, {fullTime(one.engaged_at)}
            </span>
            {isAdmin && (
              <Button size="sm" className="ml-auto" disabled={release.isPending} onClick={() => release.mutate(one.id)}>
                Release
              </Button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

type KillProps = { scope: SwitchScope; target: string | null; name: string; size?: "sm" | "md" };

/** Stops an agent, a server, a session or everything, until someone releases it. */
export function KillButton({ scope, target, name, size = "sm" }: KillProps) {
  const canStop = useCan("analyst");
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const engage = useAction(
    () => call("kill-switches", { method: "POST", json: { scope, target_id: target, reason } }),
    { said: "Kill switch engaged.", done: () => { setAsking(false); setReason(""); } },
  );
  if (!canStop) return null;
  const what = scope === "global" ? "all tool calls" : name;
  return (
    <>
      <Button variant="danger" size={size} onClick={() => setAsking(true)}>
        <Power size={14} strokeWidth={1.75} /> {scope === "global" ? "Stop everything" : "Kill switch"}
      </Button>
      <Confirm
        open={asking}
        onClose={() => setAsking(false)}
        title={`Stop ${what}?`}
        description="Every call it covers is refused within seconds, until an administrator releases the switch."
        action="Engage kill switch"
        danger
        pending={engage.isPending}
        onConfirm={() => engage.mutate()}
      >
        <Field label="Reason" hint="Shown to agents and in the console.">
          {(props) => <Input {...props} value={reason} maxLength={500} onChange={(event) => setReason(event.target.value)} />}
        </Field>
      </Confirm>
    </>
  );
}
