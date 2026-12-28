"use client";

import { useQueryClient } from "@tanstack/react-query";
import { Bell, CalendarClock, ChevronRight, Newspaper } from "lucide-react";
import Link from "next/link";
import { type FormEvent, useEffect, useRef, useState } from "react";

import { Age, Card, Loaded } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Switch } from "@/components/ui/field";
import { useToast } from "@/components/ui/toast";
import { call, useAction, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { fullTime } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { ComplianceReport, DailyReport } from "@/lib/types";

/** The newest report that Gatehold filed by itself, and how many of them you have not read. */
export function useDaily() {
  const reports = useApi<ComplianceReport[]>("reports").data;
  return {
    last: reports?.find(({ type, generated_by }) => type === "activity" && generated_by === "gatehold"),
    unread: reports?.filter((report) => report.unread).length ?? 0,
  };
}

/** A bell with the number of daily reports that you have not read. */
export function ReportBell({ unread }: { unread: number }) {
  return (
    <span
      data-testid="report-bell"
      className={cn("flex h-6 shrink-0 items-center gap-1.5 rounded-full px-2 text-xs font-semibold tabular-nums", unread ? "bg-accent-subtle text-accent" : "text-muted")}
    >
      <Bell key={unread} size={14} strokeWidth={2} className={cn(unread > 0 && "bell")} aria-hidden />
      {unread}<span className="sr-only"> unread</span>
    </span>
  );
}

/** Opening a daily report counts as reading it, and the older ones. */
export function useRead(report: ComplianceReport | undefined) {
  const client = useQueryClient();
  const id = report?.unread ? report.id : null;
  useEffect(() => {
    if (!id) return;
    // If this fails, it stays unread, which is no problem to tell anybody about.
    call(`reports/${id}/read`, { method: "PUT" }).then(() => client.invalidateQueries({ queryKey: ["reports"] }), () => {});
  }, [id, client]);
}

/** Leads to the last daily report, and says when a new one is there. */
export function DailyLine() {
  const { last, unread } = useDaily();
  const toast = useToast();
  const known = useRef<string | null>(null);
  useEffect(() => {
    if (!last) return;
    if (known.current && known.current !== last.id) toast("The daily report is ready.");
    known.current = last.id;
  }, [last, toast]);
  if (!last) return null;
  return (
    <Link href={`/compliance/report?id=${last.id}`} className="group flex flex-wrap items-center gap-x-3 gap-y-1 rounded-card border border-subtle bg-surface px-5 py-3 hover:bg-hover">
      <Newspaper size={18} strokeWidth={1.75} className="shrink-0 text-accent" aria-hidden />
      <span className="font-medium text-primary">Daily report</span>
      <span className="min-w-0 flex-1">What your agents did, and what was blocked</span>
      <ReportBell unread={unread} />
      <span className="text-xs text-muted">Filed <Age ts={last.generated_at} /></span>
      <ChevronRight size={16} className="text-muted transition-transform group-hover:translate-x-0.5" aria-hidden />
    </Link>
  );
}

export function DailySettings() {
  const daily = useApi<DailyReport>("reports/daily");
  return (
    <Card title={<span className="flex items-center gap-2"><CalendarClock size={16} strokeWidth={1.75} className="text-accent" /> Daily report</span>}>
      <Loaded query={daily}>{(plan) => <Plan key={`${plan.enabled} ${plan.time} ${plan.time_zone}`} plan={plan} />}</Loaded>
    </Card>
  );
}

function Plan({ plan }: { plan: DailyReport }) {
  const isAdmin = useCan("admin");
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const [time, setTime] = useState(plan.time);
  const [zone, setZone] = useState(plan.time_zone);
  const save = useAction(
    (wanted: Partial<DailyReport>) => {
      const { enabled, time, time_zone } = { ...plan, ...wanted };
      return call("reports/daily", { method: "PUT", json: { enabled, time, time_zone } });
    },
    { said: "Daily report changed." },
  );
  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate({ time, time_zone: zone });
  };
  const zones = [...new Set([zone, here, "UTC", ...Intl.supportedValuesOf("timeZone")])];
  return (
    <div className="space-y-4">
      <div className="flex items-start gap-3">
        <Switch aria-label="File a report every day" checked={plan.enabled} disabled={!isAdmin || save.isPending} onCheckedChange={(enabled) => save.mutate({ enabled })} />
        <p className="min-w-0">
          {plan.enabled
            ? <>Gatehold files what your agents did, and what was blocked, every day. The next one comes {plan.next_at && <b className="font-medium text-primary">{fullTime(plan.next_at)}</b>}.</>
            : "Off. Gatehold can file what your agents did, and what was blocked, every day."}
        </p>
      </div>
      {isAdmin && plan.enabled && (
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
          <Field label="Time">{(props) => <Input {...props} type="time" required className="h-8 w-32" value={time} onChange={(event) => setTime(event.target.value)} />}</Field>
          <Field label="Time zone">
            {(props) => (
              <Select {...props} className="w-52" value={zone} onChange={(event) => setZone(event.target.value)}>
                {zones.map((one) => <option key={one} value={one}>{one}{one === here ? " (yours)" : ""}</option>)}
              </Select>
            )}
          </Field>
          <Button type="submit" disabled={save.isPending || (time === plan.time && zone === plan.time_zone)}>Save</Button>
        </form>
      )}
    </div>
  );
}
