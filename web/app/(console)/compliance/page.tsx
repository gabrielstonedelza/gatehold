"use client";

import { FileCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";

import { Card, Empty, Loaded, Page } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select } from "@/components/ui/field";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime } from "@/lib/format";
import { useCan } from "@/lib/me";
import { DailySettings, ReportBell, useDaily } from "@/components/daily-report";
import type { ComplianceReport, DailyReport, ReportType } from "@/lib/types";

export const REPORTS: Record<ReportType, { name: string; about: string }> = {
  activity: { name: "What agents did", about: "Calls by agent, what was blocked and why, new detections, and changes to code." },
  nist_ai_rmf: { name: "NIST AI RMF", about: "Evidence grouped under Govern, Map, Measure and Manage." },
  iso_42001: { name: "ISO/IEC 42001", about: "Inventory, register, monitoring and incidents as evidence for Annex A controls." },
  owasp_llm: { name: "OWASP Top 10 for LLM", about: "Per risk: controls in place, detections, and simulated blocks." },
  atlas_coverage: { name: "MITRE ATLAS coverage", about: "Techniques detected, blocked, or not covered, from the latest simulation." },
  agent_register: { name: "Agent register", about: "All agents, their owners, risk, profile mode and reviews." },
};

/** The date some days ago, there where the report's days begin. */
function dayIn(zone: string, ago: number): string {
  return new Date(Date.now() - ago * 86_400_000).toLocaleDateString("en-CA", { timeZone: zone });
}

export default function Compliance() {
  const reports = useApi<ComplianceReport[]>("reports");
  const { unread } = useDaily();
  return (
    <Page title="Reports" about="What your agents did, every day by itself, and evidence for an assessment. Each can be printed or saved as a PDF.">
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,420px)_1fr]">
        <div className="space-y-4">
          <DailySettings />
          <Generate />
        </div>
        <Card title={<span className="flex items-center gap-3">Generated reports <ReportBell unread={unread} /></span>}>
          <Loaded query={reports}>
            {(rows) =>
              rows.length === 0 ? (
                <Empty title="No reports yet" />
              ) : (
                <div tabIndex={0} role="region" aria-label="Generated reports" className="overflow-auto">
                  <table className="w-full text-left text-table">
                    <thead className="text-xs text-muted"><tr>{["Report", "Period", "Generated", "By"].map((name) => <th key={name} scope="col" className="h-9 pr-4 font-medium">{name}</th>)}</tr></thead>
                    <tbody>
                      {rows.map((report) => (
                        <tr key={report.id} className="border-t border-subtle hover:bg-hover">
                          <td className="h-10 pr-4"><Link href={`/compliance/report?id=${report.id}`} className="rounded-control text-accent underline">{report.title}</Link>{" "}{report.unread && <span className="ml-1 rounded-full bg-accent-subtle px-2 py-0.5 text-xs font-medium text-accent">New</span>}</td>
                          <td className="pr-4 whitespace-nowrap tabular-nums">{report.period.replace("..", " to ")}</td>
                          <td className="pr-4 whitespace-nowrap">{fullTime(report.generated_at)}</td>
                          <td className="pr-4">{report.generated_by === "gatehold" ? "Gatehold, daily" : report.generated_by}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            }
          </Loaded>
        </Card>
      </div>
    </Page>
  );
}

function Generate() {
  const canGenerate = useCan("analyst");
  const router = useRouter();
  const [type, setType] = useState<ReportType>("activity");
  const zone = useApi<DailyReport>("reports/daily").data?.time_zone ?? "UTC";
  const [chosen, setChosen] = useState<{ ago: number } | { start: string; end: string } | null>(null);
  // The days of the evidence reports are in UTC.
  const [where, period] = type === "activity" ? [zone, chosen ?? { ago: 0 }] : ["UTC", chosen ?? { ago: 30 }];
  const { start, end } = "ago" in period ? { start: dayIn(where, period.ago), end: dayIn(where, 0) } : period;
  const make = useAction(
    () => call<ComplianceReport>("reports", { method: "POST", json: { type, start, end } }),
    { said: "Report generated.", done: (report) => router.push(`/compliance/report?id=${report.id}`) },
  );
  const last = (ago: number) => setChosen({ ago });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    make.mutate();
  };
  return (
    <Card title={<span className="flex items-center gap-2"><FileCheck size={16} strokeWidth={1.75} className="text-accent" /> Generate a report</span>}>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Report" hint={REPORTS[type].about}>
          {(props) => (
            <Select {...props} value={type} onChange={(event) => setType(event.target.value as ReportType)}>
              {(Object.keys(REPORTS) as ReportType[]).map((one) => <option key={one} value={one}>{REPORTS[one].name}</option>)}
            </Select>
          )}
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="From">{(props) => <Input {...props} type="date" required value={start} max={end} onChange={(event) => setChosen({ start: event.target.value, end })} />}</Field>
          <Field label="To">{(props) => <Input {...props} type="date" required value={end} min={start} onChange={(event) => setChosen({ start, end: event.target.value })} />}</Field>
        </div>
        <div className="flex flex-wrap gap-2" role="group" aria-label="Period">
          <Button size="sm" onClick={() => last(0)}>Today</Button>
          <Button size="sm" onClick={() => last(30)}>Last 30 days</Button>
          <Button size="sm" onClick={() => last(90)}>Last 90 days</Button>
          <Button size="sm" onClick={() => last(365)}>Last year</Button>
        </div>
        <Button type="submit" variant="primary" disabled={!canGenerate || make.isPending}>Generate</Button>
        {!canGenerate && <p className="text-xs text-muted">Analysts and administrators can generate reports.</p>}
      </form>
    </Card>
  );
}
