"use client";

import { CircleAlert, MoreHorizontal, Plus } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { ExporterForm, TYPES } from "@/components/exporter-form";
import { Card, Empty, Fact, Facts, Loaded, Page } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Select, Switch } from "@/components/ui/field";
import { Confirm, Dialog, Menu, MenuItem } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, query, useAction, useApi } from "@/lib/api";
import { fullTime, plural, time, words } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { Exporter } from "@/lib/types";

const REFRESH_MS = 5000;

export default function Integrations() {
  const isAdmin = useCan("admin");
  const canExport = useCan("analyst");
  const [edited, setEdited] = useState<Exporter | "new" | null>(null);
  return (
    <Page
      title="Integrations"
      about="Where Gatehold sends what it finds."
      actions={isAdmin && <Button variant="primary" onClick={() => setEdited("new")}><Plus size={16} strokeWidth={1.75} /> Add exporter</Button>}
    >
      {isAdmin ? <Exporters onEdit={setEdited} /> : <Card className="max-w-3xl"><p>Administrators set up here where detections, cases and messages are sent.</p></Card>}
      {canExport && <Once />}
      {edited && (
        <Dialog open onClose={() => setEdited(null)} title={edited === "new" ? "Add an exporter" : `Change ${edited.name}`}>
          <ExporterForm exporter={edited === "new" ? null : edited} onDone={() => setEdited(null)} />
        </Dialog>
      )}
    </Page>
  );
}

function Exporters({ onEdit }: { onEdit: (exporter: Exporter) => void }) {
  const found = useApi<Exporter[]>("exporters", { refresh: REFRESH_MS });
  return (
    <Loaded query={found}>
      {(exporters) =>
        exporters.length === 0 ? (
          <Card><Empty title="No exporters yet"><p>Send detections, cases and messages to a webhook, to a SIEM over syslog, to Splunk, or to a file. Nothing leaves Gatehold until you add one. To reach another computer, the server has to be <Link href="/privacy" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">unlocked</Link> first.</p></Empty></Card>
        ) : (
          <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
            {exporters.map((one) => <ExporterCard key={one.id} exporter={one} onEdit={() => onEdit(one)} />)}
          </div>
        )
      }
    </Loaded>
  );
}

function ExporterCard({ exporter, onEdit }: { exporter: Exporter; onEdit: () => void }) {
  const toast = useToast();
  const [deleting, setDeleting] = useState(false);
  const url = `exporters/${exporter.id}`;
  const test = useAction(() => call<{ delivered: boolean; problem: string | null }>(`${url}/test`, { method: "POST" }), {
    done: ({ delivered, problem }) =>
      delivered
        // Syslog gives no receipts.
        ? toast(exporter.type === "cef" ? "Test event sent. Check that it arrived." : "Test event delivered.")
        : toast(problem ?? "The test event was not delivered.", "problem"),
  });
  const toggle = useAction((enabled: boolean) => {
    const { name, subjects, min_severity, include_excerpts } = exporter;
    return call(url, { method: "PUT", json: { name, subjects, min_severity, include_excerpts, enabled, config: {} } });
  });
  const remove = useAction(() => call(url, { method: "DELETE" }), { said: "Exporter deleted." });
  return (
    <Card
      title={exporter.name}
      actions={
        <div className="flex items-center gap-2">
          <Switch aria-label={`Send to ${exporter.name}`} checked={exporter.enabled} disabled={toggle.isPending} onCheckedChange={(on) => toggle.mutate(on)} />
          <Menu align="end" trigger={<Button variant="ghost" size="icon" aria-label={`More for ${exporter.name}`}><MoreHorizontal size={16} /></Button>}>
            <MenuItem onSelect={onEdit}>Change</MenuItem>
            <MenuItem danger onSelect={() => setDeleting(true)}>Delete</MenuItem>
          </Menu>
        </div>
      }
    >
      <Facts>
        <Fact name="Type">{TYPES[exporter.type].name}</Fact>
        <Fact name="Sends to"><span className="font-mono break-all">{exporter.target ?? "Unknown"}</span></Fact>
        <Fact name="Sends">
          {words(exporter.subjects.join(", "))}
          {exporter.min_severity !== "info" && `, from severity ${exporter.min_severity}`}
          {exporter.include_excerpts && ", with excerpts"}
        </Fact>
        <Fact name="Last sent">{exporter.sent_at ? time(exporter.sent_at) : "Never"}</Fact>
        {exporter.enabled && exporter.waiting > 0 && <Fact name="Waiting">{plural(exporter.waiting, "entry", "entries")}</Fact>}
        {exporter.lost > 0 && <Fact name="Given up">{plural(exporter.lost, "entry", "entries")}</Fact>}
      </Facts>
      {exporter.problem && (
        <div role="status" className="mt-4 flex items-start gap-3 rounded-control border border-strong bg-base p-3">
          <CircleAlert size={18} strokeWidth={1.75} className="shrink-0 text-decision-block" aria-hidden />
          <div className="min-w-0 space-y-1">
            <p className="break-words text-primary">{exporter.problem}</p>
            {exporter.failing_since && <p className="text-xs text-muted">Since {fullTime(exporter.failing_since)}. Gatehold keeps trying, and nothing is lost meanwhile unless very much is waiting.</p>}
          </div>
        </div>
      )}
      <Button size="sm" className="mt-4" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? "Sending" : "Send test event"}</Button>
      {deleting && (
        <Confirm
          open
          danger
          onClose={() => setDeleting(false)}
          title={`Delete ${exporter.name}?`}
          description="Its credentials are deleted, and what is still waiting is not sent."
          action="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate(undefined, { onSettled: () => setDeleting(false) })}
        />
      )}
    </Card>
  );
}

const DAY_MS = 86_400_000;

function Once() {
  const [what, setWhat] = useState("detections");
  const [format, setFormat] = useState("jsonl");
  const [days, setDays] = useState("7");
  const address = () => `/api/export${query({ what, format, since: new Date(Date.now() - Number(days) * DAY_MS).toISOString() })}`;
  return (
    <Card title="Export once" className="max-w-3xl">
      <p className="mb-4">Download what is stored now as a file. Scripts can do the same with <span className="font-mono text-primary">gatehold export</span>.</p>
      <div className="flex flex-wrap items-end gap-4">
        <Field label="What">{(props) => <Select {...props} value={what} onChange={(event) => setWhat(event.target.value)}><option value="detections">Detections</option><option value="cases">Cases</option><option value="messages">Messages</option></Select>}</Field>
        <Field label="From the last">{(props) => <Select {...props} value={days} onChange={(event) => setDays(event.target.value)}><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option><option value="3650">Everything</option></Select>}</Field>
        <Field label="Format">{(props) => <Select {...props} value={format} onChange={(event) => setFormat(event.target.value)}><option value="jsonl">JSON Lines</option><option value="cef">CEF</option></Select>}</Field>
        <Button asChild>
          {/* The period ends when this is clicked, not when the page was opened. */}
          <a href="/api/export" download onClick={(event) => { event.currentTarget.href = address(); }}>Download</a>
        </Button>
      </div>
    </Card>
  );
}
