"use client";

import { BrainCircuit, Check, File, Lock, LockOpen, type LucideIcon, Package, Plug, ScanSearch, Server } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { Boundary } from "@/components/boundary";
import { Card, Fact, Facts, Loaded, Page, Snippet } from "@/components/layout";
import { CountUp } from "@/components/motion";
import { Button } from "@/components/ui/button";
import { Field, Switch, Textarea } from "@/components/ui/field";
import { useToast } from "@/components/ui/toast";
import { call, useAction, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { bytes, day, plural } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { PackageSettings, PrivacyWay, PrivacyState } from "@/lib/types";

const LINK = "rounded-control text-accent underline underline-offset-4 hover:text-accent-hover";

const NEVER = [
  ["No telemetry", "Gatehold does not report how it is used, not even anonymously."],
  ["No account with us", "There is no Gatehold service behind this. Accounts exist only in your database."],
  ["No update checks or crash reports", "You decide when to look for a new version."],
  ["Nothing loaded from the web", "Fonts, scripts and pictures of this console come from your server, and the browser is told to refuse everything else."],
] as const;

const PROVIDERS: Record<string, string> = { anthropic: "Anthropic", openai: "OpenAI" };
const KINDS: Record<PrivacyWay["kind"], { icon: LucideIcon; name: string; sends: string }> = {
  exporter: { icon: Plug, name: "Exporter", sends: "Detections, cases or messages that you selected" },
  analyst: { icon: BrainCircuit, name: "AI analyst", sends: "Only requests that someone looked at and sent" },
  reviewer: { icon: ScanSearch, name: "AI reviewer", sends: "What agents change in code, and their tasks, as they work. Nobody looks at it first" },
  server: { icon: Server, name: "Remote MCP server", sends: "The calls that your agents make to it, as they would without Gatehold" },
  packages: { icon: Package, name: "Code Guard", sends: "The name and version of a package that a change adds, and never code" },
};

/** Whether what was recorded can reach another computer this way. */
const leaves = (way: PrivacyWay) => way.kind !== "server" && way.kind !== "packages" && way.state === "on" && !way.here;

export default function Privacy() {
  const found = useApi<PrivacyState>("privacy", { refresh: 30_000 });
  return (
    <Page title="Privacy" about="Who gets your data: nobody, unless you send it to them. This page reads the settings that are really in force.">
      <Loaded query={found}>{(data) => <Details data={data} />}</Loaded>
    </Page>
  );
}

function Details({ data }: { data: PrivacyState }) {
  const { kept, ways } = data;
  const out = ways.filter(leaves).length;
  const names = ways.some((way) => way.kind === "packages" && way.state === "on");
  return (
    <div className="stagger space-y-4">
      <Card>
        <div className="mb-8 flex items-start gap-4">
          <span className="flex size-11 shrink-0 items-center justify-center rounded-full border border-accent bg-accent-subtle text-accent">
            {data.local_only ? <Lock size={20} strokeWidth={1.75} /> : <LockOpen size={20} strokeWidth={1.75} />}
          </span>
          <div className="min-w-0 space-y-1">
            <h2 className="text-lg font-semibold text-primary">
              {out === 0 && names ? "Only names of packages leave this computer" : data.local_only ? "Locked to this computer" : out === 0 ? "Nothing leaves this computer" : `The record leaves this computer in ${plural(out, "way")}`}
            </h2>
            <p className="max-w-3xl">
              {data.local_only
                ? "Gatehold refuses to send what it recorded to another computer, even if somebody sets that up by mistake."
                : "The lock is off, so an administrator can set up exporters and the AI analyst. Each one is listed below."}
              {names && " Code Guard asks npm, PyPI and osv.dev about new packages. They learn the name of the package, and nothing about your code."}
            </p>
          </div>
        </div>
        <Boundary open={out} />
      </Card>

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        <div className="space-y-4">
        <Card title="What is kept, and where">
          <dl className="mb-5 grid grid-cols-3 gap-4">
            {([["Agents", kept.agents], ["Detections", kept.detections], ["Cases", kept.cases]] as const).map(([name, value]) => (
              <div key={name} className="flex flex-col-reverse">
                <dt className="text-xs text-muted">{name}</dt>
                <dd className="text-xl font-semibold text-primary"><CountUp value={value} /></dd>
              </div>
            ))}
          </dl>
          <Facts>
            <Fact name="Place"><span className="font-mono break-all">{data.data_dir}</span></Fact>
            <Fact name="Calls and answers">
              {bytes(kept.message_bytes)}{kept.oldest_messages && `, since ${day(kept.oldest_messages)} (UTC)`}. Deleted after {plural(data.retention_days, "day")}.
            </Fact>
            <Fact name="Everything else">{bytes(kept.database_bytes)}. Detections, with the text that gave rise to them, cases, tools, accounts and the audit log stay until you delete the data.</Fact>
            <Fact name="People">{plural(kept.people, "account")}: an email address, a role, and a password hash or the public part of a passkey.</Fact>
            <Fact name="This browser">A login cookie, and display settings such as the width of the menu.</Fact>
          </Facts>
        </Card>
        <Card title="What Gatehold never does">
          <ul className="space-y-4">
            {NEVER.map(([title, text]) => (
              <li key={title} className="flex gap-3">
                <Check size={18} strokeWidth={1.75} aria-hidden className="mt-px shrink-0 text-accent" />
                <div><h3 className="font-medium text-primary">{title}</h3><p className="text-table">{text}</p></div>
              </li>
            ))}
          </ul>
        </Card>
        </div>
        <div className="space-y-4">
        <Card title="Ways out">
          {ways.length === 0 ? (
            <p>None are set up. There are no exporters, no AI analyst and no remote servers.</p>
          ) : (
            <ul className="divide-y divide-subtle">
              {ways.map((way) => <WayRow key={`${way.kind} ${way.name}`} way={way} />)}
            </ul>
          )}
          <p className="mt-4 border-t border-subtle pt-4 text-xs text-muted">
            Exporters are added under <Link href="/integrations" className={LINK}>Integrations</Link>, the AI analyst under <Link href="/settings?tab=analyst" className={LINK}>Settings</Link>. The audit log notes every change, and every request to the AI analyst.
          </p>
        </Card>
        {ways.some((way) => way.kind === "packages") && <PackageChecks />}
        <Card title="What Gatehold cannot promise">
          <div className="space-y-3">
            <p><span className="font-medium text-primary">Your agents have a life of their own.</span> An agent such as Claude Code or Cursor sends what it reads to the company that runs its model. Remote MCP servers get the calls made to them. Gatehold shows you those calls, and a policy can block them.</p>
            <p><span className="font-medium text-primary">Not every secret is recognized.</span> Known formats and telling names are removed before anything is saved. An unusual one can end up in the record.</p>
            <p><span className="font-medium text-primary">Files on the disk are not encrypted by Gatehold.</span> Only your user account can read them. Switch on the disk encryption of your computer.</p>
            <p><Link href="/docs/privacy" className={LINK}>All about privacy</Link></p>
          </div>
        </Card>
        </div>
      </div>

      <Card title={data.local_only ? "Take the lock off" : "Lock it to this computer"}>
        <div className="max-w-3xl space-y-3">
          <p>
            {data.local_only
              ? "Only needed to send detections to a system on another computer, or to use the AI analyst. Whoever can change the settings of the server can do it, and nobody can from this console. Set this, then start the server again:"
              : "Set this and start the server again. Exporters to other computers and the AI analyst then stop:"}
          </p>
          <Snippet label="Setting" text={`GATEHOLD_LOCAL_ONLY=${data.local_only ? "false" : "true"}`} />
        </div>
      </Card>
    </div>
  );
}

function WayRow({ way }: { way: PrivacyWay }) {
  const { icon, name, sends } = KINDS[way.kind];
  const Icon = way.kind === "exporter" && way.here && !way.host ? File : icon;
  const state = way.state === "locked" ? "Locked" : way.state === "off" ? "Off" : way.here ? "Stays here" : way.kind === "server" ? "Used by agents" : "Leaves";
  return (
    <li className="flex items-start gap-3 py-3 first:pt-0">
      <Icon size={18} strokeWidth={1.75} aria-hidden className="mt-px shrink-0 text-muted" />
      <div className="min-w-0 flex-1">
        <p className="truncate text-primary">{PROVIDERS[way.name] ?? way.name} <span className="text-muted">{name}</span></p>
        <p className="text-xs text-secondary">{sends}</p>
        <p className="font-mono text-xs break-all text-muted">{way.host ?? (way.here ? "a file in the data directory" : "unknown address")}</p>
      </div>
      <span className={cn("shrink-0 rounded-full border px-2.5 py-0.5 text-xs", leaves(way) ? "border-accent text-primary" : "border-subtle text-secondary")}>{state}</span>
    </li>
  );
}

function PackageChecks() {
  const settings = useApi<PackageSettings>("code/settings");
  return (
    <Card title="Package checks">
      <Loaded query={settings}>{(data) => <PackageForm key={JSON.stringify(data)} data={data} />}</Loaded>
    </Card>
  );
}

function PackageForm({ data }: { data: PackageSettings }) {
  const isAdmin = useCan("admin");
  const [on, setOn] = useState(data.package_checks);
  const [names, setNames] = useState(data.private_packages.join("\n"));
  const toast = useToast();
  const save = useAction(
    () => call("code/settings", { method: "PUT", json: { package_checks: on, private_packages: names.split("\n").map((name) => name.trim()).filter(Boolean) } }),
    { done: () => toast("Saved.") },
  );
  return (
    <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); save.mutate(undefined); }}>
      <label className="flex items-center justify-between gap-4">
        <span>Ask npm, PyPI and osv.dev whether a new package exists, and whether it is malicious. When this is off, packages that are not well known wait for a person.</span>
        <Switch checked={on} onCheckedChange={setOn} disabled={!isAdmin} aria-label="Look up packages" />
      </label>
      <Field label="Private packages" hint="One per line, such as @acme/*. Nobody is asked about these, and they are not checked.">
        {(field) => <Textarea {...field} rows={3} value={names} onChange={(event) => setNames(event.target.value)} disabled={!isAdmin} className="font-mono" />}
      </Field>
      {isAdmin && <Button type="submit" disabled={save.isPending}>Save</Button>}
    </form>
  );
}
