"use client";

import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";

import { CodeModeChip, Tag } from "@/components/chips";
import { Fact, Facts, Loaded, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea } from "@/components/ui/field";
import { Drawer } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call, useAction, useApi } from "@/lib/api";
import { age, fullTime, visible } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { CodeMode, Repo, RepoConfig, Suppression } from "@/lib/types";

const MODES: Record<CodeMode, string> = {
  strict: "Strict: stops what the rules say",
  balanced: "Balanced: stops only hidden code, guardrails, credentials and bad packages",
  monitor: "Monitor: stops nothing, reports everything",
};
const ENGINES: Record<string, string> = { gitleaks: "Gitleaks", semgrep: "Semgrep", "osv-scanner": "OSV-Scanner" };
const HOOKS = [
  ["C1", "Claude Code hook", "gatehold install claude-code"],
  ["C2", "Git hooks", "gatehold install git"],
] as const;
/** As long as the server keeps them. */
const QUIET_DAYS = 7;

export function RepoDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const found = useApi<Repo>(id && `code/repos/${encodeURIComponent(id)}`);
  const config = useApi<RepoConfig>(id && `code/repos/${encodeURIComponent(id)}/config`);
  return (
    <Drawer open={id !== null} onClose={onClose} title={found.data ? visible(found.data.name) : "Repository"}>
      <Loaded query={found}>
        {(repo) => (
          <>
            <Facts>
              <Fact name="Computer">{visible(repo.host)}</Fact>
              {repo.remote_url && <Fact name="Remote"><span className="font-mono break-all">{visible(repo.remote_url)}</span></Fact>}
              <Fact name="Mode"><CodeModeChip mode={repo.mode} /></Fact>
              <Fact name="First seen">{fullTime(repo.created_at)}</Fact>
            </Facts>
            <Section title="Hooks">
              <ul className="space-y-2">
                {HOOKS.map(([point, name, command]) => {
                  const seen = repo.capture_points[point];
                  const quiet = seen && Date.now() - new Date(seen).getTime() > QUIET_DAYS * 86_400_000;
                  return (
                    <li key={point}>
                      <span className="font-medium text-primary">{name}: </span>
                      {seen ? (
                        <span className={quiet ? "text-severity-medium" : "text-success"}>installed, last seen {age(seen)}</span>
                      ) : (
                        <span className="text-muted">nothing seen yet. Run <code className="font-mono">{command}</code></span>
                      )}
                    </li>
                  );
                })}
              </ul>
              <p className="mt-2 text-xs text-muted">Hooks are known by what they send. One that is quiet may be off, or nobody worked here.</p>
            </Section>
            <Section title="Scanners on that computer">
              <ul className="space-y-1">
                {Object.entries(ENGINES).map(([name, title]) => {
                  const one = repo.engines_available[name];
                  return (
                    <li key={name}>
                      <span className="font-medium text-primary">{title}: </span>
                      {!one ? <span className="text-muted">not reported yet</span>
                        : one.state === "ready" ? <span className="text-success">{one.version ?? "installed"}{one.last_run && `, ran ${age(one.last_run)}`}</span>
                        : one.state === "missing" ? <span className="text-severity-medium">not installed</span>
                        : one.state === "off" ? <span className="text-muted">off, with package checks</span>
                        : <span className="text-severity-high">failed: {visible(one.problem ?? "")}</span>}
                    </li>
                  );
                })}
              </ul>
            </Section>
            <ModeForm key={`${repo.id}-${repo.mode}`} repo={repo} />
            <Loaded query={config}>{(data) => <ConfigForm key={data.updated_at ?? "never"} repo={repo} config={data} />}</Loaded>
          </>
        )}
      </Loaded>
    </Drawer>
  );
}

function ModeForm({ repo }: { repo: Repo }) {
  const isAdmin = useCan("admin");
  const [mode, setMode] = useState<CodeMode>(repo.mode);
  const toast = useToast();
  const save = useAction(() => call(`code/repos/${repo.id}`, { method: "PATCH", json: { mode } }), { done: () => toast("Saved.") });
  return (
    <Section title="How strict">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => { event.preventDefault(); save.mutate(undefined); }}>
        <Field label="Mode" hint={isAdmin ? "You confirm that it is you." : "An administrator can change it."}>
          {(field) => (
            <Select {...field} value={mode} disabled={!isAdmin} onChange={(event) => setMode(event.target.value as CodeMode)}>
              {(Object.keys(MODES) as CodeMode[]).map((one) => <option key={one} value={one}>{MODES[one]}</option>)}
            </Select>
          )}
        </Field>
        {isAdmin && <Button type="submit" disabled={save.isPending || mode === repo.mode}>Change mode</Button>}
      </form>
    </Section>
  );
}

const lines = (text: string) => text.split("\n").map((one) => one.trim()).filter(Boolean);
const inMonths = (months: number) => {
  const date = new Date();
  date.setMonth(date.getMonth() + months);
  return date.toISOString().slice(0, 10);
};

function ConfigForm({ repo, config }: { repo: Repo; config: RepoConfig }) {
  const canEdit = useCan("admin");
  const toast = useToast();
  const [domains, setDomains] = useState(config.allow_domains.join("\n"));
  const [packages, setPackages] = useState(config.allow_packages.join("\n"));
  const [kept, setKept] = useState<Suppression[]>(config.suppressions);
  const [draft, setDraft] = useState({ rule: "", path: "", reason: "", until: inMonths(3) });
  const save = useAction(
    () => call(`code/repos/${repo.id}/config`, {
      method: "PUT",
      json: {
        allow_domains: lines(domains),
        allow_packages: lines(packages),
        suppressions: [
          ...kept,
          ...(draft.rule && draft.path && draft.reason ? [{ rule: draft.rule, path: draft.path, reason: draft.reason, expires_at: `${draft.until}T00:00:00Z` }] : []),
        ],
      },
    }),
    { done: () => toast("Saved.") },
  );
  return (
    <Section title="Exceptions">
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); save.mutate(undefined); }}>
        <Field label="Addresses that code may contact" hint="One per line, such as api.example.com.">
          {(field) => <Textarea {...field} rows={3} className="font-mono" value={domains} disabled={!canEdit} onChange={(event) => setDomains(event.target.value)} />}
        </Field>
        <Field label="Packages that may be added" hint="One per line. They are still looked up for malware.">
          {(field) => <Textarea {...field} rows={3} className="font-mono" value={packages} disabled={!canEdit} onChange={(event) => setPackages(event.target.value)} />}
        </Field>
        <div>
          <h4 className="mb-2 text-xs font-medium text-muted">Rules that are silenced for some files</h4>
          {kept.length === 0 ? <p className="mb-2">None.</p> : (
            <ul className="mb-3 space-y-2">
              {kept.map((one, index) => (
                <li key={`${one.rule}-${one.path}-${index}`} className="flex items-start gap-2">
                  <span className="min-w-0 flex-1">
                    <Tag>{one.rule}</Tag> <span className="font-mono text-table">{visible(one.path)}</span>
                    <span className="block text-table">{visible(one.reason)}, until {fullTime(one.expires_at)}</span>
                  </span>
                  {canEdit && <Button size="sm" variant="ghost" aria-label={`Remove the exception for ${one.rule} in ${one.path}`} onClick={() => setKept(kept.filter((_, at) => at !== index))}><Trash2 size={14} strokeWidth={1.75} /></Button>}
                </li>
              ))}
            </ul>
          )}
          {canEdit && (
            <fieldset className="grid gap-2 sm:grid-cols-2">
              <legend className="sr-only">A new exception</legend>
              <Input aria-label="Rule" placeholder="Rule, such as GH-12.new_address" className="font-mono" value={draft.rule} onChange={(event) => setDraft({ ...draft, rule: event.target.value })} />
              <Input aria-label="Files" placeholder="Files, such as tests/*" className="font-mono" value={draft.path} onChange={(event) => setDraft({ ...draft, path: event.target.value })} />
              <Input aria-label="Why" placeholder="Why" value={draft.reason} onChange={(event) => setDraft({ ...draft, reason: event.target.value })} />
              <Input aria-label="Until" type="date" min={inMonths(0)} max={inMonths(12)} value={draft.until} onChange={(event) => setDraft({ ...draft, until: event.target.value })} />
              <p className="flex items-center gap-1 text-xs text-muted sm:col-span-2"><Plus size={12} aria-hidden /> Added when you save. Each lasts a year at most.</p>
            </fieldset>
          )}
        </div>
        {canEdit && <Button type="submit" variant="primary" disabled={save.isPending}>Save exceptions</Button>}
        <p className="text-xs text-muted">{canEdit ? "You confirm that it is you. " : "An administrator can change these. "}{config.updated_by && `Last changed by ${config.updated_by}, ${fullTime(config.updated_at ?? "")}.`}</p>
      </form>
    </Section>
  );
}
