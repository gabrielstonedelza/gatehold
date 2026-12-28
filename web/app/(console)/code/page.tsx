"use client";

import { Download, X } from "lucide-react";
import Link from "next/link";
import { type ReactNode, useMemo, useState } from "react";

import { CodeDecisionChip, CodeModeChip, SeverityChip, Tag, Tags } from "@/components/chips";
import { CAPTURE_POINTS, ChangeDrawer } from "@/components/code-change";
import { RepoDrawer } from "@/components/code-repo";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Age, Card, Empty, Loaded, Page } from "@/components/layout";
import { CountUp } from "@/components/motion";
import { LatestChecks, ProjectCheckDrawer, ProjectChecks } from "@/components/project-check";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/field";
import { Tabs } from "@/components/ui/tabs";
import { query, useApi } from "@/lib/api";
import { CLASSES } from "@/lib/classes";
import { cn } from "@/lib/cn";
import { age, plural, visible, words } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import type { CodeChange, CodeDecision, CodeOverview, EngineState, Repo, ReviewerState } from "@/lib/types";
import { useUrl } from "@/lib/url";

const PAGE = 100;
const MOST = 500;
const ZONES = ["auth", "crypto", "network", "ci", "deps", "infra", "agent-config", "secrets"];
const DECISIONS: Record<CodeDecision, string> = {
  allowed: "Allowed",
  blocked: "Blocked",
  waiting: "Waiting for approval",
  approved: "Approved",
  overridden: "Overridden",
};
const ENGINES: Record<string, [string, string]> = {
  gitleaks: ["Gitleaks", "Credentials, before a commit"],
  semgrep: ["Semgrep", "Known mistakes in code"],
  "osv-scanner": ["OSV-Scanner", "Packages with known vulnerabilities"],
};
const ROW = "-mx-2 flex min-h-10 items-center gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-hover";

export default function Code() {
  const url = useUrl();
  const tab = url.get("tab") ?? "overview";
  return (
    <Page title="Code" about="What agents change in code, as Code Guard sees it before and after: what it found, and what became of it.">
      <Tabs
        label="Code"
        value={tab}
        onChange={(id) => url.set({ tab: id === "overview" ? null : id })}
        tabs={[
          { id: "overview", name: "Overview", content: <Overview /> },
          { id: "changes", name: "Changes", content: <Changes ledger={false} /> },
          { id: "ledger", name: "Ledger", content: <Changes ledger /> },
          { id: "repos", name: "Repositories", content: <Repositories /> },
          { id: "checks", name: "Project checks", content: <ProjectChecks /> },
        ]}
      />
      <ChangeDrawer reference={url.get("change")} reason={url.get("reason") ?? ""} onClose={() => url.set({ change: null, reason: null })} />
      <ProjectCheckDrawer id={url.get("check")} onClose={() => url.set({ check: null })} />
      <RepoDrawer id={url.get("repo")} onClose={() => url.set({ repo: null })} />
    </Page>
  );
}

function Number({ name, value, about, href, tone }: { name: string; value: number; about: string; href: string; tone?: string | false }) {
  return (
    <Link href={href} className="lift block rounded-card border border-subtle bg-surface p-5 hover:bg-hover">
      <span className="block">{name}</span>
      <span className={cn("mt-2 block text-2xl font-semibold", tone || "text-primary")}><CountUp value={value} /></span>
      <span className="mt-1 block text-xs text-muted">{about}</span>
    </Link>
  );
}

function Overview() {
  const found = useApi<CodeOverview>("code/overview", { refresh: 30_000 });
  const repos = useApi<Repo[]>("code/repos", { refresh: 60_000 });
  const reviewer = useApi<ReviewerState>("code/reviewer").data;
  return (
    <Loaded query={found}>
      {(data) => {
        const classes = Object.entries(data.classes).sort(([, a], [, b]) => b - a);
        const most = Math.max(...classes.map(([, number]) => number), 1);
        return (
          <div className="space-y-4">
            <div className="stagger grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <Number name="Blocked code changes" value={data.blocked} about="Last 24 hours" href="/code?tab=changes&decision=blocked" />
              <Number name="Waiting for a person" value={data.waiting} about={data.waiting ? "Changes that need an approval now" : "Nothing waits"} href="/approvals" tone={data.waiting > 0 && "text-decision-alert"} />
              <Number name="Changes" value={data.changes} about="Last 24 hours, by agents and commits" href="/code?tab=changes" />
              <Number name="Overridden" value={data.overridden} about="Last 24 hours, allowed by a person" href="/code?tab=changes&decision=overridden" />
            </div>
            <LatestChecks />
            <div className="stagger grid grid-cols-1 gap-4 lg:grid-cols-3">
              <Card title="Findings in changes, last 7 days">
                {classes.length === 0 ? <Empty title="Nothing was found in changes" /> : (
                  <ul className="space-y-1">
                    {classes.map(([code, number]) => (
                      <li key={code}>
                        <Link href={`/detections?status=all&class_code=${code}`} className={cn(ROW, "block")}>
                          <span className="flex justify-between gap-3">
                            <span className="truncate text-primary"><span className="font-mono text-xs text-muted">{code}</span> {CLASSES[code] ?? code}</span>
                            <span className="shrink-0 text-table tabular-nums">{number}</span>
                          </span>
                          <span className="mt-1.5 block h-1.5 rounded-full bg-accent-subtle">
                            <span className="grow-x block h-full rounded-full bg-accent" style={{ width: `${(number / most) * 100}%` }} />
                          </span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title="Repositories">
                <Loaded query={repos}>
                  {(rows) => rows.length === 0 ? (
                    <Empty title="No repository yet"><p>Run <code className="font-mono">gatehold install claude-code</code> and, in a repository, <code className="font-mono">gatehold install git</code>.</p><p>To check code that is there already, see <Link href="/code?tab=checks" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">Project checks</Link>.</p></Empty>
                  ) : (
                    <ul className="space-y-1">
                      {rows.slice(0, 8).map((repo) => (
                        <li key={repo.id}>
                          <Link href={`/code?tab=repos&repo=${repo.id}`} className={ROW}>
                            <span className="min-w-0 flex-1">
                              <span className="block truncate font-medium text-primary">{visible(repo.name)}</span>
                              <span className="block truncate text-xs text-muted">{visible(repo.host)}, last seen {age(repo.last_seen)}</span>
                            </span>
                            <CodeModeChip mode={repo.mode} />
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </Loaded>
              </Card>
              <Card title="Scanners and reviewer">
                <Loaded query={repos}>{(rows) => <Engines repos={rows} reviewer={reviewer} />}</Loaded>
              </Card>
            </div>
          </div>
        );
      }}
    </Loaded>
  );
}

/** The latest that any repository said about each scanner. */
function newest(repos: Repo[], name: string): EngineState | null {
  let found: EngineState | null = null;
  for (const repo of repos) {
    const one = repo.engines_available[name];
    if (one && (!found || (one.last_run ?? "") > (found.last_run ?? ""))) found = one;
  }
  return found;
}

function Engines({ repos, reviewer }: { repos: Repo[]; reviewer: ReviewerState | undefined }) {
  const state = (one: EngineState | null): ReactNode => {
    if (!one) return <span className="text-muted">Not reported yet</span>;
    if (one.state === "ready") return <span className="text-success">Installed{one.version && ` (${one.version})`}{one.last_run && `, ran ${age(one.last_run)}`}</span>;
    if (one.state === "missing") return <span className="text-severity-medium">Not installed</span>;
    if (one.state === "off") return <span className="text-muted">Off, with package checks</span>;
    return <span className="text-severity-high">Failed: {visible(one.problem ?? "no reason given")}</span>;
  };
  return (
    <ul className="space-y-3">
      {Object.entries(ENGINES).map(([name, [title, about]]) => (
        <li key={name}>
          <span className="block font-medium text-primary">{title}</span>
          <span className="block text-xs text-muted">{about}</span>
          <span className="block text-table">{state(newest(repos, name))}</span>
        </li>
      ))}
      <li>
        <span className="block font-medium text-primary">AI reviewer</span>
        <span className="block text-xs text-muted">Your AI provider reads what agents change</span>
        <span className="block text-table">
          {!reviewer ? "…" : reviewer.enabled ? <span className="text-success">On, {plural(reviewer.today, "request")} in 24 hours</span> : <Link href="/settings?tab=analyst" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">Off</Link>}
        </span>
      </li>
      <li className="text-xs text-muted">Scanners run on the computers where agents work. <Link href="/docs/code-guard#scanners" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">How to install them</Link></li>
    </ul>
  );
}

function Changes({ ledger }: { ledger: boolean }) {
  const url = useUrl();
  const names = useNames();
  const canExport = useCan("analyst");
  const repos = useApi<Repo[]>("code/repos").data ?? [];
  const [limit, setLimit] = useState(PAGE);
  const [commit, setCommit] = useState(url.get("commit_sha") ?? "");
  // The ledger is the record, so it has filters for who and where; the list is for what to do.
  const filters = ledger
    ? {
        repo_id: url.get("repo_id"),
        agent_id: url.get("agent_id"),
        session_id: url.get("session_id"),
        commit_sha: url.get("commit_sha"),
        overridden: url.get("overridden"),
        after_injection: url.get("after_injection"),
      }
    : { decision: url.get("decision"), zone: url.get("zone"), repo_id: url.get("repo_id"), agent_id: url.get("agent_id") };
  const found = useApi<CodeChange[]>(`code/changes${query({ ...filters, limit })}`, { list: true, refresh: 15_000 });
  const rows = useMemo(() => found.data ?? [], [found.data]);
  const repoName = (id: string) => repos.find((one) => one.id === id)?.name ?? "";
  const { agent } = names;

  const columns = useMemo<Columns<CodeChange>>(() => {
    const column = columnsOf<CodeChange>();
    const file = column.accessor("file_path", { header: "File", cell: ({ row }) => <RowButton className="max-w-xs truncate font-mono">{visible(row.original.file_path)}</RowButton> });
    const time = column.accessor("ts", { header: "Time", cell: ({ row }) => <Age ts={row.original.ts} /> });
    const repo = column.accessor("repo_id", { header: "Repository", cell: ({ row }) => visible(repoName(row.original.repo_id)) });
    const who = column.accessor("agent_id", { header: "Agent", cell: ({ row }) => (row.original.agent_id ? agent(row.original.agent_id) : <span className="text-muted">A person</span>) });
    const decision = column.accessor("decision", { header: "Decision", cell: ({ row }) => <CodeDecisionChip decision={row.original.decision} /> });
    if (ledger) {
      return column.columns([
        time, repo, who,
        column.accessor("capture_point", { header: "Seen by", cell: ({ row }) => <span title={CAPTURE_POINTS[row.original.capture_point]}>{row.original.capture_point === "C2" ? "Git" : row.original.capture_point === "C4" ? "Pull request" : "Claude Code"}</span> }),
        file,
        column.accessor("commit_sha", { header: "Commit", cell: ({ row }) => (row.original.commit_sha ? <span className="font-mono">{row.original.commit_sha.slice(0, 10)}</span> : <span className="text-muted">Not yet</span>) }),
        decision,
      ]);
    }
    return column.columns([
      time, repo, who, file,
      column.accessor("zones", { header: "Sensitive parts", cell: ({ row }) => <Tags tags={row.original.zones} most={2} /> }),
      decision,
      column.accessor("top_finding", {
        header: "Top finding",
        cell: ({ row }) => {
          const top = row.original.top_finding;
          if (!top) return <span className="text-muted">None</span>;
          return (
            <span className="flex max-w-md items-center gap-2" title={visible(top.explanation)}>
              <SeverityChip severity={top.severity} />
              <span className="truncate">{CLASSES[top.class_code] ?? top.class_code}</span>
              {row.original.finding_count > 1 && <span className="shrink-0 text-xs text-muted">+{row.original.finding_count - 1}</span>}
            </span>
          );
        },
      }),
    ]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent, ledger, repos]);

  const any = Object.values(filters).some(Boolean);
  const clear = Object.fromEntries(Object.keys(filters).map((name) => [name, null]));
  const exported = `/api/code/ledger${query({ ...filters })}`;
  const choose = (name: string) => (event: { target: { value: string } }) => url.set({ [name]: event.target.value || null });
  return (
    <Loaded query={found}>
      {() => (
        <DataTable
          label={ledger ? "Ledger of changes to code" : "Changes to code"}
          rows={rows}
          columns={columns}
          openId={rows.find((row) => row.reference === url.get("change"))?.id ?? null}
          onOpen={(row) => url.set({ change: row.reference })}
          toolbar={
            <>
              {!ledger && (
                <>
                  <Select aria-label="Decision" value={url.get("decision") ?? ""} onChange={choose("decision")}>
                    <option value="">Any decision</option>
                    {(Object.keys(DECISIONS) as CodeDecision[]).map((one) => <option key={one} value={one}>{DECISIONS[one]}</option>)}
                  </Select>
                  <Select aria-label="Sensitive part" value={url.get("zone") ?? ""} onChange={choose("zone")}>
                    <option value="">Any part</option>
                    {ZONES.map((one) => <option key={one} value={one}>{words(one)}</option>)}
                  </Select>
                </>
              )}
              <Select aria-label="Repository" value={url.get("repo_id") ?? ""} onChange={choose("repo_id")}>
                <option value="">Any repository</option>
                {repos.map((one) => <option key={one.id} value={one.id}>{visible(one.name)} on {visible(one.host)}</option>)}
              </Select>
              <Select aria-label="Agent" value={url.get("agent_id") ?? ""} onChange={choose("agent_id")}>
                <option value="">Any agent</option>
                {names.agents.map((one) => <option key={one.id} value={one.id}>{one.name} on {one.host}</option>)}
              </Select>
              {ledger && (
                <>
                  <form className="contents" onSubmit={(event) => { event.preventDefault(); url.set({ commit_sha: commit.trim() || null }); }}>
                    <Input aria-label="Commit" placeholder="Commit, such as 6272737" className="w-48 font-mono" value={commit} pattern="[0-9a-fA-F]{4,64}" onChange={(event) => setCommit(event.target.value)} />
                  </form>
                  <Select aria-label="Which" value={url.get("overridden") ? "overridden" : url.get("after_injection") ? "after_injection" : ""} onChange={(event) => url.set({ overridden: event.target.value === "overridden" ? "true" : null, after_injection: event.target.value === "after_injection" ? "true" : null })}>
                    <option value="">All changes</option>
                    <option value="overridden">Allowed by a person although blocked</option>
                    <option value="after_injection">After the agent read planted instructions</option>
                  </Select>
                  {url.get("session_id") && (
                    <Button size="sm" onClick={() => url.set({ session_id: null })}>One session <X size={14} aria-label="Remove this filter" /></Button>
                  )}
                  {canExport && (
                    <a href={exported} download className="ml-auto inline-flex h-8 items-center gap-1.5 rounded-control border border-strong px-3 text-table font-medium text-primary hover:bg-hover">
                      <Download size={14} strokeWidth={1.75} /> Export JSON Lines
                    </a>
                  )}
                </>
              )}
            </>
          }
          empty={
            any ? (
              <Empty title="No changes match">
                <Button onClick={() => { setCommit(""); url.set(clear); }}>Remove the filters</Button>
              </Empty>
            ) : (
              <Empty title="No changes yet"><p>Changes that agents make, and commits, appear here once <Link href="/docs/code-guard" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">Code Guard</Link> is set up.</p></Empty>
            )
          }
          footer={
            rows.length >= limit && limit < MOST ? (
              <Button size="sm" onClick={() => setLimit(Math.min(limit + PAGE, MOST))}>Show more</Button>
            ) : rows.length >= MOST ? (
              <span className="text-table">The newest {MOST}. {ledger ? "Export the ledger for all of them." : "Narrow the filters to see others."}</span>
            ) : null
          }
        />
      )}
    </Loaded>
  );
}

function Repositories() {
  const url = useUrl();
  const found = useApi<Repo[]>("code/repos", { refresh: 60_000 });
  const columns = useMemo<Columns<Repo>>(() => {
    const column = columnsOf<Repo>();
    return column.columns([
      column.accessor("name", { header: "Repository", cell: ({ row }) => <RowButton>{visible(row.original.name)}</RowButton> }),
      column.accessor("host", { header: "Computer", cell: ({ row }) => visible(row.original.host) }),
      column.accessor("mode", { header: "Mode", cell: ({ row }) => <CodeModeChip mode={row.original.mode} /> }),
      column.accessor("capture_points", {
        header: "Hooks",
        cell: ({ row }) => {
          const seen = row.original.capture_points;
          return (
            <span className="flex flex-wrap gap-1">
              {seen.C1 && <Tag>Claude Code</Tag>}
              {seen.C2 && <Tag>Git</Tag>}
              {!seen.C1 && !seen.C2 && <span className="text-muted">Nothing yet</span>}
            </span>
          );
        },
      }),
      column.accessor("last_seen", { header: "Last seen", cell: ({ row }) => <Age ts={row.original.last_seen} /> }),
    ]);
  }, []);
  return (
    <Loaded query={found}>
      {(rows) => (
        <DataTable
          label="Repositories"
          rows={rows}
          columns={columns}
          openId={url.get("repo")}
          onOpen={(row) => url.set({ repo: row.id })}
          empty={<Empty title="No repository yet"><p>A repository appears here after its first change. <Link href="/docs/code-guard#set-it-up" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">Set up Code Guard</Link></p></Empty>}
        />
      )}
    </Loaded>
  );
}
