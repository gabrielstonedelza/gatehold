"use client";

import Link from "next/link";
import { useMemo } from "react";

import { SeverityChip } from "@/components/chips";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Age, Card, Empty, Fact, Facts, Loaded, Section, Snippet } from "@/components/layout";
import { Drawer } from "@/components/ui/overlay";
import { useApi } from "@/lib/api";
import { fullTime, plural, visible } from "@/lib/format";
import type { ProjectCheck, ProjectCheckDetail, ProjectFinding, Repo } from "@/lib/types";
import { useUrl } from "@/lib/url";

const LINK = "rounded-control text-accent underline underline-offset-4 hover:text-accent-hover";

/** How many projects the overview lists. */
const MOST = 5;

function Result({ check }: { check: ProjectCheck }) {
  if (check.serious > 0) return <span className="font-medium text-severity-high">{check.serious} dangerous{check.other > 0 && `, ${check.other} worth a look`}</span>;
  if (check.other > 0) return <span className="text-severity-medium">{check.other} worth a look</span>;
  return <span className="text-success">Nothing found</span>;
}

/** Whole projects that somebody checked with ``gatehold scan``. */
export function ProjectChecks() {
  const url = useUrl();
  const found = useApi<ProjectCheck[]>("code/checks", { list: true, refresh: 10_000 });
  const repos = useApi<Repo[]>("code/repos", { refresh: 10_000 }).data;
  const columns = useMemo<Columns<ProjectCheck>>(() => {
    const column = columnsOf<ProjectCheck>();
    const repo = (id: string) => repos?.find((one) => one.id === id);
    return column.columns([
      column.accessor("ts", { header: "Time", cell: ({ row }) => <Age ts={row.original.ts} /> }),
      column.accessor("repo_id", { header: "Project", cell: ({ row }) => <RowButton>{visible(repo(row.original.repo_id)?.name ?? "Project")}</RowButton> }),
      column.display({ id: "computer", header: "Computer", cell: ({ row }) => visible(repo(row.original.repo_id)?.host ?? "") }),
      column.accessor("files", { header: "Files checked", cell: ({ row }) => row.original.files.toLocaleString("en") }),
      column.accessor("serious", { header: "Result", cell: ({ row }) => <Result check={row.original} /> }),
    ]);
  }, [repos]);
  return (
    <div className="space-y-4">
      <section aria-labelledby="check-a-project" className="space-y-3 rounded-card border border-subtle bg-surface p-5">
        <h2 id="check-a-project" className="font-medium text-primary">Check a project for malicious code</h2>
        <p>Run this in a terminal, with the folder of the project. Nothing in the project is run, and its code stays on your computer.</p>
        <Snippet label="Command that checks a project" text="gatehold scan ~/path/to/project" />
      </section>
      <Loaded query={found}>
        {(rows) => (
          <DataTable
            label="Project checks"
            rows={rows}
            columns={columns}
            openId={url.get("check")}
            onOpen={(row) => url.set({ check: row.id })}
            empty={<Empty title="No project was checked yet"><p>The result appears here when the command is done. <Link href="/docs/code-guard#check-a-whole-project" className={LINK}>What it looks for</Link></p></Empty>}
          />
        )}
      </Loaded>
    </div>
  );
}

/** The last result of each project, for the overview. Nothing until a project was checked. */
export function LatestChecks() {
  const checks = useApi<ProjectCheck[]>("code/checks", { list: true, refresh: 10_000 }).data ?? [];
  const repos = useApi<Repo[]>("code/repos", { refresh: 10_000 }).data;
  const latest = checks.filter((one, index) => checks.findIndex((other) => other.repo_id === one.repo_id) === index);
  if (latest.length === 0) return null;
  return (
    <Card title="Project checks, last result of each">
      <ul className="space-y-1">
        {latest.slice(0, MOST).map((check) => {
          const repo = repos?.find((one) => one.id === check.repo_id);
          return (
            <li key={check.id}>
              <Link href={`/code?tab=checks&check=${check.id}`} className="-mx-2 flex min-h-10 items-center gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-hover">
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-primary">{visible(repo?.name ?? "Project")}</span>
                  <span className="block truncate text-xs text-muted">{repo && `${visible(repo.host)}, `}{plural(check.files, "file")}, <Age ts={check.ts} /></span>
                </span>
                <span className="shrink-0 text-table"><Result check={check} /></span>
              </Link>
            </li>
          );
        })}
      </ul>
      {latest.length > MOST && <Link href="/code?tab=checks" className={`mt-2 inline-block ${LINK}`}>All project checks</Link>}
    </Card>
  );
}

function Findings({ title, findings }: { title: string; findings: ProjectFinding[] }) {
  if (findings.length === 0) return null;
  const files = [...new Set(findings.map((one) => one.path))];
  return (
    <Section title={title}>
      <ul className="space-y-4">
        {files.map((file) => (
          <li key={file}>
            <h4 className="font-mono text-table break-all text-primary">{visible(file)}</h4>
            <ul className="mt-2 space-y-3 border-l border-subtle pl-4">
              {findings.filter((one) => one.path === file).map((one, index) => (
                <li key={index}>
                  <span className="flex flex-wrap items-center gap-2">
                    <SeverityChip severity={one.severity} />
                    <span className="font-medium text-primary">{one.title}</span>
                    <span className="font-mono text-xs text-muted">{one.rule_id}</span>
                  </span>
                  <span className="mt-1 block break-words">{visible(one.why.charAt(0).toUpperCase() + one.why.slice(1))}. {one.advice}</span>
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    </Section>
  );
}

export function ProjectCheckDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const found = useApi<ProjectCheckDetail>(id && `code/checks/${encodeURIComponent(id)}`);
  const repos = useApi<Repo[]>("code/repos").data;
  const repo = repos?.find((one) => one.id === found.data?.repo_id);
  return (
    <Drawer wide open={id !== null} onClose={onClose} title={repo ? visible(repo.name) : "Project check"}>
      <Loaded query={found}>
        {(check) => {
          const left = check.serious + check.other - check.findings.length;
          return (
            <>
              <Facts>
                <Fact name="Result"><Result check={check} /></Fact>
                <Fact name="Checked">{fullTime(check.ts)}{repo && `, on ${visible(repo.host)}`}</Fact>
                <Fact name="Files">{plural(check.files, "file")}{check.binary > 0 && `. ${check.binary.toLocaleString("en")} more are not text, and were not checked`}</Fact>
                {check.folders.length > 0 && <Fact name="Left out"><span className="font-mono break-all">{visible(check.folders.join(", "))}</span></Fact>}
                {check.unread_count > 0 && <Fact name="Not read"><span className="text-severity-medium">{plural(check.unread_count, "file")} could not be read, or too large: <span className="font-mono break-all">{visible(check.unread.join(", "))}</span></span></Fact>}
              </Facts>
              <Findings title="Looks dangerous" findings={check.findings.filter((one) => one.serious)} />
              <Findings title="Worth a look" findings={check.findings.filter((one) => !one.serious)} />
              {left > 0 && <p className="text-table">{plural(left, "more finding")} not shown here. The command lists all of them.</p>}
              <p className="text-xs text-muted">
                The rules know what bad code usually looks like. They can miss some, and what they find can be harmless. Open the file at that line to decide.
              </p>
            </>
          );
        }}
      </Loaded>
    </Drawer>
  );
}
