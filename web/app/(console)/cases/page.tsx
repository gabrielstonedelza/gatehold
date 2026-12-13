"use client";

import { Plus } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type DragEvent, useMemo, useState } from "react";

import { SeverityChip, StatusChip } from "@/components/chips";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Escalate } from "@/components/escalate";
import { Age, Empty, Loaded, Page } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { call, query, useAction, useApi } from "@/lib/api";
import { mayFollow } from "@/lib/cases";
import { cn } from "@/lib/cn";
import { plural, words } from "@/lib/format";
import { useCan, useMe } from "@/lib/me";
import { useStored } from "@/lib/stored";
import { type Case, CASE_STATUSES, type CaseStatus, type Person, SEVERITIES } from "@/lib/types";
import { useUrl } from "@/lib/url";

const MOST = 500;

export default function Cases() {
  const router = useRouter();
  const url = useUrl();
  const me = useMe();
  const canWork = useCan("analyst");
  const [view, setView] = useStored("cases", "board");
  const [creating, setCreating] = useState(false);
  const people = useApi<Person[]>("cases/assignees").data ?? [];
  const filters = { severity: url.get("severity"), assignee: url.get("assignee"), limit: MOST };
  const cases = useApi<Case[]>(`cases${query(filters)}`, { list: true });
  const move = useAction(({ id, status }: { id: string; status: CaseStatus }) =>
    call(`cases/${id}`, { method: "PATCH", json: { status } }),
  );

  const columns = useMemo<Columns<Case>>(() => {
    const column = columnsOf<Case>();
    return column.columns([
      column.accessor("severity", { header: "Severity", cell: ({ row }) => <SeverityChip severity={row.original.severity} /> }),
      column.accessor("title", { header: "Case", cell: ({ row }) => <RowButton className="max-w-xl">{row.original.title}</RowButton> }),
      column.accessor("status", { header: "Status", cell: ({ row }) => <StatusChip status={row.original.status} /> }),
      column.accessor("assignee", { header: "Assigned to", cell: ({ row }) => row.original.assignee?.email ?? <span className="text-muted">Nobody</span> }),
      column.accessor("detections", { header: "Detections" }),
      column.accessor("updated_at", { header: "Last change", cell: ({ row }) => <Age ts={row.original.updated_at} /> }),
    ]);
  }, []);

  const toolbar = (
    <>
      <Select aria-label="View" value={view} onChange={(event) => setView(event.target.value)}>
        <option value="board">Board</option>
        <option value="table">Table</option>
      </Select>
      <Select aria-label="Severity" value={filters.severity ?? ""} onChange={(event) => url.set({ severity: event.target.value })}>
        <option value="">Any severity</option>
        {SEVERITIES.map((one) => <option key={one} value={one}>{words(one)}</option>)}
      </Select>
      <Select aria-label="Assigned to" value={filters.assignee ?? ""} onChange={(event) => url.set({ assignee: event.target.value })}>
        <option value="">Anyone</option>
        {people.map((one) => <option key={one.id} value={one.id}>{one.id === me.id ? "Me" : one.email}</option>)}
      </Select>
    </>
  );
  const empty = filters.severity || filters.assignee ? (
    <Empty title="No cases match"><Button onClick={() => url.set({ severity: null, assignee: null })}>Remove the filters</Button></Empty>
  ) : (
    <Empty title="No cases yet"><p>Serious detections open a case by themselves. You can also escalate any detection to one.</p></Empty>
  );

  return (
    <Page
      title="Cases"
      about="Incidents that people work on, from the first look until they are closed."
      actions={canWork && <Button variant="primary" onClick={() => setCreating(true)}><Plus size={16} /> New case</Button>}
    >
      <Loaded query={cases}>
        {(rows) =>
          view === "table" ? (
            <DataTable label="Cases" rows={rows} columns={columns} toolbar={toolbar} empty={empty} onOpen={(row) => router.push(`/cases/${row.id}`)} />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2">{toolbar}</div>
              {rows.length === 0 ? (
                <div className="rounded-card border border-subtle bg-surface">{empty}</div>
              ) : (
                <Board cases={rows} onMove={canWork ? (id, status) => move.mutate({ id, status }) : undefined} />
              )}
            </div>
          )
        }
      </Loaded>
      {creating && <Escalate detections={[]} onClose={() => setCreating(false)} />}
    </Page>
  );
}

function Board({ cases, onMove }: { cases: Case[]; onMove?: (id: string, status: CaseStatus) => void }) {
  const [dragged, setDragged] = useState<Case | null>(null);
  const [over, setOver] = useState<CaseStatus | null>(null);
  const accepts = (status: CaseStatus) => dragged !== null && dragged.status !== status && mayFollow(dragged.status, status);
  return (
    <div className="grid auto-cols-[minmax(176px,1fr)] grid-flow-col gap-3 overflow-x-auto pb-2" tabIndex={0} role="region" aria-label="Cases by status">
      {CASE_STATUSES.map((status) => {
        const here = cases.filter((one) => one.status === status);
        return (
          <section
            key={status}
            aria-label={words(status)}
            onDragOver={(event: DragEvent) => {
              if (!accepts(status)) return;
              event.preventDefault();
              setOver(status);
            }}
            onDragLeave={() => setOver(null)}
            onDrop={(event) => {
              event.preventDefault();
              if (dragged && accepts(status)) onMove?.(dragged.id, status);
              setDragged(null);
              setOver(null);
            }}
            className={cn(
              "min-h-64 rounded-card border border-subtle bg-surface p-3 transition-opacity",
              dragged && dragged.status !== status && !accepts(status) && "opacity-50",
              over === status && "border-accent bg-accent-subtle",
            )}
          >
            <h2 className="mb-3 flex justify-between px-1 text-table font-medium text-primary">
              {words(status)} <span className="text-muted tabular-nums">{here.length}</span>
            </h2>
            <ul className="space-y-2">
              {here.map((one) => (
                <li
                  key={one.id}
                  draggable={onMove !== undefined}
                  onDragStart={() => setDragged(one)}
                  onDragEnd={() => { setDragged(null); setOver(null); }}
                  className="rounded-control border border-subtle bg-elevated p-3 transition-colors hover:border-strong"
                >
                  <SeverityChip severity={one.severity} />
                  <Link href={`/cases/${one.id}`} draggable={false} className="mt-2 block rounded-control font-medium break-words text-primary hover:underline">{one.title}</Link>
                  <p className="mt-2 text-xs text-muted">{plural(one.detections, "detection")}, <Age ts={one.updated_at} /></p>
                  <p className="truncate text-xs text-muted">{one.assignee?.email ?? "Not assigned"}</p>
                  {onMove && (
                    <Select className="mt-2 w-full" aria-label={`Status of ${one.title}`} value={status} onChange={(event) => onMove(one.id, event.target.value as CaseStatus)}>
                      {CASE_STATUSES.filter((next) => mayFollow(status, next)).map((next) => <option key={next} value={next}>{words(next)}</option>)}
                    </Select>
                  )}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
