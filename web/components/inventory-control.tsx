"use client";

import { Lock, LockOpen, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useMemo } from "react";

import { Tag } from "@/components/chips";
import { type Columns, columnsOf, DataTable } from "@/components/data-table";
import { Age, Empty, Loaded, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime, visible } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { PinType, QueuedTool, ServerPin } from "@/lib/types";

const PIN_TYPES: Record<PinType, string> = {
  version: "Package version",
  package_hash: "Package hash",
  binary_hash: "Program hash",
  tls_fingerprint: "TLS certificate",
};

/** Whether what a server is made of is pinned, in a word (addendum 01, A6). */
export function PinStatus({ pins }: { pins: ServerPin[] }) {
  if (pins.length === 0) return <span className="text-muted">None</span>;
  if (pins.some((pin) => pin.enforced)) return <span className="inline-flex items-center gap-1.5 text-success"><Lock size={14} strokeWidth={1.75} aria-hidden /> Enforced</span>;
  if (pins.some((pin) => !pin.confirmed_at)) return <span className="font-medium text-severity-medium">New pin, confirm</span>;
  return <span className="inline-flex items-center gap-1.5"><LockOpen size={14} strokeWidth={1.75} aria-hidden /> Confirmed</span>;
}

/** The pins of one server, which an administrator confirms and enforces. */
export function Pins({ serverId }: { serverId: string }) {
  const isAdmin = useCan("admin");
  const pins = useApi<ServerPin[]>("pins");
  const change = useAction(
    ({ pin, json }: { pin: ServerPin; json: Record<string, unknown> }) => call(`pins/${pin.id}`, { method: "PUT", json }),
    { said: "Pin changed." },
  );
  return (
    <Section title="Pins">
      <Loaded query={pins}>
        {(rows) => {
          const mine = rows.filter((pin) => pin.server_id === serverId);
          if (mine.length === 0) {
            return <p>Nothing is pinned yet. <span className="font-mono">gatehold wrap</span> records what it starts, and the HTTP proxy the certificate of the server.</p>;
          }
          return (
            <ul className="divide-y divide-subtle rounded-control border border-subtle">
              {mine.map((pin) => (
                <li key={pin.id} className="space-y-2 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-primary">{PIN_TYPES[pin.pin_type]}</span>
                    {pin.enforced ? <Tag>enforced</Tag> : pin.confirmed_at ? <Tag>confirmed</Tag> : <Tag>new</Tag>}
                  </div>
                  <p className="font-mono text-xs break-all">{pin.pin_value}</p>
                  <p className="text-xs text-muted">
                    Recorded {fullTime(pin.created_at)} for <span className="font-mono break-all">{pin.target}</span>
                    {pin.confirmed_by && `. Confirmed by ${pin.confirmed_by}`}
                  </p>
                  {isAdmin && (
                    <div className="flex flex-wrap gap-2">
                      {!pin.confirmed_at && <Button size="sm" variant="primary" disabled={change.isPending} onClick={() => change.mutate({ pin, json: { confirm: true } })}>Confirm pin</Button>}
                      {pin.enforced ? (
                        <Button size="sm" disabled={change.isPending} onClick={() => change.mutate({ pin, json: { enforced: false } })}>Stop enforcing</Button>
                      ) : (
                        <Button size="sm" disabled={change.isPending} onClick={() => change.mutate({ pin, json: { enforced: true, confirm: true } })}>
                          <Lock size={14} strokeWidth={1.75} /> Enforce
                        </Button>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          );
        }}
      </Loaded>
      <p className="text-xs text-muted">An enforced pin keeps a server that differs from it from starting. Any difference opens a GH-07 detection.</p>
    </Section>
  );
}

export function useWaitingTools(): number {
  return useApi<QueuedTool[]>("tool-approvals").data?.length ?? 0;
}

/** Tools whose definition nobody has approved or rejected yet (addendum 01, A2). */
export function ToolQueue() {
  const isAdmin = useCan("admin");
  const queue = useApi<QueuedTool[]>("tool-approvals", { list: true });
  const decide = useAction(
    ({ tool, verdict }: { tool: QueuedTool; verdict: "approve" | "reject" }) =>
      call(`tools/${tool.id}/${verdict}`, { method: "POST", json: { desc_hash: tool.desc_hash } }),
    { done: () => undefined, said: "Decided." },
  );
  const columns = useMemo<Columns<QueuedTool>>(() => {
    const column = columnsOf<QueuedTool>();
    return column.columns([
      column.accessor("name", { header: "Tool", cell: ({ row }) => <Link href={`/inventory?tab=tools&open=${row.original.id}`} className="rounded-control font-mono text-primary hover:underline">{row.original.name}</Link> }),
      column.accessor("server_name", { header: "Server" }),
      column.accessor("description", { header: "Description", cell: ({ row }) => <span className="block max-w-md truncate">{visible(row.original.description)}</span> }),
      column.accessor("detection_ids", {
        header: "Detections",
        cell: ({ row }) => (row.original.detection_ids.length ? (
          <Link href={`/detections?status=all&open=${row.original.detection_ids[0]}`} className="inline-flex items-center gap-1.5 rounded-control text-severity-high hover:underline">
            <ShieldAlert size={14} strokeWidth={1.75} aria-hidden /> {row.original.detection_ids.length}
          </Link>
        ) : <span className="text-muted">None</span>),
      }),
      column.accessor("waiting_since", { header: "Waiting", cell: ({ row }) => <Age ts={row.original.waiting_since} /> }),
      column.display({
        id: "decide",
        header: () => <span className="sr-only">Decide</span>,
        cell: ({ row }) => isAdmin && (
          <span className="flex gap-2">
            <Button size="sm" variant="primary" disabled={decide.isPending} onClick={() => decide.mutate({ tool: row.original, verdict: "approve" })}>Approve</Button>
            <Button size="sm" variant="danger" disabled={decide.isPending} onClick={() => decide.mutate({ tool: row.original, verdict: "reject" })}>Reject</Button>
          </span>
        ),
      }),
    ]);
  }, [isAdmin, decide]);
  return (
    <Loaded query={queue}>
      {(rows) => (
        <DataTable
          label="Tools waiting for approval"
          rows={rows}
          columns={columns}
          empty={<Empty title="No tool waits for approval"><p>New tools, and tools whose definition changed, wait here.</p></Empty>}
        />
      )}
    </Loaded>
  );
}
