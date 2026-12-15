"use client";

import { OctagonX } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo } from "react";

import { ProfileModeChip, Tag } from "@/components/chips";
import { type Columns, columnsOf, DataTable } from "@/components/data-table";
import { Age, Empty, Loaded, Page } from "@/components/layout";
import { Select } from "@/components/ui/field";
import { query, useApi } from "@/lib/api";
import { count, words } from "@/lib/format";
import type { AgentRow } from "@/lib/types";
import { useUrl } from "@/lib/url";

const MOST = 500;

export default function Agents() {
  const url = useUrl();
  const router = useRouter();
  const owner = url.get("owner") ?? "";
  const agents = useApi<AgentRow[]>(`agents${query({ limit: MOST, needs_owner: owner === "none" ? "true" : null })}`, { list: true });
  const columns = useMemo<Columns<AgentRow>>(() => {
    const column = columnsOf<AgentRow>();
    return column.columns([
      column.accessor("name", {
        header: "Agent",
        cell: ({ row }) => (
          <Link href={`/agents/${row.original.id}`} className="rounded-control font-medium text-primary hover:underline">
            {row.original.name} <span className="font-normal text-muted">on {row.original.host}</span>
          </Link>
        ),
      }),
      column.accessor("owner_email", { header: "Owner", cell: ({ row }) => row.original.owner_email ?? <span className="text-severity-medium">Nobody</span> }),
      column.accessor("risk_level", { header: "Risk", cell: ({ row }) => (row.original.risk_level ? words(row.original.risk_level) : <span className="text-muted">Not set</span>) }),
      column.accessor("profile_mode", { header: "Profile", cell: ({ row }) => (row.original.profile_mode ? <ProfileModeChip mode={row.original.profile_mode} /> : "—") }),
      column.accessor("denials_24h", {
        header: "Denials, 24 h",
        cell: ({ row }) => (
          <Link href={`/activity?agent_id=${row.original.id}&decision=block`} className="rounded-control tabular-nums hover:underline">
            {count(row.original.denials_24h)}
          </Link>
        ),
      }),
      column.accessor("caps", {
        header: "Caps",
        cell: ({ row }) => (row.original.caps === 0 ? <span className="text-muted">None</span> : row.original.over_cap ? <span className="font-medium text-severity-high">Over a cap</span> : `${row.original.caps}, within`),
      }),
      column.accessor("switch_id", {
        header: "Kill switch",
        cell: ({ row }) => (row.original.switch_id ? (
          <span className="inline-flex items-center gap-1.5 font-medium text-severity-critical"><OctagonX size={14} strokeWidth={1.75} aria-hidden /> Engaged</span>
        ) : <span className="text-muted">Off</span>),
      }),
      column.accessor("client_type", { header: "Type", cell: ({ row }) => <Tag>{row.original.client_type}</Tag> }),
      column.accessor("last_seen", { header: "Last seen", cell: ({ row }) => <Age ts={row.original.last_seen} /> }),
    ]);
  }, []);
  return (
    <Page title="Agents" about="Every agent Gatehold has seen: what it may do, who answers for it, and how to stop it.">
      <Loaded query={agents}>
        {(rows) => (
          <DataTable
            label="Agents"
            rows={rows}
            columns={columns}
            onOpen={(row) => router.push(`/agents/${row.id}`)}
            toolbar={
              <Select aria-label="Owner" value={owner} onChange={(event) => url.set({ owner: event.target.value })}>
                <option value="">Any owner</option>
                <option value="none">Without an owner</option>
              </Select>
            }
            empty={owner ? <Empty title="Every agent has an owner" /> : <Empty title="No agents yet"><p>Agents appear once a server runs through Gatehold.</p></Empty>}
            footer={rows.length >= MOST ? <p className="text-xs text-muted">Only the newest {MOST} are shown.</p> : null}
          />
        )}
      </Loaded>
    </Page>
  );
}
