"use client";

import { FolderPlus, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";

import { AnalystButton } from "@/components/analyst";
import { SeverityChip, StatusChip, Tag, Tags } from "@/components/chips";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { Escalate } from "@/components/escalate";
import { Age, Content, Empty, Fact, Facts, Loaded, Page, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/field";
import { Drawer } from "@/components/ui/overlay";
import { call, query, useAction, useApi } from "@/lib/api";
import { CLASSES } from "@/lib/classes";
import { fullTime, plural, time, words } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import { type Detection, type DetectionDetail, type DetectionStatus, SEVERITIES } from "@/lib/types";
import { useUrl } from "@/lib/url";

const PAGE = 100;
const MOST = 500;
const SERIOUS = "critical,high";

export default function Detections() {
  const url = useUrl();
  const router = useRouter();
  const names = useNames();
  const canWork = useCan("analyst");
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [escalated, setEscalated] = useState<Detection[] | null>(null);

  // What is open needs work, so that is what there is to see unless another status is chosen.
  const status = url.get("status") ?? "open";
  const severity = url.all("severity");
  const filters = {
    status: status === "all" ? null : status,
    severity,
    class_code: url.get("class_code"),
    agent_id: url.get("agent_id"),
    since: url.get("since"),
    until: url.get("until"),
  };
  const found = useApi<Detection[]>(`detections${query({ ...filters, limit })}`, { list: true });
  const rows = useMemo(() => found.data ?? [], [found.data]);
  const chosen = rows.filter((row) => selected.has(row.id));

  const change = useAction(
    ({ ids, status }: { ids: string[]; status: DetectionStatus }) =>
      Promise.all(ids.map((id) => call(`detections/${id}`, { method: "PATCH", json: { status } }))),
    { done: () => setSelected(new Set()) },
  );

  // A detection is in one case at most, so those that have one are left there.
  const escalate = (detections: Detection[]) => {
    const free = detections.filter((one) => !one.case_id);
    if (free.length) setEscalated(free);
    else router.push(`/cases/${detections[0]?.case_id}`);
  };

  const { agent } = names;
  const columns = useMemo<Columns<Detection>>(() => {
    const column = columnsOf<Detection>();
    return column.columns([
      column.accessor("severity", { header: "Severity", cell: ({ row }) => <SeverityChip severity={row.original.severity} /> }),
      column.accessor("title", {
        header: "Detection",
        cell: ({ row }) => (
          <span className="flex max-w-xl items-center gap-2">
            <RowButton>{row.original.title}</RowButton>
            {row.original.occurrences > 1 && <span className="shrink-0 text-xs text-muted">{row.original.occurrences} times</span>}
          </span>
        ),
      }),
      column.accessor("class_code", { header: "Class", cell: ({ row }) => <span title={CLASSES[row.original.class_code]}><Tag>{row.original.class_code}</Tag></span> }),
      column.accessor("agent_id", { header: "Agent", cell: ({ row }) => agent(row.original.agent_id) || <span className="text-muted">None</span> }),
      column.accessor("confidence", { header: "Confidence", cell: ({ row }) => words(row.original.confidence) }),
      column.accessor("updated_at", { header: "Age", cell: ({ row }) => <Age ts={row.original.updated_at} /> }),
      column.accessor("status", { header: "Status", cell: ({ row }) => <StatusChip status={row.original.status} /> }),
    ]);
  }, [agent]);

  const period = filters.since ?? filters.until;
  return (
    <Page title="Detections" about="What Gatehold found suspicious. Decide on each, or escalate it to a case.">
      <Loaded query={found}>
        {() => (
          <DataTable
            label="Detections"
            rows={rows}
            columns={columns}
            edge={(row) => `var(--severity-${row.severity})`}
            openId={url.get("open")}
            onOpen={(row) => url.set({ open: row.id })}
            selected={selected}
            onSelect={canWork ? setSelected : undefined}
            onKey={(key, row) => {
              if (key !== "e" || !canWork) return false;
              escalate(chosen.length ? chosen : [row]);
              return true;
            }}
            toolbar={
              chosen.length > 0 ? (
                <>
                  <span className="text-table text-primary">{chosen.length} selected</span>
                  <Button size="sm" variant="primary" onClick={() => escalate(chosen)}><FolderPlus size={14} strokeWidth={1.75} /> Escalate to a case</Button>
                  <Button size="sm" disabled={change.isPending} onClick={() => change.mutate({ ids: chosen.map(({ id }) => id), status: "false_positive" })}>False positive</Button>
                  <Button size="sm" disabled={change.isPending} onClick={() => change.mutate({ ids: chosen.map(({ id }) => id), status: "resolved" })}>Resolved</Button>
                </>
              ) : (
                <>
                  <Select aria-label="Status" value={status} onChange={(event) => url.set({ status: event.target.value })}>
                    <option value="open">Open</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False positive</option>
                    <option value="all">Any status</option>
                  </Select>
                  <Select aria-label="Severity" value={severity.join(",")} onChange={(event) => url.set({ severity: event.target.value.split(",") })}>
                    <option value="">Any severity</option>
                    <option value={SERIOUS}>Critical and high</option>
                    {SEVERITIES.map((one) => <option key={one} value={one}>{words(one)}</option>)}
                  </Select>
                  <Select aria-label="Class" className="max-w-60" value={filters.class_code ?? ""} onChange={(event) => url.set({ class_code: event.target.value })}>
                    <option value="">Any class</option>
                    {Object.entries(CLASSES).map(([code, name]) => <option key={code} value={code}>{name}</option>)}
                  </Select>
                  <Select aria-label="Agent" value={filters.agent_id ?? ""} onChange={(event) => url.set({ agent_id: event.target.value })}>
                    <option value="">Any agent</option>
                    {names.agents.map((one) => <option key={one.id} value={one.id}>{one.name} on {one.host}</option>)}
                  </Select>
                  {period && (
                    <Button size="sm" onClick={() => url.set({ since: null, until: null })}>
                      From {time(period)} <X size={14} aria-label="Remove this filter" />
                    </Button>
                  )}
                </>
              )
            }
            empty={
              status === "open" && !severity.length && !filters.class_code && !filters.agent_id && !period ? (
                <Empty title="Nothing is open"><p>New detections appear here by themselves.</p></Empty>
              ) : (
                <Empty title="No detections match">
                  <Button onClick={() => url.set({ status: null, severity: null, class_code: null, agent_id: null, since: null, until: null })}>Remove the filters</Button>
                </Empty>
              )
            }
            footer={
              rows.length >= limit &&
              (limit < MOST ? (
                <Button size="sm" onClick={() => setLimit(limit + PAGE)}>Show more</Button>
              ) : (
                <p className="text-xs text-muted">Only the newest {MOST} are shown. Use the filters to see others.</p>
              ))
            }
          />
        )}
      </Loaded>
      <DetectionDrawer
        id={url.get("open")}
        onClose={() => url.set({ open: null })}
        onEscalate={(detection) => escalate([detection])}
        onChange={(id, status) => change.mutate({ ids: [id], status })}
        pending={change.isPending}
      />
      {escalated && (
        <Escalate
          detections={escalated}
          onClose={(done) => {
            setEscalated(null);
            if (done) setSelected(new Set());
          }}
        />
      )}
    </Page>
  );
}

type DrawerProps = {
  id: string | null;
  onClose: () => void;
  onEscalate: (detection: Detection) => void;
  onChange: (id: string, status: DetectionStatus) => void;
  pending: boolean;
};

function DetectionDrawer({ id, onClose, onEscalate, onChange, pending }: DrawerProps) {
  const canWork = useCan("analyst");
  const found = useApi<DetectionDetail>(id && `detections/${encodeURIComponent(id)}`);
  const one = found.data;
  return (
    <Drawer
      open={id !== null}
      onClose={onClose}
      title={one?.title ?? "Detection"}
      footer={
        one && (one.case_id || canWork) && (
          <>
            {one.case_id ? (
              <Button asChild variant="primary"><Link href={`/cases/${one.case_id}`}>Open case</Link></Button>
            ) : (
              <Button variant="primary" onClick={() => onEscalate(one)}><FolderPlus size={16} strokeWidth={1.75} /> Escalate to a case</Button>
            )}
            {canWork && one.status === "open" && (
              <>
                <Button disabled={pending} onClick={() => onChange(one.id, "false_positive")}>False positive</Button>
                <Button disabled={pending} onClick={() => onChange(one.id, "resolved")}>Resolved</Button>
              </>
            )}
            {canWork && one.status !== "open" && <Button disabled={pending} onClick={() => onChange(one.id, "open")}>Reopen</Button>}
          </>
        )
      }
    >
      <Loaded query={found}>{(data) => <Detail detection={data} />}</Loaded>
    </Drawer>
  );
}

function Detail({ detection }: { detection: DetectionDetail }) {
  const names = useNames();
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityChip severity={detection.severity} />
        <StatusChip status={detection.status} />
        <span className="text-table">{words(detection.confidence)} confidence</span>
      </div>
      <p className="text-primary">{detection.explanation}</p>
      <AnalystButton key={detection.id} task="explain_detection" about={detection.id} label="Explain with AI" title="Explain this detection" />
      <Section title="What to do"><p>{detection.recommended_action}</p></Section>
      {detection.excerpt && <Section title="What gave rise to this"><Content label="Excerpt" text={detection.excerpt} /></Section>}
      <Section title="Evidence">
        {detection.evidence.length === 0 && <p>{detection.evidence_event_ids.length ? "The messages are older than what Gatehold keeps." : "This is about a definition, not about a message."}</p>}
        <ol className="border-l border-strong pl-3">
          {detection.evidence.map((event) => (
            <li key={event.id}>
              <Link href={`/activity?open=${encodeURIComponent(event.id.replace(/\.r$/, ""))}`} className="flex items-center gap-3 rounded-control px-2 py-1 text-table hover:bg-hover">
                <span className="text-muted tabular-nums">{time(event.ts)}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-primary">{event.tool_name ?? event.method}</span>
                <span className="text-xs text-muted">{words(event.direction === "request" ? "request" : "answer")}</span>
              </Link>
            </li>
          ))}
        </ol>
      </Section>
      <Facts>
        <Fact name="Class">{detection.class_name} <Tag>{detection.class_code}</Tag></Fact>
        <Fact name="First seen">{fullTime(detection.ts)}</Fact>
        {detection.occurrences > 1 && <Fact name="Last seen">{fullTime(detection.updated_at)}, {plural(detection.occurrences, "time")} in all</Fact>}
        {detection.agent_id && <Fact name="Agent">{names.agent(detection.agent_id)}</Fact>}
        {detection.server_id && <Fact name="Server"><Link className="text-accent hover:underline" href={`/inventory?tab=servers&open=${detection.server_id}`}>{names.server(detection.server_id)}</Link></Fact>}
        {detection.tool_name && <Fact name="Tool"><span className="font-mono">{detection.tool_name}</span></Fact>}
        <Fact name="Rule"><span className="font-mono">{detection.rule}</span></Fact>
        <Fact name="OWASP and ATLAS"><Tags tags={[...detection.owasp_ids, ...detection.atlas_ids]} /></Fact>
      </Facts>
    </>
  );
}
