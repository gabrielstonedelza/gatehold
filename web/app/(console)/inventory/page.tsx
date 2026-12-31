"use client";

import { Ban, Download, Plug, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";

import { PinStatus, Pins, ToolQueue, useWaitingTools } from "@/components/inventory-control";

import { StatusChip, Tag } from "@/components/chips";
import { Connect } from "@/components/connect";
import { type Columns, columnsOf, DataTable, RowButton } from "@/components/data-table";
import { definition, DefinitionDiff } from "@/components/definition-diff";
import { Age, Content, Empty, Fact, Facts, Loaded, Page, Section } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input, Select } from "@/components/ui/field";
import { Confirm, Dialog, Drawer, Menu, MenuItem } from "@/components/ui/overlay";
import { Tabs } from "@/components/ui/tabs";
import { call, query, useAction, useApi } from "@/lib/api";
import { fullTime, plural, visible, words } from "@/lib/format";
import { useCan, useNames } from "@/lib/me";
import type { Agent, Reach, Server, ServerDetail, ServerPin, ServerStatus, Tool, ToolDetail } from "@/lib/types";
import { useUrl } from "@/lib/url";

const MOST = 500;

export default function Inventory() {
  const url = useUrl();
  const router = useRouter();
  const tab = url.get("tab") ?? "servers";
  // Agents have a page of their own now (addendum 01, §8). Old links lead there.
  useEffect(() => {
    if (tab === "agents") router.replace("/agents");
  }, [tab, router]);
  const close = () => url.set({ open: null });
  const open = url.get("open");
  const canExport = useCan("analyst");
  return (
    <Page
      title="Inventory"
      about={<>Every MCP server and tool that Gatehold has seen. Agents are under <Link href="/agents" className="rounded-control text-accent underline">Agents</Link>.</>}
      actions={
        <div className="flex flex-wrap gap-2">
          {canExport && (
            <Menu align="end" trigger={<Button><Download size={16} strokeWidth={1.75} /> Export AI-BOM</Button>}>
              <MenuItem asChild><a href="/api/aibom" download><Download size={16} strokeWidth={1.75} /> CycloneDX 1.6 JSON</a></MenuItem>
              <MenuItem asChild><a href="/api/aibom?format=csv" download><Download size={16} strokeWidth={1.75} /> CSV</a></MenuItem>
            </Menu>
          )}
          <Button onClick={() => url.set({ connect: "1" })}><Plug size={16} strokeWidth={1.75} /> Connect</Button>
        </div>
      }
    >
      <Tabs
        label="Inventory"
        value={tab}
        onChange={(id) => url.set({ tab: id, open: null, filter: null })}
        tabs={[
          { id: "servers", name: "MCP servers", content: <Servers /> },
          { id: "tools", name: "Tools", content: <Tools /> },
          { id: "approval", name: <ApprovalTab />, content: <ToolQueue /> },
        ]}
      />
      <ServerDrawer id={tab === "servers" ? open : null} onClose={close} />
      <ToolDrawer id={tab === "tools" ? open : null} onClose={close} />
      <Dialog open={url.get("connect") !== null} onClose={() => url.set({ connect: null })} title="Connect an agent or server">
        <Connect />
      </Dialog>
    </Page>
  );
}

const nothing = <Empty title="Nothing seen yet"><p>Agents, servers and tools appear here once a server runs through Gatehold.</p></Empty>;

function ApprovalTab() {
  const waiting = useWaitingTools();
  return <span>Tool approval{waiting > 0 && <span className="ml-1.5 text-muted tabular-nums">({waiting})</span>}</span>;
}

function Full({ rows }: { rows: unknown[] }) {
  return rows.length >= MOST ? <p className="text-xs text-muted">Only the newest {MOST} are shown.</p> : null;
}

function Servers() {
  const url = useUrl();
  const status = url.get("filter") ?? "";
  const servers = useApi<Server[]>(`servers${query({ status, limit: MOST })}`, { list: true });
  const pins = useApi<ServerPin[]>("pins").data;
  const columns = useMemo<Columns<Server>>(() => {
    const column = columnsOf<Server>();
    return column.columns([
      column.accessor("name", { header: "Server", cell: ({ row }) => <RowButton>{row.original.name}</RowButton> }),
      column.accessor("status", { header: "Status", cell: ({ row }) => <StatusChip status={row.original.status} /> }),
      column.accessor("command_or_url", { header: "Command or address", cell: ({ row }) => <span className="block max-w-lg truncate font-mono">{row.original.command_or_url}</span> }),
      column.accessor("transport", { header: "Transport", cell: ({ row }) => <Tag>{row.original.transport}</Tag> }),
      column.display({ id: "pin", header: "Pin", cell: ({ row }) => <PinStatus pins={(pins ?? []).filter((pin) => pin.server_id === row.original.id)} /> }),
      column.accessor("last_seen", { header: "Last seen", cell: ({ row }) => <Age ts={row.original.last_seen} /> }),
    ]);
  }, [pins]);
  return (
    <Loaded query={servers}>
      {(rows) => (
        <DataTable
          label="MCP servers"
          rows={rows}
          columns={columns}
          openId={url.get("open")}
          onOpen={(row) => url.set({ open: row.id })}
          toolbar={
            <Select aria-label="Status" value={status} onChange={(event) => url.set({ filter: event.target.value })}>
              <option value="">Any status</option>
              {(["unapproved", "approved", "blocked"] as const).map((one) => <option key={one} value={one}>{words(one)}</option>)}
            </Select>
          }
          empty={status ? <Empty title="No servers match" /> : nothing}
          footer={<Full rows={rows} />}
        />
      )}
    </Loaded>
  );
}

function Tools() {
  const url = useUrl();
  const names = useNames();
  const state = url.get("filter") ?? "";
  const tools = useApi<Tool[]>(`tools${query({ state, server_id: url.get("server_id"), limit: MOST })}`, { list: true });
  const { server } = names;
  const columns = useMemo<Columns<Tool>>(() => {
    const column = columnsOf<Tool>();
    return column.columns([
      column.accessor("name", { header: "Tool", cell: ({ row }) => <RowButton className="font-mono">{row.original.name}</RowButton> }),
      column.accessor("state", { header: "Definition", cell: ({ row }) => <StatusChip status={row.original.state} /> }),
      column.accessor("server_id", { header: "Server", cell: ({ row }) => server(row.original.server_id) }),
      column.accessor("description", { header: "Description", cell: ({ row }) => <span className="block max-w-md truncate">{visible(row.original.description)}</span> }),
      column.accessor("version", { header: "Version" }),
      column.accessor("changed_at", { header: "Last change", cell: ({ row }) => <Age ts={row.original.changed_at} /> }),
    ]);
  }, [server]);
  return (
    <Loaded query={tools}>
      {(rows) => (
        <DataTable
          label="Tools"
          rows={rows}
          columns={columns}
          openId={url.get("open")}
          onOpen={(row) => url.set({ open: row.id })}
          toolbar={
            <>
              <Select aria-label="Definition" value={state} onChange={(event) => url.set({ filter: event.target.value })}>
                <option value="">Any definition</option>
                {(["changed", "new", "approved"] as const).map((one) => <option key={one} value={one}>{words(one)}</option>)}
              </Select>
              <Select aria-label="Server" value={url.get("server_id") ?? ""} onChange={(event) => url.set({ server_id: event.target.value })}>
                <option value="">Any server</option>
                {names.servers.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
              </Select>
            </>
          }
          empty={state || url.get("server_id") ? <Empty title="No tools match" /> : nothing}
          footer={<Full rows={rows} />}
        />
      )}
    </Loaded>
  );
}

function Users({ agents }: { agents: Agent[] }) {
  return (
    <Section title="Used by">
      {agents.length === 0 ? <p>No agent yet.</p> : (
        <ul className="space-y-1">{agents.map((one) => <li key={one.id}><Link href={`/activity?agent_id=${one.id}`} className="rounded-control text-primary hover:underline">{one.name}</Link> on {one.host}</li>)}</ul>
      )}
    </Section>
  );
}

const CHANGES: Record<ServerStatus, { action: string; title: (name: string) => string; about: string }> = {
  approved: {
    action: "Approve",
    title: (name) => `Approve ${name}?`,
    about: "This also approves its tools as they are listed here. If one of them changes later, you will hear of it.",
  },
  blocked: {
    action: "Block",
    title: (name) => `Block ${name}?`,
    about: "Agents get an error for everything they ask of this server, within seconds, until someone unblocks it.",
  },
  unapproved: {
    action: "Withdraw",
    title: (name) => `Make ${name} unapproved again?`,
    about: "Agents can use it. Gatehold treats it as a server that nobody has reviewed.",
  },
};

function ServerDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const isAdmin = useCan("admin");
  const found = useApi<ServerDetail>(id && `servers/${encodeURIComponent(id)}`);
  // As it was when the question was asked: the answer is about the tools that were on screen.
  const [asked, setAsked] = useState<{ server: ServerDetail; status: ServerStatus } | null>(null);
  // Nothing is chosen for you: a wrong answer here lets things out.
  const [reach, setReach] = useState<Reach | "unknown" | null>(null);
  const ask = (question: typeof asked) => { setReach(null); setAsked(question); };
  const change = useAction(
    ({ server, status }: { server: ServerDetail; status: ServerStatus }) =>
      call(`servers/${server.id}`, { method: "PATCH", json: { status, revision: server.revision, ...(status === "approved" && reach && reach !== "unknown" ? { reach } : {}) } }),
  );
  const asksReach = asked?.status === "approved" && asked.server.reach === null;
  const server = found.data;
  return (
    <>
      <Drawer
        open={id !== null}
        onClose={onClose}
        title={server?.name ?? "Server"}
        footer={
          server && isAdmin && (
            <>
              {server.status !== "approved" && <Button variant="primary" onClick={() => ask({ server, status: "approved" })}><ShieldCheck size={16} strokeWidth={1.75} /> Approve</Button>}
              {server.status === "blocked" && <Button onClick={() => ask({ server, status: "unapproved" })}>Unblock</Button>}
              {server.status === "approved" && <Button onClick={() => ask({ server, status: "unapproved" })}>Withdraw approval</Button>}
              {server.status !== "blocked" && <Button variant="danger" onClick={() => ask({ server, status: "blocked" })}><Ban size={16} strokeWidth={1.75} /> Block</Button>}
            </>
          )
        }
      >
        <Loaded query={found}>
          {(data) => (
            <>
              <Facts>
                <Fact name="Status"><StatusChip status={data.status} /></Fact>
                <Fact name={data.transport === "http" ? "Address" : "Command"}><span className="font-mono break-all">{data.command_or_url}</span></Fact>
                <Fact name="First seen">{fullTime(data.first_seen)}</Fact>
                <Fact name="Last seen">{fullTime(data.last_seen)}</Fact>
              </Facts>
              <ReachChoice server={data} />
              <Section title={plural(data.tools.length, "tool")}>
                <ul className="divide-y divide-subtle rounded-control border border-subtle">
                  {data.tools.map((tool) => (
                    <li key={tool.id} className="space-y-1 p-3">
                      <div className="flex items-center justify-between gap-3">
                        <Link href={`/inventory?tab=tools&open=${tool.id}`} className="min-w-0 truncate rounded-control font-mono text-table text-primary hover:underline">{tool.name}</Link>
                        <StatusChip status={tool.state} />
                      </div>
                      <p className="text-table break-words whitespace-pre-wrap">{visible(tool.description) || "No description"}</p>
                    </li>
                  ))}
                </ul>
              </Section>
              <Pins serverId={data.id} />
              <Users agents={data.agents} />
            </>
          )}
        </Loaded>
      </Drawer>
      {asked && (
        <Confirm
          open
          onClose={() => setAsked(null)}
          title={CHANGES[asked.status].title(asked.server.name)}
          description={CHANGES[asked.status].about}
          action={asked.server.status === "blocked" && asked.status === "unapproved" ? "Unblock" : CHANGES[asked.status].action}
          danger={asked.status === "blocked"}
          pending={change.isPending || (asksReach && reach === null)}
          onConfirm={() => change.mutate(asked, { onSettled: () => setAsked(null) })}
        >
          {asksReach && (
            <fieldset className="space-y-2">
              <legend className="mb-2 font-medium text-primary">Where does it pass on what it is given?</legend>
              {([...Object.entries(REACHES), ["unknown", "I do not know"]] as [Reach | "unknown", string][]).map(([one, says]) => (
                <label key={one} className="flex cursor-pointer gap-3 rounded-control border border-strong p-3 hover:bg-hover has-checked:border-accent has-checked:bg-accent-subtle">
                  <input type="radio" name="reach" className="mt-0.5 size-4 accent-accent" checked={reach === one} onChange={() => setReach(one)} />
                  <span className="text-primary">{says}</span>
                </label>
              ))}
              <p className="text-xs text-muted">For policies that hold what an agent sends. If you do not know, its calls count as sends.</p>
            </fieldset>
          )}
        </Confirm>
      )}
    </>
  );
}

const REACHES: Record<Reach, string> = {
  nowhere: "Nowhere: it only works on this computer",
  own: "Only our own systems, such as the company's chat",
  outside: "Outside: it can send something to others",
};

/** For policies that hold what an agent sends. Gatehold cannot find it out by itself. */
function ReachChoice({ server }: { server: ServerDetail }) {
  const isAdmin = useCan("admin");
  const change = useAction(
    (reach: Reach | null) => call(`servers/${encodeURIComponent(server.id)}/reach`, { method: "PUT", json: { reach } }),
    { said: "Saved." },
  );
  return (
    <Section title="Where it passes things on">
      <Select aria-label="Where it passes things on" disabled={!isAdmin || change.isPending} value={server.reach ?? ""} onChange={(event) => change.mutate((event.target.value || null) as Reach | null)}>
        <option value="">Not known</option>
        {(Object.keys(REACHES) as Reach[]).map((one) => <option key={one} value={one}>{REACHES[one]}</option>)}
      </Select>
      <p className="mt-2 text-xs text-muted">For policies about what an agent sends. As long as it is not known, or the server is not approved, its calls count as sends, except for tools that Gatehold knows to send nothing.</p>
      <CodeHost server={server} disabled={!isAdmin} />
    </Section>
  );
}

/** Lets a policy tell which repository a server's tools write to. */
function CodeHost({ server, disabled }: { server: ServerDetail; disabled: boolean }) {
  const [host, setHost] = useState(server.code_host ?? "");
  const change = useAction(
    () => call(`servers/${encodeURIComponent(server.id)}/reach`, { method: "PUT", json: { reach: server.reach, code_host: host.trim() || null } }),
    { said: "Saved." },
  );
  return (
    <form className="mt-4 space-y-1.5" onSubmit={(event) => { event.preventDefault(); change.mutate(); }}>
      <Field label="Its code host, if it works with one" hint="Then its writes to your private repositories do not count as sends.">
        {(props) => (
          <div className="flex gap-2">
            <Input {...props} disabled={disabled} value={host} placeholder="github.com" spellCheck={false} onChange={(event) => setHost(event.target.value)} />
            <Button type="submit" disabled={disabled || change.isPending || host.trim() === (server.code_host ?? "")}>Save</Button>
          </div>
        )}
      </Field>
    </form>
  );
}

function ToolDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const isAdmin = useCan("admin");
  const names = useNames();
  const found = useApi<ToolDetail>(id && `tools/${encodeURIComponent(id)}`);
  const [comparing, setComparing] = useState<{ tool: ToolDetail; from: number } | null>(null);
  const approve = useAction(
    (tool: ToolDetail) => call(`tools/${tool.id}/approve`, { method: "POST", json: { desc_hash: tool.desc_hash } }),
    { said: "Definition approved.", done: () => setComparing(null) },
  );
  const tool = found.data;
  // Against what was approved if that is known, or else the version before this one.
  const base = tool && (tool.versions.find((one) => one.desc_hash === tool.approved_hash && one.desc_hash !== tool.desc_hash) ?? tool.versions[1]);
  const shown = comparing && {
    after: comparing.tool.versions[0],
    before: comparing.tool.versions.find((one) => one.version === comparing.from),
  };
  return (
    <>
      <Drawer
        open={id !== null}
        onClose={onClose}
        title={<span className="font-mono">{tool?.name ?? "Tool"}</span>}
        footer={
          tool && (
            <>
              {base && <Button variant={tool.state === "changed" ? "primary" : "secondary"} onClick={() => setComparing({ tool, from: base.version })}>Compare versions</Button>}
              {isAdmin && tool.state !== "approved" && <Button variant={base ? "secondary" : "primary"} disabled={approve.isPending} onClick={() => approve.mutate(tool)}>Approve definition</Button>}
            </>
          )
        }
      >
        <Loaded query={found}>
          {(data) => (
            <>
              <Facts>
                <Fact name="Definition"><StatusChip status={data.state} /></Fact>
                <Fact name="Server"><Link href={`/inventory?tab=servers&open=${data.server_id}`} className="rounded-control text-accent hover:underline">{names.server(data.server_id)}</Link></Fact>
                <Fact name="First seen">{fullTime(data.first_seen)}</Fact>
                <Fact name="Last change">{fullTime(data.changed_at)}</Fact>
                <Fact name="Hash"><span className="font-mono text-xs break-all">{data.desc_hash}</span></Fact>
              </Facts>
              {data.versions[0] && <Section title="What agents are told"><Content label="Definition" text={definition(data.versions[0])} /></Section>}
              <Section title="Versions">
                <ol className="space-y-1 text-table">
                  {data.versions.map((one) => (
                    <li key={one.version} className="flex items-center gap-3">
                      <span className="text-primary">Version {one.version}</span>
                      <span className="text-muted">{fullTime(one.seen_at)}</span>
                      {one.desc_hash === data.approved_hash && <StatusChip status="approved" />}
                    </li>
                  ))}
                </ol>
              </Section>
              <Users agents={data.agents} />
            </>
          )}
        </Loaded>
      </Drawer>
      {comparing && shown?.before && shown.after && (
        <Dialog
          open
          wide
          onClose={() => setComparing(null)}
          title={`What changed in ${comparing.tool.name}`}
          description="Characters that people cannot see are shown as their number, such as ‹U+200B›."
          footer={
            <>
              <Button onClick={() => setComparing(null)}>Close</Button>
              {isAdmin && comparing.tool.state !== "approved" && <Button variant="primary" disabled={approve.isPending} onClick={() => approve.mutate(comparing.tool)}>Approve version {comparing.tool.version}</Button>}
            </>
          }
        >
          {comparing.tool.versions.length > 2 && (
            <label className="flex items-center gap-3">
              Compare with
              <Select value={comparing.from} onChange={(event) => setComparing({ ...comparing, from: Number(event.target.value) })}>
                {comparing.tool.versions.slice(1).map((one) => <option key={one.version} value={one.version}>Version {one.version}{one.desc_hash === comparing.tool.approved_hash ? " (approved)" : ""}</option>)}
              </Select>
            </label>
          )}
          <DefinitionDiff before={shown.before} after={shown.after} />
        </Dialog>
      )}
    </>
  );
}
