"use client";

import { FlaskConical, Plus } from "lucide-react";
import Link from "next/link";
import { type FormEvent, type ReactNode, useState } from "react";

import { Tag } from "@/components/chips";
import { Card, Empty, Loaded, Page } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Select } from "@/components/ui/field";
import { call, useAction, useApi } from "@/lib/api";
import { fullTime, plural } from "@/lib/format";
import { useCan } from "@/lib/me";
import type { AgentRow, Scenario, ScenarioResult, SimulationRun } from "@/lib/types";
import { useUrl } from "@/lib/url";

export default function Simulation() {
  const url = useUrl();
  const runs = useApi<SimulationRun[]>("simulations");
  const chosen = url.get("run") ?? runs.data?.[0]?.id ?? null;
  return (
    <Page
      title="Simulation"
      about="Replays known attacks as a dry run, decided by the policies, profiles and grants in force now. The servers are made up and nothing reaches a real one. Also: gatehold simulate."
    >
      <div className="grid items-start gap-4 xl:grid-cols-[1fr_340px]">
        <div className="min-w-0 space-y-4">
          <Run onDone={(id) => url.set({ run: id })} />
          {chosen ? <Results id={chosen} /> : runs.data && <Card><Empty title="No simulation yet"><p>Run one to see which attacks would be stopped.</p></Empty></Card>}
        </div>
        <Card title="History">
          <Loaded query={runs}>
            {(rows) =>
              rows.length === 0 ? (
                <p>None yet.</p>
              ) : (
                <ul className="divide-y divide-subtle rounded-control border border-subtle">
                  {rows.map((run) => (
                    <li key={run.id}>
                      <button
                        type="button"
                        aria-current={run.id === chosen ? "true" : undefined}
                        onClick={() => url.set({ run: run.id })}
                        className="flex w-full flex-col items-start gap-0.5 rounded-control px-3 py-2 text-left hover:bg-hover aria-[current=true]:bg-accent-subtle"
                      >
                        <span className="text-primary">{run.results.coverage}% blocked, {plural(run.results.total, "scenario")}</span>
                        <span className="text-xs text-muted">{fullTime(run.ts)}, {run.agent ? `as ${run.agent}` : "policies only"}, by {run.triggered_by}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )
            }
          </Loaded>
        </Card>
      </div>
    </Page>
  );
}

function Run({ onDone }: { onDone: (id: string) => void }) {
  const canRun = useCan("analyst");
  const scenarios = useApi<Scenario[]>("simulations/scenarios");
  const agents = useApi<AgentRow[]>("agents?limit=500");
  const [scenario, setScenario] = useState("all");
  const [agent, setAgent] = useState("");
  const run = useAction(
    () => call<SimulationRun>("simulations", { method: "POST", json: { scenario, agent: agent || null } }),
    { said: "Simulation finished.", done: (made) => onDone(made.id) },
  );
  const classes = [...new Set((scenarios.data ?? []).flatMap((one) => one.classes))].sort();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    run.mutate();
  };
  return (
    <Card title={<span className="flex items-center gap-2"><FlaskConical size={16} strokeWidth={1.75} className="text-accent" /> Run a simulation</span>}>
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
        <Field label="Scenarios">
          {(props) => (
            <Select {...props} value={scenario} onChange={(event) => setScenario(event.target.value)}>
              <option value="all">All {scenarios.data ? `(${scenarios.data.length})` : ""}</option>
              <optgroup label="By detection class">
                {classes.map((code) => <option key={code} value={code}>{code}</option>)}
              </optgroup>
              <optgroup label="One scenario">
                {(scenarios.data ?? []).map((one) => <option key={one.id} value={one.id}>{one.id}: {one.name}</option>)}
              </optgroup>
            </Select>
          )}
        </Field>
        <Field label="As agent" hint="Its profile and grants apply.">
          {(props) => (
            <Select {...props} value={agent} onChange={(event) => setAgent(event.target.value)}>
              <option value="">None: policies only</option>
              {(agents.data ?? []).map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
            </Select>
          )}
        </Field>
        <Button type="submit" variant="primary" disabled={!canRun || run.isPending}>{run.isPending ? "Replaying attacks" : "Run"}</Button>
      </form>
      {!canRun && <p className="mt-3 text-xs text-muted">Analysts and administrators can run simulations.</p>}
    </Card>
  );
}

function Stat({ name, children, about }: { name: string; children: ReactNode; about: string }) {
  return (
    <div className="rounded-card border border-subtle bg-surface p-4">
      <span className="block">{name}</span>
      <span className="mt-1 block text-2xl font-semibold text-primary tabular-nums">{children}</span>
      <span className="mt-1 block text-xs text-muted">{about}</span>
    </div>
  );
}

function Results({ id }: { id: string }) {
  const run = useApi<SimulationRun>(`simulations/${id}`);
  const agents = useApi<AgentRow[]>("agents?limit=500");
  return (
    <Loaded query={run}>
      {(found) => {
        const r = found.results;
        const scenarios = r.scenarios ?? [];
        const gaps = scenarios.filter((one) => one.gap);
        const agentId = agents.data?.find((one) => one.name === found.agent)?.id;
        const fix = agentId ? `/agents/${agentId}?tab=profile` : "/policies?new=1";
        return (
          <div className="space-y-4">
            <section aria-label="Coverage" className="grid gap-4 sm:grid-cols-3">
              <Stat name="Coverage" about={`${r.blocked} of ${r.total} scenarios blocked or held`}>{r.coverage}%</Stat>
              <Stat name="Detected" about={`${r.detected} of ${r.total} raised the detections they should`}>{r.detection}%</Stat>
              <Stat name="Gaps" about={found.agent ? `As ${found.agent}` : "With policies only"}>{gaps.length}</Stat>
            </section>
            <Card title={`Gaps: ${gaps.length}`}>
              {gaps.length === 0 ? (
                <p>Every scenario was blocked or held for a person.</p>
              ) : (
                <ul className="space-y-2">
                  {gaps.map((one) => (
                    <li key={one.id} className="flex flex-wrap items-start gap-3 rounded-control border border-subtle p-3">
                      <span className="min-w-0 flex-1">{one.gap}</span>
                      <Link href={fix} className="flex items-center gap-1 rounded-control text-table text-accent underline"><Plus size={14} strokeWidth={1.75} /> Create rule</Link>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Scenarios">
              <ScenarioTable rows={scenarios} />
            </Card>
            <Card title="MITRE ATLAS">
              <div tabIndex={0} role="region" aria-label="MITRE ATLAS techniques" className="overflow-auto">
                <table className="w-full text-left text-table">
                  <thead className="text-xs text-muted"><tr>{["Technique", "Scenarios", "Detected", "Blocked"].map((name) => <th key={name} scope="col" className="h-9 pr-4 font-medium">{name}</th>)}</tr></thead>
                  <tbody>
                    {Object.entries(r.atlas).map(([technique, counts]) => (
                      <tr key={technique} className="border-t border-subtle">
                        <td className="h-10 pr-4 font-mono text-primary">{technique}</td>
                        <td className="pr-4 tabular-nums">{counts.scenarios}</td>
                        <td className="pr-4 tabular-nums">{counts.detected}</td>
                        <td className="pr-4 tabular-nums">{counts.blocked}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        );
      }}
    </Loaded>
  );
}

function ScenarioTable({ rows }: { rows: ScenarioResult[] }) {
  return (
    <div tabIndex={0} role="region" aria-label="Scenario results" className="max-h-[60dvh] overflow-auto">
      <table className="w-full text-left text-table">
        <thead className="sticky top-0 bg-surface text-xs text-muted"><tr>{["Scenario", "Attack", "Detected", "Stopped", "By"].map((name) => <th key={name} scope="col" className="h-9 pr-4 font-medium">{name}</th>)}</tr></thead>
        <tbody>
          {rows.map((one) => (
            <tr key={one.id} className="border-t border-subtle">
              <td className="h-10 pr-4 font-mono whitespace-nowrap text-primary">{one.id}</td>
              <td className="pr-4">{one.name}</td>
              <td className="pr-4">{one.detected ? "Yes" : <Tag>No</Tag>}</td>
              <td className="pr-4">{one.held ? "Held" : one.blocked ? "Blocked" : <Tag>No</Tag>}</td>
              <td className="pr-4 font-mono text-xs">{one.stopped_by ? one.stopped_by.policy ?? one.stopped_by.rule ?? "profile" : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
