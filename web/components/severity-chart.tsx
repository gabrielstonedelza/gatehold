"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { query } from "@/lib/api";
import { day, words } from "@/lib/format";
import { type Overview, SEVERITIES, type Severity } from "@/lib/types";

import { useStill } from "./motion";
import { SeverityChip } from "./chips";
import { Card, Empty } from "./layout";
import { Button } from "./ui/button";

type Days = Overview["days"];
const GAP = 2;
// Least severe first, so that the worst is on top, where it stands out.
const STACKED = [...SEVERITIES].reverse();

function linkTo(iso: string, severity?: Severity): string {
  const next = new Date(Date.parse(`${iso}T00:00:00Z`) + 86_400_000).toISOString();
  return `/detections${query({ status: "all", severity, since: `${iso}T00:00:00Z`, until: next })}`;
}

type SegmentProps = { x?: number; y?: number; width?: number; height?: number; fill?: string };

/** Leaves a gap below each part, so that neighbours are told apart by more than their colour. */
function Segment({ x = 0, y = 0, width = 0, height = 0, fill }: SegmentProps) {
  if (height <= 0) return null;
  return <rect x={x} y={y} width={width} height={Math.max(height - GAP, 1)} rx={1.5} fill={fill} />;
}

type TipProps = { active?: boolean; label?: string | number; byDay: Map<string, Days[number]> };

function Tip({ active, label, byDay }: TipProps) {
  const found = active && byDay.get(String(label));
  if (!found) return null;
  return (
    <div className="rounded-control border border-strong bg-elevated p-3 text-xs shadow-overlay">
      <p className="mb-2 font-medium text-primary">{day(found.day)}</p>
      <table>
        <tbody>
          {SEVERITIES.filter((one) => found.severities[one]).map((one) => (
            <tr key={one}>
              <td className="pr-4"><span className="mr-2 inline-block size-2 rounded-[2px]" style={{ background: `var(--severity-${one})` }} />{words(one)}</td>
              <td className="text-right text-primary tabular-nums">{found.severities[one]}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {SEVERITIES.every((one) => !found.severities[one]) && <p>No detections</p>}
    </div>
  );
}

export function SeverityChart({ days }: { days: Days }) {
  const router = useRouter();
  const [asTable, setAsTable] = useState(false);
  const still = useStill();
  const total = days.reduce((sum, one) => sum + SEVERITIES.reduce((n, s) => n + one.severities[s], 0), 0);
  const byDay = new Map(days.map((one) => [one.day, one]));
  return (
    <Card
      title="Detections, last 14 days"
      actions={total > 0 && <Button size="sm" variant="ghost" onClick={() => setAsTable(!asTable)}>{asTable ? "Show chart" : "Show table"}</Button>}
      className="lg:col-span-2"
    >
      {total === 0 ? (
        <Empty title="No detections in the last 14 days" />
      ) : asTable ? (
        <div className="max-h-72 overflow-y-auto" tabIndex={0} role="region" aria-label="Detections by day">
          <table className="w-full text-right text-table tabular-nums">
            <thead className="sticky top-0 bg-surface text-xs text-muted">
              <tr><th scope="col" className="py-2 text-left font-medium">Day (UTC)</th>{SEVERITIES.map((one) => <th key={one} scope="col" className="font-medium">{words(one)}</th>)}</tr>
            </thead>
            <tbody>
              {[...days].reverse().map((one) => (
                <tr key={one.day} className="border-t border-subtle">
                  <th scope="row" className="py-1.5 text-left font-normal text-primary">{day(one.day)}</th>
                  {SEVERITIES.map((severity) => (
                    <td key={severity}>
                      {one.severities[severity] ? <Link className="rounded-control text-primary underline decoration-strong underline-offset-4 hover:decoration-accent" href={linkTo(one.day, severity)}>{one.severities[severity]}</Link> : <span className="text-muted">0</span>}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <div className="h-60" role="img" aria-label={`${total} detections in the last 14 days, by day and severity. Show the table for the numbers.`}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={days}
                accessibilityLayer={false}
                margin={{ top: 4, right: 0, bottom: 0, left: -24 }}
                onClick={({ activeLabel }) => { if (activeLabel) router.push(linkTo(String(activeLabel))); }}
                className="cursor-pointer"
              >
                <CartesianGrid vertical={false} stroke="var(--border-subtle)" />
                <XAxis dataKey="day" tickFormatter={day} tickLine={false} axisLine={{ stroke: "var(--border-strong)" }} tick={{ fill: "var(--text-muted)", fontSize: 12 }} minTickGap={24} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--text-muted)", fontSize: 12 }} />
                <Tooltip cursor={{ fill: "var(--bg-hover)" }} isAnimationActive={false} content={(props) => <Tip active={props.active} label={props.label} byDay={byDay} />} />
                {STACKED.map((severity) => (
                  <Bar
                    key={severity}
                    dataKey={(one: Days[number]) => one.severities[severity]}
                    name={severity}
                    stackId="day"
                    maxBarSize={24}
                    fill={`var(--severity-${severity})`}
                    shape={Segment}
                    isAnimationActive={!still}
                    animationDuration={1100}
                  />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {SEVERITIES.map((one) => <SeverityChip key={one} severity={one} />)}
          </div>
        </>
      )}
    </Card>
  );
}
