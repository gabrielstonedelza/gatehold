"use client";

import { diffLines } from "diff";

import { cn } from "@/lib/cn";
import { visible } from "@/lib/format";
import type { ToolVersion } from "@/lib/types";

/** All that an agent is told about a tool, as text. */
export function definition({ description, input_schema, other }: ToolVersion): string {
  const parts = [description, `Input: ${JSON.stringify(input_schema, null, 2)}`];
  if (Object.keys(other).length) parts.push(`Other: ${JSON.stringify(other, null, 2)}`);
  return `${parts.map(visible).join("\n\n")}\n`;
}

type Line = { text: string; number: number } | null;
type Row = { before: Line; after: Line; changed: boolean };

function compare(before: string, after: string): Row[] {
  const rows: Row[] = [];
  let left = 0;
  let right = 0;
  const split = (text: string) => text.replace(/\n$/, "").split("\n");
  const parts = diffLines(before, after);
  for (let index = 0; index < parts.length; index++) {
    const part = parts[index];
    if (!part) continue;
    if (!part.added && !part.removed) {
      for (const text of split(part.value)) {
        rows.push({ before: { text, number: ++left }, after: { text, number: ++right }, changed: false });
      }
      continue;
    }
    // Lines that were replaced go next to what replaced them.
    const next = parts[index + 1];
    const removed = part.removed ? split(part.value) : [];
    const added = part.added ? split(part.value) : next?.added ? split(next.value) : [];
    if (part.removed && next?.added) index++;
    for (let line = 0; line < Math.max(removed.length, added.length); line++) {
      const old = removed[line];
      const now = added[line];
      rows.push({
        before: old === undefined ? null : { text: old, number: ++left },
        after: now === undefined ? null : { text: now, number: ++right },
        changed: true,
      });
    }
  }
  return rows;
}

function Side({ line, changed, mark }: { line: Line; changed: boolean; mark: string }) {
  const marked = changed && line;
  return (
    <>
      <td className="w-10 px-2 text-right align-top text-muted tabular-nums select-none">{line?.number}</td>
      <td className={cn("w-1/2 border-r border-subtle px-2 align-top break-words whitespace-pre-wrap text-primary last:border-r-0", marked && "bg-accent-subtle", changed && !line && "bg-hover")}>
        {marked && <span className="mr-2 font-semibold text-accent-hover">{mark}</span>}
        {line?.text}
      </td>
    </>
  );
}

export function DefinitionDiff({ before, after }: { before: ToolVersion; after: ToolVersion }) {
  const rows = compare(definition(before), definition(after));
  return (
    <div tabIndex={0} role="region" aria-label="Changes" className="overflow-auto rounded-control border border-subtle bg-base">
      <table className="w-full table-fixed font-mono text-xs leading-5">
        <colgroup><col className="w-10" /><col /><col className="w-10" /><col /></colgroup>
        <thead>
          <tr className="border-b border-subtle text-left text-secondary">
            <th colSpan={2} scope="col" className="px-3 py-2 font-sans font-medium">Version {before.version}</th>
            <th colSpan={2} scope="col" className="px-3 py-2 font-sans font-medium">Version {after.version}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              <Side line={row.before} changed={row.changed} mark="−" />
              <Side line={row.after} changed={row.changed} mark="+" />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
