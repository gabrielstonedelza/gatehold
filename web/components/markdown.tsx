import type { ReactNode } from "react";

/** The Markdown that Gatehold writes for reports: headings, paragraphs, lists, tables and code.
 * Not a general renderer; everything is shown as text, never as HTML. */
export function Markdown({ text, untitled }: { text: string; untitled?: boolean }) {
  const blocks: ReactNode[] = [];
  const lines = text.split("\n");
  // Where the page already shows the title, a second one would be a second main heading.
  if (untitled && lines[0]?.startsWith("# ")) lines.shift();
  let at = 0;
  while (at < lines.length) {
    const line = lines[at] ?? "";
    if (!line.trim()) {
      at += 1;
      continue;
    }
    const heading = /^(#{1,4}) (.*)$/.exec(line);
    if (heading) {
      const level = heading[1]!.length;
      const Tag = (["h1", "h2", "h3", "h4"] as const)[level - 1]!;
      const style = ["text-2xl font-semibold", "mt-6 text-xl font-semibold", "mt-4 font-semibold", "mt-3 font-medium"][level - 1];
      blocks.push(<Tag key={at} className={`${style} text-primary break-after-avoid`}>{inline(heading[2]!)}</Tag>);
      at += 1;
      continue;
    }
    if (line.startsWith("|")) {
      const rows: string[][] = [];
      while (at < lines.length && (lines[at] ?? "").startsWith("|")) {
        const row = cells(lines[at]!);
        if (!row.every((cell) => /^-+$/.test(cell))) rows.push(row);
        at += 1;
      }
      const [head, ...body] = rows;
      blocks.push(
        <div key={at} className="overflow-x-auto">
          <table className="w-full text-left text-table">
            <thead className="text-xs text-muted"><tr>{head?.map((cell, n) => <th key={n} scope="col" className="h-8 pr-4 font-medium">{inline(cell)}</th>)}</tr></thead>
            <tbody>{body.map((row, r) => <tr key={r} className="border-t border-subtle break-inside-avoid">{row.map((cell, n) => <td key={n} className="py-1.5 pr-4 align-top">{inline(cell)}</td>)}</tr>)}</tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (line.startsWith("- ")) {
      const items: string[] = [];
      while (at < lines.length && (lines[at] ?? "").startsWith("- ")) items.push(lines[at++]!.slice(2));
      blocks.push(<ul key={at} className="list-disc space-y-1 pl-5">{items.map((item, n) => <li key={n}>{inline(item)}</li>)}</ul>);
      continue;
    }
    const paragraph: string[] = [];
    while (at < lines.length && (lines[at] ?? "").trim() && !/^(#|\||- )/.test(lines[at]!)) paragraph.push(lines[at++]!);
    blocks.push(<p key={at}>{inline(paragraph.join(" "))}</p>);
  }
  return <div className="space-y-3">{blocks}</div>;
}

function cells(line: string): string[] {
  const inner = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return inner.split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll("\\|", "|"));
}

/** `code` and **bold**, nothing else. */
function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, n) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) return <code key={n} className="font-mono text-primary">{part.slice(1, -1)}</code>;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 3) return <strong key={n} className="text-primary">{part.slice(2, -2)}</strong>;
    return part;
  });
}
