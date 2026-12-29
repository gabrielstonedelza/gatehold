"use client";

import type { ReactNode } from "react";

import { cn } from "@/lib/cn";
import { visible } from "@/lib/format";
import type { CodeFinding, Severity } from "@/lib/types";

type Line = { kind: "+" | "-" | " " | "@" | "\\"; text: string; old: number | null; now: number | null };

/** A unified diff as it is stored: hunks, with or without the headers of git. */
export function parse(diff: string): Line[] {
  const lines: Line[] = [];
  let old = 0;
  let now = 0;
  for (const raw of diff.replace(/\n$/, "").split("\n")) {
    const start = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (start) {
      old = Number(start[1]);
      now = Number(start[2]);
      lines.push({ kind: "@", text: (start[3] ?? "").trim(), old: null, now: null });
    } else if (/^(diff --git|index |--- |\+\+\+ |new file|deleted file|similarity|rename |old mode|new mode)/.test(raw) && !lines.some((line) => line.kind !== "@")) {
      continue;
    } else if (raw.startsWith("+")) lines.push({ kind: "+", text: raw.slice(1), old: null, now: now++ });
    else if (raw.startsWith("-")) lines.push({ kind: "-", text: raw.slice(1), old: old++, now: null });
    else if (raw.startsWith("\\")) lines.push({ kind: "\\", text: raw, old: null, now: null });
    else lines.push({ kind: " ", text: raw.slice(1), old: old++, now: now++ });
  }
  return lines;
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const BAR: Record<Severity, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

/** The worst finding about each line of the new file. Findings without lines are about all of it. */
function flags(findings: CodeFinding[]): Map<number, CodeFinding> {
  const found = new Map<number, CodeFinding>();
  for (const finding of findings) {
    if (finding.line_start === null) continue;
    const last = Math.min(Math.max(finding.line_end ?? finding.line_start, finding.line_start), finding.line_start + 500);
    for (let line = finding.line_start; line <= last; line++) {
      const before = found.get(line);
      if (!before || RANK[finding.severity] > RANK[before.severity]) found.set(line, finding);
    }
  }
  return found;
}

const KEYWORDS = new Set(
  ("and as assert async await break case catch class const continue def default del delete do elif else except export extends false " +
    "False finally for from function if import in instanceof is lambda let new None nonlocal not null or pass raise return self static " +
    "super switch this throw true True try typeof undefined var void while with yield exec eval require")
    .split(" "),
);
const TOKEN = /(#.*$|\/\/.*$|\/\*.*?\*\/|"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?|\b\d[\d_.xXa-fA-F]*\b|[A-Za-z_$][\w$]*)/g;

/** Enough colour to read code by, without a grammar for each language. */
function highlight(text: string, comments: boolean): ReactNode[] {
  const parts: ReactNode[] = [];
  let at = 0;
  for (const match of text.matchAll(TOKEN)) {
    const token = match[0];
    const start = match.index ?? 0;
    if (start > at) parts.push(text.slice(at, start));
    let className: string | null = null;
    if (/^(#|\/\/|\/\*)/.test(token)) className = comments || !token.startsWith("#") ? "text-muted italic" : null;
    else if (/^["'`]/.test(token)) className = "text-info";
    else if (/^\d/.test(token)) className = "text-info";
    else if (KEYWORDS.has(token)) className = "font-semibold text-accent-hover";
    parts.push(className ? <span key={start} className={className}>{token}</span> : token);
    at = start + token.length;
  }
  if (at < text.length) parts.push(text.slice(at));
  return parts;
}

/** A change to one file, with the lines that findings are about marked by their severity. */
export function CodeDiff({ diff, path, findings }: { diff: string; path: string; findings: CodeFinding[] }) {
  const lines = parse(diff);
  const flagged = flags(findings);
  // Comments with # are shell, Python, YAML and the like, and headings elsewhere.
  const comments = /\.(py|sh|bash|zsh|ya?ml|toml|rb|pl|r|tf|cfg|conf|ini)$|(^|\/)(dockerfile|makefile|\.env[^/]*)$/i.test(path);
  if (!lines.length) return <p>Nothing changed in the text.</p>;
  return (
    <div className="max-h-[32rem] overflow-auto rounded-control border border-subtle bg-base" tabIndex={0} role="region" aria-label={`Change to ${visible(path)}`}>
      <table className="w-full border-collapse font-mono text-xs leading-5">
        <tbody>
          {lines.map((line, index) => {
            if (line.kind === "@") {
              return (
                <tr key={index} className="bg-hover text-muted">
                  <td colSpan={4} className="px-3 py-0.5 select-none">{line.text ? `… ${visible(line.text)}` : "…"}</td>
                </tr>
              );
            }
            const finding = line.now !== null ? flagged.get(line.now) : undefined;
            return (
              <tr key={index} className={cn(line.kind === "+" && "bg-accent-subtle", line.kind === "-" && "bg-hover")}>
                <td className="relative w-1 p-0" title={finding ? `${finding.rule_id}: ${visible(finding.explanation)}` : undefined}>
                  {finding && (
                    <>
                      <span aria-hidden className={cn("absolute inset-y-0 left-0 w-1", BAR[finding.severity])} />
                      <span className="sr-only">Flagged, {finding.severity}: {visible(finding.explanation)}</span>
                    </>
                  )}
                </td>
                <td className="w-10 px-2 text-right align-top text-muted tabular-nums select-none">{line.old}</td>
                <td className="w-10 px-2 text-right align-top text-muted tabular-nums select-none">{line.now}</td>
                <td className="px-2 align-top break-all whitespace-pre-wrap text-primary">
                  <span aria-hidden className={cn("mr-2 inline-block w-2 select-none", line.kind === "+" ? "font-semibold text-accent-hover" : "text-muted")}>
                    {line.kind === "+" ? "+" : line.kind === "-" ? "−" : ""}
                  </span>
                  {(line.kind === "+" || line.kind === "-") && <span className="sr-only">{line.kind === "+" ? "Added: " : "Removed: "}</span>}
                  {line.kind === "\\" ? <span className="text-muted">{line.text}</span> : highlight(visible(line.text), comments)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
