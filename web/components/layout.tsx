"use client";

import { Check, Copy } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";

import { cn } from "@/lib/cn";
import { age, fullTime, pretty, visible } from "@/lib/format";

import { Button } from "./ui/button";

export function Page({ title, about, actions, children }: { title: string; about?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    const wanted = `${title} · Gatehold`;
    const set = () => {
      // Without the count of detections, which lib/alerts puts in front of it.
      if (document.querySelector("head title") && document.title.replace(/^\(\d+\+?\) /, "") !== wanted) document.title = wanted;
    };
    set();
    // A link to another part of the same page brings back the title that the server gave it.
    const watch = new MutationObserver(set);
    watch.observe(document.head, { subtree: true, childList: true, characterData: true });
    return () => watch.disconnect();
  }, [title]);
  return (
    <div className="mx-auto max-w-[1440px] space-y-6 p-6 max-sm:p-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <h1 className="text-xl font-semibold break-words text-primary">{title}</h1>
          {about && <div>{about}</div>}
        </div>
        {actions && <div className="no-print flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      {children}
    </div>
  );
}

export function Card({ title, actions, className, children }: { title?: ReactNode; actions?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section className={cn("min-w-0 rounded-card border border-subtle bg-surface p-5 max-sm:p-4", className)}>
      {title && (
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="eyebrow large min-w-0 text-secondary">{title}</h2>
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

/** A part of a drawer or a page. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <h3 className="eyebrow text-secondary">{title}</h3>
      {children}
    </section>
  );
}

export function Facts({ children }: { children: ReactNode }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] items-baseline gap-x-6 gap-y-2 text-table">
      {children}
    </dl>
  );
}

export function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{name}</dt>
      <dd className="min-w-0 break-words text-primary">{children}</dd>
    </>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <p className="font-medium text-primary">{title}</p>
      {children && <div className="max-w-2xl space-y-3">{children}</div>}
    </div>
  );
}

export function Problem({ error, retry }: { error: Error; retry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <p className="text-primary">{error.message}</p>
      {retry && <Button onClick={retry}>Try again</Button>}
    </div>
  );
}

export function Loading({ rows = 3 }: { rows?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-3 p-4">
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="shimmer h-4 rounded-control" />
      ))}
    </div>
  );
}

type Query<T> = { data: T | undefined; error: Error | null; refetch: () => unknown };

/** The result of a query, or what stands in for it until there is one. */
export function Loaded<T>({ query, children }: { query: Query<T>; children: (data: T) => ReactNode }) {
  // What was loaded before stays on screen if refreshing it fails.
  if (query.data !== undefined) return children(query.data);
  if (query.error) return <Problem error={query.error} retry={() => void query.refetch()} />;
  return <Loading />;
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="sm"
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }}
    >
      {copied ? <Check size={14} className="check" /> : <Copy size={14} strokeWidth={1.75} />}
      {copied ? "Copied" : label}
    </Button>
  );
}

/** ``wrap`` breaks a long command over lines, so that all of it can be read. */
export function Snippet({ text, label, wrap }: { text: string; label?: string; wrap?: boolean }) {
  return (
    <div className="flex items-start gap-3 rounded-control border border-subtle bg-base p-3 text-left">
      <pre
        tabIndex={0}
        aria-label={label ?? "Command"}
        className={cn("min-w-0 flex-1 overflow-x-auto font-mono text-xs leading-5 text-primary", wrap && "whitespace-pre-wrap [overflow-wrap:anywhere]")}
      >
        {text}
      </pre>
      <CopyButton text={text} />
    </div>
  );
}

/** Recorded content. It may be hostile, so it is only ever shown as text. */
export function Content({ text, label }: { text: string; label: string }) {
  return (
    <pre
      tabIndex={0}
      aria-label={label}
      className="max-h-80 overflow-auto rounded-control border border-subtle bg-base p-3 font-mono text-xs leading-5 break-words whitespace-pre-wrap text-primary print:max-h-none"
    >
      {visible(pretty(text))}
    </pre>
  );
}

export function Age({ ts }: { ts: string }) {
  return (
    <time dateTime={ts} title={fullTime(ts)} className="whitespace-nowrap tabular-nums">
      {age(ts)}
    </time>
  );
}
