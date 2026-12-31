"use client";

import Link from "next/link";
import type { ReactNode } from "react";

import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count } from "@/lib/format";
import { useLive } from "@/lib/live";
import { postureOf, TONE } from "@/lib/posture";
import { useStorage } from "@/lib/storage";
import type { Overview } from "@/lib/types";

/** What stays in sight on every page: the state of things, in one line. */
export function StatusBar() {
  const { connected } = useLive();
  const data = useApi<Overview>("overview", { refresh: 60_000 }).data;
  const storage = useStorage();
  const posture = data && postureOf(data, storage);
  return (
    <footer aria-label="State of Gatehold" className="no-print sticky bottom-0 z-20 flex h-8 items-center gap-5 overflow-hidden border-t border-subtle bg-surface px-6 font-mono text-xs whitespace-nowrap text-muted max-sm:px-4">
      {data && posture && (
        <>
          <Link href="/overview" className={cn("flex items-center gap-2 font-semibold uppercase", TONE[posture.level])}>
            <span aria-hidden className="size-2 bg-current" />
            {posture.word}
          </Link>
          <Item name="mode">{data.policies_everywhere === false ? "not everywhere yet" : data.mode}</Item>
          <Item name="critical" href="/detections?severity=critical" loud={data.open_detections.critical > 0 && "text-severity-critical"}>{count(data.open_detections.critical)}</Item>
          <Item name="high" href="/detections?severity=high" loud={data.open_detections.high > 0 && "text-severity-high"}>{count(data.open_detections.high)}</Item>
          <Item name="to approve" href="/approvals" loud={data.pending_approvals > 0 && "text-decision-alert"}>{count(data.pending_approvals)}</Item>
          <span className="contents max-2xl:hidden">
            <Item name="agents 24h">{count(data.active_agents)}</Item>
            <Item name="calls 24h">{count(data.calls)}</Item>
            <Item name="blocked 24h">{count(data.blocked + (data.blocked_code ?? 0))}</Item>
          </span>
        </>
      )}
      <span className="ml-auto flex items-center gap-5 max-md:hidden">
        <Item name="stream">{connected ? "connected" : "connecting"}</Item>
      </span>
    </footer>
  );
}

function Item({ name, href, loud, children }: { name: string; href?: string; loud?: string | false; children: ReactNode }) {
  const inner = (
    <>
      {name} <span className={cn("text-primary tabular-nums", loud && `font-semibold ${loud}`)}>{children}</span>
    </>
  );
  return href ? <Link href={href} className="hover:text-primary">{inner}</Link> : <span>{inner}</span>;
}
