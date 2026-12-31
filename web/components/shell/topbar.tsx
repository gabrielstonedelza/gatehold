"use client";

import { Bell, Search } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { ModeChip, SeverityChip } from "@/components/chips";
import { Age } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Popover, Tooltip } from "@/components/ui/overlay";
import { count, useAlerts } from "@/lib/alerts";
import { useApi } from "@/lib/api";
import { notEverywhere } from "@/lib/coverage";
import { cn } from "@/lib/cn";
import { useLive } from "@/lib/live";
import { useMe } from "@/lib/me";
import type { Detection, PolicyList } from "@/lib/types";

import { AlarmSound } from "./alarm";
import { Clock } from "./clock";

function Notifications() {
  const { detections, serious, markSeen } = useAlerts();
  const unread = detections.length;
  // Opening counts as seeing them, which empties the live list: show what there was on opening.
  const [shown, setShown] = useState<Detection[]>([]);
  return (
    <Popover
      label="New detections"
      onOpenChange={(open) => {
        if (!open) return;
        setShown(detections);
        markSeen();
      }}
      trigger={
        <Button
          variant="ghost"
          size="icon"
          className="relative"
          aria-label={unread ? `Notifications, ${count(unread)} new detections` : "Notifications"}
        >
          <Bell key={`bell-${unread}`} size={18} strokeWidth={1.75} className={cn(unread > 0 && "bell")} />
          {unread > 0 && (
            <span
              key={`count-${unread}`}
              className={cn(
                "absolute -top-0.5 -right-0.5 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[10px] leading-none font-semibold tabular-nums ring-2 ring-surface",
                serious ? "alarm bg-severity-high-chip text-severity-high" : "pop-in bg-accent-subtle text-accent",
              )}
            >
              {count(unread)}
            </span>
          )}
        </Button>
      }
    >
      <h2 className="mb-3 font-semibold text-primary">New detections</h2>
      {shown.length === 0 && <p>None since you last looked.</p>}
      <ul className="max-h-96 space-y-1 overflow-y-auto">
        {shown.slice(0, 10).map((one) => (
          <li key={one.id}>
            <Link
              href={`/detections?open=${one.id}`}
              className="flex items-center gap-3 rounded-control p-2 hover:bg-hover"
            >
              <SeverityChip severity={one.severity} />
              <span className="min-w-0 flex-1 truncate text-table text-primary">{one.title}</span>
              <span className="text-xs text-muted"><Age ts={one.updated_at} /></span>
            </Link>
          </li>
        ))}
      </ul>
      <Link href="/detections" className="mt-3 block text-table font-medium text-accent hover:underline">
        {shown.length > 10 ? `See all ${count(shown.length)} on Detections` : "Open Detections"}
      </Link>
    </Popover>
  );
}

export function Topbar({ onSearch }: { onSearch: () => void }) {
  const { connected } = useLive();
  const operator = useMe().email?.split("@")[0];
  const found = useApi<PolicyList>("policies").data;
  const mode = found?.mode;
  const partly = found && notEverywhere(found);
  return (
    <header className="no-print sticky top-0 z-20 flex h-14 items-center gap-4 border-b border-subtle bg-surface px-6 max-sm:gap-2 max-sm:px-4">
      <button
        onClick={onSearch}
        data-tour="search"
        className="flex h-9 w-full max-w-md min-w-0 items-center gap-2.5 rounded-control border border-strong bg-base px-3 text-left text-muted hover:bg-hover"
      >
        <Search size={16} strokeWidth={1.75} className="shrink-0" />
        <span className="min-w-0 flex-1 truncate">Search or run a command</span>
        <kbd className="rounded-[4px] border border-strong px-1.5 font-mono text-xs max-sm:hidden">⌘K</kbd>
      </button>
      <div className="ml-auto flex items-center gap-3">
        <span className="flex items-center gap-4 font-mono text-xs whitespace-nowrap text-muted max-xl:hidden">
          <Clock />
          {operator && <span className="max-w-48 truncate">OP: <span className="text-secondary">{operator}</span></span>}
        </span>
        {mode && (
          <Tooltip
            text={
              partly
                ? "Policies about what was read before are enforced, but do not see everything that is connected. Open policies."
                : mode === "enforce"
                ? "Calls can be blocked: by a policy, by tool approval or by an agent's profile. Open policies."
                : "Calls are recorded and checked, but nothing blocks them. Open policies."
            }
          >
            <Link href="/policies" data-tour="mode" className="rounded-full"><ModeChip mode={mode} partly={partly} /></Link>
          </Tooltip>
        )}
        <span role="status" data-tour="live" className="flex items-center gap-2 text-table">
          <span className={cn("relative size-2 rounded-full", connected ? "bg-success" : "border-2 border-muted")}>
            {connected && <span className="ring-out absolute inset-0 rounded-full bg-success" />}
          </span>
          <span className="max-sm:sr-only">{connected ? "Live" : "Connecting"}</span>
        </span>
        <AlarmSound />
        <Notifications />
      </div>
    </header>
  );
}
