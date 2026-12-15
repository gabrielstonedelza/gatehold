"use client";

import { Bell, Search } from "lucide-react";
import Link from "next/link";

import { ModeChip, SeverityChip } from "@/components/chips";
import { Age } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Popover, Tooltip } from "@/components/ui/overlay";
import { useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { useLive } from "@/lib/live";
import { useStored } from "@/lib/stored";
import type { Detection, PolicyList } from "@/lib/types";

export const SERIOUS = "detections?status=open&severity=critical&severity=high&limit=10";

function Notifications() {
  const serious = useApi<Detection[]>(SERIOUS).data ?? [];
  const [seen, setSeen] = useStored("seen", "");
  const newest = serious.reduce((last, { updated_at }) => (updated_at > last ? updated_at : last), "");
  const unread = newest > seen;
  return (
    <Popover
      trigger={
        <Button
          variant="ghost"
          size="icon"
          className="relative"
          aria-label={unread ? "Notifications, some unread" : "Notifications"}
          onClick={() => setSeen(newest)}
        >
          <Bell key={newest} size={18} strokeWidth={1.75} className={cn(unread && "bell")} />
          {unread && <span className="absolute top-1 right-1 size-2 rounded-full bg-accent ring-2 ring-surface" />}
        </Button>
      }
    >
      <h2 className="mb-3 font-semibold text-primary">Open critical and high detections</h2>
      {serious.length === 0 && <p>None.</p>}
      <ul className="max-h-96 space-y-1 overflow-y-auto">
        {serious.map((one) => (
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
    </Popover>
  );
}

export function Topbar({ onSearch }: { onSearch: () => void }) {
  const { connected } = useLive();
  const mode = useApi<PolicyList>("policies").data?.mode;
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
        {mode && (
          <Tooltip
            text={
              mode === "enforce"
                ? "Calls can be blocked: by a policy, by tool approval or by an agent's profile. Open policies."
                : "Calls are recorded and checked, but nothing blocks them. Open policies."
            }
          >
            <Link href="/policies" data-tour="mode" className="rounded-full"><ModeChip mode={mode} /></Link>
          </Tooltip>
        )}
        <span role="status" data-tour="live" className="flex items-center gap-2 text-table">
          <span className={cn("relative size-2 rounded-full", connected ? "bg-success" : "border-2 border-muted")}>
            {connected && <span className="ring-out absolute inset-0 rounded-full bg-success" />}
          </span>
          <span className="max-sm:sr-only">{connected ? "Live" : "Connecting"}</span>
        </span>
        <Notifications />
      </div>
    </header>
  );
}
