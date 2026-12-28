"use client";

import { Bell, BookOpen, ChevronsUpDown, Compass, KeyRound, LogOut, Moon, Palette, PanelLeftClose, PanelLeftOpen, Sun } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import type { ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Menu, MenuItem, Tooltip } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { count, useAlerts } from "@/lib/alerts";
import { call, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import { words } from "@/lib/format";
import { useMe } from "@/lib/me";
import { useStored } from "@/lib/stored";
import { useDrawn, useMyLook } from "@/lib/theme";
import type { ApprovalRequest } from "@/lib/types";

import { useDaily } from "../daily-report";
import { Logo } from "../logo";
import { useTour } from "../tour";
import { GROUPS } from "./nav";

export function Sidebar() {
  const path = usePathname();
  const router = useRouter();
  const me = useMe();
  const toast = useToast();
  const [state, setState] = useStored("sidebar", "open");
  const { start: startTour } = useTour();
  const narrow = state === "closed";
  const waiting = useApi<ApprovalRequest[]>("approvals?state=pending", { refresh: 30_000 }).data?.length ?? 0;
  const alerts = useAlerts();
  const { unread } = useDaily();
  const { choose } = useMyLook(me.id !== null);
  const light = useDrawn().endsWith("light");
  const logout = async () => {
    try {
      await call("auth/logout", { method: "POST" });
      // A full load, so that nothing of what was shown stays in memory.
      // eslint-disable-next-line @next/next/no-location-assign-relative-destination
      location.assign("/login");
    } catch (error) {
      toast((error as Error).message, "problem");
    }
  };

  return (
    <aside
      className={cn(
        "no-print sticky top-0 flex h-dvh shrink-0 flex-col border-r border-subtle bg-surface transition-[width] duration-200 max-md:w-16",
        narrow ? "w-16" : "w-60",
      )}
    >
      <Link href="/overview" className="flex h-14 items-center gap-3 px-5 text-base font-semibold text-primary">
        <Logo alive />
        <span className={cn("wordmark max-md:sr-only", narrow && "sr-only")}>Gatehold</span>
      </Link>
      <nav aria-label="Main" className="flex-1 overflow-y-auto px-3 pb-2">
        {GROUPS.map((group) => (
          <div key={group.name} className="space-y-0.5 pt-3">
            <h2 className={cn("eyebrow px-2.5 pb-1 text-muted max-md:sr-only", narrow && "sr-only")}>{group.name}</h2>
            {group.pages.map(({ href, name, icon: Icon }) => {
          const active = path.startsWith(href);
          const link = (
            <Link
              key={href}
              href={href}
              data-tour={href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "group relative flex h-8 items-center gap-3 rounded-control px-2.5 font-medium transition-colors",
                "before:absolute before:inset-y-0 before:-left-3 before:w-0.5 before:rounded-full before:bg-accent before:transition-transform before:duration-200",
                active ? "bg-elevated text-primary ring-1 ring-accent ring-inset before:scale-y-100" : "text-secondary before:scale-y-0 hover:bg-hover hover:text-primary",
              )}
            >
              <Icon size={18} strokeWidth={1.75} className={cn("shrink-0 transition-transform group-hover:scale-110", active && "text-accent")} />
              <span className={cn("max-md:sr-only", narrow && "sr-only")}>{name}</span>
              {href === "/approvals" && waiting > 0 && (
                <Badge narrow={narrow}>
                  {waiting}
                  <span className="sr-only"> waiting</span>
                </Badge>
              )}
              {href === "/detections" && alerts.detections.length > 0 && (
                <Badge key={alerts.detections.length} narrow={narrow} quiet={!alerts.serious}>
                  {count(alerts.detections.length)}
                  <span className="sr-only"> new</span>
                </Badge>
              )}
              {href === "/compliance" && unread > 0 && (
                <Badge key={unread} narrow={narrow} quiet>
                  <Bell size={12} strokeWidth={2.25} className={cn("bell mr-1 max-md:hidden", narrow && "hidden")} aria-hidden />
                  {count(unread)}
                  <span className="sr-only"> unread</span>
                </Badge>
              )}
            </Link>
          );
          return narrow ? <Tooltip key={href} text={name}>{link}</Tooltip> : link;
        })}
          </div>
        ))}
      </nav>
      <div className="space-y-1 border-t border-subtle p-3">
        <Button
          variant="ghost"
          className="w-full justify-start px-2.5 max-md:hidden"
          onClick={() => setState(narrow ? "open" : "closed")}
        >
          {narrow ? <PanelLeftOpen size={18} strokeWidth={1.75} /> : <PanelLeftClose size={18} strokeWidth={1.75} />}
          <span className={cn("ml-1", narrow && "sr-only")}>{narrow ? "Expand" : "Collapse"}</span>
        </Button>
        <Menu
          side="top"
          align="start"
          trigger={
            <button
              className="flex w-full items-center gap-3 rounded-control p-1.5 text-left hover:bg-hover"
            >
              <span aria-hidden className="flex size-7 shrink-0 items-center justify-center rounded-full bg-accent-subtle text-xs font-semibold text-primary">
                {(me.email ?? "?").charAt(0).toUpperCase()}
              </span>
              <span className={cn("min-w-0 flex-1 max-md:sr-only", narrow && "sr-only")}>
                <span className="block truncate text-table text-primary">{me.email}</span>
                <span className="block text-xs text-muted">{words(me.role)}</span>
              </span>
              {!narrow && <ChevronsUpDown size={16} strokeWidth={1.75} className="shrink-0 text-muted max-md:hidden" />}
            </button>
          }
        >
          <MenuItem onSelect={() => router.push("/settings?tab=account")}>
            <KeyRound size={16} strokeWidth={1.75} /> Password and passkeys
          </MenuItem>
          <MenuItem onSelect={() => router.push("/settings?tab=appearance")}>
            <Palette size={16} strokeWidth={1.75} /> Appearance
          </MenuItem>
          <MenuItem onSelect={() => choose({ shade: light ? "dark" : "light" })}>
            {light ? <Moon size={16} strokeWidth={1.75} /> : <Sun size={16} strokeWidth={1.75} />} {light ? "Switch to dark" : "Switch to light"}
          </MenuItem>
          <MenuItem onSelect={startTour}>
            <Compass size={16} strokeWidth={1.75} /> Take the tour
          </MenuItem>
          <MenuItem onSelect={() => router.push("/docs")}>
            <BookOpen size={16} strokeWidth={1.75} /> Documentation
          </MenuItem>
          <MenuItem onSelect={() => void logout()}>
            <LogOut size={16} strokeWidth={1.75} /> Log out
          </MenuItem>
        </Menu>
      </div>
    </aside>
  );
}

/** Critical and high are loud; anything else is still counted. */
function Badge({ narrow, quiet = false, children }: { narrow: boolean; quiet?: boolean; children: ReactNode }) {
  return (
    <span
      data-testid="badge"
      className={cn(
        "ml-auto flex h-5 min-w-5 items-center justify-center rounded-full px-1.5 text-xs font-semibold tabular-nums",
        quiet ? "pop-in bg-accent-subtle text-accent" : "alarm bg-severity-high-chip text-severity-high",
        "max-md:absolute max-md:top-0 max-md:right-0 max-md:ml-0",
        narrow && "absolute top-0 right-0 ml-0",
      )}
    >
      {children}
    </span>
  );
}
