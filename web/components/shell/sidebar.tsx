"use client";

import { ChevronsUpDown, KeyRound, LogOut, PanelLeftClose, PanelLeftOpen } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Menu, MenuItem, Tooltip } from "@/components/ui/overlay";
import { useToast } from "@/components/ui/toast";
import { call } from "@/lib/api";
import { cn } from "@/lib/cn";
import { words } from "@/lib/format";
import { useMe } from "@/lib/me";
import { useStored } from "@/lib/stored";

import { Logo } from "../logo";
import { PAGES } from "./nav";

export function Sidebar() {
  const path = usePathname();
  const router = useRouter();
  const me = useMe();
  const toast = useToast();
  const [state, setState] = useStored("sidebar", "open");
  const narrow = state === "closed";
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
        "no-print sticky top-0 flex h-dvh shrink-0 flex-col border-r border-subtle bg-surface max-md:w-16",
        narrow ? "w-16" : "w-60",
      )}
    >
      <Link href="/" className="flex h-14 items-center gap-3 px-5 text-base font-semibold text-primary">
        <Logo />
        <span className={cn("max-md:sr-only", narrow && "sr-only")}>Gatehold</span>
      </Link>
      <nav aria-label="Main" className="flex-1 space-y-1 overflow-y-auto px-3 py-2">
        {PAGES.map(({ href, name, icon: Icon }) => {
          const active = href === "/" ? path === "/" : path.startsWith(href);
          const link = (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex h-9 items-center gap-3 rounded-control px-2.5 font-medium transition-colors",
                active ? "bg-accent-subtle text-primary" : "text-secondary hover:bg-hover hover:text-primary",
              )}
            >
              <Icon size={18} strokeWidth={1.75} className={cn("shrink-0", active && "text-accent")} />
              <span className={cn("max-md:sr-only", narrow && "sr-only")}>{name}</span>
            </Link>
          );
          return narrow ? <Tooltip key={href} text={name}>{link}</Tooltip> : link;
        })}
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
          <MenuItem onSelect={() => void logout()}>
            <LogOut size={16} strokeWidth={1.75} /> Log out
          </MenuItem>
        </Menu>
      </div>
    </aside>
  );
}
