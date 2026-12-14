import { Bot, HardDrive, type LucideIcon, MonitorCheck, Unplug, Waypoints } from "lucide-react";

import { cn } from "@/lib/cn";

import { Logo } from "./logo";

function Node({ icon: Icon, name, about }: { icon?: LucideIcon; name: string; about: string }) {
  return (
    <div className="flex w-36 shrink-0 flex-col items-center gap-2 text-center">
      <span className="flex size-14 items-center justify-center rounded-card border border-strong bg-elevated text-accent">
        {Icon ? <Icon size={24} strokeWidth={1.5} /> : <Logo size={28} alive />}
      </span>
      <span className="text-sm font-medium text-primary">{name}</span>
      <span className="text-xs text-secondary">{about}</span>
    </div>
  );
}

/** Along which calls move. ``shut`` is a way that nothing can take. */
function Way({ shut, late }: { shut?: boolean; late?: boolean }) {
  return (
    <span aria-hidden className={cn("relative h-10 w-px shrink-0 md:mt-7 md:h-px md:w-auto md:min-w-8 md:flex-1", shut ? "border-l border-dashed border-strong md:border-t md:border-l-0" : "bg-accent/40")}>
      {shut
        ? <span className="absolute top-1/2 left-1/2 h-1 w-8 -translate-1/2 rounded-full bg-secondary md:h-8 md:w-1" />
        : <><span className={cn("travel", late && "travel-late")} /><span className={cn("travel travel-second", late && "travel-late")} /></>}
    </span>
  );
}

/** What stays on this computer, and whether there is a way out. */
export function Boundary({ open = 0 }: { open?: number }) {
  return (
    <div className="flex flex-col items-center md:flex-row md:items-stretch">
      <div className="relative flex w-full min-w-0 flex-col items-center rounded-card border-2 border-accent/60 bg-accent-subtle/40 px-6 pt-12 pb-6 md:flex-[4] md:flex-row md:items-start">
        <span className="absolute top-3 left-4 flex items-center gap-2 text-xs font-medium text-primary"><MonitorCheck size={14} strokeWidth={1.75} aria-hidden /> This computer</span>
        <Node icon={Bot} name="Your agents" about="make calls" />
        <Way />
        <Node name="Gatehold" about="checks them, removes secrets" />
        <Way late />
        <Node icon={HardDrive} name="Your disk" about="keeps the record" />
      </div>
      <div className="flex flex-col items-center md:flex-[1.4] md:flex-row md:items-start md:pt-[50px]">
        <Way shut={open === 0} />
        <Node icon={open === 0 ? Unplug : Waypoints} name="Other computers" about={open === 0 ? "get nothing from the record" : `get what you chose, in ${open} ${open === 1 ? "way" : "ways"}`} />
      </div>
    </div>
  );
}
