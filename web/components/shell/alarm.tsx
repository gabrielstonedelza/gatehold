"use client";

import { Ban, HardDrive, Siren, Volume2, VolumeX, X } from "lucide-react";
import Link from "next/link";

import { SeverityChip } from "@/components/chips";
import { Toggle } from "@/components/exporter-form";
import { Button } from "@/components/ui/button";
import { Popover } from "@/components/ui/overlay";
import { useAlarm, useBlockedSound, useShown, useSound } from "@/lib/alarm";
import { cn } from "@/lib/cn";
import { play, useAudible } from "@/lib/siren";
import { useStorage } from "@/lib/storage";

/** What nobody has answered yet, above every page, with red light around the whole window. */
export function AlarmBanner() {
  const { ringing, unsaved, flash, blocked, stop, dismiss } = useAlarm();
  const [first] = ringing;
  return (
    <>
      {first || unsaved ? (
        <div aria-hidden data-testid="glow" className="alarm-glow no-print" />
      ) : (
        flash > 0 && <div key={flash} aria-hidden data-testid="glow" className="alarm-glow once no-print" />
      )}
      <StorageBanner unsaved={unsaved} stop={stop} />
      {first && (
        <div role="alert" aria-label="Alarm" className="alarm-banner no-print flex flex-wrap items-center gap-x-3 gap-y-2 border-b-2 border-severity-critical px-6 py-3 text-primary">
          <Siren size={20} strokeWidth={1.75} className="shrink-0 text-severity-critical" aria-hidden />
          <SeverityChip severity={first.severity} />
          <span className="min-w-0 font-semibold break-words">{first.title}</span>
          {ringing.length > 1 && <span className="text-secondary">and {ringing.length - 1} more</span>}
          <span className="ml-auto flex gap-2">
            <Button size="sm" variant="dangerFill" onClick={stop}>Stop alarm</Button>
            <Button size="sm" asChild>
              <Link href={ringing.length > 1 ? "/detections?severity=critical&severity=high" : `/detections?open=${first.id}`} onClick={stop}>
                Look at {ringing.length > 1 ? "them" : "it"}
              </Link>
            </Button>
          </span>
        </div>
      )}
      {blocked && (
        <div role="status" aria-label="Blocked" className="no-print flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-strong bg-elevated px-6 py-2.5 text-primary">
          <Ban size={18} strokeWidth={1.75} className="shrink-0 text-decision-block" aria-hidden />
          <span className="min-w-0 break-words">
            Blocked: <b className="font-semibold">{blocked.agent}</b> tried <span className="font-mono text-table">{blocked.tool}</span>
          </span>
          {blocked.times > 1 && <span className="text-secondary">the last of {blocked.times}</span>}
          <span className="ml-auto flex items-center gap-2">
            <Button size="sm" asChild>
              <Link href={blocked.times > 1 ? "/activity?decision=block" : `/activity?open=${blocked.id}`} onClick={dismiss}>
                Look at {blocked.times > 1 ? "them" : "it"}
              </Link>
            </Button>
            <Button variant="ghost" size="icon" aria-label="Close" onClick={dismiss}><X size={16} strokeWidth={1.75} /></Button>
          </span>
        </div>
      )}
    </>
  );
}

/** Loud on purpose: Gatehold that cannot save sees nothing. Also on the login page. */
export function StorageBanner({ unsaved = false, stop }: { unsaved?: boolean; stop?: () => void }) {
  const storage = useStorage();
  if (storage !== "error" && storage !== "low") return null;
  const broken = storage === "error";
  return (
    <div
      role="alert"
      aria-label="Storage"
      className={cn(
        "no-print flex flex-wrap items-center gap-x-3 gap-y-2 px-6 py-3 text-primary",
        broken ? "alarm-banner border-b-2 border-severity-critical" : "border-b border-strong bg-elevated",
      )}
    >
      <HardDrive size={20} strokeWidth={1.75} className={cn("shrink-0", broken ? "text-severity-critical" : "text-severity-medium")} aria-hidden />
      <p className="min-w-0 flex-1 basis-72 break-words">
        <b className="font-semibold">{broken ? "Gatehold cannot save." : "Gatehold is running out of disk space."}</b>{" "}
        {broken ? "What your agents do now may not be recorded. Its disk is full, or cannot be written to." : "When it is full, what your agents do is no longer recorded."}
      </p>
      <span className="ml-auto flex gap-2">
        {unsaved && <Button size="sm" variant="dangerFill" onClick={stop}>Stop alarm</Button>}
        <Button size="sm" asChild><Link href="/docs/operate#disk-space" target="_blank">What to do</Link></Button>
      </span>
    </div>
  );
}

/** Whether the alarm can be heard, and how to change that. */
export function AlarmSound() {
  const audible = useAudible();
  const [sound, setSound] = useSound();
  const [blocked, setBlocked] = useBlockedSound();
  const [shown, setShown] = useShown();
  const on = sound === "on";
  const waiting = on && !audible;
  const Icon = on && audible ? Volume2 : VolumeX;
  return (
    <Popover
      label="Alarm"
      trigger={
        <Button
          variant="ghost"
          size={waiting ? "sm" : "icon"}
          className={cn(waiting && "text-severity-medium")}
          aria-label={waiting ? "Click to turn on sound" : `Alarm sound: ${on ? "on" : "off"}`}
        >
          <Icon size={18} strokeWidth={1.75} />
          {waiting && <span className="max-md:hidden">Click to turn on sound</span>}
        </Button>
      }
    >
      <h2 className="mb-3 font-semibold text-primary">Alarm</h2>
      <div className="space-y-4">
        <Toggle label="Sound" hint="Rings for each critical or high detection until somebody stops it." checked={on} onCheckedChange={(next) => setSound(next ? "on" : "off")} />
        {on && <Toggle label="Also for blocked calls" hint="One short sound for each." checked={blocked === "on"} onCheckedChange={(next) => setBlocked(next ? "on" : "off")} />}
        <Toggle label="Open the Overview" hint="From any page, unless you are filling in something." checked={shown === "on"} onCheckedChange={(next) => setShown(next ? "on" : "off")} />
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => play("critical")}>Try critical</Button>
          <Button size="sm" onClick={() => play("high")}>Try high</Button>
          <Button size="sm" onClick={() => play("blocked")}>Try blocked</Button>
        </div>
        <p className="text-xs text-muted">Keep this page open, the computer awake and its volume up. After a reload, browsers want one click on the page before they play a sound.</p>
      </div>
    </Popover>
  );
}
