"use client";

import { useSyncExternalStore } from "react";

import { cn } from "@/lib/cn";
import { EFFECTS, SHADES, THEMES } from "@/lib/look";
import { useCan, useMe } from "@/lib/me";
import { useDrawn, useMyLook } from "@/lib/theme";

import { SeverityChip } from "./chips";
import { Card } from "./layout";
import { Button } from "./ui/button";

const CHOICE = "relative flex cursor-pointer rounded-control border border-subtle transition-colors hover:border-strong has-checked:border-accent has-checked:bg-elevated has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent";

type Option<T extends string> = { id: T; name: string; about: string };

function Choices<T extends string>({ name, label, options, value, onChoose }: { name: string; label: string; options: readonly Option<T>[]; value: T; onChoose: (id: T) => void }) {
  return (
    <fieldset className="grid gap-2 sm:grid-cols-3">
      <legend className="sr-only">{label}</legend>
      {options.map((one) => (
        <label key={one.id} className={cn(CHOICE, "items-start gap-3 p-3")}>
          <input type="radio" name={name} checked={value === one.id} onChange={() => onChoose(one.id)} className="mt-1 accent-(--accent) outline-none" />
          <span>
            <span className="block font-medium text-primary">{one.name}</span>
            <span className="block text-xs text-muted">{one.about}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

/** A few parts of the console in another theme, whatever the page itself has. */
function Preview({ theme, shade }: { theme: string; shade: string }) {
  return (
    <span aria-hidden data-theme={theme} data-shade={shade} className="preview block overflow-hidden rounded-t-[3px] border-b border-subtle bg-base p-3 text-secondary">
      <span className="block rounded-control border border-subtle bg-surface p-3">
        <span className="flex items-center gap-2">
          <span className="size-5 rounded-[3px] bg-accent" />
          <span className="size-5 rounded-[3px] bg-info" />
          <span className="ml-1 font-heading text-base font-semibold text-primary">128</span>
          <span className="font-mono text-[11px] text-muted">calls</span>
          <span className="ml-auto rounded-control bg-accent px-2 py-0.5 font-mono text-[11px] font-bold text-base-bg">OPEN</span>
        </span>
        <span className="mt-3 flex flex-wrap gap-1.5">
          <SeverityChip severity="critical" /><SeverityChip severity="high" /><SeverityChip severity="medium" /><SeverityChip severity="low" />
        </span>
      </span>
    </span>
  );
}

export function Appearance() {
  const admin = useCan("admin");
  const person = useMe().id !== null;
  const { look, view, choose, forget, share } = useMyLook(person);
  const drawn = useDrawn();
  // The radios need what the browser has kept, which the server's first drawing does not know.
  const ready = useSyncExternalStore(() => () => undefined, () => true, () => false);
  if (!ready) return null;
  return (
    <div className="max-w-5xl space-y-4">
      <Card title="Theme">
        <fieldset className="grid gap-4 sm:grid-cols-2">
          <legend className="sr-only">Theme</legend>
          {THEMES.map((one) => (
            <label key={one.id} className={cn(CHOICE, "flex-col")}>
              <Preview theme={one.id} shade={drawn.endsWith("light") ? "light" : "dark"} />
              <span className="flex items-start gap-3 p-3">
                <input type="radio" name="theme" checked={look.theme === one.id} onChange={() => choose({ theme: one.id })} className="mt-1 accent-(--accent) outline-none" />
                <span>
                  <span className="block font-medium text-primary">{one.name}</span>
                  <span className="block text-xs text-muted">{one.about}</span>
                </span>
              </span>
            </label>
          ))}
        </fieldset>
      </Card>
      <Card title="Light or dark">
        <Choices name="shade" label="Light or dark" options={SHADES} value={look.shade} onChoose={(shade) => choose({ shade })} />
      </Card>
      <Card title="Visual effects">
        <Choices name="effects" label="Visual effects" options={EFFECTS} value={look.effects} onChoose={(effects) => choose({ effects })} />
        <p className="mt-3 text-xs text-muted">Without effects, the red light of an alarm stays lit and does not flash. If your computer asks for less motion, nothing moves either way.</p>
      </Card>
      {person && (
        <Card title="Who gets this look">
          <p>{view?.mine ? "This is your own choice. It follows your account to every browser." : "You have not chosen a look, so you get the one for everyone."}</p>
          <div className="mt-4 flex flex-wrap gap-2">
            {view?.mine && <Button onClick={() => void forget()}>Use the look for everyone</Button>}
            {admin && <Button onClick={() => void share()}>Make this the look for everyone</Button>}
          </div>
        </Card>
      )}
    </div>
  );
}
