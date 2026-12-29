"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Command } from "cmdk";
import { BookOpen, Bot, Boxes, Compass, FolderKanban, type LucideIcon, Moon, Palette as Colours, Server, ShieldAlert, Sparkles, Wrench } from "lucide-react";
import { useRouter } from "next/navigation";
import { Dialog } from "radix-ui";
import { type ReactNode, useDeferredValue, useState } from "react";

import { call, keyOf, query } from "@/lib/api";
import { EFFECTS, type Look, SHADES, THEMES } from "@/lib/look";
import { useCan, useMe } from "@/lib/me";
import { useMyLook } from "@/lib/theme";
import type { Found } from "@/lib/types";

import { useTour } from "../tour";
import { PAGES } from "./nav";

const KINDS: Record<Found["kind"], [LucideIcon, (id: string) => string]> = {
  agent: [Bot, (id) => `/agents/${id}`],
  server: [Server, (id) => `/inventory?tab=servers&open=${id}`],
  tool: [Wrench, (id) => `/inventory?tab=tools&open=${id}`],
  detection: [ShieldAlert, (id) => `/detections?open=${id}`],
  case: [FolderKanban, (id) => `/cases/${id}`],
};

const GROUP =
  "px-2 py-2 [&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-muted";

function Item({ icon: Icon, onSelect, value, hint, children }: { icon: LucideIcon; onSelect: () => void; value: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <Command.Item
      value={value}
      onSelect={onSelect}
      className="flex items-center gap-3 rounded-control px-2.5 py-2 text-primary data-[selected=true]:bg-hover"
    >
      <Icon size={16} strokeWidth={1.75} className="shrink-0 text-muted" />
      <span className="min-w-0 flex-1 truncate">{children}</span>
      {hint && <span className="shrink-0 font-mono text-xs text-muted">{hint}</span>}
    </Command.Item>
  );
}

export function Palette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Dialog.Root open={open} onOpenChange={(next) => !next && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fade-in fixed inset-0 z-40 bg-base/70" />
        <Dialog.Content
          aria-modal="true"
          aria-describedby={undefined}
          // Closes at once: opened again quickly, it would still have the old text.
          className="palette-in fixed top-[12vh] left-1/2 z-50 w-[calc(100%-32px)] max-w-xl -translate-x-1/2 overflow-hidden rounded-card border border-strong bg-elevated shadow-overlay"
        >
          <Dialog.Title className="sr-only">Search or run a command</Dialog.Title>
          <Search onClose={onClose} />
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function Search({ onClose }: { onClose: () => void }) {
  const router = useRouter();
  const canWrite = useCan("admin");
  const [text, setText] = useState("");
  const wanted = useDeferredValue(text.trim());
  const path = `search${query({ q: wanted })}`;
  const found = useQuery({
    queryKey: keyOf(path),
    queryFn: () => call<Found[]>(path),
    enabled: wanted.length > 1,
    placeholderData: keepPreviousData,
  });
  const go = (href: string) => {
    onClose();
    router.push(href);
  };
  const { start } = useTour();
  const { choose } = useMyLook(useMe().id !== null);
  const matches = (name: string) => name.toLowerCase().includes(text.trim().toLowerCase());
  const pages = PAGES.filter(({ name }) => matches(name));
  const looks: { name: string; icon: LucideIcon; part: Partial<Look> }[] = [
    ...THEMES.map(({ id, name }) => ({ name: `Theme: ${name}`, icon: Colours, part: { theme: id } })),
    ...SHADES.map(({ id, name }) => ({ name: `Light or dark: ${name}`, icon: Moon, part: { shade: id } })),
    ...EFFECTS.map(({ id, name }) => ({ name: `Visual effects: ${name}`, icon: Sparkles, part: { effects: id } })),
  ].filter(({ name }) => matches(name));
  const commands = [
    { name: "Connect an agent or server", icon: Boxes, href: "/inventory?connect=1", show: true },
    { name: "Write a policy", icon: KINDS.tool[0], href: "/policies?new=1", show: canWrite },
    { name: "Read the documentation", icon: BookOpen, href: "/docs", show: true },
    { name: "Take the tour", icon: Compass, href: "/overview", show: true, before: start },
  ].filter((one) => one.show && matches(one.name));
  const results = wanted.length > 1 ? (found.data ?? []) : [];
  // The first one is chosen, also if it comes late: otherwise Enter would do nothing.
  const [chosen, setChosen] = useState("");
  const values = [...results.map(({ kind, id }) => `${kind} ${id}`), ...pages.map(({ href }) => href), ...commands.map(({ name }) => name), ...looks.map(({ name }) => name)];
  const value = values.includes(chosen) ? chosen : (values[0] ?? "");

  return (
    // What was found comes from the server, so nothing is left to filter here.
    <Command shouldFilter={false} label="Search or run a command" value={value} onValueChange={setChosen}>
      <Command.Input
        autoFocus
        value={text}
        onValueChange={(next) => {
          setText(next);
          setChosen("");
        }}
        placeholder="Agents, servers, tools, detections, cases"
        className="h-13 w-full border-b border-subtle bg-transparent px-4.5 text-base text-primary outline-none"
      />
      <Command.List className="max-h-[50vh] overflow-y-auto">
        <Command.Empty className="p-6 text-center">
          {found.isFetching ? "Searching" : "Nothing found."}
        </Command.Empty>
        {results.length > 0 && (
          <Command.Group heading="Found" className={GROUP}>
            {results.map(({ kind, id, title, about }) => {
              const [icon, href] = KINDS[kind];
              return (
                <Item key={`${kind} ${id}`} value={`${kind} ${id}`} icon={icon} hint={about} onSelect={() => go(href(id))}>
                  {title}
                </Item>
              );
            })}
          </Command.Group>
        )}
        {pages.length > 0 && (
          <Command.Group heading="Go to" className={GROUP}>
            {pages.map(({ href, name, icon, key }) => (
              <Item key={href} value={href} icon={icon} hint={`g ${key}`} onSelect={() => go(href)}>
                {name}
              </Item>
            ))}
          </Command.Group>
        )}
        {commands.length > 0 && (
          <Command.Group heading="Commands" className={GROUP}>
            {commands.map(({ name, icon, href, before }) => (
              <Item key={name} value={name} icon={icon} onSelect={() => { before?.(); go(href); }}>
                {name}
              </Item>
            ))}
          </Command.Group>
        )}
        {looks.length > 0 && (
          <Command.Group heading="Appearance" className={GROUP}>
            {looks.map(({ name, icon, part }) => (
              <Item key={name} value={name} icon={icon} onSelect={() => { choose(part); onClose(); }}>
                {name}
              </Item>
            ))}
          </Command.Group>
        )}
      </Command.List>
    </Command>
  );
}
