"use client";

import { Tabs as Radix } from "radix-ui";
import type { ReactNode } from "react";

type Tab = { id: string; name: ReactNode; content: ReactNode };

export function Tabs({ label, tabs, value, onChange }: { label: string; tabs: Tab[]; value?: string; onChange?: (id: string) => void }) {
  return (
    <Radix.Root value={value} defaultValue={value === undefined ? tabs[0]?.id : undefined} onValueChange={onChange}>
      <Radix.List aria-label={label} className="mb-5 flex gap-1 overflow-x-auto border-b border-subtle">
        {tabs.map(({ id, name }) => (
          <Radix.Trigger
            key={id}
            value={id}
            className="h-9 rounded-t-control border-b-2 border-transparent px-3 font-medium whitespace-nowrap text-secondary -outline-offset-2 hover:text-primary data-[state=active]:border-accent data-[state=active]:text-primary"
          >
            {name}
          </Radix.Trigger>
        ))}
      </Radix.List>
      {tabs.map(({ id, content }) => (
        <Radix.Content key={id} value={id} className="rounded-control">
          {content}
        </Radix.Content>
      ))}
    </Radix.Root>
  );
}
