"use client";

import Link from "next/link";

import { DecisionChip } from "@/components/chips";
import { Floor } from "@/components/floor";
import { KillButton } from "@/components/kill";
import { Age, Empty, Page } from "@/components/layout";
import { useWork } from "@/lib/work";

const LISTED = 30;

export default function FloorPage() {
  const { loading, agents, targets, deeds } = useWork(8);
  const names = new Map([...agents, ...targets].map(({ id, name }) => [id, name]));
  return (
    <Page
      title="Agent floor"
      about="Your agents at work. Each packet is a tool call or a code change that Gatehold recorded, on its way through the gate."
      actions={deeds.length > 0 && <KillButton scope="global" target={null} name="everything" size="md" />}
    >
      {!loading && deeds.length === 0 ? (
        <Empty title="No agent has done anything yet">
          <p>
            <Link href="/docs/connect" className="text-accent underline underline-offset-4 hover:text-accent-hover">Connect an agent</Link>, and it appears here with its first call.
          </p>
        </Empty>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_19rem]">
          <Floor most={8} className="h-[clamp(24rem,calc(100dvh-17rem),52rem)] max-sm:h-80" />
          {deeds.length > 0 && (
            <section aria-label="Last actions" className="flex flex-col overflow-hidden rounded-card border border-subtle bg-surface xl:h-0 xl:min-h-full">
              <h2 className="border-b border-subtle px-4 py-2.5 font-semibold text-primary">Last actions</h2>
              <ol tabIndex={0} aria-label="Last actions, newest first" className="min-h-0 flex-1 divide-y divide-subtle overflow-y-auto max-xl:max-h-80">
                {deeds.slice(0, LISTED).map((deed) => (
                  <li key={deed.id} className="arrive">
                    <Link href={deed.href} className="flex items-center gap-2 px-4 py-2 hover:bg-hover">
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-xs text-primary">{deed.what}</span>
                        <span className="block truncate text-xs text-muted">{names.get(deed.agent) ?? "An agent"}, <Age ts={deed.ts} /></span>
                      </span>
                      <DecisionChip decision={deed.outcome} />
                    </Link>
                  </li>
                ))}
              </ol>
            </section>
          )}
        </div>
      )}
    </Page>
  );
}
