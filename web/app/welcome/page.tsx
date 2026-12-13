import { Boxes, Eye, FolderKanban, HardDrive, type LucideIcon, Plug, ScrollText, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { Enter } from "@/components/landing/enter";
import { Passage } from "@/components/landing/passage";
import { Snippet } from "@/components/layout";
import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";

export const metadata: Metadata = { title: { absolute: "Gatehold: see what your AI agents do" } };

const STEPS = [
  ["Put it in between", "Write two words before the command of an MCP server, or point the agent at Gatehold's address. The agent and the server stay as they are."],
  ["Watch what happens", "Every call is recorded with its arguments and answer. Secrets that Gatehold recognises are removed before anything is saved."],
  ["Decide what is allowed", "Write a policy, try it on the calls of the last week, and then let it block. Until then, nothing is blocked."],
] as const;

const FEATURES: [LucideIcon, string, string][] = [
  [Eye, "Live activity", "See each tool call as it happens: who called what, with which arguments, and what came back."],
  [ShieldAlert, "Detections with evidence", "Each one says what happened in plain words, shows the calls that prove it, and advises what to do."],
  [ScrollText, "Policies you can test", "Allow, report or block by agent, server, tool, destination or risk. See the effect on past calls first."],
  [Boxes, "Inventory", "Know every agent, server and tool. If an approved tool changes, compare its versions side by side."],
  [FolderKanban, "Cases", "Collect detections, notes and a timeline until the matter is settled, then export the report."],
  [Plug, "Works with your SIEM", "Send detections and cases to Splunk, syslog, a webhook or a file. They wait if the receiver is down."],
];

const CLASSES = [
  ["GH-01", "Injected instructions", "Text in a tool's answer that tries to steer the agent"],
  ["GH-02", "Tool poisoning", "Hidden orders in a tool's description, or a change after approval"],
  ["GH-03", "Exfiltration", "Sensitive data that was read and then sent out"],
  ["GH-04", "Secrets in flight", "Credentials in calls and answers"],
  ["GH-05", "Excessive agency", "Dangerous actions, such as dropping a database"],
  ["GH-06", "Unusual behaviour", "Loops, bursts and activity unlike the last week"],
  ["GH-07", "Shadow MCP", "Servers and tools that nobody approved"],
  ["GH-08", "Tool shadowing", "Tools that imitate those of another server"],
] as const;

const WIDE = "mx-auto w-full max-w-6xl px-6";
const HEADING = "text-xl font-semibold text-balance text-primary sm:text-2xl";

export default function Welcome() {
  return (
    <div className="overflow-x-clip text-[16px] leading-6">
      <header className="sticky top-0 z-30 border-b border-subtle bg-base/85 backdrop-blur">
        <div className={`${WIDE} flex h-16 items-center gap-6`}>
          <Link href="/welcome" className="flex items-center gap-3 rounded-control font-semibold text-primary"><Logo alive /> Gatehold</Link>
          <nav aria-label="Main" className="ml-auto flex items-center gap-6 text-sm">
            <a href="#how" className="rounded-control transition-colors hover:text-primary max-md:hidden">How it works</a>
            <a href="#detections" className="rounded-control transition-colors hover:text-primary max-md:hidden">Detections</a>
            <Link href="/docs" className="rounded-control transition-colors hover:text-primary">Documentation</Link>
            <Button asChild size="sm"><Link href="/login">Log in</Link></Button>
          </nav>
        </div>
      </header>

      <main>
        <section className="relative">
          <div aria-hidden className="drift pointer-events-none absolute -top-40 left-1/2 -z-10 size-[720px] rounded-full bg-[radial-gradient(closest-side,var(--accent-subtle),transparent)]" />
          <div className={`${WIDE} grid grid-cols-1 items-center gap-12 py-20 max-sm:py-12 lg:grid-cols-[1fr_1.05fr]`}>
            <div className="stagger min-w-0 space-y-6">
              <h1 className="text-[36px] leading-[1.12] font-semibold tracking-tight text-balance text-primary sm:text-[52px]">
                See what your AI agents do. Stop what they shouldn&apos;t.
              </h1>
              <p className="max-w-xl text-lg">
                Gatehold sits between your agents and their tools. It records every call, reports what looks
                dangerous, and blocks what your policies forbid.
              </p>
              <div className="flex flex-wrap gap-3">
                <Enter className="group h-11 px-5 text-[16px]" />
                <Button asChild className="h-11 px-5 text-[16px]"><Link href="/docs/start">Read the quick start</Link></Button>
              </div>
              <p className="flex items-center gap-2 text-sm text-muted">
                <HardDrive size={16} strokeWidth={1.75} aria-hidden /> Runs on your own computer. Open source. No telemetry.
              </p>
            </div>
            <div className="rise min-w-0"><Passage /></div>
          </div>
        </section>

        <section id="how" className="scroll-mt-16 border-t border-subtle bg-surface py-20 max-sm:py-14">
          <div className={`${WIDE} space-y-10`}>
            <h2 className={HEADING}>Two words between an agent and its tools</h2>
            <ol className="grid gap-8 md:grid-cols-3">
              {STEPS.map(([title, text], index) => (
                <li key={title} className="reveal space-y-2">
                  <span className="flex size-8 items-center justify-center rounded-full border border-accent bg-accent-subtle text-sm font-semibold text-primary">{index + 1}</span>
                  <h3 className="pt-2 font-semibold text-primary">{title}</h3>
                  <p>{text}</p>
                </li>
              ))}
            </ol>
            <div className="reveal max-w-3xl">
              <Snippet label="Example for Claude Code" text="claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code" />
            </div>
          </div>
        </section>

        <section id="features" className="scroll-mt-16 py-20 max-sm:py-14">
          <div className={`${WIDE} space-y-10`}>
            <h2 className={HEADING}>From the first call to the closed case</h2>
            <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {FEATURES.map(([Icon, title, text]) => (
                <li key={title} className="reveal">
                  <div className="lift group h-full space-y-3 rounded-card border border-subtle bg-surface p-6">
                    <span className="flex size-10 items-center justify-center rounded-control bg-accent-subtle text-accent transition-transform group-hover:scale-110">
                      <Icon size={20} strokeWidth={1.75} aria-hidden />
                    </span>
                    <h3 className="font-semibold text-primary">{title}</h3>
                    <p className="text-sm">{text}</p>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section id="detections" className="scroll-mt-16 border-y border-subtle bg-surface py-20 max-sm:py-14">
          <div className={`${WIDE} grid gap-10 lg:grid-cols-[1fr_1.6fr]`}>
            <div className="space-y-4">
              <h2 className={HEADING}>Eight things that it looks for</h2>
              <p>Each refers to the OWASP Top 10 for LLM applications, and most to MITRE ATLAS as well.</p>
              <p>
                It does not find every attack. Dangerous actions and tampered tools are mostly recognised, but
                newly worded injected texts mostly are not. What counts is that the action that follows is
                noticed, and that a policy stops it.
              </p>
              <Link href="/docs/threat-model" className="inline-block rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">Read what it does not protect against</Link>
            </div>
            <ul className="grid gap-x-8 sm:grid-cols-2">
              {CLASSES.map(([code, name, about]) => (
                <li key={code} className="reveal border-t border-subtle py-4">
                  <h3 className="flex items-baseline gap-3 font-medium text-primary"><span className="font-mono text-xs text-accent">{code}</span>{name}</h3>
                  <p className="text-sm">{about}</p>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section className="py-24 max-sm:py-16">
          <div className={`${WIDE} reveal flex flex-col items-center gap-6 text-center`}>
            <Logo size={56} alive />
            <h2 className={HEADING}>Know what your agents do today</h2>
            <p className="max-w-xl">The quick start leads from an empty folder to the first detection. The console then shows you around.</p>
            <Enter className="group h-11 px-5 text-[16px]" />
          </div>
        </section>
      </main>

      <footer className="border-t border-subtle py-8 text-sm">
        <div className={`${WIDE} flex flex-wrap items-center gap-x-6 gap-y-3`}>
          <span className="mr-auto">Gatehold, licensed under AGPL-3.0</span>
          <Link href="/docs" className="rounded-control hover:text-primary">Documentation</Link>
          <Link href="/docs/threat-model" className="rounded-control hover:text-primary">Threat model</Link>
          <Link href="/docs/policies" className="rounded-control hover:text-primary">Policies</Link>
        </div>
      </footer>
    </div>
  );
}
