import { HardDrive } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";

import { Boundary } from "@/components/boundary";
import { Enter } from "@/components/landing/enter";
import { Get } from "@/components/landing/get";
import { HeroFloor } from "@/components/landing/hero";
import { Install } from "@/components/landing/install";
import { Numbers } from "@/components/landing/numbers";
import { Passing } from "@/components/landing/passing";
import { Radar } from "@/components/landing/radar";
import { Showcase } from "@/components/landing/showcase";
import { PauseButton, StageProvider } from "@/components/landing/stage";
import { Story } from "@/components/landing/story";
import { Logo } from "@/components/logo";
import { ShadeButton } from "@/components/shade-button";
import { Button } from "@/components/ui/button";
import { REPOSITORY, SITE } from "@/lib/site";

export const metadata: Metadata = { title: { absolute: "Gatehold: see what your AI agents do" } };

const WIDE = "mx-auto w-full max-w-6xl px-6";
const LINK = "rounded-control transition-colors hover:text-primary";
const STEPS = [
  ["Put it in between", "Write two words before the command of an MCP server. The agent and the server stay as they are."],
  ["Watch", "Every call is recorded. Secrets that Gatehold recognizes are removed before anything is saved."],
  ["Decide", "Write a policy, try it on last week's calls, then let it block. Until then, nothing is blocked."],
] as const;

export default function Landing() {
  return (
    <StageProvider>
      <header className="sticky top-0 z-30 border-b border-subtle bg-base/85 backdrop-blur">
        <div className={`${WIDE} flex h-16 items-center gap-6`}>
          <Link href="/" className="flex items-center gap-3 rounded-control text-primary"><Logo alive /> <span className="wordmark max-sm:text-xs">Gatehold</span></Link>
          <nav aria-label="Main" className="ml-auto flex items-center gap-6 text-sm max-sm:gap-3">
            <a href="#attack" className={`${LINK} max-md:hidden`}>An attack</a>
            <a href="#console" className={`${LINK} max-md:hidden`}>The console</a>
            <a href="#detections" className={`${LINK} max-md:hidden`}>Detections</a>
            <a href="#privacy" className={`${LINK} max-md:hidden`}>Privacy</a>
            <Link href="/docs" className={LINK}>Documentation</Link>
            <PauseButton />
            <ShadeButton />
            <Enter className="group max-sm:hidden" />
          </nav>
        </div>
      </header>

      <main>
        <section className="relative isolate pt-20 pb-20 max-sm:pt-12">
          <div aria-hidden className="lattice absolute inset-0 -z-10" />
          <div aria-hidden className="drift pointer-events-none absolute -top-64 left-1/2 -z-10 -ml-[560px] h-[900px] w-[1120px] rounded-full bg-[radial-gradient(closest-side,color-mix(in_srgb,var(--accent)_24%,transparent),transparent)]" />
          <div className={WIDE}>
            <div className="entrance mx-auto flex max-w-4xl flex-col items-center gap-6 text-center">
              <h1 className="text-[36px] leading-[1.08] font-semibold tracking-tight text-balance text-primary sm:text-[64px]">
                See what your AI agents do. Stop what they shouldn&apos;t.
              </h1>
              <p className="max-w-2xl text-lg text-balance">
                Gatehold stands between your agents and their tools. It records every call, reports what looks
                dangerous, and blocks what your policies forbid.
              </p>
              <div className="flex flex-wrap justify-center gap-3">
                <Enter className="group h-12 px-6 [--order:14px]" />
                <Button asChild className="h-12 px-6 [--order:14px]"><Link href="/docs/start">Read the quick start</Link></Button>
              </div>
              <p className="flex items-center gap-2 text-sm text-secondary"><HardDrive size={16} strokeWidth={1.75} aria-hidden /> Runs on your own computer. Open source.</p>
            </div>
            <div className="entrance late mt-14 max-sm:mt-10"><HeroFloor /></div>
          </div>
        </section>

        <section className="border-y border-subtle bg-surface py-14"><div className={WIDE}><Numbers /></div></section>

        <Part id="attack" title="Watch an attack fail" about="Agents do what they read. That is how a stranger's text becomes your problem.">
          <Story />
        </Part>

        <Part id="console" title="One place to see it all" about="This is the real console, with made-up activity." raised>
          <Showcase />
        </Part>

        <Part id="detections" title="Eight things it looks for" about={<>It does not find every attack: newly worded injected texts are often missed. So it also watches what the agent does next, and a policy can stop that. <Link href="/docs/threat-model" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">What it does not protect against</Link></>}>
          <Radar />
        </Part>

        <Part id="how" title="Two words, and you are watching" raised>
          <div className="space-y-12">
            <div className="reveal"><Install /></div>
            <ol className="grid gap-8 md:grid-cols-3">
              {STEPS.map(([title, text], index) => (
                <li key={title} className="reveal space-y-2">
                  <span className="flex size-9 items-center justify-center rounded-full border border-accent bg-accent-subtle text-sm font-semibold text-primary">{index + 1}</span>
                  <h3 className="pt-2 text-lg font-semibold text-primary">{title}</h3>
                  <p>{text}</p>
                </li>
              ))}
            </ol>
          </div>
        </Part>

        <Part id="privacy" title="Your data stays yours" about="There is no service behind Gatehold and no telemetry. The record stays on your disk, and Gatehold refuses to send it to another computer until you allow it.">
          <div className="reveal"><Boundary /></div>
          <p className="reveal mt-10 text-center"><Link href="/docs/privacy" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">What is kept, and what Gatehold cannot promise</Link></p>
        </Part>

        <section id="get" className="relative isolate scroll-mt-16 py-32 max-sm:py-20">
          <div aria-hidden className="drift pointer-events-none absolute -bottom-96 left-1/2 -z-10 -ml-[450px] size-[900px] rounded-full bg-[radial-gradient(closest-side,color-mix(in_srgb,var(--accent)_22%,transparent),transparent)]" />
          <div className={`${WIDE} reveal flex flex-col items-center gap-7 text-center`}>
            <Logo size={96} alive />
            <h2 className="text-[32px] leading-tight font-semibold tracking-tight text-balance text-primary sm:text-[48px]">Know what your agents do today</h2>
            <p className="max-w-xl text-lg">From an empty folder to the first detection, and then a tour of the console.</p>
            {SITE ? <Get /> : <Enter className="group h-12 px-6 [--order:14px]" />}
          </div>
        </section>
      </main>

      <footer className="border-t border-subtle pb-8 text-sm">
        <Passing />
        <div className={`${WIDE} flex flex-wrap items-center gap-x-6 gap-y-3`}>
          <span className="mr-auto">Gatehold, made by <a href="https://connectdevs.dev" rel="noopener" className="rounded-control text-accent underline underline-offset-4 hover:text-accent-hover">ConnectDevs</a>, licensed under AGPL-3.0</span>
          <Link href="/docs" className={LINK}>Guides</Link>
          <Link href="/docs/what-is-gatehold" className={LINK}>What it is for</Link>
          <Link href="/docs/privacy" className={LINK}>Privacy</Link>
          <Link href="/docs/threat-model" className={LINK}>Threat model</Link>
          <Link href="/docs/policies" className={LINK}>Policies</Link>
          {SITE && <a href={REPOSITORY} className={LINK}>GitHub</a>}
        </div>
      </footer>
    </StageProvider>
  );
}

function Part({ id, title, about, raised, children }: { id: string; title: string; about?: ReactNode; raised?: boolean; children: ReactNode }) {
  return (
    <section id={id} className={`scroll-mt-16 py-28 max-sm:py-16 ${raised ? "border-y border-subtle bg-surface" : ""}`}>
      <div className={WIDE}>
        <div className="reveal mx-auto mb-14 max-w-2xl space-y-4 text-center max-sm:mb-10">
          <h2 className="text-[30px] leading-tight font-semibold tracking-tight text-balance text-primary sm:text-[42px]">{title}</h2>
          {about && <p className="text-lg">{about}</p>}
        </div>
        {children}
      </div>
    </section>
  );
}
