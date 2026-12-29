"use client";

import { CircleAlert } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { type ReactNode, useEffect, useRef, useState } from "react";

import { Card, Loading, Problem } from "@/components/layout";
import { SecondFactor, StepUp } from "@/components/security";
import { ApiError, useApi } from "@/lib/api";
import { useKeys } from "@/lib/keys";
import { AlarmProvider } from "@/lib/alarm";
import { AlertsProvider } from "@/lib/alerts";
import { LiveProvider } from "@/lib/live";
import { useSyncLook } from "@/lib/theme";
import { MeProvider, useMe } from "@/lib/me";
import type { Me, PolicyList } from "@/lib/types";

import { KillBanner } from "../kill";
import { Tour } from "../tour";
import { AlarmBanner } from "./alarm";
import { PAGES } from "./nav";
import { Palette } from "./palette";
import { Sidebar } from "./sidebar";
import { StatusBar } from "./status-bar";
import { Topbar } from "./topbar";

const CHORD_MS = 1500;

/** Everything around the pages for people who are logged in. */
export function Shell({ children }: { children: ReactNode }) {
  const me = useApi<Me>("auth/me");
  if (!me.data) {
    // Without a login, the query has already led to the login page.
    const waiting = !me.error || (me.error instanceof ApiError && me.error.status === 401);
    return (
      <main className="mx-auto max-w-md pt-40">
        {waiting ? <Loading /> : <Problem error={me.error} retry={() => void me.refetch()} />}
      </main>
    );
  }
  if (me.data.has_password && !me.data.second_factor) return <Secure />;
  return (
    <MeProvider me={me.data}>
      <StepUp me={me.data} />
      <LiveProvider>
        <AlertsProvider>
          <AlarmProvider>
            <Frame>{children}</Frame>
          </AlarmProvider>
        </AlertsProvider>
      </LiveProvider>
    </MeProvider>
  );
}

/** A password alone does not open the console. */
function Secure() {
  return (
    <main className="mx-auto max-w-lg px-4 pt-24 pb-16">
      <Card>
        <h1 className="mb-1 text-base font-semibold text-primary">Add a second way to log in</h1>
        <p className="mb-6">A password alone is not enough for Gatehold. Add a passkey or an authenticator app to continue.</p>
        <SecondFactor done={() => undefined} />
      </Card>
    </main>
  );
}

function Frame({ children }: { children: ReactNode }) {
  const router = useRouter();
  const path = usePathname();
  useSyncLook(useMe().id !== null);
  const [searching, setSearching] = useState(false);
  const chord = useRef(0);

  useEffect(() => {
    const listen = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() === "k" && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        setSearching((open) => !open);
      }
    };
    document.addEventListener("keydown", listen);
    return () => document.removeEventListener("keydown", listen);
  }, []);

  useKeys((key) => {
    if (Date.now() - chord.current < CHORD_MS) {
      chord.current = 0;
      const page = PAGES.find((one) => one.key === key);
      if (page) router.push(page.href);
      return page !== undefined;
    }
    if (key === "g") chord.current = Date.now();
    if (key === "/") setSearching(true);
    return key === "/" || key === "g";
  });

  return (
    <div className="flex min-h-dvh">
      <a
        href="#content"
        className="sr-only z-60 rounded-control bg-accent px-3 py-2 text-base-bg focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar onSearch={() => setSearching(true)} />
        <AlarmBanner />
        <KillBanner />
        <PolicyProblem />
        <main id="content" tabIndex={-1} className="flex-1 outline-none">
          <div key={path} className="page-in">{children}</div>
        </main>
        <StatusBar />
      </div>
      <Tour />
      <Palette open={searching} onClose={() => setSearching(false)} />
    </div>
  );
}

/** Loud on purpose: what the policy files say is not what is in force. */
function PolicyProblem() {
  const problem = useApi<PolicyList>("policies", { refresh: 30_000 }).data?.problem;
  if (!problem) return null;
  return (
    <div role="alert" className="flex items-start gap-3 border-b border-strong bg-elevated px-6 py-3 text-primary">
      <CircleAlert size={18} strokeWidth={1.75} className="mt-px shrink-0 text-info" />
      <p className="min-w-0 break-words">
        The policy files have a problem, so the last version that worked is still in force. {problem}
      </p>
    </div>
  );
}
