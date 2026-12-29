"use client";

import { useQueryClient } from "@tanstack/react-query";
import { Check } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type ReactNode, useState, useSyncExternalStore } from "react";

import { Connect } from "@/components/connect";
import { EntryForm } from "@/components/credentials";
import { Card, Empty, Loaded, Snippet } from "@/components/layout";
import { SecondFactor } from "@/components/security";
import { useTour } from "@/components/tour";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/field";
import { call, useAction, useApi } from "@/lib/api";
import { cn } from "@/lib/cn";
import type { AuthState, Me, Mode } from "@/lib/types";

const STEPS = ["Administrator", "Second factor", "Mode", "Connect"];

export default function Setup() {
  const state = useApi<AuthState>("auth/state");
  const [step, setStep] = useState(1);
  return (
    <Loaded query={state}>
      {({ setup_needed, passkeys_possible }) => (
        <>
          <Progress current={setup_needed ? 0 : step} />
          {setup_needed ? (
            <Administrator />
          ) : (
            <LoggedIn>
              {step === 1 && <SecondFactorStep possible={passkeys_possible} next={() => setStep(2)} />}
              {step === 2 && <ModeStep next={() => setStep(3)} />}
              {step === 3 && <ConnectStep />}
            </LoggedIn>
          )}
        </>
      )}
    </Loaded>
  );
}

function Progress({ current }: { current: number }) {
  return (
    <ol aria-label="Steps" className="mb-5 flex flex-wrap gap-x-5 gap-y-2 text-xs">
      {STEPS.map((name, step) => (
        <li key={name} aria-current={step === current ? "step" : undefined} className={cn("flex items-center gap-2", step === current ? "font-medium text-primary" : "text-muted")}>
          <span className={cn("flex size-5 items-center justify-center rounded-full border transition-colors duration-300", step === current ? "border-accent bg-accent-subtle text-primary" : "border-strong")}>
            {step < current ? <Check size={12} strokeWidth={2.5} className="check text-success" aria-label="Done" /> : step + 1}
          </span>
          {name}
        </li>
      ))}
    </ol>
  );
}

function LoggedIn({ children }: { children: ReactNode }) {
  // Without a login this leads to the login page, and from there back here.
  const me = useApi<Me>("auth/me");
  return <Loaded query={me}>{(found) => found.role === "admin" ? children : <Empty title="Gatehold is set up already."><Button asChild><Link href="/overview">Open the overview</Link></Button></Empty>}</Loaded>;
}

function Step({ title, about, children }: { title: string; about: ReactNode; children: ReactNode }) {
  return (
    <Card key={title} className="rise">
      <h1 className="mb-1 text-base font-semibold text-primary">{title}</h1>
      <div className="mb-5">{about}</div>
      {children}
    </Card>
  );
}

function onHashChange(changed: () => void) {
  addEventListener("hashchange", changed);
  return () => removeEventListener("hashchange", changed);
}

function Administrator() {
  const client = useQueryClient();
  const [refused, setRefused] = useState(false);
  // After the #, so that the token is not sent anywhere or logged before it is used.
  const token = useSyncExternalStore(onHashChange, () => new URLSearchParams(location.hash.slice(1)).get("token") ?? "", () => "");
  return (
    <Step
      title="Create the first administrator"
      about={
        token
          ? "The link that you opened proves that you have access to the server. It works once, for 30 minutes."
          : "Open the setup link: it proves that you have access to the server. To get one, run this in a terminal on the server's computer, and open the link that it prints:"
      }
    >
      {(!token || refused) && (
        <div className="mb-5 space-y-2">
          {token && <p>To get a new link, run this in a terminal on the server&apos;s computer:</p>}
          <Snippet label="Command for a setup link" text="docker compose -p gatehold exec gatehold gatehold setup-url" wrap />
          <p className="text-xs text-muted">
            Installed without Docker? Run <code className="font-mono text-secondary">gatehold setup-url</code> instead.
          </p>
        </div>
      )}
      <EntryForm
        action="Create administrator"
        onSubmit={async (values) => {
          try {
            // People paste the whole link as often as the token in it.
            const token = values.token?.trim().replace(/^.*#token=/, "");
            await call<Me>("auth/setup", { method: "POST", json: { ...values, token, time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone } });
          } catch (error) {
            setRefused(true);
            throw error;
          }
          history.replaceState(null, "", location.pathname);
          await client.invalidateQueries();
        }}
      >
        <Field label="Setup token" hint={token ? "Filled in from the link." : "Paste the whole link, or only the part after #token=."}>
          {(props) => <Input {...props} key={token} name="token" type="password" defaultValue={token} autoComplete="off" required />}
        </Field>
        <Field label="Email">
          {(props) => <Input {...props} name="email" type="email" autoComplete="username" required />}
        </Field>
        <Field label="Password" hint="At least 12 characters.">
          {(props) => <Input {...props} name="password" type="password" autoComplete="new-password" minLength={12} required />}
        </Field>
      </EntryForm>
    </Step>
  );
}

function SecondFactorStep({ possible, next }: { possible: boolean; next: () => void }) {
  return (
    <Step
      title="Add a second way to log in"
      about={
        possible
          ? "A password alone is not enough for Gatehold."
          : "A password alone is not enough for Gatehold. Passkeys need a name rather than a number as the address: set GATEHOLD_CONSOLE_URL to add one later."
      }
    >
      <SecondFactor done={next} />
    </Step>
  );
}

const MODES: { mode: Mode; name: string; about: string }[] = [
  {
    mode: "monitor",
    name: "Monitor",
    about: "Record and report, block nothing. Recommended until you know what is normal.",
  },
  {
    mode: "enforce",
    name: "Enforce",
    about: "Also block new and changed tools until you approve them. Agents do not see them until then.",
  },
];

function ModeStep({ next }: { next: () => void }) {
  const [mode, setMode] = useState<Mode>("monitor");
  const save = useAction(
    async () => {
      await call("access", { method: "PUT", json: { tool_approval_mode: mode } });
    },
    { done: next },
  );
  return (
    <Step title="Choose how to start" about="You can change this at any time under Settings, Access control.">
      <fieldset className="mb-5 space-y-3">
        <legend className="sr-only">Mode</legend>
        {MODES.map((one) => (
          <label key={one.mode} className="flex cursor-pointer gap-3 rounded-card border border-strong p-4 hover:bg-hover has-checked:border-accent has-checked:bg-accent-subtle">
            <input
              type="radio"
              name="mode"
              className="mt-0.5 size-4 accent-accent"
              checked={mode === one.mode}
              onChange={() => setMode(one.mode)}
            />
            <span>
              <span className="block font-medium text-primary">{one.name}</span>
              {one.about}
            </span>
          </label>
        ))}
      </fieldset>
      <Button variant="primary" disabled={save.isPending} onClick={() => save.mutate()}>Continue</Button>
    </Step>
  );
}

/** The last step. The overview takes over from here, until the first call has come. */
function ConnectStep() {
  const router = useRouter();
  const { start } = useTour();
  return (
    <Step title="Connect your first server" about="Gatehold sits between an agent and its MCP servers. You can also do this later: the overview shows these steps again.">
      <Connect />
      <div className="mt-5 flex gap-2">
        <Button asChild variant="primary"><Link href="/overview">Finish setup</Link></Button>
        <Button onClick={() => { start(); router.push("/overview"); }}>Finish and take the tour</Button>
      </div>
    </Step>
  );
}
