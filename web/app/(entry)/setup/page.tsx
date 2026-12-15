"use client";

import { useQueryClient } from "@tanstack/react-query";
import { Check, CircleCheck } from "lucide-react";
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
import type { AuthState, Call, Me, Mode } from "@/lib/types";

const STEPS = ["Administrator", "Second factor", "Mode", "Connect", "First call"];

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
              {step === 3 && <ConnectStep next={() => setStep(4)} />}
              {step === 4 && <FirstCall back={() => setStep(3)} />}
            </LoggedIn>
          )}
        </>
      )}
    </Loaded>
  );
}

function Progress({ current }: { current: number }) {
  return (
    <ol aria-label="Steps" className="flex flex-wrap gap-x-5 gap-y-2 text-xs">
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
  // After the #, so that the token is not sent anywhere or logged before it is used.
  const token = useSyncExternalStore(onHashChange, () => new URLSearchParams(location.hash.slice(1)).get("token") ?? "", () => "");
  return (
    <Step
      title="Create the first administrator"
      about={
        token
          ? "The link that you opened proves that you have access to the server. It works once, for 30 minutes."
          : "Open the setup link from the server's log: it proves that you have access to the server. Gatehold prints a new one when it starts, or with:"
      }
    >
      {!token && (
        <div className="mb-5 space-y-2">
          <Snippet text="gatehold setup-url" />
          <p className="text-xs text-muted">With Docker: docker compose exec gatehold gatehold setup-url</p>
        </div>
      )}
      <EntryForm
        action="Create administrator"
        onSubmit={async (values) => {
          await call<Me>("auth/setup", { method: "POST", json: { ...values, token: values.token?.trim() } });
          history.replaceState(null, "", location.pathname);
          await client.invalidateQueries();
        }}
      >
        <Field label="Setup token" hint={token ? "Filled in from the link." : "The part of the link after #token="}>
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

/** Blocks little: only tools that someone approved and that were then changed. */
const STARTER = {
  name: "block-changed-tools",
  mode: "enforce",
  conditions: { tool_state: ["changed"] },
  action: "block",
  message: "Gatehold blocked this call: the tool has changed since it was approved.",
};

const MODES: { mode: Mode; name: string; about: string }[] = [
  {
    mode: "monitor",
    name: "Monitor",
    about: "Record and report, block nothing. Recommended until you know what is normal.",
  },
  {
    mode: "enforce",
    name: "Enforce",
    about: "Also block calls to tools that changed after you approved them. Other policies can follow.",
  },
];

function ModeStep({ next }: { next: () => void }) {
  const [mode, setMode] = useState<Mode>("monitor");
  const save = useAction(
    async () => {
      if (mode === "enforce") {
        // There are no recorded calls yet that it could be tested on.
        await call(`policies/${STARTER.name}?allow_untested=true`, { method: "PUT", text: JSON.stringify(STARTER) });
      }
    },
    { done: next },
  );
  return (
    <Step title="Choose how to start" about="You can change this at any time under Policies.">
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

function ConnectStep({ next }: { next: () => void }) {
  return (
    <Step title="Connect your first server" about="Gatehold sits between an agent and its MCP servers.">
      <Connect />
      <Button variant="primary" className="mt-5" onClick={next}>Continue</Button>
    </Step>
  );
}

function FirstCall({ back }: { back: () => void }) {
  const router = useRouter();
  const { start } = useTour();
  const first = useApi<Call[]>("calls?limit=1", { refresh: 2000 }).data?.[0];
  return (
    <Step title="See the first call" about="Ask your agent to do something that needs the server, such as listing files.">
      <div role="status" className="mb-5 rounded-control border border-subtle bg-base p-4">
        {first ? (
          <p className="flex items-center gap-3 text-primary">
            <CircleCheck size={18} strokeWidth={1.75} className="check shrink-0 text-success" />
            <span>Gatehold saw a call to <code className="font-mono">{first.tool_name}</code>.</span>
          </p>
        ) : (
          <p className="flex items-center gap-3">
            <span className="relative size-2 rounded-full bg-accent"><span className="ring-out absolute inset-0 rounded-full bg-accent" /></span> Waiting for a call
          </p>
        )}
      </div>
      <div className="flex gap-2">
        <Button asChild variant="primary"><Link href={first ? "/activity" : "/overview"}>{first ? "Open live activity" : "Finish later"}</Link></Button>
        <Button onClick={() => { start(); router.push("/overview"); }}>Take the tour</Button>
        <Button variant="ghost" onClick={back}>Back</Button>
      </div>
    </Step>
  );
}
