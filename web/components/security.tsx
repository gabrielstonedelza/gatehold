"use client";

import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, ShieldCheck, Smartphone } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";

import { call, onStepUp, useApi } from "@/lib/api";
import type { AuthState, Me, Passkey } from "@/lib/types";
import { passkeyStepUp } from "@/lib/webauthn";

import { EntryForm } from "./credentials";
import { CopyButton, Snippet } from "./layout";
import { PasskeyForm } from "./passkey-form";
import { Button } from "./ui/button";
import { Field, Input } from "./ui/field";
import { Dialog } from "./ui/overlay";

function CodeInput({ label = "Code", hint }: { label?: string; hint?: string }) {
  return (
    <Field label={label} hint={hint}>
      {(props) => (
        <Input {...props} name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={40} className="font-mono" required />
      )}
    </Field>
  );
}

/**
 * Some changes need the person to prove again who they are. Requests that are refused for that
 * open this dialog, and are sent again once it is done.
 */
export function StepUp({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const answer = useRef<((done: boolean) => void) | null>(null);
  const passkeys = useApi<Passkey[]>(open ? "auth/passkeys" : null).data ?? [];
  const [problem, setProblem] = useState("");

  useEffect(() => {
    onStepUp(
      () =>
        new Promise<boolean>((resolve) => {
          answer.current = resolve;
          setProblem("");
          setOpen(true);
        }),
    );
    return () => onStepUp(null);
  }, []);

  const finish = (done: boolean) => {
    setOpen(false);
    answer.current?.(done);
    answer.current = null;
  };

  return (
    <Dialog
      open={open}
      onClose={() => finish(false)}
      title="Confirm that it is you"
      description="This change matters, so Gatehold asks again. It will not ask for the next few minutes."
    >
      <div className="space-y-5">
        {passkeys.length > 0 && (
          <div className="space-y-2">
            <Button
              variant="primary"
              onClick={async () => {
                try {
                  await passkeyStepUp();
                  finish(true);
                } catch (error) {
                  setProblem((error as Error).message);
                }
              }}
            >
              <KeyRound size={16} strokeWidth={1.75} /> Use a passkey
            </Button>
            {problem && <p role="alert" className="text-primary">{problem}</p>}
          </div>
        )}
        {me.totp && (
          <EntryForm
            action="Confirm"
            onSubmit={async ({ code }) => {
              await call("auth/step-up", { method: "POST", json: { code } });
              finish(true);
            }}
          >
            <CodeInput label="Code from your authenticator app" />
          </EntryForm>
        )}
        {!me.totp && passkeys.length === 0 && (
          <p className="text-primary">Add a passkey or an authenticator app under Settings, Security, then try again.</p>
        )}
      </div>
    </Dialog>
  );
}

/** Shown once: the codes are not kept in a form that could show them again. */
export function RecoveryCodes({ codes, done }: { codes: string[]; done: () => void }) {
  const text = codes.join("\n");
  return (
    <div className="space-y-4">
      <p className="text-primary">
        Each of these codes works once, instead of your passkey or app. Keep them somewhere safe, such as a password
        manager. They will not be shown again.
      </p>
      <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-2 rounded-control border border-subtle bg-base p-4 font-mono text-primary">
        {codes.map((code) => <li key={code}>{code}</li>)}
      </ul>
      <div className="flex gap-2">
        <CopyButton text={text} label="Copy codes" />
        <Button variant="primary" onClick={done}>I saved them</Button>
      </div>
    </div>
  );
}

/** Sets up an authenticator app. Returns recovery codes if it was the first second factor. */
export function TotpSetup({ done }: { done: (codes: string[]) => void }) {
  const [started, setStarted] = useState<{ secret: string; uri: string } | null>(null);
  const [problem, setProblem] = useState("");
  if (!started) {
    return (
      <div className="space-y-2">
        <Button
          onClick={async () => {
            try {
              setStarted(await call<{ secret: string; uri: string }>("auth/totp", { method: "POST" }));
            } catch (error) {
              setProblem((error as Error).message);
            }
          }}
        >
          <Smartphone size={16} strokeWidth={1.75} /> Set up an authenticator app
        </Button>
        {problem && <p role="alert" className="text-primary">{problem}</p>}
      </div>
    );
  }
  const grouped = started.secret.match(/.{1,4}/g)?.join(" ") ?? started.secret;
  return (
    <div className="space-y-4">
      <p>
        In your authenticator app, add an account and type in this key. On a device that has the app, the link opens it
        directly.
      </p>
      <Snippet label="Key" text={grouped} />
      <a href={started.uri} className="inline-block text-accent underline hover:text-accent-hover">Open in authenticator app</a>
      <EntryForm
        action="Confirm"
        onSubmit={async ({ code }) => {
          const { recovery_codes } = await call<{ recovery_codes: string[] }>("auth/totp/confirm", {
            method: "POST",
            json: { code },
          });
          done(recovery_codes);
        }}
      >
        <CodeInput label="Code from the app" hint="Six digits. It changes every 30 seconds." />
      </EntryForm>
    </div>
  );
}

/** For accounts with a password: a passkey or an authenticator app, before anything else. */
export function SecondFactor({ intro, done }: { intro?: ReactNode; done: () => void }) {
  const client = useQueryClient();
  const possible = useApi<AuthState>("auth/state").data?.passkeys_possible;
  const [codes, setCodes] = useState<string[] | null>(null);
  const added = (found: string[]) => {
    if (found.length) setCodes(found);
    else finish();
  };
  const finish = () => {
    void client.invalidateQueries();
    done();
  };
  if (codes) return <RecoveryCodes codes={codes} done={finish} />;
  return (
    <div className="space-y-6">
      {intro}
      {possible && (
        <section className="space-y-3">
          <h2 className="flex items-center gap-2 font-medium text-primary">
            <ShieldCheck size={16} strokeWidth={1.75} className="text-success" /> A passkey (recommended)
          </h2>
          <p>A fingerprint, your face or a security key. Nobody can trick you into using it on another website.</p>
          <PasskeyForm done={added} />
        </section>
      )}
      <section className={possible ? "space-y-3 border-t border-subtle pt-6" : "space-y-3"}>
        <h2 className="font-medium text-primary">{possible ? "Or an authenticator app" : "An authenticator app"}</h2>
        <p>Gives a new six-digit code every 30 seconds, which you enter after your password.</p>
        <TotpSetup done={added} />
      </section>
    </div>
  );
}
