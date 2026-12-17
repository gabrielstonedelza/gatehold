"use client";

import { useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

import { EntryForm } from "@/components/credentials";
import { Card } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/field";
import { ApiError, call, useAction, useApi } from "@/lib/api";
import type { AuthState, Me } from "@/lib/types";
import { passkeyLogin } from "@/lib/webauthn";

/** Only pages of this console: anyone can write a link with another address in it. */
function safe(next: string | null): string {
  if (!next) return "/overview";
  const url = new URL(next, location.origin);
  return url.origin === location.origin ? url.pathname + url.search : "/overview";
}

export default function Login() {
  const router = useRouter();
  const client = useQueryClient();
  const next = useSearchParams().get("next");
  const state = useApi<AuthState>("auth/state").data;
  useEffect(() => {
    if (state?.setup_needed) router.replace("/setup");
  }, [state, router]);

  const enter = () => {
    client.clear();
    router.replace(safe(next));
  };
  const passkey = useAction<void, Me>(passkeyLogin, { done: enter });
  // Asked for once the password was right. The form keeps what was typed.
  const [codeNeeded, setCodeNeeded] = useState("");

  return (
    <Card>
      <h1 className="mb-5 text-base font-semibold text-primary">Log in</h1>
      <EntryForm
        action="Log in"
        onSubmit={async (values) => {
          try {
            await call<Me>("auth/login", { method: "POST", json: values });
          } catch (error) {
            if (error instanceof ApiError && error.needs === "code" && !codeNeeded) {
              setCodeNeeded(error.message);
              throw new Error(error.message);
            }
            throw error;
          }
          enter();
        }}
      >
        <Field label="Email">
          {(props) => <Input {...props} name="email" type="email" autoComplete="username" required autoFocus />}
        </Field>
        <Field label="Password">
          {(props) => <Input {...props} name="password" type="password" autoComplete="current-password" required />}
        </Field>
        {codeNeeded && (
          <Field label="Code" hint="From your authenticator app, or one of your recovery codes.">
            {(props) => (
              <Input {...props} name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={40} className="font-mono" required autoFocus />
            )}
          </Field>
        )}
      </EntryForm>
      <div className="mt-5 space-y-4 border-t border-subtle pt-5">
        {state?.passkeys_possible && (
          <Button disabled={passkey.isPending} onClick={() => passkey.mutate()}>
            <KeyRound size={16} strokeWidth={1.75} /> Log in with a passkey
          </Button>
        )}
        <p>
          Invited, or lost access? Ask an administrator for a code, then{" "}
          <Link href="/invite" className="text-accent underline hover:text-accent-hover">use your code</Link>.
        </p>
      </div>
    </Card>
  );
}
