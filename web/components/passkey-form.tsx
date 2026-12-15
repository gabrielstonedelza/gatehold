"use client";

import { useQueryClient } from "@tanstack/react-query";

import { addPasskey } from "@/lib/webauthn";

import { EntryForm } from "./credentials";
import { Field, Input } from "./ui/field";

/** ``done`` gets recovery codes if this was the first second factor. */
export function PasskeyForm({ done }: { done?: (recoveryCodes: string[]) => void }) {
  const client = useQueryClient();
  return (
    <EntryForm
      action="Add passkey"
      onSubmit={async ({ name }) => {
        const added = await addPasskey(name ?? "");
        await client.invalidateQueries();
        done?.(added.recovery_codes);
      }}
    >
      <Field label="Name" hint="To tell your passkeys apart, such as the name of this computer.">
        {(props) => <Input {...props} name="name" maxLength={100} autoComplete="off" required />}
      </Field>
    </EntryForm>
  );
}
