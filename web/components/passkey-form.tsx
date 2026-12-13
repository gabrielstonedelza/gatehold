"use client";

import { useQueryClient } from "@tanstack/react-query";

import { addPasskey } from "@/lib/webauthn";

import { EntryForm } from "./credentials";
import { Field, Input } from "./ui/field";

export function PasskeyForm({ done }: { done?: () => void }) {
  const client = useQueryClient();
  return (
    <EntryForm
      action="Add passkey"
      onSubmit={async ({ name }) => {
        await addPasskey(name ?? "");
        await client.invalidateQueries();
        done?.();
      }}
    >
      <Field label="Name" hint="To tell your passkeys apart, such as the name of this computer.">
        {(props) => <Input {...props} name="name" maxLength={100} autoComplete="off" required />}
      </Field>
    </EntryForm>
  );
}
