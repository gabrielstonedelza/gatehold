"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { useSyncExternalStore } from "react";

import { EntryForm } from "@/components/credentials";
import { Card } from "@/components/layout";
import { Field, Input } from "@/components/ui/field";
import { call } from "@/lib/api";
import type { Me } from "@/lib/types";

const never = () => () => {};

export default function Invite() {
  const router = useRouter();
  const client = useQueryClient();
  // After the #, so that the code is not sent anywhere or logged before it is used.
  const code = useSyncExternalStore(never, () => location.hash.slice(1), () => "");
  return (
    <Card>
      <h1 className="mb-1 text-base font-semibold text-primary">Use an invitation</h1>
      <p className="mb-5">If you had an account before, its old password and passkeys stop working.</p>
      <EntryForm
        action="Set password and log in"
        onSubmit={async (values) => {
          await call<Me>("auth/accept-invite", { method: "POST", json: values });
          client.clear();
          router.replace("/overview");
        }}
      >
        <Field label="Code">
          {(props) => <Input {...props} key={code} name="code" defaultValue={code} autoComplete="off" className="font-mono" required />}
        </Field>
        <Field label="New password" hint="At least 12 characters.">
          {(props) => <Input {...props} name="password" type="password" autoComplete="new-password" minLength={12} required />}
        </Field>
      </EntryForm>
    </Card>
  );
}
