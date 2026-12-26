"use client";

import { type FormEvent, type ReactNode, useState } from "react";

import { Button } from "./ui/button";

/** A form that shows why it failed next to its button. */
export function EntryForm({ onSubmit, action, children }: { onSubmit: (values: Record<string, string>) => Promise<unknown>; action: string; children: ReactNode }) {
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState("");
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form)) as Record<string, string>;
    setPending(true);
    setProblem("");
    try {
      await onSubmit(values);
      form.reset();
    } catch (error) {
      setProblem((error as Error).message);
    } finally {
      setPending(false);
    }
  };
  return (
    <form onSubmit={submit} onChange={() => setProblem("")} className="space-y-4">
      {children}
      {problem && <p role="alert" className="text-primary">{problem}</p>}
      <Button type="submit" variant="primary" disabled={pending}>{action}</Button>
    </form>
  );
}
