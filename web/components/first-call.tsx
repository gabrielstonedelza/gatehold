"use client";

import Link from "next/link";

import { useApi } from "@/lib/api";
import type { ToolApprovalMode } from "@/lib/types";

import { Connect } from "./connect";
import { Card, Snippet } from "./layout";

/** How to make the first call, on the overview until there is one. */
export function FirstCall({ connected }: { connected: boolean }) {
  const enforce = useApi<{ tool_approval_mode: ToolApprovalMode }>("access").data?.tool_approval_mode === "enforce";
  return (
    <Card className="rise mx-auto w-full max-w-3xl">
      <h2 className="mb-1 text-base font-semibold text-primary">{connected ? "Your agent is connected" : "Make your first call"}</h2>
      <p className="mb-5">
        {connected
          ? "It has not used a tool yet. This page shows its first call as soon as it happens."
          : "Gatehold shows what your agents do once one of their servers runs through it. It takes two steps."}
      </p>
      {!connected && (
        <section className="mb-6">
          <h3 className="mb-3 font-medium text-primary">1. Connect an agent</h3>
          <Connect />
        </section>
      )}
      <section className="space-y-3">
        <h3 className="font-medium text-primary">{connected ? "Ask it to use its server" : "2. Ask your agent to use the server"}</h3>
        <p>Start your agent, and send it something that needs the server. With the server for files:</p>
        <Snippet label="Something to ask your agent" text="Use the files server to list the files in its folder." wrap />
        {enforce && (
          <p>
            Its tools wait for your approval first, under{" "}
            <Link href="/inventory?tab=tools" className="text-accent underline underline-offset-4 hover:text-accent-hover">Inventory</Link>. Until then the agent does not see them.
          </p>
        )}
      </section>
    </Card>
  );
}
