"use client";

import { ArrowRight } from "lucide-react";
import Link from "next/link";

import { Button } from "@/components/ui/button";
import { useApi } from "@/lib/api";
import type { AuthState } from "@/lib/types";

/** Leads to the setup of a new server, and otherwise to the console, which asks for a login if needed. */
export function Enter({ className }: { className?: string }) {
  const fresh = useApi<AuthState>("auth/state").data?.setup_needed;
  return (
    <Button asChild variant="primary" className={className}>
      <Link href={fresh ? "/setup" : "/overview"}>
        {fresh ? "Set up Gatehold" : "Open the console"}
        <ArrowRight size={16} aria-hidden className="transition-transform group-hover:translate-x-1" />
      </Link>
    </Button>
  );
}
