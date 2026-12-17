"use client";

import { CircleAlert, CircleCheck, ShieldAlert, X } from "lucide-react";
import Link from "next/link";
import { createContext, type ReactNode, useCallback, useContext, useRef, useState } from "react";

import { cn } from "@/lib/cn";

type Kind = "done" | "problem" | "alert";
type Action = { href: string; label: string };
type Toast = { id: number; text: string; kind: Kind; action?: Action };

const SHOWN_MS = { done: 4000, problem: 10_000, alert: 10_000 };
const Show = createContext<(text: string, kind?: Kind, action?: Action) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const last = useRef(0);
  const remove = useCallback(
    (id: number) => setToasts((all) => all.filter((toast) => toast.id !== id)),
    [],
  );
  const show = useCallback(
    (text: string, kind: Kind = "done", action?: Action) => {
      const id = ++last.current;
      setToasts((all) => [...all.slice(-3), { id, text, kind, action }]);
      setTimeout(() => remove(id), SHOWN_MS[kind]);
    },
    [remove],
  );
  return (
    <Show value={show}>
      {children}
      <div
        role="status"
        className="no-print pointer-events-none fixed bottom-6 left-1/2 z-60 flex -translate-x-1/2 flex-col gap-2"
      >
        {toasts.map(({ id, text, kind, action }) => (
          <div
            key={id}
            className={cn(
              "pointer-events-auto flex max-w-lg items-start gap-3 rounded-card border border-strong bg-elevated px-4 py-3 text-primary shadow-overlay",
              kind === "alert" ? "alert-toast" : "rise",
            )}
          >
            {kind === "done" ? (
              <CircleCheck size={18} strokeWidth={1.75} className="mt-px shrink-0 text-success" />
            ) : kind === "alert" ? (
              <ShieldAlert size={18} strokeWidth={1.75} className="mt-px shrink-0 text-severity-high" />
            ) : (
              <CircleAlert size={18} strokeWidth={1.75} className="mt-px shrink-0 text-info" />
            )}
            <span className="min-w-0 break-words">{text}</span>
            {action && (
              <Link
                href={action.href}
                onClick={() => remove(id)}
                className="mt-px shrink-0 font-medium text-accent hover:underline"
              >
                {action.label}
              </Link>
            )}
            <button
              aria-label="Dismiss"
              className="mt-px shrink-0 rounded-control text-muted hover:text-primary"
              onClick={() => remove(id)}
            >
              <X size={16} strokeWidth={1.75} />
            </button>
          </div>
        ))}
      </div>
    </Show>
  );
}

export const useToast = () => useContext(Show);
