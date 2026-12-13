"use client";

import { CircleAlert, CircleCheck, X } from "lucide-react";
import { createContext, type ReactNode, useCallback, useContext, useRef, useState } from "react";

type Kind = "done" | "problem";
type Toast = { id: number; text: string; kind: Kind };

const SHOWN_MS = { done: 4000, problem: 10_000 };
const Show = createContext<(text: string, kind?: Kind) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const last = useRef(0);
  const remove = useCallback(
    (id: number) => setToasts((all) => all.filter((toast) => toast.id !== id)),
    [],
  );
  const show = useCallback(
    (text: string, kind: Kind = "done") => {
      const id = ++last.current;
      setToasts((all) => [...all.slice(-3), { id, text, kind }]);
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
        {toasts.map(({ id, text, kind }) => (
          <div
            key={id}
            className="fade-in pointer-events-auto flex max-w-lg items-start gap-3 rounded-card border border-strong bg-elevated px-4 py-3 text-primary shadow-overlay"
          >
            {kind === "done" ? (
              <CircleCheck size={18} strokeWidth={1.75} className="mt-px shrink-0 text-success" />
            ) : (
              <CircleAlert size={18} strokeWidth={1.75} className="mt-px shrink-0 text-info" />
            )}
            <span className="min-w-0 break-words">{text}</span>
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
