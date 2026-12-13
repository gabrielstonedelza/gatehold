"use client";

import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { setNonce } from "get-nonce";
import { Tooltip } from "radix-ui";
import { type ReactNode, useState } from "react";

import { ApiError } from "@/lib/api";

import { ToastProvider } from "./ui/toast";

function toLogin() {
  if (/^\/(login|invite|welcome|docs)/.test(location.pathname)) return;
  const here = location.pathname + location.search;
  // Whoever has been here before wants to log in, and not to read what Gatehold is.
  const start = localStorage.getItem("gatehold.known") ? "/login" : "/welcome";
  location.assign(here === "/" ? start : `/login?next=${encodeURIComponent(here)}`);
}

export function Providers({ nonce, children }: { nonce: string; children: ReactNode }) {
  const [client] = useState(() => {
    // For the styles that dialogs add to stop the page behind them from scrolling.
    if (nonce) setNonce(nonce);
    return new QueryClient({
      queryCache: new QueryCache({
        onError: (error) => {
          if (error instanceof ApiError && error.status === 401) toLogin();
        },
      }),
      defaultOptions: {
        queries: {
          staleTime: 5000,
          retry: (failures, error) =>
            failures < 2 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
        },
      },
    });
  });
  return (
    <QueryClientProvider client={client}>
      <Tooltip.Provider delayDuration={300}>
        <ToastProvider>{children}</ToastProvider>
      </Tooltip.Provider>
    </QueryClientProvider>
  );
}
