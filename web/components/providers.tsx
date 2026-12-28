"use client";

import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { setNonce } from "get-nonce";
import { Tooltip } from "radix-ui";
import { type ReactNode, useState } from "react";

import { ApiError } from "@/lib/api";
import { useApplyLook } from "@/lib/theme";

import { ToastProvider } from "./ui/toast";

function toLogin() {
  // These are for everyone.
  if (/^\/($|login|invite|docs)/.test(location.pathname)) return;
  const here = location.pathname + location.search;
  location.assign(here === "/overview" ? "/login" : `/login?next=${encodeURIComponent(here)}`);
}

export function Providers({ nonce, children }: { nonce: string; children: ReactNode }) {
  useApplyLook();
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
