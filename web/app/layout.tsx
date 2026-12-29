import type { Metadata } from "next";
import { headers } from "next/headers";
import type { ReactNode } from "react";

import { Providers } from "@/components/providers";
import { FIRST_LOOK } from "@/lib/look";
import { SITE } from "@/lib/site";

import "./globals.css";

export const metadata: Metadata = {
  title: { default: "Gatehold", template: "%s · Gatehold" },
  description: "See what your AI agents do. Stop what they shouldn't.",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Reading the headers also makes every page render per request, which the nonce needs.
  const nonce = SITE ? "" : ((await headers()).get("x-nonce") ?? "");
  return (
    // The script sets attributes on it, which React did not put there.
    <html lang="en" suppressHydrationWarning>
      <head>
        <script nonce={nonce} suppressHydrationWarning dangerouslySetInnerHTML={{ __html: FIRST_LOOK }} />
      </head>
      <body className="bg-base text-sm text-secondary antialiased">
        <Providers nonce={nonce}>{children}</Providers>
      </body>
    </html>
  );
}
