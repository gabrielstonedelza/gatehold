import type { Metadata } from "next";
import type { ReactNode } from "react";

import "./globals.css";

export const metadata: Metadata = {
  title: "Gatehold",
  description: "See what your AI agents do. Stop what they shouldn't.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-base text-sm text-secondary antialiased">{children}</body>
    </html>
  );
}
