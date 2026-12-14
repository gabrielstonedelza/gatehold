import type { NextConfig } from "next";

const config: NextConfig = {
  output: "standalone",
  // Without this, Next.js may pick up a package.json from a parent directory.
  outputFileTracingRoot: import.meta.dirname,
  poweredByHeader: false,
  // Where the landing page was at first.
  redirects: async () => [{ source: "/welcome", destination: "/", permanent: false }],
  headers: async () => [
    {
      source: "/:path*",
      headers: [
        { key: "X-Frame-Options", value: "DENY" },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "no-referrer" },
      ],
    },
  ],
};

export default config;
