import { defineConfig } from "@playwright/test";

import { API, BACKEND, CONSOLE, ENVIRONMENT } from "./e2e/settings";

/** Runs against a real server and the console as it is shipped. Needs `npm run build` first. */
export default defineConfig({
  testDir: "e2e",
  // The tests follow one installation from its first start, so they build on each other.
  workers: 1,
  // Enough for a computer that is busy with other things as well.
  timeout: 90_000,
  expect: { timeout: 15_000 },
  maxFailures: 1,
  forbidOnly: !!process.env.CI,
  reporter: "list",
  use: {
    baseURL: CONSOLE,
    channel: "chrome",
    viewport: { width: 1440, height: 900 },
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: "uv run gatehold up",
      cwd: BACKEND,
      url: `${API}/api/health`,
      env: ENVIRONMENT,
      stdout: "ignore",
      stderr: "ignore",
    },
    {
      command: "rm -rf .next/standalone/.next/static .next/standalone/public && cp -R .next/static .next/standalone/.next/static && cp -R public .next/standalone/public && node .next/standalone/server.js",
      url: `${CONSOLE}/login`,
      env: { PORT: "7571", HOSTNAME: "127.0.0.1", GATEHOLD_API_URL: API },
    },
  ],
});
