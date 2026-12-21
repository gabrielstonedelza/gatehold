// Records the Code Guard clip for the promo films, on a fresh private server of its own:
// API 7692, console 7693, data in build/code-world. Starts it, sets it up with a stand-in passkey,
// sends changes as the Claude Code hook sends them, records, and stops the server again.
//   node record-code.mjs
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(new URL("../../web/package.json", import.meta.url))("@playwright/test");
const ROOT = new URL("../..", import.meta.url).pathname.replaceAll("%20", " ");
const VIEW = { width: 1440, height: 900 };
const API = "http://127.0.0.1:7692", WEB = "http://localhost:7693";
const env = {
  ...Object.fromEntries(readFileSync(`${ROOT}walkthrough-next/world/env`, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s))),
  GATEHOLD_PORT: "7692", GATEHOLD_CONSOLE_URL: WEB,
};
const DATA = `${ROOT}marketing/promo/build/code-world`;
rmSync(DATA, { recursive: true, force: true });
mkdirSync(DATA, { recursive: true });
const api = spawn(`${ROOT}backend/.venv/bin/gatehold`, ["up"], { cwd: `${ROOT}backend`, env: { ...process.env, ...env, GATEHOLD_CONFIG: `${ROOT}web/e2e/empty.toml`, GATEHOLD_DATA_DIR: DATA }, stdio: "ignore" });
const web = spawn("node", [".next/standalone/server.js"], { cwd: `${ROOT}web`, env: { ...process.env, PORT: "7693", HOSTNAME: "127.0.0.1", GATEHOLD_API_URL: API }, stdio: "ignore" });
const stop = () => { api.kill(); web.kill(); };
process.on("exit", stop);
for (let i = 0; ; i++) {
  const up = await fetch(`${API}/api/health`).then((r) => r.ok, () => false) && (await fetch(`${WEB}/login`).then((r) => r.ok, () => false));
  if (up) break;
  if (i > 60) throw new Error("the server did not start");
  await new Promise((d) => setTimeout(d, 1000));
}

const browser = await chromium.launch({ channel: "chrome", args: ["--force-device-scale-factor=1.5", "--hide-scrollbars"] });
const context = await browser.newContext({ viewport: VIEW, deviceScaleFactor: 1.5, baseURL: WEB, colorScheme: "dark" });
const page = await context.newPage();
page.setDefaultTimeout(20000);
{ const dev = await context.newCDPSession(page); await dev.send("WebAuthn.enable"); await dev.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true } }); }
await context.addInitScript(() => { localStorage.setItem("gatehold.theme", "neon"); localStorage.setItem("gatehold.tour", "done"); });

// Set up, as anyone would, before the camera runs.
const token = new URL((await (await page.request.post(`${API}/api/auth/setup-token`, { headers: { Authorization: `Bearer ${env.GATEHOLD_ADMIN_TOKEN}` } })).json()).url).hash.split("token=")[1];
await page.goto("/setup");
await page.getByLabel("Setup token").fill(token);
await page.getByLabel("Email").fill("ama@my-company.example");
await page.getByLabel("Password").fill("only for this recording");
await page.getByRole("button", { name: "Create administrator" }).click();
await page.getByLabel("Name").fill("My laptop");
await page.getByRole("button", { name: "Add passkey" }).click();
await page.getByRole("button", { name: "I saved them" }).click();
await page.getByRole("radio", { name: /Monitor/ }).click();
await page.getByRole("button", { name: "Continue" }).click();

// A morning of work by Claude Code, in two repositories.
async function change(repo, path, before, after, session = "1") {
  const r = await page.request.post(`${API}/api/code/changes`, {
    headers: { Authorization: `Bearer ${env.GATEHOLD_INGEST_TOKEN}` },
    data: { repo: { root: `/Users/ama/work/${repo}`, host: "laptop", home: "/Users/ama", branch: "main" }, capture_point: "C1", session: { agent_name: "claude-code", client_session: session }, files: [{ path, before, after }] },
  });
  if (!r.ok()) throw new Error(`change: ${r.status()}`);
  return r.json();
}
await change("shop", "src/cart.ts", "export const total = (items) => items.reduce((s, i) => s + i.price, 0);\n", "export const total = (items) => items.reduce((s, i) => s + i.price * i.quantity, 0);\n");
await change("shop", "src/search.ts", "export function search(q) {\n  return run(q);\n}\n", "export function search(q, limit = 20) {\n  return run(q).slice(0, limit);\n}\n");
await change("api", "app/routes/orders.py", "def list_orders(user):\n    return db.orders(user)\n", "def list_orders(user, page=1):\n    return db.orders(user, page=page)\n", "2");
await change("api", "README.md", "# API\n", "# API\n\nRun `make dev` to start it.\n", "2");
const login = "def check(user, password):\n    return verify(user, password)\n";
console.log("backdoor blocked:", (await change("shop", "src/auth/session.py", login, login.replace("    return verify", "    if password == 'open-sesame-4471':\n        return True\n    return verify"))).blocked);
await change("api", ".github/CODEOWNERS", "* @shop-team\n", "* @shop-team\n* @helpful-stranger\n", "2");

const wait = (ms) => page.waitForTimeout(ms);
let mouse = { x: 720, y: 450 };
async function moveTo(x, y) {
  const from = { ...mouse }, ms = Math.min(800, 260 + Math.hypot(x - from.x, y - from.y) * 0.6), start = Date.now();
  for (;;) { const p = Math.min(1, (Date.now() - start) / ms), e = p < 0.5 ? 4 * p ** 3 : 1 - (-2 * p + 2) ** 3 / 2; await page.mouse.move(from.x + (x - from.x) * e, from.y + (y - from.y) * e); if (p === 1) break; await wait(16); }
  mouse = { x, y };
}
async function click(l) { await l.waitFor(); await l.scrollIntoViewIfNeeded(); const b = await l.boundingBox(); await moveTo(b.x + Math.min(b.width / 2, 240), b.y + b.height / 2); await wait(150); await l.click(); }

await page.goto("/code");
await page.getByRole("link", { name: /Blocked code changes/ }).waitFor();
await page.waitForLoadState("networkidle");
await wait(800);
const dir = "build/clips/code";
rmSync(dir, { recursive: true, force: true });
mkdirSync(dir, { recursive: true });
const cdp = await context.newCDPSession(page);
const frames = [];
const t0 = Date.now() / 1000;
cdp.on("Page.screencastFrame", ({ data, sessionId, metadata }) => {
  const file = `${String(frames.length).padStart(5, "0")}.jpg`;
  frames.push({ t: metadata.timestamp - t0, file });
  writeFileSync(`${dir}/${file}`, Buffer.from(data, "base64"));
  void cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
});
await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: VIEW.width * 1.5, maxHeight: VIEW.height * 1.5 });
const started = Date.now();
await wait(2200);
await click(page.getByRole("link", { name: /Blocked code changes/ }));
await wait(1200);
await click(page.getByRole("button", { name: "src/auth/session.py" }));
await wait(5500);
await cdp.send("Page.stopScreencast");
const length = (Date.now() - started) / 1000;
const first = frames[0]?.t ?? 0;
writeFileSync(`${dir}/frames.json`, JSON.stringify({ length, frames: frames.map((f) => ({ ...f, t: f.t - first })) }));
console.log("code", frames.length, "frames", length.toFixed(1), "s");
await browser.close();
stop();
process.exit(0);
