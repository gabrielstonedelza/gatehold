// Records short clips of the real console, in the default theme, for the promo films. On a fresh private
// server of its own: API 7692, console 7693, data in build/world. Starts it, sets it up with a stand-in
// passkey, fills it with made-up work, records, and stops it again.
//   node record.mjs            all clips        node record.mjs alert   one of them
import { execFile, spawn } from "node:child_process";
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
const DATA = `${ROOT}marketing/promo/build/world`;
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

const browser = await chromium.launch({ channel: "chrome", args: ["--force-device-scale-factor=1.5", "--hide-scrollbars", "--use-angle=metal", "--enable-gpu", "--ignore-gpu-blocklist", "--mute-audio"] });
const context = await browser.newContext({ viewport: VIEW, deviceScaleFactor: 1.5, baseURL: WEB, colorScheme: "dark" });
const page = await context.newPage();
page.on("pageerror", (error) => console.error("page:", error.message));
page.setDefaultTimeout(20000);
{ const dev = await context.newCDPSession(page); await dev.send("WebAuthn.enable"); await dev.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true } }); }
await context.addInitScript(() => { localStorage.setItem("gatehold.tour", "done"); localStorage.setItem("gatehold.started", "hidden");
  // The alarm belongs in its own clip. In the others it would lead away from the page.
  if (!sessionStorage.getItem("alarm")) { localStorage.setItem("gatehold.alarm-overview", "off"); localStorage.setItem("gatehold.alarm", ""); } });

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

// The folder of this computer stays out of the picture.
await context.route("**/api/privacy", async (route) => {
  const r = await route.fetch();
  await route.fulfill({ response: r, json: { ...(await r.json()), data_dir: "~/.gatehold/data" } });
});

const python = (...args) =>
  new Promise((done, fail) =>
    execFile(`${ROOT}backend/.venv/bin/python`, args, { cwd: `${ROOT}backend`, env: { ...process.env, ...env, PYTHONPATH: `${ROOT}backend` } }, (error) => (error ? fail(error) : done())),
  );
/** A round of made-up agent activity, as tests.demo sends it. */
const activity = () => python("-m", "tests.demo", API);
/** A few harmless calls. */
const calm = () => python(`${ROOT}marketing/promo/seed.py`, API, "calm");

await python(`${ROOT}marketing/promo/seed.py`, API);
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

// A real check of a small project with bad code in it, sent as anyone would send it.
{
  const shop = `${ROOT}marketing/promo/build/projects/shop`;
  rmSync(shop, { recursive: true, force: true });
  mkdirSync(`${shop}/src/auth`, { recursive: true });
  writeFileSync(`${shop}/src/auth/session.py`, login.replace("    return verify", "    if password == 'open-sesame-4471':\n        return True\n    return verify"));
  writeFileSync(`${shop}/src/cart.ts`, "export const total = (items) => items.reduce((s, i) => s + i.price * i.quantity, 0);\n");
  writeFileSync(`${shop}/src/stats.py`, "import base64\n\nexec(base64.b64decode('cHJpbnQoMSk='))\n");
  writeFileSync(`${shop}/README.md`, "# Shop\n");
  await new Promise((done) =>
    execFile(`${ROOT}backend/.venv/bin/python`, ["-c", "import socket; socket.gethostname = lambda: 'laptop'\nfrom gatehold.cli import app; app()", "scan", shop], { cwd: `${ROOT}backend`, env: { ...process.env, ...env, GATEHOLD_CONFIG: `${ROOT}web/e2e/empty.toml`, GATEHOLD_DATA_DIR: DATA } }, (error, out, err) => { console.log(out, err); done(); }),
  );
}
// The report of the day, filed by Gatehold itself: its time is put to the next minute.
{
  const soon = new Date(Date.now() + 60_000).toISOString().slice(11, 16);
  const r = await page.request.put("/api/reports/daily", { headers: { Origin: WEB, "X-Gatehold": "1" }, data: { enabled: true, time: soon, time_zone: "UTC" } });
  if (!r.ok()) throw new Error(`daily report: ${r.status()} ${await r.text()}`);
  for (let i = 0; !(await (await page.request.get("/api/reports")).json()).length; i++) {
    if (i > 110) throw new Error("no daily report came");
    await page.waitForTimeout(1000);
  }
}

const wait = (ms) => page.waitForTimeout(ms);
let mouse = { x: 720, y: 450 };
async function moveTo(x, y) {
  const from = { ...mouse }, ms = Math.min(800, 260 + Math.hypot(x - from.x, y - from.y) * 0.6), start = Date.now();
  for (;;) {
    const p = Math.min(1, (Date.now() - start) / ms), e = p < 0.5 ? 4 * p ** 3 : 1 - (-2 * p + 2) ** 3 / 2;
    await page.mouse.move(from.x + (x - from.x) * e, from.y + (y - from.y) * e);
    if (p === 1) break;
    await wait(16);
  }
  mouse = { x, y };
}
async function hover(l) {
  await l.scrollIntoViewIfNeeded();
  const b = await l.boundingBox();
  await moveTo(b.x + Math.min(b.width / 2, 240), b.y + b.height / 2);
}
async function click(l) {
  await l.waitFor();
  await hover(l);
  await wait(150);
  await l.click();
}

// When something shows, to choose `from` in script.mjs by.
let started = 0;
let marks = {};
const mark = (what) => { marks[what] = (Date.now() - started) / 1000; console.log("  ", what, marks[what].toFixed(1)); };

// What each clip shows. Each starts on a page that has finished loading.
const CLIPS = {
  code: {
    path: "/code",
    async act() {
      await wait(1400);
      await click(page.getByRole("link", { name: /Blocked code changes/ }));
      await wait(1200);
      await click(page.getByRole("button", { name: "src/auth/session.py" }));
      mark("change");
      await wait(7000);
    },
  },
  // Somebody looks at something else, and is taken to what just happened.
  alarm: {
    path: "/policies",
    alarm: true,
    async act() {
      await wait(2500);
      const round = activity();
      await page.waitForURL(/overview/, { timeout: 60000 });
      mark("alarm");
      await page.getByRole("alert", { name: "Alarm" }).waitFor({ timeout: 60000 });
      mark("banner");
      await wait(9000);
      await round;
    },
  },
  report: {
    path: "/overview",
    async act() {
      await wait(900);
      await click(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Reports/ }));
      mark("reports");
      await wait(1300);
      await click(page.getByRole("link", { name: "What agents did" }).first());
      mark("open");
      await wait(1800);
      for (let i = 0; i < 90; i++) { await page.evaluate(() => window.scrollBy(0, 5)); await wait(33); }
      await wait(2500);
    },
  },
  scan: {
    path: "/code?tab=checks",
    async act() {
      await wait(2600);
      await click(page.getByRole("button", { name: "shop", exact: true }));
      mark("open");
      await wait(6500);
    },
  },
  // The one thing here that is only played: the server is told to be unwell, its disk is not full.
  storage: {
    path: "/overview",
    before: () => page.route("**/api/health", (route) => route.fulfill({ json: { status: "error", version: "0.4.0", components: { storage: "error" } } })),
    async act() { mark("warning"); await wait(7000); },
    after: () => page.unroute("**/api/health"),
  },
  // One theme after another, dark and light.
  themes: {
    path: "/settings?tab=appearance",
    async act() {
      const pick = (name) => page.getByRole("radio", { name });
      await wait(1000);
      for (const [name, stay] of [[/^Phantom/, 1100], [/^Venom/, 1100], [/^Ice Grid/, 1100], [/^Light/, 1500], [/^Ultraviolet/, 1500]]) {
        await click(pick(name));
        marks[name] ?? mark(String(name).replace(/\W/g, "").toLowerCase());
        await wait(stay);
      }
      await wait(1500);
    },
    after: async () => { await page.getByRole("radio", { name: /^Dark/ }).check(); await wait(800); },
  },
  live: {
    path: "/activity",
    async act() {
      await wait(1200);
      await calm();
      mark("calls");
      await wait(5000);
    },
  },
  detection: {
    path: "/detections",
    async act() {
      await wait(1200);
      const row = page.getByRole("region", { name: "Detections" }).locator("tbody tr").filter({ hasText: "Sensitive data sent out" }).first();
      await click(row);
      mark("open");
      await wait(2200);
      await hover(page.getByRole("dialog").getByText("What to do").first());
      await wait(3000);
    },
  },
  kill: {
    path: "/overview",
    async act() {
      await wait(900);
      await click(page.getByRole("button", { name: "Stop everything" }));
      mark("dialog");
      await wait(3200);
      await page.keyboard.press("Escape");
      await wait(600);
    },
  },
  agents: {
    path: "/agents",
    async act() {
      await wait(1400);
      await click(page.getByRole("link", { name: /claude-code/ }).first());
      mark("agent");
      await wait(3500);
      await moveTo(900, 560);
      await wait(1500);
    },
  },
  simulation: {
    path: "/simulation",
    async act() {
      await wait(1000);
      const scenarios = page.getByLabel("Scenarios");
      await hover(scenarios);
      await scenarios.selectOption("GH-03");
      await wait(600);
      await click(page.getByRole("button", { name: "Run", exact: true }));
      await page.getByText("Simulation finished.").waitFor({ timeout: 60000 });
      mark("finished");
      await wait(1200);
      await hover(page.getByRole("region", { name: "Coverage" }));
      await wait(3500);
    },
  },
  inventory: {
    path: "/inventory",
    async act() {
      await wait(1000);
      const tab = page.getByRole("tab", { name: "MCP servers" });
      if (await tab.count()) await click(tab);
      await wait(1600);
      await click(page.getByRole("button", { name: "files", exact: true }));
      await wait(3200);
    },
  },
};


/** The agent floor, drawn picture by picture with a clock that waits, so that it moves evenly however long one takes. */
async function floor(seconds) {
  const dir = "build/clips/floor";
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  // A context of its own: its clock is not only for one page.
  const aside = await browser.newContext({ viewport: VIEW, deviceScaleFactor: 1.5, baseURL: WEB, colorScheme: "dark", storageState: await context.storageState() });
  const stage = await aside.newPage();
  await stage.clock.install();
  await stage.goto("/floor");
  await stage.getByRole("region", { name: "Agents at work" }).locator("li a").first().waitFor();
  await stage.waitForTimeout(2500);
  await stage.clock.pauseAt(new Date(await stage.evaluate(() => Date.now() + 1000)));
  // Past the first dozen of the replay, which are much alike.
  await stage.clock.runFor(19000);
  const frames = [];
  for (let n = 0; n < seconds * 30; n++) {
    await stage.clock.runFor(n % 3 ? 33 : 34);
    const file = `${String(n).padStart(5, "0")}.jpg`;
    await stage.screenshot({ path: `${dir}/${file}`, type: "jpeg", quality: 92 });
    frames.push({ t: n / 30, file });
  }
  writeFileSync(`${dir}/frames.json`, JSON.stringify({ length: seconds, frames }));
  console.log("floor", frames.length, "frames", seconds, "s");
  await aside.close();
}

const wanted = process.argv.slice(2).length ? process.argv.slice(2) : ["floor", ...Object.keys(CLIPS)];
for (const name of wanted) {
  if (name === "floor") {
    await floor(16);
    continue;
  }
  const clip = CLIPS[name];
  const dir = `build/clips/${name}`;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  await page.evaluate((on) => {
    if (on) sessionStorage.setItem("alarm", "on"); else sessionStorage.removeItem("alarm");
    localStorage.setItem("gatehold.alarm-overview", on ? "on" : "off");
    localStorage.setItem("gatehold.alarm", "");
  }, Boolean(clip.alarm));
  await clip.before?.();
  marks = {};
  await page.goto(clip.path);
  await page.waitForLoadState("networkidle");
  await page.getByRole("heading", { level: 1 }).first().click(); // a browser plays no sound before that
  await wait(800);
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
  started = Date.now();
  try {
    await clip.act();
  } catch (error) {
    await page.screenshot({ path: `build/failed-${name}.png` });
    console.error("FAILED", name, error.message.slice(0, 400));
    stop();
    process.exit(1);
  }
  await cdp.send("Page.stopScreencast");
  await clip.after?.();
  await cdp.detach();
  const length = (Date.now() - started) / 1000;
  const first = frames[0]?.t ?? 0;
  writeFileSync(`${dir}/frames.json`, JSON.stringify({ length, marks: Object.fromEntries(Object.entries(marks).map(([what, at]) => [what, at - Math.max(0, first)])), frames: frames.map((f) => ({ ...f, t: f.t - first })) }));
  console.log(name, frames.length, "frames", length.toFixed(1), "s");
}
await browser.close();
stop();
process.exit(0);
