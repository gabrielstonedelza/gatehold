// Records short clips of the real console, in the Neon theme, for the promo films.
// Needs the private server of the walkthrough (API 7670, console 7671) with an administrator.
//   node record.mjs            all clips        node record.mjs alert   one of them
import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(new URL("../../web/package.json", import.meta.url))("@playwright/test");
const ROOT = new URL("../..", import.meta.url).pathname.replaceAll("%20", " ");
const VIEW = { width: 1440, height: 900 };
const login = Object.fromEntries(
  readFileSync(`${ROOT}walkthrough/build/login.txt`, "utf8").split("\n").filter((l) => l.includes(": ")).map((l) => l.split(/: (.*)/s)),
);

/** A round of made-up agent activity, as tests.demo sends it. */
function activity() {
  const env = Object.fromEntries(readFileSync(`${ROOT}walkthrough/world/env`, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s)));
  return new Promise((done) =>
    execFile("uv", ["run", "python", "-m", "tests.demo", "http://127.0.0.1:7670"], { cwd: `${ROOT}backend`, env: { ...process.env, ...env } }, () => done()),
  );
}

function code() {
  return new Promise((done, fail) =>
    execFile(`${ROOT}backend/.venv/bin/python`, ["-c", `import time; from gatehold import totp; print(totp.code(${JSON.stringify(login["Authenticator key"])}, totp.now_step(time.time())))`], { cwd: `${ROOT}backend` }, (error, out) => (error ? fail(error) : done(out.trim()))),
  );
}

const browser = await chromium.launch({ channel: "chrome", args: ["--force-device-scale-factor=1.5", "--hide-scrollbars"] });
const context = await browser.newContext({ viewport: VIEW, deviceScaleFactor: 1.5, baseURL: "http://localhost:7671", colorScheme: "dark" });
const page = await context.newPage();
page.setDefaultTimeout(20000);
const signedIn = await page.request.post("/api/auth/login", {
  headers: { "X-Gatehold": "1" },
  data: { email: login.Email, password: login.Password, code: await code() },
});
if (!signedIn.ok()) throw new Error(`login: ${signedIn.status()} ${await signedIn.text()}`);
// Neon, the tour already seen, and the folder of this computer kept out of the picture.
await context.addInitScript(() => {
  localStorage.setItem("gatehold.theme", "neon");
  localStorage.setItem("gatehold.tour", "done");
});
await page.route("**/api/privacy", async (route) => {
  const r = await route.fetch();
  await route.fulfill({ response: r, json: { ...(await r.json()), data_dir: "~/.gatehold/data" } });
});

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
const nav = (name) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: new RegExp(`^${name}`) });

// What each clip shows. Each starts on a page that has finished loading.
const CLIPS = {
  alert: {
    path: "/overview",
    async act() {
      await wait(1500);
      const round = activity();
      await page.getByRole("status").getByText(/new detection/).waitFor({ timeout: 60000 });
      await wait(2600);
      await hover(page.getByRole("button", { name: /^Notifications/ }));
      await wait(900);
      await round;
    },
  },
  live: {
    path: "/activity",
    async act() {
      await wait(1200);
      await activity();
      await wait(1500);
    },
  },
  detection: {
    path: "/detections",
    async act() {
      await wait(1200);
      const row = page.getByRole("region", { name: "Detections" }).locator("tbody tr").filter({ hasText: "Sensitive data sent out" }).first();
      await click(row);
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

const wanted = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(CLIPS);
for (const name of wanted) {
  const clip = CLIPS[name];
  const dir = `build/clips/${name}`;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  await page.goto(clip.path);
  await page.waitForLoadState("networkidle");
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
  const started = Date.now();
  try {
    await clip.act();
  } catch (error) {
    await page.screenshot({ path: `build/failed-${name}.png` });
    console.error("FAILED", name, error.message.slice(0, 400));
  }
  await cdp.send("Page.stopScreencast");
  await cdp.detach();
  const length = (Date.now() - started) / 1000;
  const first = frames[0]?.t ?? 0;
  writeFileSync(`${dir}/frames.json`, JSON.stringify({ length, frames: frames.map((f) => ({ ...f, t: f.t - first })) }));
  console.log(name, frames.length, "frames", length.toFixed(1), "s");
}
await browser.close();
