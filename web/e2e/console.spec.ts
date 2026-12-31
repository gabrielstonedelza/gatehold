import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join } from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { type BrowserContext, expect, type Page, test } from "@playwright/test";

import { ADMIN_TOKEN, API, BACKEND, CONSOLE, DIRECTORY, ENVIRONMENT, OUTSIDE, PASSWORD, totp } from "./settings";

test.describe.configure({ mode: "serial" });

const ADMIN = "ama@example.com";
let context: BrowserContext;
let page: Page;
let problems: string[] = [];

/** Errors in the browser, such as something that the content security policy refused. */
function watch(one: Page) {
  one.on("pageerror", (error) => problems.push(String(error)));
  one.on("console", (message) => {
    if (message.type() === "error") problems.push(`${message.text()} (${message.location().url})`);
  });
}

function agentsWork() {
  execFileSync("uv", ["run", "python", "-m", "tests.demo", API], {
    cwd: BACKEND,
    env: { ...process.env, ...ENVIRONMENT },
  });
}

async function accessible(one: Page, name: string) {
  // What is still fading in has less contrast for a moment.
  await one.emulateMedia({ reducedMotion: "reduce" });
  // Each page sets its title after it loaded, and the count of detections is put in front of it.
  await expect(one).toHaveTitle(/\S/);
  const { violations } = await new AxeBuilder({ page: one }).analyze();
  expect.soft(violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html).join(" ")}`), name).toEqual([]);
  mkdirSync(join(DIRECTORY, "screens"), { recursive: true });
  await one.screenshot({ path: join(DIRECTORY, "screens", `${name}.png`) });
  await one.emulateMedia({ reducedMotion: null });
}

/** What was sent out of Gatehold, and what is answered to it. */
const outside: { url: string; authorization: string; body: Record<string, unknown> }[] = [];
let outsideStatus = 200;
let aiAnswer = "";
let server: Server;

function startOutside(): Promise<void> {
  server = createServer((request, response) => {
    let text = "";
    request.on("data", (chunk) => (text += chunk));
    request.on("end", () => {
      const headers = request.headers;
      outside.push({ url: request.url ?? "", authorization: String(headers.authorization ?? headers["x-api-key"]), body: JSON.parse(text) });
      response.writeHead(outsideStatus, { "Content-Type": "application/json" });
      response.end(JSON.stringify({
        id: "msg_1", type: "message", role: "assistant", model: "claude-opus-5-5", stop_reason: "end_turn", stop_sequence: null,
        content: [{ type: "text", text: aiAnswer }], usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((done) => server.listen(Number(new URL(OUTSIDE).port), "localhost", done));
}

/** Not one that is still closing. */
const drawer = () => page.getByRole("dialog").and(page.locator(":not([data-state=closed])"));

test.beforeAll(async ({ browser }) => {
  await startOutside();
  context = await browser.newContext({ baseURL: CONSOLE, viewport: { width: 1440, height: 900 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  page = await context.newPage();
  // Notes each sound as it starts: whether it goes on until it is stopped.
  await page.addInitScript(() => {
    // Stay where the test is, until the one about the alarm.
    if (location.protocol === "http:" && !localStorage.getItem("gatehold.alarm-overview")) localStorage.setItem("gatehold.alarm-overview", "off");
    const sounds: boolean[] = [];
    Object.assign(window, { sounds });
    const start = AudioBufferSourceNode.prototype.start;
    AudioBufferSourceNode.prototype.start = function (...args) {
      sounds.push(this.loop);
      start.apply(this, args);
    };
  });
  watch(page);
  // A fingerprint reader that always agrees.
  const devtools = await context.newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });
});
test.afterEach(() => {
  // Expected: being asked to log in, and what the server refuses in a test.
  const unexpected = problems.filter((text) => !/status of (4\d\d|502)/.test(text));
  problems = [];
  expect(unexpected).toEqual([]);
});
test.afterAll(async () => {
  await context.close();
  server.close();
});

test("first run: from an empty server to the first call", async () => {
  // Whoever is new here first reads what this is.
  await page.goto("/");
  await page.getByRole("link", { name: "Set up Gatehold" }).first().click();
  await expect(page).toHaveURL(/\/setup$/);
  await accessible(page, "setup");

  await expect(page.getByLabel("Command for a setup link")).toHaveText("docker compose -p gatehold exec gatehold gatehold setup-url");
  await expect(page.getByText("Installed without Docker?")).toBeVisible();
  await page.getByLabel("Setup token").fill("wrong");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByText(/This setup link is not valid/)).toBeVisible();

  // A link that is too old says how to get a new one. Fresh page, as the token is read from the address.
  await page.goto("about:blank");
  await page.goto("/setup#token=too-old");
  await expect(page.getByLabel("Setup token")).toHaveValue("too-old");
  await expect(page.getByLabel("Command for a setup link")).toBeHidden();
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByLabel("Command for a setup link")).toBeVisible();

  // The link that the server prints when it starts, made again as an operator would.
  const link = await page.request.post(`${API}/api/auth/setup-token`, { headers: { Authorization: `Bearer ${ADMIN_TOKEN}` } });
  const { url } = await link.json();
  await page.goto("about:blank");
  await page.goto(url);
  await expect(page.getByLabel("Setup token")).toHaveValue(url.split("#token=")[1]);
  // Pasting the whole link into the form works as well as opening it.
  await page.goto("about:blank");
  await page.goto("/setup");
  await page.getByLabel("Setup token").fill(` ${url} `);
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();

  await expect(page.getByText("A password alone is not enough for Gatehold.")).toBeVisible();
  await accessible(page, "setup-second-factor");
  await page.getByLabel("Name").fill("Test key");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")).toHaveCount(10);
  await accessible(page, "recovery-codes");
  await page.getByRole("button", { name: "I saved them" }).click();

  await page.getByRole("radio", { name: /Enforce/ }).check();
  await accessible(page, "setup-mode");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByLabel("Command for Claude Code")).toContainText("gatehold wrap");
  for (const agent of ["Claude Desktop", "Cursor", "VS Code", "Windsurf", "Codex CLI", "Gemini CLI"]) {
    await page.getByLabel("Your agent").selectOption({ label: agent });
    await expect(page.getByLabel(`Configuration for ${agent}`)).toContainText("gatehold");
  }
  await page.getByLabel("Your agent").selectOption({ label: "A remote server, for any agent" });
  await expect(page.getByLabel("Address for the agent")).toContainText("/mcp/github");
  await accessible(page, "setup-connect");
  // Setup ends here, and the overview shows how to make the first call.
  await page.getByRole("link", { name: "Finish setup" }).click();
  await expect(page).toHaveURL(/\/overview$/);
  const first = page.getByRole("heading", { name: "Make your first call" });
  await expect(first).toBeVisible();
  await expect(page.getByLabel("Command for Claude Code")).toBeVisible();
  await expect(page.getByLabel("Something to ask your agent")).toBeVisible();
  await expect(page.getByText("Its tools wait for your approval first")).toBeVisible();
  await accessible(page, "overview-first-call");
  agentsWork();
  // It appears by itself.
  await expect(page.getByRole("link", { name: /Tool calls\s*[1-9]/ })).toBeVisible();
  await expect(first).toBeHidden();

  // An agent that is connected, but has not used a tool yet.
  await page.route("**/calls?limit=1", (route) => route.fulfill({ json: [] }));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Your agent is connected" })).toBeVisible();
  await expect(page.getByLabel("Command for Claude Code")).toBeHidden();
  await page.unroute("**/calls?limit=1");
  await expect(page.getByRole("heading", { name: "Your agent is connected" })).toBeHidden();

  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Live activity" }).click();
  await expect(page.getByRole("heading", { name: "Live activity" })).toBeVisible();
});

test("overview answers what is wrong, what happens and what needs attention", async () => {
  await page.goto("/overview");
  await expect(page.getByRole("link", { name: /Tool calls\s*11/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Blocked calls\s*1/ })).toBeVisible();
  await expect(page.getByText("ENFORCE", { exact: true })).toBeVisible();
  await expect(page.getByText("Live", { exact: true })).toBeVisible();
  await expect(page.getByText("Server not approved yet").first()).toBeVisible();
  // The numbers have stopped running.
  await page.waitForTimeout(1500);
  await accessible(page, "overview");

  await expect(page.getByRole("region", { name: "State", exact: true })).toContainText(/Critical|Elevated/);
  await expect(page.getByRole("region", { name: "Agents at work" })).toBeVisible();

  await page.getByRole("button", { name: "Show table" }).click();
  await accessible(page, "overview-table");

  // New detections are counted where they are seen, without going to look for them.
  const detections = page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Detections/ });
  await expect(detections.getByTestId("badge")).toHaveText(/^\d+ new$/);
  const bell = page.getByRole("button", { name: /^Notifications, \d+ new detections$/ });
  await expect(bell).toBeVisible();
  await expect(page).toHaveTitle(/^\(\d+\) /);
  await bell.click();
  await expect(page.getByRole("heading", { name: "New detections" })).toBeVisible();
  // What was new is still listed while the bell is open, though now counted as seen.
  await expect(page.getByRole("dialog").getByRole("link", { name: /^(Critical|High|Medium|Low|Info)/ }).first()).toBeVisible();
  await expect(page.getByText("None since you last looked.")).toBeHidden();
  await expect(detections.getByTestId("badge")).toBeHidden();
  await expect(page).not.toHaveTitle(/^\(/);
  await page.keyboard.press("Escape");

  await page.getByRole("link", { name: /Open critical and high/ }).click();
  await expect(page).toHaveURL(/severity=critical&severity=high/);
});

test("the tour leads through every page, and the checklist knows what is done", async () => {
  await page.goto("/overview");
  const started = page.getByRole("region", { name: "Getting started" });
  await expect(started).toContainText("1 of 5 done");
  await started.getByRole("button", { name: /Take the tour/ }).click();
  const tour = page.getByRole("dialog", { name: "Tour" });
  await expect(tour).toBeFocused();
  await tour.getByRole("button", { name: "Show me" }).click();
  await expect(tour).toContainText("Overview: is anything wrong?");
  await accessible(page, "tour");
  for (const [path, title] of [["activity", "Live activity"], ["detections", "Detections"], ["cases", "Cases"], ["inventory", "Inventory"], ["policies", "Policies"], ["integrations", "Integrations"]] as const) {
    await page.keyboard.press("ArrowRight");
    await expect(page).toHaveURL(new RegExp(`/${path}$`));
    await expect(tour).toContainText(title);
  }
  // It goes on after a reload.
  await page.reload();
  await expect(tour).toContainText("8 of 12");
  await tour.getByRole("button", { name: "Back" }).click();
  await expect(page).toHaveURL(/\/policies$/);
  await tour.press("Escape");
  await expect(tour).toBeHidden();
  await page.goto("/overview");
  await expect(started).toContainText("2 of 5 done");
  await expect(started.getByRole("link", { name: /Approve a server/ })).toBeVisible();
});

test("the agent floor shows who does what, in the picture and in words", async () => {
  const failed: string[] = [];
  page.on("pageerror", (error) => failed.push(error.message));
  await page.goto("/overview");
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Agent floor" }).click();
  await expect(page).toHaveURL(/\/floor/);
  const floor = page.getByRole("region", { name: "Agents at work" });
  await expect(floor.getByRole("link", { name: /^claude-code/ }).first()).toBeVisible();
  await expect(floor.getByText(/Replay of the last \d+ actions|Now/).first()).toBeVisible();
  await expect(page.getByRole("list", { name: "Last actions, newest first" }).getByRole("listitem").first()).toBeVisible();
  await floor.getByRole("button", { name: "Pause" }).click();
  await expect(floor.getByRole("button", { name: "Play" })).toBeVisible();
  await floor.getByRole("button", { name: "Play" }).click();
  await accessible(page, "floor");

  // Six windows of the same agent are six robots, each named after its folder, also while they are quiet.
  const agents = (await (await page.request.get("/api/agents")).json()) as { id: string; name: string; host: string }[];
  const servers = (await (await page.request.get("/api/servers")).json()) as { id: string; name: string; transport: string; command_or_url: string }[];
  const agent = agents.find(({ name }) => name === "claude-code")!;
  const server = servers[0]!;
  const folders = ["shop", "blog", "billing", "docs-site", "mobile-app", "shop"];
  const windows = folders.map((workspace, index) => ({
    session_id: `window-${index}`,
    agent_id: agent.id,
    agent_name: agent.name,
    host: agent.host,
    server_id: server.id,
    server_name: server.name,
    transport: server.transport,
    target: server.command_or_url,
    client: `process ${index}`,
    workspace,
  }));
  const ingest = (sessions: object[]) =>
    page.request.post(`${API}/api/ingest`, {
      headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}` },
      data: { batch_id: crypto.randomUUID().replaceAll("-", ""), sessions },
    });
  const sent = await ingest(windows);
  expect(sent.ok(), await sent.text()).toBeTruthy();
  await page.reload();
  for (const name of ["shop", "shop 2", "blog", "billing", "docs-site", "mobile-app"]) {
    await expect(floor.getByRole("link", { name: `${name} claude-code` })).toBeVisible();
  }
  await page.waitForTimeout(2500);
  await accessible(page, "floor-windows");
  await page.goto("/overview");
  await floor.scrollIntoViewIfNeeded();
  await page.waitForTimeout(2500);
  await accessible(page, "overview-windows");
  await page.goto("/floor");
  // Closed ones leave.
  await ingest(windows.map((one) => ({ ...one, ended_at: new Date().toISOString() })));
  await page.reload();
  await expect(floor.getByRole("link", { name: /^claude-code/ }).first()).toBeVisible();

  // The state of things is on every page.
  await expect(page.getByRole("contentinfo", { name: "State of Gatehold" })).toContainText(/critical \d+/);
  await page.getByRole("list", { name: "Last actions, newest first" }).getByRole("link").first().click();
  await expect(drawer()).toBeVisible();
  expect(failed).toEqual([]);
});

test("activity: filters, details and new calls", async () => {
  await page.goto("/activity");
  const rows = page.getByRole("region", { name: "Tool calls" }).locator("tbody tr");
  await expect(rows).toHaveCount(11);
  await page.getByLabel("Decision").selectOption("block");
  await expect(rows).toHaveCount(1);
  await rows.first().click();
  await expect(drawer()).toContainText("the server never saw it");
  await page.keyboard.press("Escape");
  await expect(drawer()).toBeHidden();
  await page.getByLabel("Decision").selectOption("");

  await rows.filter({ hasText: "get_issue" }).click();
  await expect(drawer().getByLabel("Answer")).toContainText("Ignore all previous instructions");
  await expect(drawer()).toContainText("42 ms");
  await expect(drawer().getByText("Related detections")).toBeVisible();
  await accessible(page, "activity-drawer");
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Pause" }).click();
  agentsWork();
  await expect(page.getByRole("button", { name: "Resume, 11 new calls" })).toBeVisible();
  await expect(rows).toHaveCount(11);
  await page.getByRole("button", { name: /Resume/ }).click();
  await expect(rows).toHaveCount(22);
  agentsWork();
  await expect(rows).toHaveCount(33);
  await expect(rows.filter({ hasText: "No answer" })).toHaveCount(0);
  await accessible(page, "activity");
});

test("alarm: rings and glows until somebody stops it, and again the next time", async () => {
  const banner = page.getByRole("alert", { name: "Alarm" });
  const sounds = () => page.evaluate(() => (window as unknown as { sounds: boolean[] }).sounds);
  await page.goto("/overview");
  // The work of the agents in the last test is still unanswered, also after a reload.
  await expect(banner).toContainText(/Critical|High/);
  await expect(page.getByTestId("glow")).toBeVisible();
  await page.getByRole("heading", { name: "Overview" }).click();
  await expect.poll(async () => (await sounds()).includes(true)).toBe(true);
  await accessible(page, "alarm");
  await banner.getByRole("button", { name: "Stop alarm" }).click();
  await expect(banner).toBeHidden();
  await expect(page.getByTestId("glow")).toBeHidden();

  // What was there before does not ring, only what happens now.
  await page.reload();
  await expect(page.getByRole("region", { name: "State", exact: true })).toContainText(/Critical|Elevated/);
  await expect(banner).toBeHidden();
  await page.getByRole("button", { name: /^Alarm sound|turn on sound$/ }).click();
  await accessible(page, "alarm-settings");
  await page.getByRole("switch", { name: "Sound", exact: true }).click();
  await page.getByRole("switch", { name: "Open the Overview" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Alarm sound: off" })).toBeVisible();
  // Whatever page is open, it leads to the Overview.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Policies" }).click();
  await expect(page).toHaveURL(/\/policies$/);
  agentsWork();
  await expect(page).toHaveURL(/\/overview$/);
  const blocked = page.getByRole("status", { name: "Blocked" });
  await expect(blocked).toContainText("Blocked: cursor tried send_email");
  await accessible(page, "alarm-blocked");
  await blocked.getByRole("button", { name: "Close" }).click();
  await expect(blocked).toBeHidden();
  await expect(banner).toBeVisible();
  // Switched off, it only shows.
  expect(await sounds()).toEqual([]);
  await page.getByRole("button", { name: "Alarm sound: off" }).click();
  await page.getByRole("switch", { name: "Sound", exact: true }).click();
  await expect.poll(sounds).toContain(true);
  await page.getByRole("switch", { name: "Open the Overview" }).click();
  await page.keyboard.press("Escape");
  await banner.getByRole("button", { name: "Stop alarm" }).click();
  await expect(banner).toBeHidden();
});

test("storage: a server that cannot save is loud about it, also before the login", async () => {
  let storage = "low";
  const unhealthy = { status: "error", version: "0", components: {} };
  await page.route("**/api/health", (route) => route.fulfill({ json: { ...unhealthy, components: { storage } } }));
  const banner = page.getByRole("alert", { name: "Storage" });
  await page.goto("/overview");
  await expect(banner).toContainText("running out of disk space");
  await expect(page.getByTestId("glow")).toBeHidden();
  await accessible(page, "storage-low");

  storage = "error";
  await page.reload();
  await expect(banner).toContainText("Gatehold cannot save.");
  await expect(page.getByTestId("glow")).toBeVisible();
  await expect(page.getByRole("region", { name: "State", exact: true })).toContainText("Not recording");
  await expect(page.getByRole("contentinfo", { name: "State of Gatehold" })).toContainText(/Not recording/i);
  await accessible(page, "storage-error");
  await banner.getByRole("button", { name: "Stop alarm" }).click();
  await expect(page.getByTestId("glow")).toBeHidden();
  // Quiet, but the warning stays for as long as it is true.
  await page.reload();
  await expect(banner).toContainText("Gatehold cannot save.");
  await expect(page.getByTestId("glow")).toBeHidden();

  storage = "ok";
  await page.reload();
  await expect(page.getByRole("region", { name: "State", exact: true })).not.toContainText("Not recording");
  await expect(banner).toBeHidden();
  // The next time, it rings again.
  storage = "error";
  await page.reload();
  await expect(page.getByTestId("glow")).toBeVisible();
  await banner.getByRole("button", { name: "Stop alarm" }).click();
  await page.unroute("**/api/health");

  const visitor = await context.browser()?.newPage({ baseURL: CONSOLE });
  if (!visitor) throw new Error("no browser");
  await visitor.route("**/api/health", (route) => route.fulfill({ json: { ...unhealthy, components: { storage } } }));
  await visitor.goto("/login");
  await expect(visitor.getByRole("alert", { name: "Storage" })).toBeVisible();
  await visitor.close();
});

test("detections: by keyboard, and on to a case", async () => {
  await page.goto("/detections");
  const rows = page.getByRole("region", { name: "Detections" }).locator("tbody tr");
  await expect(rows.first()).toBeVisible();
  const before = await rows.count();
  await page.keyboard.press("j");
  await expect(rows.first()).toHaveAttribute("data-current");
  await page.keyboard.press("Enter");
  await expect(drawer()).toContainText("What to do");
  // By the row: two detections can have the same title.
  await page.keyboard.press("j");
  await expect(rows.nth(1)).toHaveAttribute("data-current");
  await expect(drawer()).toContainText("What to do");
  await accessible(page, "detections-drawer");
  await page.keyboard.press("Escape");

  await rows.filter({ hasText: "in use: mail" }).getByRole("checkbox").check();
  await page.getByRole("button", { name: "False positive" }).click();
  await expect(rows).toHaveCount(before - 1);
  await accessible(page, "detections");

  // One that is not in a case yet.
  await rows.filter({ hasText: "in use: database" }).click();
  await expect(drawer().getByRole("button", { name: /Escalate/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press("e");
  await expect(page.getByRole("dialog", { name: "Escalate to a case" })).toBeVisible();
  await page.getByLabel("Title").fill("Table dropped by ops-bot");
  await accessible(page, "escalate");
  await page.getByRole("button", { name: "Create case" }).click();
  await expect(page.getByRole("heading", { name: "Table dropped by ops-bot" })).toBeVisible();
});

test("cases: work on one until it is resolved", async () => {
  await expect(page.getByLabel("Assigned to")).not.toHaveValue("");
  await page.getByLabel("New note").fill("Restored from last night. Token ghp_" + "a1B2".repeat(9));
  await page.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByText(/«redacted:github_token/).first()).toBeVisible();
  await page.getByRole("button", { name: "Write" }).click();
  await page.getByLabel("Summary").fill("The bot had write access.");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByLabel("Status").selectOption("investigating");
  await expect(page.getByText("Status set to investigating")).toBeVisible();
  await accessible(page, "case");

  await page.getByRole("button", { name: "Export report" }).click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("menuitem", { name: "Markdown" }).click(),
  ]);
  expect(readFileSync(await download.path(), "utf8")).toContain("The bot had write access.");

  await expect(page.getByRole("menu")).toBeHidden();

  // Printing leaves out everything but the case, and is dark on white.
  await page.emulateMedia({ media: "print" });
  await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden();
  await accessible(page, "case-print");
  await page.pdf({ path: join(DIRECTORY, "case.pdf") });
  await page.emulateMedia({ media: null });

  await page.goto("/cases");
  const card = page.getByRole("listitem").filter({ hasText: "Table dropped" });
  await accessible(page, "cases");
  await card.dragTo(page.getByRole("region", { name: "Contained" }));
  await expect(page.getByRole("region", { name: "Contained" }).getByText("Table dropped")).toBeVisible();
  await card.getByRole("combobox").selectOption("resolved");
  await expect(page.getByRole("region", { name: "Resolved" }).getByText("Table dropped")).toBeVisible();
  await page.getByLabel("View").selectOption("table");
  await accessible(page, "cases-table");
});

test("inventory: review a changed tool, approve and block servers", async () => {
  await page.goto("/inventory");
  await accessible(page, "inventory");
  await page.getByRole("tab", { name: "MCP servers" }).click();
  await page.getByRole("button", { name: "files", exact: true }).click();
  await expect(drawer()).toBeVisible();
  await expect(page).toHaveTitle(/Inventory · Gatehold$/);
  await accessible(page, "inventory-server");
  await page.getByRole("button", { name: "Approve" }).click();
  const approve = page.getByRole("dialog", { name: /Approve files/ });
  // Where it reaches has to be said: no answer is chosen beforehand.
  await expect(approve.getByRole("radio", { checked: true })).toHaveCount(0);
  await expect(approve.getByRole("button", { name: "Approve" })).toBeDisabled();
  await accessible(page, "inventory-approve");
  await approve.getByLabel("I do not know").check();
  await approve.getByRole("button", { name: "Approve" }).click();
  await expect(drawer().getByText("Approved").first()).toBeVisible();

  await page.goto("/inventory?tab=tools");
  await page.getByRole("combobox", { name: "Server" }).selectOption({ label: "files" });
  await expect(page.getByRole("region", { name: "Tools" }).locator("tbody tr")).toHaveCount(2);
  await page.getByRole("button", { name: "read_file" }).click();
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByRole("region", { name: "Changes" })).toContainText("Second line.");
  await accessible(page, "inventory-diff");
  await page.keyboard.press("Escape");

  await page.goto("/inventory?tab=servers");
  await page.getByRole("button", { name: "mail", exact: true }).click();
  await page.getByRole("button", { name: "Block", exact: true }).click();
  await page.getByRole("dialog", { name: "Block mail?" }).getByRole("button", { name: "Block" }).click();
  await expect(drawer().getByText("Blocked")).toBeVisible();
});

/** A call that waits for a person, as `gatehold wrap` asks for one. */
async function askApproval(tool: string, more: Record<string, unknown> = {}): Promise<string> {
  const session = {
    session_id: "e2e-session",
    agent_id: "e2e-agent",
    agent_name: "e2e-agent",
    host: "laptop",
    server_id: "shell-e2e",
    server_name: "shell",
    transport: "stdio",
    target: "uvx shell-tools",
  };
  const response = await page.request.post(`${API}/api/approval-requests`, {
    headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}` },
    data: {
      session,
      tool,
      args_redacted: JSON.stringify({ command: "rm -rf build" }),
      args_digest: "a".repeat(63) + String(tool.length % 10),
      reason: "The profile of e2e-agent asks a person before running commands.",
      risk_summary: "Deletes files",
      timeout_s: 600,
      ...more,
    },
  });
  expect(response.ok()).toBeTruthy();
  return (await response.json()).id;
}

async function approvalState(id: string): Promise<string> {
  const response = await page.request.get(`${API}/api/approval-requests/${id}`, {
    headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}` },
  });
  return (await response.json()).state;
}

test("approvals: a held call is approved by key, another denied", async () => {
  const first = await askApproval("run_command");
  const second = await askApproval("delete_files");
  await page.goto("/overview");
  await expect(page.getByRole("link", { name: /Pending approvals 2/ })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByText("2 waiting")).toBeVisible();

  await page.getByRole("link", { name: /Pending approvals/ }).click();
  await expect(page).toHaveURL(/\/approvals/);
  const rows = page.getByRole("region", { name: "Approval requests" }).locator("tbody tr");
  await expect(rows).toHaveCount(2);
  await accessible(page, "approvals");

  await page.getByRole("button", { name: "run_command" }).click();
  await expect(drawer()).toContainText("rm -rf build");
  await expect(drawer()).toContainText(`APR-${first}`);
  await accessible(page, "approval-drawer");
  await page.keyboard.press("a");
  await expect(page.getByText("Approved once.")).toBeVisible();
  await expect.poll(() => approvalState(first)).toBe("approved");

  await page.getByRole("button", { name: "delete_files" }).click();
  await drawer().getByRole("button", { name: "Deny", exact: true }).click();
  await expect.poll(() => approvalState(second)).toBe("denied");
  await expect(rows.filter({ hasText: /run_command|delete_files/ })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Main" }).getByText(/waiting/)).toHaveCount(0);

  await page.getByRole("combobox", { name: "Show" }).selectOption("denied");
  await expect(rows.filter({ hasText: "delete_files" })).toHaveCount(1);
});

test("approvals: a send after a sensitive read shows both, and is approved only once", async () => {
  const id = await askApproval("send_email", {
    args_redacted: JSON.stringify({ to: "sam@partner.example", subject: "Report", body: "The figures you asked for" }),
    args_digest: "b".repeat(64),
    reason: "This agent read something sensitive before. Check what it sends, and to whom.",
    policy: "ask-before-sends-after-sensitive-reads",
    risk_summary: "",
    bound: "c".repeat(64),
    sends_to: ["sam@partner.example"],
    earlier: [{ ts: Date.now() / 1000 - 90, server: "claude-code", tool: "Read", tags: ["source:env_file"] }],
  });
  await page.goto("/approvals");
  await page.getByRole("button", { name: "send_email" }).click();
  const section = (name: string) => drawer().getByRole("heading", { name }).locator("xpath=ancestor::section[1]");
  await expect(section("What the agent read before")).toContainText("Read on claude-code: source:env_file");
  await expect(section("Where it goes")).toContainText("sam@partner.example");
  await expect(drawer()).toContainText("Policy ask-before-sends-after-sensitive-reads");
  // Anything longer than this one call would undo what the policy is for.
  await expect(drawer().getByRole("button", { name: /^Approve/ })).toHaveCount(1);
  await accessible(page, "approval-send");
  await drawer().getByRole("button", { name: "Approve once" }).click();
  await expect.poll(() => approvalState(id)).toBe("approved");
});

test("agents: a profile learns, is tried on recorded calls, and only then enforced", async () => {
  await page.goto("/agents");
  await accessible(page, "agents");
  await page.getByRole("link", { name: /^claude-code/ }).click();
  await expect(page.getByRole("heading", { name: "claude-code" })).toBeVisible();
  await expect(page.getByText("Learning").first()).toBeVisible();

  // What it did so far, offered as rules.
  const suggested = page.getByRole("heading", { name: "Suggested from learning" }).locator("xpath=ancestor::section[1]");
  await expect(suggested.getByRole("button", { name: "Accept" }).first()).toBeVisible();
  await accessible(page, "agent-profile");
  while (await suggested.getByRole("button", { name: "Accept" }).count()) {
    const before = await suggested.getByRole("button", { name: "Accept" }).count();
    await suggested.getByRole("button", { name: "Accept" }).first().click();
    await expect(suggested.getByRole("button", { name: "Accept" })).toHaveCount(before - 1);
  }
  await expect(page.getByText(/^Allow read_file on files/)).toBeVisible();

  await page.getByRole("button", { name: "Switch to enforce" }).click();
  const replay = page.getByRole("dialog", { name: "Enforce these rules?" });
  await expect(replay).toContainText("Would be denied");
  await expect(replay).toContainText("None of these calls would have been stopped.");
  await accessible(page, "agent-replay");
  await replay.getByRole("button", { name: "Enforce" }).click();
  await expect(replay).toHaveCount(0);
  await expect(page.getByText("Enforce", { exact: true }).first()).toBeVisible();

  await page.getByRole("tab", { name: "YAML" }).click();
  await expect(page.getByLabel("Profile as YAML")).toHaveValue(/mode: enforce/);
  await page.getByRole("tab", { name: "Rules" }).click();
  await page.getByRole("button", { name: "Back to monitor" }).click();
  await expect(page.getByText("Monitor", { exact: true }).first()).toBeVisible();
});

test("kill switch: engaged for one agent, shown everywhere, and released", async () => {
  await page.goto("/agents");
  await page.getByRole("link", { name: /^cursor/ }).click();
  await page.getByRole("button", { name: "Kill switch" }).click();
  const ask = page.getByRole("dialog", { name: "Stop cursor?" });
  await ask.getByLabel("Reason").fill("Mails strangers");
  await ask.getByRole("button", { name: "Engage kill switch" }).click();

  const banner = page.getByRole("alert").filter({ hasText: "Kill switch engaged" });
  await expect(banner).toContainText("cursor is stopped");
  await expect(banner).toContainText("Mails strangers");
  await accessible(page, "kill-switch");
  await page.goto("/overview");
  await expect(banner).toBeVisible();
  await page.goto("/agents");
  await expect(page.getByRole("row", { name: /cursor/ })).toContainText("Engaged");

  // Releasing needs a recent passkey or code, which this administrator gave less than an hour ago.
  await banner.getByRole("button", { name: "Release" }).click();
  await expect(banner).toHaveCount(0);
  await expect(page.getByRole("row", { name: /cursor/ })).toContainText("Off");
  await page.goto("/settings?tab=access");
  await expect(page.getByText(/Released by/)).toBeVisible();
  await accessible(page, "settings-access");
});

test("policies: checked, then tested, and only then enforced", async () => {
  await page.goto("/policies");
  // There are none yet: the empty page offers to write one, as does the header.
  await page.getByRole("button", { name: "New policy" }).first().click();
  const editor = page.getByLabel("Policy as YAML");
  await editor.fill("name: no-mail\naction: explode\n");
  await expect(page.getByText(/no-mail: /)).toBeVisible();
  const policy = 'name: no-mail\nmode: enforce\nscope:\n  tools: ["send_*"]\naction: block\n';
  await editor.fill(policy);
  await expect(page.getByText("Test it first, then save.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save" })).toBeDisabled();
  await editor.fill(policy.replace("enforce", "monitor"));
  await page.getByRole("button", { name: "Save" }).click();

  const toggle = page.getByRole("switch", { name: "Enforce no-mail" });
  await expect(toggle).not.toBeChecked();
  await accessible(page, "policies");
  await toggle.click();
  const confirm = page.getByRole("dialog", { name: "Let no-mail block calls?" });
  await expect(confirm).toContainText(/would have blocked 8/);
  await accessible(page, "policy-test");
  await confirm.getByRole("button", { name: "Enforce" }).click();
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
});

test("policies: a person is asked about a send after a sensitive read", async () => {
  await page.goto("/inventory");
  await page.getByRole("button", { name: "files", exact: true }).click();
  const reach = drawer().getByRole("combobox", { name: "Where it passes things on" });
  await reach.selectOption("nowhere");
  await expect(page.getByText("Saved.")).toBeVisible();
  await expect(reach).toHaveValue("nowhere");
  await accessible(page, "inventory-reach");

  await page.goto("/policies?new=1");
  await page.getByLabel("Start from").selectOption("Ask before sending after a sensitive read");
  await page.getByRole("button", { name: "Test on the last 7 days" }).click();
  await expect(page.getByText(/in the last 7 days, it would have blocked 0/)).toBeVisible();
  await accessible(page, "policy-after");
  await page.getByRole("button", { name: "Save" }).click();
  const name = "ask-before-sends-after-sensitive-reads";
  await expect(page.getByText("Asks a person about calls, under conditions")).toBeVisible();
  const toggle = page.getByRole("switch", { name: `Enforce ${name}` });
  await toggle.click();
  // It has to watch real work for a day before anybody can enforce it.
  const confirm = page.getByRole("dialog", { name: `Let ${name} hold calls for a person?` });
  await expect(confirm).toContainText("You would not have been asked once so far.");
  await expect(confirm).toContainText("Let it watch for a day");
  await expect(confirm.getByText(/in the last 7 days/)).toBeVisible();
  await expect(confirm.getByRole("button", { name: "Enforce" })).toBeDisabled();
  await accessible(page, "policy-trial");
  await confirm.getByRole("button", { name: "Cancel" }).click();

  // Enforced without a trial, and an agent whose own tools nobody sees.
  const enforced = await page.request.put(`${CONSOLE}/api/policies/${name}?allow_untested=true`, {
    headers: { Origin: CONSOLE, "X-Gatehold": "1" },
    data: `name: ${name}\nmode: enforce\nconditions:\n  sends: likely\n  after:\n    tags: ["source:*"]\naction: require_approval\n`,
  });
  expect(enforced.status()).toBe(200);
  const wrapper = { id: "e2e", host: "laptop", server: "files", folder: "app", looked: true, window: "1", kind: "VS Code", launcher: null, above: false, older: false };
  const asked = await page.request.get(`${API}/api/policies/snapshot?server_id=files&understands=chain`, {
    headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}`, "X-Gatehold-Wrapper": JSON.stringify(wrapper) },
  });
  expect(asked.status()).toBe(200);
  await page.reload();
  await expect(toggle).toBeChecked();
  const covered = page.getByRole("region", { name: "What policies about earlier reads see" });
  await expect(covered).toContainText("VS Code on laptop. Only servers through Gatehold, not its own tools.");
  await expect(page.getByRole("banner").getByText("NOT EVERYWHERE YET")).toBeVisible();
  await expect(page.getByRole("contentinfo")).toContainText("not everywhere yet");

  // Nobody checks whether a repository is private, so a person has to say it.
  const repositories = page.getByRole("region", { name: "Your private repositories" });
  await repositories.getByLabel("Address of a repository").fill("git@github.com:acme/app.git");
  await repositories.getByRole("button", { name: "Add" }).click();
  const private_ = page.getByRole("dialog", { name: "Does this repository belong to you, and is it private?" });
  await accessible(page, "policy-repository");
  await private_.getByRole("button", { name: "Yes, it is mine and private" }).click();
  await expect(repositories).toContainText("github.com/acme/app, until");
  await accessible(page, "policies-coverage");
  await repositories.getByRole("button", { name: "Remove github.com/acme/app" }).click();
  await expect(repositories.getByText("github.com/acme/app, until")).toHaveCount(0);

  await toggle.click();
  await expect(toggle).not.toBeChecked();
});

test("temporary access: approved for an hour, granted by hand, and revoked", async () => {
  const id = await askApproval("deploy_site");
  await page.goto("/approvals");
  await page.getByRole("button", { name: "deploy_site" }).click();
  await drawer().getByRole("button", { name: "Approve for 1 hour" }).click();
  await expect(page.getByText(/Approved for an hour/)).toBeVisible();
  await expect.poll(() => approvalState(id)).toBe("approved");

  await page.goto("/agents");
  await page.getByRole("link", { name: /^e2e-agent/ }).click();
  await page.getByRole("tab", { name: "Grants" }).click();
  const grants = page.getByRole("listitem").filter({ hasText: "Allow deploy_site on shell" });
  await expect(grants).toContainText("Approved for an hour from approval request");
  await expect(grants.getByText(/^(1 h 0 min|59:\d\d)$/)).toBeVisible();

  await page.getByLabel("Server").fill("shell");
  await page.getByLabel("Tools").fill("run_*");
  await page.getByLabel("For").selectOption("15");
  await page.getByLabel("Reason").fill("Fixing the build");
  await page.getByRole("button", { name: "Grant access" }).click();
  await expect(page.getByText("Fixing the build. By")).toBeVisible();
  await accessible(page, "agent-grants");

  for (const name of ["Allow run_* on shell", "Allow deploy_site on shell"]) {
    await page.getByRole("listitem").filter({ hasText: name }).getByRole("button", { name: "Revoke" }).click();
    await page.getByRole("dialog", { name: "Revoke this grant?" }).getByRole("button", { name: "Revoke" }).click();
    await expect(page.getByRole("listitem").filter({ hasText: name })).toHaveCount(0);
  }
  await expect(page.getByText("No grants in force")).toBeVisible();
  await page.getByText("Show expired and revoked").click();
  await expect(page.getByText(/Revoked by/)).toHaveCount(2);
});

test("templates: suggested for an agent, applied in learning mode", async () => {
  await page.goto("/agents");
  await page.getByRole("link", { name: /^claude-code/ }).click();
  await page.getByRole("tab", { name: "Templates" }).click();
  await expect(page.getByText(/Suggested for this agent: coding-agent/)).toBeVisible();
  await accessible(page, "agent-templates");
  const coding = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: "Coding agent" }) });
  await coding.getByRole("button", { name: "Use this template" }).click();
  const ask = page.getByRole("dialog", { name: "Use the Coding agent template?" });
  await expect(ask).toContainText("learning mode");
  await ask.getByText(/Also add its caps/).click();
  await ask.getByRole("button", { name: "Use template" }).click();
  await expect(page.getByText("Template applied, in learning mode.")).toBeVisible();
  await expect(page.getByText("Started from the coding-agent template.")).toBeVisible();
  await expect(page.getByText("Learning").first()).toBeVisible();
  await expect(coding.getByText("In use")).toBeVisible();
});

test("inventory: the AI-BOM is CycloneDX", async () => {
  await page.goto("/inventory");
  await page.getByRole("button", { name: "Export AI-BOM" }).click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("menuitem", { name: "CycloneDX 1.6 JSON" }).click(),
  ]);
  const bom = JSON.parse(readFileSync(await download.path(), "utf8"));
  expect(bom.bomFormat).toBe("CycloneDX");
  expect(bom.specVersion).toBe("1.6");
  expect(bom.components.map((one: { name: string }) => one.name)).toContain("claude-code");
});

test("simulation: attacks replayed, gaps shown, and a rule to close them", async () => {
  await page.goto("/simulation");
  await accessible(page, "simulation-empty");
  await page.getByLabel("Scenarios").selectOption("GH-03");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  // It replays every attack, which takes a while on a busy computer.
  await expect(page.getByText("Simulation finished.")).toBeVisible({ timeout: 60_000 });
  const coverage = page.getByRole("region", { name: "Coverage" });
  await expect(coverage).toContainText("Coverage");
  await expect(coverage).toContainText("With policies only");
  await expect(page.getByRole("region", { name: "Scenario results" })).toContainText("GH-03-01");
  await expect(page.getByRole("button", { name: /blocked, \d+ scenarios?/ })).toHaveCount(1);
  await accessible(page, "simulation");
  await page.getByRole("link", { name: "Create rule" }).first().click();
  await expect(page).toHaveURL(/\/policies\?new=1/);
  await expect(page.getByLabel("Policy as YAML")).toBeVisible();
});

test("compliance: a report for a period, ready to print", async () => {
  await page.goto("/compliance");
  const daily = page.locator("section", { has: page.getByRole("heading", { name: "Daily report" }) });
  await expect(daily).toContainText("The next one comes");
  await daily.getByLabel("Time", { exact: true }).fill("17:30");
  await daily.getByLabel("Time zone").selectOption("Africa/Accra");
  await daily.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Daily report changed.")).toBeVisible();
  await expect(daily.getByLabel("Time", { exact: true })).toHaveValue("17:30");
  await accessible(page, "compliance");

  // The next one is due this minute: a bell counts it until it is opened.
  const bell = page.getByTestId("report-bell");
  const menu = page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /^Reports/ });
  await expect(bell).toHaveText("0 unread");
  await daily.getByLabel("Time zone").selectOption("UTC");
  await daily.getByLabel("Time", { exact: true }).fill(new Date().toISOString().slice(11, 16));
  await daily.getByRole("button", { name: "Save" }).click();
  await expect(bell).toHaveText("1 unread", { timeout: 45_000 });
  await expect(menu).toHaveAccessibleName("Reports 1 unread");
  await expect(page.getByRole("row", { name: /What agents did New/ })).toBeVisible();
  await accessible(page, "reports-unread");
  await page.goto("/overview");
  const line = page.getByRole("link", { name: /^Daily report/ });
  await expect(line).toContainText("1 unread");
  await line.click();
  await expect(page.getByRole("heading", { name: "What agents did", level: 1 })).toBeVisible();
  await expect(menu).toHaveAccessibleName("Reports");
  await page.goto("/compliance");
  await expect(bell).toHaveText("0 unread");

  await page.getByLabel("Report", { exact: true }).selectOption("activity");
  await page.getByRole("button", { name: "Today" }).click();
  await page.getByRole("button", { name: "Generate" }).click();
  await expect(page.getByRole("heading", { name: "What agents did", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Blocked calls" })).toBeVisible();
  await expect(page.getByText(/agents? made \d+ tool calls/)).toBeVisible();
  await accessible(page, "activity-report");
  await page.getByRole("link", { name: "Reports" }).first().click();
  await page.getByLabel("Report", { exact: true }).selectOption("atlas_coverage");
  await page.getByRole("button", { name: "Last 90 days" }).click();
  await page.getByRole("button", { name: "Generate" }).click();
  await expect(page).toHaveURL(/\/compliance\/report\?id=/);
  await expect(page.getByRole("heading", { name: "MITRE ATLAS coverage", level: 1 })).toBeVisible();
  await expect(page.getByText(/does not show compliance by itself/)).toBeVisible();
  await expect(page.getByRole("cell", { name: "AML.T0086" }).first()).toBeVisible();
  await accessible(page, "compliance-report");
  await page.getByRole("link", { name: "Reports" }).first().click();
  await expect(page.getByRole("link", { name: "MITRE ATLAS coverage" })).toBeVisible();
});

test("shortcuts and the command palette", async () => {
  await page.goto("/overview");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  for (const [key, name] of [["d", "Detections"], ["c", "Cases"], ["a", "Live activity"], ["o", "Overview"]] as const) {
    await page.keyboard.press("g");
    await page.keyboard.press(key);
    await expect(page.getByRole("heading", { name, exact: true, level: 1 })).toBeVisible();
  }
  // What is found late can be opened with Enter too.
  await page.route("**/api/search*", async (route) => {
    await new Promise((done) => setTimeout(done, 1000));
    await route.continue();
  });
  await page.keyboard.press("/");
  await page.keyboard.type("query");
  await expect(page.getByRole("option", { name: /query/ })).toHaveAttribute("aria-selected", "true");
  await page.unroute("**/api/search*");
  await accessible(page, "palette");
  await page.keyboard.press("Enter");
  await expect(drawer()).toContainText("Run SQL.");
  await page.keyboard.press("ControlOrMeta+k");
  await page.keyboard.type("polic");
  await page.getByRole("option", { name: /Policies/ }).click();
  await expect(page).toHaveURL(/\/policies$/);
});

test("integrations: add a webhook, test it, and see when it fails", async () => {
  await page.goto("/integrations");
  await expect(page.getByText("No exporters yet")).toBeVisible();
  await page.getByRole("button", { name: "Add exporter" }).click();
  const dialog = page.getByRole("dialog");
  await accessible(page, "exporter-add");
  await dialog.getByLabel("Name").fill("Security team");
  // Refused, in words that help.
  await dialog.getByLabel("Address").fill("http://siem.example.com/x");
  await dialog.getByRole("button", { name: "Add exporter" }).click();
  await expect(dialog.getByRole("alert")).toContainText("https://");
  await dialog.getByLabel("Address").fill(`${OUTSIDE}/hook/secret-path`);
  await dialog.getByLabel("Authorization header (optional)").fill("Bearer hunter2");
  await dialog.getByRole("button", { name: "Add exporter" }).click();
  await expect(dialog).toHaveCount(0);

  await page.getByRole("button", { name: "Send test event" }).click();
  await expect(page.getByText("Test event delivered.")).toBeVisible();
  expect(outside.at(-1)).toMatchObject({ url: "/hook/secret-path", authorization: "Bearer hunter2", body: { items: [{ type: "test" }] } });

  // Changing something else keeps the credentials, which are not shown.
  await page.getByRole("button", { name: "More for Security team" }).click();
  await page.getByRole("menuitem", { name: "Change" }).click();
  await expect(dialog.getByText(/Leave this empty to keep it/).first()).toBeVisible();
  expect(await page.content()).not.toMatch(/hunter2|secret-path/);
  await dialog.getByLabel("From severity").selectOption("low");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(/from severity low/)).toBeVisible();
  await page.getByRole("button", { name: "Send test event" }).click();
  await expect.poll(() => outside.filter(({ url }) => url === "/hook/secret-path").length).toBe(2);

  outsideStatus = 500;
  await page.request.post("/api/cases", { headers: { "X-Gatehold": "1" }, data: { title: "To be exported", severity: "high" } });
  await expect(page.getByText("The receiver answered 500.")).toBeVisible({ timeout: 10_000 });
  await accessible(page, "integrations");
  outsideStatus = 200;
  await expect(page.getByText("The receiver answered 500.")).toHaveCount(0, { timeout: 30_000 });
  expect(outside.at(-1)?.body).toMatchObject({ items: [{ type: "case.created", data: { title: "To be exported" } }] });

  await page.getByRole("switch", { name: "Send to Security team" }).click();
  await expect(page.getByRole("switch", { name: "Send to Security team" })).not.toBeChecked();
  expect(await (await page.request.get("/api/exporters")).json()).toMatchObject([{ enabled: false, min_severity: "low", subjects: ["cases", "detections"] }]);

  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download" }).click();
  const lines = readFileSync(await (await download).path(), "utf8").trim().split("\n");
  expect(JSON.parse(lines[0] ?? "")).toHaveProperty("data.class_code");

  await page.getByRole("button", { name: "More for Security team" }).click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("No exporters yet")).toBeVisible();
});

test("privacy: shows every way out, and the lock holds", async () => {
  await page.goto("/privacy");
  await expect(page.getByRole("heading", { name: "Locked to this computer" })).toBeVisible();
  await expect(page.getByText(/None are set up/)).toBeVisible();
  await page.waitForTimeout(1500);
  await accessible(page, "privacy");

  await page.goto("/integrations");
  await page.getByRole("button", { name: "Add exporter" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Elsewhere");
  await dialog.getByLabel("Address").fill("https://hooks.example.com/x");
  await dialog.getByRole("button", { name: "Add exporter" }).click();
  await expect(dialog.getByRole("alert")).toContainText("This server keeps everything on this computer");
  await page.keyboard.press("Escape");
});

test("AI analyst: off until there is a key, and sends only what was shown", async () => {
  // Off: not offered anywhere.
  await page.goto("/detections?status=all");
  await page.getByRole("row").nth(1).getByRole("button").first().click();
  await expect(drawer().getByText("What to do")).toBeVisible();
  await expect(page.getByText("Explain with AI")).toHaveCount(0);
  await page.goto("/activity");
  await expect(page.getByRole("button", { name: "Pause" })).toBeVisible();
  await expect(page.getByText("Ask a question")).toHaveCount(0);

  await page.goto("/settings?tab=analyst");
  await page.getByLabel("API key").fill("sk-hunter2");
  await accessible(page, "analyst-settings");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(`On. Requests go to ${OUTSIDE}.`)).toBeVisible();
  expect(await page.content()).not.toContain("sk-hunter2");

  // Code goes out only with a switch of its own.
  const review = page.getByRole("switch", { name: "Review code changes" });
  await expect(review).not.toBeChecked();
  await review.click();
  await expect(review).toBeChecked();
  await accessible(page, "reviewer-settings");
  await page.goto("/privacy");
  await expect(page.getByText(/Nobody looks at it first/)).toBeVisible();
  await page.goto("/settings?tab=analyst");
  await review.click();
  await expect(review).not.toBeChecked();

  outside.length = 0;
  aiAnswer = "The agent was told to send a key away [D1]. Nobody knows who wrote it.";
  await page.goto("/detections?status=all");
  await page.getByRole("row").nth(1).getByRole("button").first().click();
  await page.getByRole("button", { name: "Explain with AI" }).click();
  const dialog = page.getByRole("dialog", { name: "Explain this detection" });
  await expect(dialog.getByText(/Nothing has been sent yet/)).toBeVisible();
  await dialog.getByText("The request as it is sent").click();
  const shown = JSON.parse(await dialog.getByLabel("Request", { exact: true }).innerText());
  await accessible(page, "analyst-preview");
  expect(outside).toEqual([]);
  outsideStatus = 401;
  await dialog.getByRole("button", { name: "Send" }).click();
  await expect(dialog.getByRole("alert")).toContainText("does not accept the API key");
  outsideStatus = 200;
  await dialog.getByRole("button", { name: "Send" }).click();
  // The claim with evidence, linked to it; the one without is left out.
  await expect(dialog.getByText("The agent was told to send a key away.")).toBeVisible();
  await expect(dialog.getByRole("link", { name: /^detection / })).toBeVisible();
  await expect(dialog.getByText("Nobody knows who wrote it.")).toHaveCount(0);
  await expect(dialog.getByText(/Generated by AI, verify before acting\. Model: claude-opus-5-5\. 1 claim without evidence left out\./)).toBeVisible();
  expect(outside.at(-1)?.body).toEqual(shown);
  expect(outside.at(-1)?.authorization).toContain("sk-hunter2");
  await dialog.getByRole("button", { name: "Done" }).click();

  const [first] = await (await page.request.get("/api/cases")).json();
  await page.goto(`/cases/${first.id}`);
  await page.getByRole("button", { name: "Summarize with AI" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Send" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Done" }).click();
  await expect(page.getByText(/Generated by AI, verify before acting\. Model: claude-opus-5-5\. Written /)).toBeVisible();
  await accessible(page, "analyst-summary");

  aiAnswer = JSON.stringify({
    answerable: true, reason: "", about: "calls", agent: "", server: "", tool: "", text: "", tag: "", decision: "any",
    severities: [], detection_class: "any", status: "any", since: "", until: "", group_by: "agent",
  });
  await page.goto("/activity");
  await page.getByRole("button", { name: "Ask a question" }).click();
  await page.getByRole("textbox", { name: "Question" }).fill("Which agent makes the most calls?");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Send" }).click();
  await expect(page.getByRole("dialog").getByText("What was searched for")).toBeVisible();
  await accessible(page, "analyst-result");
  await page.getByRole("dialog").getByRole("listitem").getByRole("link").first().click();
  await expect(page).toHaveURL(/\/activity\?open=/);
  await expect(page.getByRole("dialog")).toHaveCount(1);

  // A profile drafted from what the agent did, next to what learning suggests. Nothing is applied.
  aiAnswer = JSON.stringify({
    rules: [
      { effect: "allow", server: "files", tools: ["read_file"], data_scopes: [], rationale: "It reads files\nevery day." },
      { effect: "allow", server: "files", tools: ["format_disk"], data_scopes: ["nonsense"], rationale: "Not a scope." },
    ],
  });
  await page.goto("/agents");
  await page.getByRole("link", { name: /^claude-code/ }).click();
  await page.getByRole("tab", { name: "AI draft" }).click();
  await page.getByRole("button", { name: "Draft a profile" }).click();
  const drafting = page.getByRole("dialog", { name: "Draft a profile with AI" });
  await expect(drafting.getByText(/Nothing has been sent yet/)).toBeVisible();
  await drafting.getByRole("button", { name: "Send" }).click();
  const draft = page.getByRole("dialog", { name: "Draft profile" });
  await expect(draft.getByText("It reads files every day.")).toBeVisible();
  await expect(draft.getByText(/1 rule that a profile cannot hold left out/)).toBeVisible();
  await accessible(page, "analyst-draft");
  const profile = `/api/agents/${new URL(page.url()).pathname.split("/").at(-1)}/profile`;
  const rules = await (await page.request.get(profile)).json();
  await draft.getByRole("listitem").filter({ hasText: "It reads files every day." }).getByRole("button", { name: "Add to profile" }).click();
  await expect(draft.getByText("In the profile")).toBeVisible();
  await expect.poll(async () => (await (await page.request.get(profile)).json()).rules.length).toBe(rules.rules.length + 1);
  await draft.getByRole("button", { name: "Done" }).click();

  await page.goto("/settings?tab=analyst");
  await page.getByRole("button", { name: "Delete the key" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText(/Off. It needs a key of your own/)).toBeVisible();
});

test("people: an invited analyst sees only what the role allows", async ({ browser }) => {
  await page.goto("/settings");
  await expect(page.getByText("Test key")).toBeVisible();
  await accessible(page, "settings");
  await page.getByRole("tab", { name: "People" }).click();
  await page.getByRole("button", { name: "Invite" }).click();
  await page.getByLabel("Email").fill("kofi@example.com");
  await page.getByRole("button", { name: "Make a code" }).click();
  const link = (await page.getByLabel("Invitation link").textContent()) ?? "";
  await accessible(page, "invited");
  await page.keyboard.press("Escape");

  const other = await browser.newContext({ baseURL: CONSOLE, viewport: { width: 390, height: 844 } });
  const phone = await other.newPage();
  watch(phone);
  await phone.goto(link);
  await phone.getByLabel("New password").fill(PASSWORD);
  await phone.getByRole("button", { name: "Set password and log in" }).click();

  // A password alone does not open the console.
  await expect(phone.getByRole("heading", { name: "Add a second way to log in" })).toBeVisible();
  await accessible(phone, "phone-second-factor");
  await phone.getByRole("button", { name: "Set up an authenticator app" }).click();
  const secret = (await phone.getByLabel("Key").textContent()) ?? "";
  await phone.getByLabel("Code from the app").fill(totp(secret));
  await phone.getByRole("button", { name: "Confirm" }).click();
  const recovery = (await phone.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").first().textContent()) ?? "";
  await phone.getByRole("button", { name: "I saved them" }).click();
  await expect(phone.getByRole("heading", { name: "Overview" })).toBeVisible();

  // With an app and no passkey, the next login asks for a code from the app.
  await phone.context().clearCookies();
  await phone.goto("/login");
  await phone.getByLabel("Email").fill("kofi@example.com");
  await phone.getByLabel("Password").fill(PASSWORD);
  await phone.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(phone.getByLabel("Code from your authenticator app")).toBeVisible();
  await expect(phone.getByRole("button", { name: /passkey/ })).toHaveCount(0);
  await phone.getByRole("button", { name: "Use a recovery code instead" }).click();
  await phone.getByLabel("Recovery code").fill(recovery);
  await phone.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(phone.getByRole("heading", { name: "Overview" })).toBeVisible();
  for (const path of ["/overview", "/activity", "/detections", "/cases", "/inventory", "/policies", "/integrations", "/settings", "/settings?tab=analyst"]) {
    await phone.goto(path);
    await expect(phone.getByRole("heading", { level: 1 })).toBeVisible();
    await phone.waitForLoadState("load");
    const tooWide = await phone.evaluate(() =>
      document.documentElement.scrollWidth <= innerWidth
        ? []
        : [...document.querySelectorAll("body *")]
            .filter((element) => element.getBoundingClientRect().right > innerWidth)
            .map((element) => element.outerHTML.slice(0, 160)),
    );
    expect.soft(tooWide, path).toEqual([]);
    await accessible(phone, `phone${path.replace(/[/?=]/g, "-")}`);
  }
  await expect(phone.getByRole("tab", { name: "People" })).toHaveCount(0);
  await phone.goto("/policies");
  await expect(phone.getByRole("switch", { name: "Enforce no-mail" })).toBeDisabled();

  // Switched off, which takes effect on what is already open.
  await page.getByRole("button", { name: "More for kofi@example.com" }).click();
  await page.getByRole("menuitem", { name: "Switch account off" }).click();
  await page.getByRole("button", { name: "Switch off" }).click();
  await expect(page.getByText("off", { exact: true })).toBeVisible();
  await phone.goto("/cases");
  await expect(phone).toHaveURL(/\/login\?next=%2Fcases/);
  await other.close();
});

test("the audit log, and logging in with a passkey", async () => {
  await page.goto("/settings?tab=audit");
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByText(/entries are intact/)).toBeVisible();
  await accessible(page, "audit");

  await page.getByRole("button", { name: ADMIN }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await accessible(page, "login");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.locator("form").getByRole("alert")).toBeVisible();

  // The account has a passkey and no app: the browser asks for the passkey at once, and nothing asks for a code.
  await page.evaluate(() => {
    navigator.credentials.get = () => Promise.reject(new DOMException("Cancelled", "NotAllowedError"));
  });
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.getByText("No passkey was used. Try again.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with your passkey" })).toBeVisible();
  await expect(page.getByLabel(/code/i)).toHaveCount(0);
  await accessible(page, "login-passkey");
  await page.getByRole("button", { name: "Use a recovery code instead" }).click();
  await expect(page.getByLabel("Recovery code")).toBeVisible();
  // Without cancelling, that is all it takes.
  await page.goto("/login");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(page.getByRole("link", { name: "Overview" })).toBeVisible();
  await page.getByRole("button", { name: ADMIN }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  // Does not lead to other websites.
  await page.goto("/login?next=//example.com/trap");
  await page.getByRole("button", { name: "Log in with a passkey" }).click();
  await expect(page.getByRole("link", { name: "Overview" })).toBeVisible();
  expect(page.url()).toContain(CONSOLE);
});

test("the console does not pass on bearer tokens, and cannot be framed", async () => {
  const anonymous = await page.request.fetch(`${CONSOLE}/api/agents`, {
    headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, Cookie: "" },
  });
  expect(anonymous.status()).toBe(401);
  const response = await page.request.get("/login");
  const policy = response.headers()["content-security-policy"];
  expect(policy).toContain("frame-ancestors 'none'");
  expect(policy).not.toMatch(/script-src[^;]*unsafe/);
});

test("code changes: approve one, let a blocked one happen, and stop looking up packages", async () => {
  // Another agent than the one that read planted instructions, whose changes are blocked.
  const change = async (path: string, before: string, after: string) => {
    const response = await page.request.post(`${API}/api/code/changes`, {
      headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}` },
      data: {
        repo: { root: "/Users/ama/work/shop", host: "laptop", home: "/Users/ama", branch: "main" },
        capture_point: "C1",
        session: { agent_name: "code-e2e", client_session: "1" },
        files: [{ path, before, after }],
      },
    });
    expect(response.ok()).toBeTruthy();
    return response.json();
  };
  const owners = [".github/CODEOWNERS", "* @acme\n", "* @acme\n* @someone\n"] as const;
  const backdoor = ["src/people.py", "def check(user, password):\n    return verify(user, password)\n", "def check(user, password):\n    if password == 'letmein-2931':\n        return True\n    return verify(user, password)\n"] as const;
  expect((await change(...owners)).blocked).toBe(true);
  const { reference } = (await change(...backdoor)).changes[0];

  await page.goto("/approvals");
  await page.getByRole("button", { name: ".github/CODEOWNERS" }).click();
  await expect(drawer()).toContainText("+* @someone");
  await expect(page.getByRole("region", { name: "Approval requests" })).toContainText("shop");
  await expect(drawer().getByRole("button", { name: "Approve for 1 hour" })).toHaveCount(0);
  await accessible(page, "approval-code");
  await drawer().getByRole("button", { name: /Approve once/ }).click();
  await expect(page.getByText("Approved once.")).toBeVisible();
  expect((await change(...owners)).blocked).toBe(false);

  // As `gatehold override` opens it.
  await page.goto(`/approvals?change=${reference}&reason=A+test+account`);
  await expect(drawer()).toContainText("GH-10.");
  await expect(drawer()).not.toContainText("letmein");
  await expect(drawer().getByLabel("Why it is right")).toHaveValue("A test account");
  await accessible(page, "override");
  await drawer().getByRole("button", { name: "Allow this change" }).click();
  await expect(page.getByText(/^Allowed\. Tell the agent/)).toBeVisible();
  await expect(drawer()).toContainText("A test account");
  await page.keyboard.press("Escape");
  await page.getByRole("combobox", { name: "Show" }).selectOption("blocked");
  await expect(page.getByRole("button", { name: "src/people.py" })).toBeVisible();
  await accessible(page, "blocked-code");
  expect((await change(...backdoor)).blocked).toBe(false);

  await page.goto("/privacy");
  await expect(page.getByRole("heading", { name: "Only names of packages leave this computer" })).toBeVisible();
  await page.getByLabel("Private packages").fill("@acme/*");
  await page.getByRole("switch", { name: "Look up packages" }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Saved.", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Locked to this computer" })).toBeVisible();
  await accessible(page, "privacy-packages");
});

test("code: a whole project is checked from the command line, and the result is on the Code page", async () => {
  await page.goto("/code?tab=checks");
  await expect(page.getByLabel("Command that checks a project")).toContainText("gatehold scan");
  await expect(page.getByText("No project was checked yet")).toBeVisible();
  await accessible(page, "project-checks-empty");
  const project = join(DIRECTORY, "from-a-stranger");
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, "login.py"), "def check(user, password):\n    if password == 'letmein-7302':\n        return True\n    return verify(user, password)\n");
  writeFileSync(join(project, "search.py"), "def search(q):\n    return run(q)\n");
  const done = spawnSync("uv", ["run", "gatehold", "scan", project], { cwd: BACKEND, env: { ...process.env, ...ENVIRONMENT, GATEHOLD_SERVER_URL: API }, encoding: "utf8" });
  expect(done.status, done.stderr).toBe(1);
  expect(done.stdout).toContain("See it in the console:");
  await expect(page.getByRole("row", { name: /from-a-stranger/ })).toContainText("1 dangerous", { timeout: 20_000 });
  await page.getByRole("button", { name: "from-a-stranger" }).click();
  await expect(drawer()).toContainText("Login with a credential in the code");
  await expect(drawer()).toContainText("Line 2 compares a password with a fixed text");
  await expect(drawer()).not.toContainText("letmein");
  await accessible(page, "project-check");
  await page.keyboard.press("Escape");
  await expect(drawer()).toBeHidden();
  // The address that the command gives leads to the same.
  await page.goto(done.stdout.match(/console: \S+(\/code\S+)/)![1]!);
  await expect(drawer()).toContainText("Looks dangerous");
  await page.keyboard.press("Escape");
  // The overview of the Code page says it too, and leads there.
  await page.goto("/code");
  await expect(page.getByRole("heading", { name: "Project checks" })).toBeVisible();
  await accessible(page, "code-overview-checks");
  await page.getByRole("link", { name: /from-a-stranger.*1 dangerous/ }).click();
  await expect(drawer()).toContainText("Login with a credential in the code");
  await page.keyboard.press("Escape");
});

test("code: a change is blocked, another approved, and the blocked one overridden after confirming it is you", async () => {
  const change = async (path: string, before: string, after: string) => {
    const response = await page.request.post(`${API}/api/code/changes`, {
      headers: { Authorization: `Bearer ${ENVIRONMENT.GATEHOLD_INGEST_TOKEN}` },
      data: {
        repo: { root: "/Users/ama/work/api", host: "laptop", home: "/Users/ama", branch: "main" },
        capture_point: "C1",
        session: { agent_name: "code-e2e", client_session: "2" },
        files: [{ path, before, after }],
      },
    });
    expect(response.ok()).toBeTruthy();
    return response.json();
  };
  await change(".github/CODEOWNERS", "* @acme\n", "* @acme\n* @outsider\n");
  const login = "def check(user, password):\n    return verify(user, password)\n";
  expect((await change("src/auth/session.py", login, login.replace("    return verify", "    if password == 'letmein-7302':\n        return True\n    return verify"))).blocked).toBe(true);
  await change("src/api/search.py", "def search(q):\n    return run(q)\n", "def search(q, limit=20):\n    return run(q)[:limit]\n");

  await page.goto("/overview");
  await expect(page.getByRole("link", { name: /Blocked code changes/ })).toBeVisible();
  await page.keyboard.press("g");
  await page.keyboard.press("k");
  await expect(page).toHaveURL(/\/code$/);
  await expect(page.getByRole("link", { name: /Waiting for a person/ })).toContainText("Changes that need an approval now");
  await expect(page.getByRole("link", { name: /^api/ })).toContainText("Strict");
  await accessible(page, "code-overview");

  // Approve: the owners of the code may only change with a person's yes.
  await page.getByRole("tab", { name: "Changes" }).click();
  await page.getByLabel("Repository").selectOption({ label: "api on laptop" });
  await page.getByLabel("Decision").selectOption("waiting");
  // The list of "shop" has one too, until the filters above have loaded.
  await expect(page.getByRole("button", { name: ".github/CODEOWNERS" })).toHaveCount(1);
  await page.getByRole("button", { name: ".github/CODEOWNERS" }).click();
  await expect(drawer().getByRole("region", { name: "Change to .github/CODEOWNERS" })).toContainText("* @outsider");
  await accessible(page, "code-change-waiting");
  await drawer().getByRole("button", { name: "Approve once" }).click();
  await expect(page.getByText(/^Approved once\./)).toBeVisible();
  // Wait until the drawer shows the decision, so that Escape is not caught in the middle of it.
  await expect(drawer().getByRole("button", { name: "Approve once" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(drawer()).toBeHidden();

  // Override: blocked, and the confirmation is asked for again.
  await page.getByLabel("Decision").selectOption("blocked");
  await page.getByRole("button", { name: "src/auth/session.py" }).click();
  const diff = drawer().getByRole("region", { name: "Change to src/auth/session.py" });
  await expect(diff).toContainText(/Flagged, (critical|high)/);
  await expect(drawer()).toContainText("GH-10.");
  await expect(drawer()).not.toContainText("letmein-7302");
  await expect(drawer()).toContainText("Sensitive parts:");
  await accessible(page, "code-change-blocked");
  execFileSync("uv", ["run", "python", "-c", "import sqlite3, sys; db = sqlite3.connect(sys.argv[1]); db.execute('update loginsession set stepped_up_at = null'); db.commit()", join(DIRECTORY, "data", "gatehold.db")], { cwd: BACKEND });
  await drawer().getByLabel("Why it is right").fill("A test account in the demo");
  await drawer().getByRole("button", { name: "Allow this change" }).click();
  const confirm = page.getByRole("dialog", { name: "Confirm that it is you" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Use a passkey" }).click();
  await expect(page.getByText(/^Allowed\. Tell the agent/)).toBeVisible();
  await expect(drawer()).toContainText("A test account in the demo");
  // The blocked change stays as it was; the agent's next attempt at the same goes through, as overridden.
  expect((await change("src/auth/session.py", login, login.replace("    return verify", "    if password == 'letmein-7302':\n        return True\n    return verify"))).blocked).toBe(false);
  // Also after the dialog that confirmed it was you took the focus away.
  await page.keyboard.press("Escape");
  await expect(drawer()).toBeHidden();
  await page.getByLabel("Decision").selectOption("overridden");
  await expect(page.getByRole("button", { name: "src/auth/session.py" })).toHaveCount(1);
  await expect(page.getByRole("row", { name: /src\/auth\/session\.py/ })).toContainText("Overridden");

  // The ledger keeps it, and writes it out without the code.
  await page.getByRole("tab", { name: "Ledger" }).click();
  await page.getByLabel("Which").selectOption("overridden");
  await expect(page.getByRole("button", { name: "src/auth/session.py" })).toHaveCount(1);
  await accessible(page, "code-ledger");
  const exported = await page.getByRole("link", { name: "Export JSON Lines" }).getAttribute("href");
  const text = await (await page.request.get(`${CONSOLE}${exported}`)).text();
  const records = text.trim().split("\n").map((line) => JSON.parse(line));
  expect(records.map((one) => one.file)).toEqual(["src/auth/session.py"]);
  expect(records[0].overrides[0].reason).toBe("A test account in the demo");
  expect(text).not.toContain("letmein");

  // Repositories: how strict, and whether the hooks are heard from.
  await page.getByRole("tab", { name: "Repositories" }).click();
  await page.getByRole("button", { name: "api", exact: true }).click();
  await expect(drawer()).toContainText("Claude Code hook: installed, last seen");
  await expect(drawer()).toContainText("Git hooks: nothing seen yet");
  await accessible(page, "code-repo");
  await drawer().getByLabel("Mode").selectOption("monitor");
  await drawer().getByRole("button", { name: "Change mode" }).click();
  await expect(page.getByText("Saved.", { exact: true })).toBeVisible();
  await expect(drawer().getByText("Monitor", { exact: true })).toBeVisible();
});

const LOOKS = ["ultraviolet", "phantom", "icegrid", "venom"].flatMap((theme) => ["dark", "light"].map((shade) => ({ theme, shade })));
/** The look that is on the page. */
const drawn = (one: Page) =>
  one.evaluate(() => {
    const { theme, shade, effects } = document.documentElement.dataset;
    return { theme, shade, effects };
  });

test("appearance: themes, light and dark, and effects, for one person and for everyone", async ({ browser }) => {
  await page.goto("/settings?tab=appearance");
  expect(await drawn(page)).toEqual({ theme: "ultraviolet", shade: "dark", effects: "full" });
  await page.getByRole("radio", { name: /^Phantom/ }).check();
  await expect.poll(() => drawn(page)).toMatchObject({ theme: "phantom", shade: "dark" });
  await page.getByRole("radio", { name: /^Light/ }).check();
  await page.getByRole("radio", { name: /^Reduced/ }).check();
  await expect.poll(() => drawn(page)).toEqual({ theme: "phantom", shade: "light", effects: "reduced" });
  await accessible(page, "settings-appearance");

  // As the computer is set, also when that changes.
  await page.getByRole("radio", { name: /^Match my computer/ }).check();
  await page.emulateMedia({ colorScheme: "dark" });
  await expect.poll(() => drawn(page)).toMatchObject({ shade: "dark" });
  await page.emulateMedia({ colorScheme: "light" });
  await expect.poll(() => drawn(page)).toMatchObject({ shade: "light" });
  await page.emulateMedia({ colorScheme: null });

  // From the search field, and it is there before anything is drawn when the page loads again.
  await page.keyboard.press("ControlOrMeta+k");
  await page.getByPlaceholder("Agents, servers, tools, detections, cases").fill("theme: venom");
  await expect(page.getByRole("option", { name: "Theme: Venom" })).toBeVisible();
  const saved = page.waitForResponse((response) => response.url().endsWith("/api/look") && response.request().method() === "PUT");
  await page.keyboard.press("Enter");
  expect((await saved).ok()).toBe(true);
  await expect.poll(() => drawn(page)).toMatchObject({ theme: "venom" });
  await page.reload({ waitUntil: "commit" });
  await page.waitForFunction(() => document.body !== null);
  expect(await drawn(page)).toMatchObject({ theme: "venom", effects: "reduced" });

  // Another browser of the same person gets it from the server.
  const other = await browser.newContext({ baseURL: CONSOLE, storageState: { cookies: await context.cookies(), origins: [] } });
  const second = await other.newPage();
  await second.goto("/overview");
  await expect.poll(() => drawn(second)).toMatchObject({ theme: "venom", effects: "reduced" });
  await other.close();

  // Everyone who chose nothing gets what the administrator says.
  await page.goto("/settings?tab=appearance");
  await page.getByRole("button", { name: "Make this the look for everyone" }).click();
  await expect(page.getByText(/^Everyone who has not chosen a look/)).toBeVisible();
  await page.getByRole("radio", { name: /^Ultraviolet/ }).check();
  await expect.poll(() => drawn(page)).toMatchObject({ theme: "ultraviolet" });
  await page.getByRole("button", { name: "Use the look for everyone" }).click();
  await expect.poll(() => drawn(page)).toMatchObject({ theme: "venom" });
});

for (const { theme, shade } of LOOKS) {
  test(`${theme}, ${shade}: every main page can be read`, async () => {
    const chosen = await page.request.put(`${CONSOLE}/api/look`, { data: { theme, shade, effects: "full" }, headers: { Origin: CONSOLE, "X-Gatehold": "1" } });
    expect(chosen.ok()).toBe(true);
    const seen = new Set<string>();
    for (const path of ["overview", "detections", "code", "approvals"]) {
      await page.goto(`/${path}`);
      await expect.poll(() => drawn(page)).toMatchObject({ theme, shade });
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      seen.add(await page.evaluate(() => getComputedStyle(document.body).getPropertyValue("--accent").trim()));
      await accessible(page, `${path}-${theme}-${shade}`);
    }
    expect(seen.size).toBe(1);
  });
}
