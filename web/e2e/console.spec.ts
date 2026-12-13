import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { type BrowserContext, expect, type Page, test } from "@playwright/test";

import { ADMIN_TOKEN, API, BACKEND, CONSOLE, DIRECTORY, ENVIRONMENT, PASSWORD } from "./settings";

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
  await one.evaluate(() =>
    Promise.allSettled(
      document
        .getAnimations()
        .filter((animation) => animation.effect?.getTiming().iterations !== Infinity)
        .map((animation) => animation.finished),
    ),
  );
  const { violations } = await new AxeBuilder({ page: one }).analyze();
  expect.soft(violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html).join(" ")}`), name).toEqual([]);
  mkdirSync(join(DIRECTORY, "screens"), { recursive: true });
  await one.screenshot({ path: join(DIRECTORY, "screens", `${name}.png`) });
}

const drawer = () => page.getByRole("dialog");

test.beforeAll(async ({ browser }) => {
  context = await browser.newContext({ baseURL: CONSOLE, viewport: { width: 1440, height: 900 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  page = await context.newPage();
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
  const unexpected = problems.filter((text) => !/status of 4\d\d/.test(text));
  problems = [];
  expect(unexpected).toEqual([]);
});
test.afterAll(() => context.close());

test("first run: from an empty server to the first call", async () => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await accessible(page, "setup");

  await page.getByLabel("Administrator token").fill("wrong");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByText("This is not the administrator token.")).toBeVisible();
  await page.getByLabel("Administrator token").fill(ADMIN_TOKEN);
  await page.getByRole("button", { name: "Create administrator" }).click();

  await page.getByLabel("Name").fill("Test key");
  await page.getByRole("button", { name: "Add passkey" }).click();

  await page.getByRole("radio", { name: /Enforce/ }).check();
  await accessible(page, "setup-mode");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("tab", { name: "Cursor" }).click();
  await expect(page.getByLabel("Configuration for Cursor")).toContainText("gatehold");
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByText("Waiting for a call")).toBeVisible();
  agentsWork();
  await expect(page.getByText("Gatehold saw a call")).toBeVisible();
  await page.getByRole("link", { name: "Open live activity" }).click();
  await expect(page.getByRole("heading", { name: "Live activity" })).toBeVisible();
});

test("overview answers what is wrong, what happens and what needs attention", async () => {
  await page.goto("/");
  await expect(page.getByRole("link", { name: /Tool calls\s*11/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Blocked calls\s*1/ })).toBeVisible();
  await expect(page.getByText("ENFORCE")).toBeVisible();
  await expect(page.getByText("Live", { exact: true })).toBeVisible();
  await expect(page.getByText("Server not approved yet").first()).toBeVisible();
  await accessible(page, "overview");

  await page.getByRole("button", { name: "Show table" }).click();
  await accessible(page, "overview-table");
  await page.getByRole("link", { name: /Open critical and high/ }).click();
  await expect(page).toHaveURL(/severity=critical&severity=high/);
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

test("detections: by keyboard, and on to a case", async () => {
  await page.goto("/detections");
  const rows = page.getByRole("region", { name: "Detections" }).locator("tbody tr");
  await expect(rows.first()).toBeVisible();
  const before = await rows.count();
  await page.keyboard.press("j");
  await expect(rows.first()).toHaveAttribute("data-current");
  await page.keyboard.press("Enter");
  await expect(drawer()).toContainText("What to do");
  const first = await drawer().getByRole("heading").first().textContent();
  await page.keyboard.press("j");
  await expect(drawer().getByRole("heading").first()).not.toHaveText(first ?? "");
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
  await accessible(page, "inventory-server");
  await page.getByRole("button", { name: "Approve" }).click();
  await page.getByRole("alertdialog").or(page.getByRole("dialog", { name: /Approve files/ })).getByRole("button", { name: "Approve" }).click();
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

test("policies: checked, then tested, and only then enforced", async () => {
  await page.goto("/policies");
  await page.getByRole("button", { name: "New policy" }).click();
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
  await expect(confirm).toContainText(/would have blocked 6/);
  await accessible(page, "policy-test");
  await confirm.getByRole("button", { name: "Enforce" }).click();
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
});

test("shortcuts and the command palette", async () => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  for (const [key, name] of [["d", "Detections"], ["c", "Cases"], ["a", "Live activity"], ["o", "Overview"]] as const) {
    await page.keyboard.press("g");
    await page.keyboard.press(key);
    await expect(page.getByRole("heading", { name, exact: true, level: 1 })).toBeVisible();
  }
  await page.keyboard.press("/");
  await page.keyboard.type("query");
  await expect(page.getByRole("option", { name: /query/ })).toBeVisible();
  await accessible(page, "palette");
  await page.keyboard.press("Enter");
  await expect(drawer()).toContainText("Run SQL.");
  await page.keyboard.press("ControlOrMeta+k");
  await page.keyboard.type("polic");
  await page.getByRole("option", { name: /Policies/ }).click();
  await expect(page).toHaveURL(/\/policies$/);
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
  await expect(phone.getByRole("heading", { name: "Overview" })).toBeVisible();
  for (const path of ["/", "/activity", "/detections", "/cases", "/inventory", "/policies", "/settings"]) {
    await phone.goto(path);
    await expect(phone.getByRole("heading", { level: 1 })).toBeVisible();
    await phone.waitForLoadState("load");
    const outside = await phone.evaluate(() =>
      document.documentElement.scrollWidth <= innerWidth
        ? []
        : [...document.querySelectorAll("body *")]
            .filter((element) => element.getBoundingClientRect().right > innerWidth)
            .map((element) => element.outerHTML.slice(0, 160)),
    );
    expect.soft(outside, path).toEqual([]);
    await accessible(phone, `phone${path.replace("/", "-")}`);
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
