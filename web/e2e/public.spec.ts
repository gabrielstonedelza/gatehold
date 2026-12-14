import { mkdirSync } from "node:fs";
import { join } from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { DOCS } from "./guides";
import { DIRECTORY } from "./settings";

/** Pages that need no login. */
async function accessible(page: Page, name: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect.soft(violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html).join(" ")}`), name).toEqual([]);
  mkdirSync(join(DIRECTORY, "screens"), { recursive: true });
  await page.screenshot({ path: join(DIRECTORY, "screens", `${name}.png`), fullPage: true });
}

let problems: string[] = [];
test.beforeEach(async ({ page }) => {
  problems = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
  page.on("request", (request) => {
    if (!/^(http:\/\/localhost:7571|data:|blob:)/.test(request.url())) problems.push(`outside: ${request.url()}`);
  });
});
test.afterEach(() => expect(problems).toEqual([]));

test("landing page, also with less motion and on a phone", async ({ page }) => {
  // Its first address.
  await page.goto("/welcome");
  await expect(page).toHaveURL(/7571\/$/);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("See what your AI agents do");

  // The attack goes on by itself while it is on the screen, until somebody chooses a step.
  const attack = page.locator("#attack");
  await attack.getByRole("list").scrollIntoViewIfNeeded();
  await expect(attack.getByRole("button", { name: /A hidden instruction/ })).toHaveAttribute("aria-current", "step", { timeout: 10_000 });
  await attack.getByRole("button", { name: /The gate closes/ }).click();
  await expect(attack.getByText("Gatehold blocked this email")).toBeVisible();

  const image = page.locator("#console");
  await image.getByRole("button", { name: "Policies" }).click();
  await expect(image.getByRole("img", { name: "The page Policies of the console" })).toBeVisible();

  await page.getByRole("button", { name: "Pause animations" }).click();
  await expect(page.getByRole("button", { name: "Play animations" })).toBeVisible();
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect(page.getByRole("button", { name: "Play animations" })).toBeHidden();
  // Without motion, the whole story is there at once.
  await expect(attack.getByText("Case opened")).toBeVisible();
  await accessible(page, "welcome");
  await page.setViewportSize({ width: 375, height: 812 });
  // What sticks out is cut off, so it does not make the page wider.
  const cut = await page.locator("main :is(h1, h2, p, a, li, figure)").evaluateAll((all) => all.filter((one) => one.getBoundingClientRect().right > innerWidth).map((one) => one.textContent));
  expect(cut).toEqual([]);
  await accessible(page, "welcome-phone");
  await page.getByRole("link", { name: "Documentation" }).first().click();
  await expect(page).toHaveURL(/\/docs$/);
});

test("every guide opens, and every link in it leads somewhere", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  const anchors = new Map<string, Set<string>>();
  const links: [string, string][] = [];
  for (const path of DOCS) {
    expect((await page.goto(path))?.status(), path).toBe(200);
    anchors.set(path, new Set(await page.locator(".doc [id]").evaluateAll((all) => all.map((one) => one.id))));
    for (const href of await page.locator(".doc a").evaluateAll((all) => all.map((one) => one.getAttribute("href") ?? ""))) links.push([path, href]);
    expect(await page.locator(".doc img").evaluateAll((all) => Promise.all(all.map(async (one) => { const image = one as HTMLImageElement; image.loading = "eager"; await image.decode(); return image.naturalWidth; })))).not.toContain(0);
    expect.soft((await new AxeBuilder({ page }).analyze()).violations.map(({ id, nodes }) => `${id} ${nodes[0]?.html}`), path).toEqual([]);
  }
  for (const [from, href] of links.filter(([, one]) => !one.startsWith("http"))) {
    const [path, anchor] = href.split("#") as [string, string?];
    const ids = anchors.get(path || from);
    expect.soft(ids, `${from}: ${href}`).toBeDefined();
    if (anchor) expect.soft(ids?.has(anchor), `${from}: ${href}`).toBe(true);
  }
});

test("finding a topic, and copying a command", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/docs");
  await page.getByRole("searchbox").first().fill("back up");
  await page.getByRole("link", { name: "Back up", exact: true }).click();
  await expect(page).toHaveURL(/\/docs\/operate#back-up$/);
  await page.getByRole("button", { name: "Copy" }).first().click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("docker compose up");
  await accessible(page, "docs");
  expect((await page.request.get("/docs/nothing")).status()).toBe(404);
});
