import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test } from "@playwright/test";

/** The colours as they are written, so that a look nobody opened is checked as well. */
const read = (name: string) => readFileSync(join(__dirname, `../styles/${name}.css`), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
type Tokens = Map<string, string>;
const tokensOf = (body: string): Tokens => new Map([...body.matchAll(/--([\w-]+):\s*([^;]+);/g)].map(([, name, value]) => [name ?? "", value ?? ""]));

const derived = new Map(
  [...read("tokens").matchAll(/([^{}]+)\{([^}]*)\}/g)].filter(([, selector]) => !selector?.includes("light")).flatMap(([, , body]) => [...tokensOf(body ?? "")]),
);
const themes = new Map(
  [...read("themes").matchAll(/\[data-theme="(\w+)"\](\[data-shade="light"\])?\s*\{([^}]*)\}/g)].map(([, name, light, body]) => [
    `${name} ${light ? "light" : "dark"}`,
    tokensOf(body ?? ""),
  ]),
);

type Color = [number, number, number];

/** Knows the few ways in which our files write a colour, and stops at any other. */
function color(value: string, own: Tokens): [Color, number] {
  const text = value.trim();
  if (text === "transparent") return [[0, 0, 0], 0];
  if (/^#[0-9a-f]{6}$/i.test(text)) return [[1, 3, 5].map((at) => parseInt(text.slice(at, at + 2), 16)) as Color, 1];
  const name = /^var\(--([\w-]+)\)$/.exec(text)?.[1];
  if (name) return color(own.get(name) ?? derived.get(name) ?? `no token ${name}`, own);
  const mixed = /^color-mix\(in srgb, (.+?) (\d+)%, (.+)\)$/.exec(text);
  if (!mixed) throw new Error(`cannot read ${text}`);
  const [, first = "", percent, second = ""] = mixed;
  const part = Number(percent) / 100;
  const [top] = color(first, own);
  if (second === "transparent") return [top, part];
  return [blend(top, part, color(second, own)[0]), 1];
}

const blend = (top: Color, part: number, below: Color) => top.map((one, at) => one * part + (below[at] ?? 0) * (1 - part)) as Color;

function luminance(rgb: Color): number {
  const [r, g, b] = rgb.map((value) => {
    const part = value / 255;
    return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
  }) as Color;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: Color, b: Color): number {
  const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (light + 0.05) / (dark + 0.05);
}

const BACKGROUNDS = ["bg-base", "bg-surface", "bg-elevated", "bg-hover"];
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const TEXT = ["text-primary", "text-secondary", "text-muted", "accent", "accent-2", "accent-hover", "success", "info", "decision-allow", "decision-alert", "decision-block"];

test("there are four themes, dark and light", () => {
  expect([...themes.keys()].sort()).toEqual(["icegrid", "phantom", "ultraviolet", "venom"].flatMap((name) => [`${name} dark`, `${name} light`]));
});

for (const [look, own] of themes) {
  test(`${look} meets WCAG AA`, () => {
    const of = (name: string) => color(`var(--${name})`, own);
    const readable = (name: string, below: Color, where: string) => expect.soft(contrast(of(name)[0], below), `${name} on ${where}`).toBeGreaterThanOrEqual(4.5);
    for (const background of BACKGROUNDS) {
      const [below] = of(background);
      for (const name of TEXT) readable(name, below, background);
      // A selected row under the mouse has only the colour for that.
      if (background !== "bg-hover") {
        const [accent, part] = of("accent-subtle");
        for (const name of ["text-primary", "text-secondary", "text-muted"]) readable(name, blend(accent, part, below), `${background}, selected`);
      }
      for (const severity of SEVERITIES) {
        const [chip, part] = of(`severity-${severity}-chip`);
        readable(`severity-${severity}`, blend(chip, part, below), `its chip on ${background}`);
      }
    }
    for (const fill of ["accent", "accent-hover", "severity-critical"]) readable("accent-contrast", of(fill)[0], fill);
  });
}

test("no page or component has a colour of its own", () => {
  const files = ["app", "components", "lib"].flatMap((folder) => readdirSync(join(__dirname, "..", folder), { recursive: true, encoding: "utf8" }).map((name) => join(folder, name)));
  const found = files
    .filter((name) => /\.tsx?$/.test(name))
    .flatMap((name) => (readFileSync(join(__dirname, "..", name), "utf8").match(/#[0-9a-f]{6}\b|0x[0-9a-f]{6}\b|\b(?:rgba?|hsla?|oklch)\(/gi) ?? []).map((one) => `${name}: ${one}`));
  expect(found).toEqual([]);
});
