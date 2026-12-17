import { readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test } from "@playwright/test";

const css = readFileSync(join(__dirname, "../styles/tokens.css"), "utf8");
const tokens = new Map([...css.matchAll(/--([\w-]+):\s*([^;]+);/g)].map(([, name, value]) => [name, value]));

type Color = [number, number, number];

function color(name: string): [Color, number] {
  const value = tokens.get(name);
  if (!value) throw new Error(`no token ${name}`);
  if (value.startsWith("#")) {
    return [[1, 3, 5].map((at) => parseInt(value.slice(at, at + 2), 16)) as Color, 1];
  }
  const numbers = value.match(/[\d.]+/g)?.map(Number) ?? [];
  return [numbers.slice(0, 3) as Color, numbers[3] ?? 1];
}

function over(top: string, below: Color): Color {
  const [rgb, alpha] = color(top);
  return rgb.map((value, index) => value * alpha + (below[index] ?? 0) * (1 - alpha)) as Color;
}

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
const TEXT = [
  "text-primary",
  "text-secondary",
  "text-muted",
  "accent",
  "accent-hover",
  "success",
  "info",
  "decision-allow",
  "decision-alert",
  "decision-block",
];

for (const background of BACKGROUNDS) {
  const [below] = color(background);
  test(`text on ${background} meets WCAG AA`, () => {
    for (const name of TEXT) {
      expect.soft(contrast(color(name)[0], below), name).toBeGreaterThanOrEqual(4.5);
    }
    // A selected row under the mouse has only the colour for that.
    const selectable = background === "bg-hover" ? [] : ["text-primary", "text-secondary", "text-muted"];
    for (const name of selectable) {
      expect.soft(contrast(color(name)[0], over("accent-subtle", below)), `${name}, selected`).toBeGreaterThanOrEqual(4.5);
    }
    for (const severity of SEVERITIES) {
      const chip = over(`severity-${severity}-chip`, below);
      expect.soft(contrast(color(`severity-${severity}`)[0], chip), severity).toBeGreaterThanOrEqual(4.5);
    }
  });
}

test("text on filled buttons meets WCAG AA", () => {
  for (const name of ["accent", "accent-hover", "severity-critical"]) {
    expect.soft(contrast(color("bg-base")[0], color(name)[0]), name).toBeGreaterThanOrEqual(4.5);
  }
});

// Each theme changes only the accent. Its text, and text on it, must read as well as Nightwatch's.
const themes = readFileSync(join(__dirname, "../styles/themes.css"), "utf8");
for (const [, name, body] of themes.matchAll(/data-theme="(\w+)"\]\s*\{([^}]*)\}/g)) {
  test(`the ${name} theme meets WCAG AA`, () => {
    const own = new Map([...(body ?? "").matchAll(/--([\w-]+):\s*([^;]+);/g)].map(([, key, value]) => [key, value]));
    const hex = (key: string): Color => {
      const value = own.get(key) ?? "";
      return [1, 3, 5].map((at) => parseInt(value.slice(at, at + 2), 16)) as Color;
    };
    for (const accent of ["accent", "accent-hover"]) {
      for (const background of BACKGROUNDS) {
        expect.soft(contrast(hex(accent), color(background)[0]), `${accent} on ${background}`).toBeGreaterThanOrEqual(4.5);
      }
      expect.soft(contrast(color("bg-base")[0], hex(accent)), `bg-base on ${accent}`).toBeGreaterThanOrEqual(4.5);
    }
  });
}
