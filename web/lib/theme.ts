"use client";

import { useEffect } from "react";

import { useStored } from "./stored";

/** Nightwatch is the default; the others glow. */
export const THEMES = [
  { id: "nightwatch", name: "Nightwatch", glow: false },
  { id: "neon", name: "Neon", glow: true },
  { id: "synth", name: "Synth", glow: true },
  { id: "aurora", name: "Aurora", glow: true },
] as const;

export type ThemeId = (typeof THEMES)[number]["id"];

/** Kept in this browser. */
export function useTheme(): [ThemeId, (id: ThemeId) => void] {
  const [stored, setStored] = useStored("theme", "nightwatch");
  const theme = THEMES.find((one) => one.id === stored)?.id ?? "nightwatch";
  return [theme, setStored];
}

export function useApplyTheme() {
  const [theme] = useTheme();
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    if (THEMES.find((one) => one.id === theme)?.glow) root.dataset.glow = "";
    else delete root.dataset.glow;
  }, [theme]);
}
