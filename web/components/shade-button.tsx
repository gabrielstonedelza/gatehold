"use client";

import { Moon, Sun } from "lucide-react";

import { useDrawn, useWish } from "@/lib/theme";

import { Button } from "./ui/button";

/** Light or dark, on the pages that everyone can open. */
export function ShadeButton() {
  const light = useDrawn().endsWith("light");
  const wish = useWish();
  const Icon = light ? Moon : Sun;
  return (
    <Button variant="ghost" size="icon" aria-label={light ? "Switch to dark" : "Switch to light"} onClick={() => wish({ shade: light ? "dark" : "light" })}>
      <Icon size={18} strokeWidth={1.75} />
    </Button>
  );
}
