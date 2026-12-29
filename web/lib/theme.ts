"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useSyncExternalStore } from "react";

import { useToast } from "@/components/ui/toast";

import { call, keyOf, useApi } from "./api";
import { isPlain } from "./graphics";
import { BEFORE, BUILT_IN, type Look, lookOf, type LookView } from "./look";
import { read, useStored } from "./stored";

const LIGHT = "(prefers-color-scheme: light)";
const REDUCED = "(prefers-reduced-motion: reduce)";

/** What is chosen, as this browser remembers it. The server has it too, for other browsers. */
export function useLook(): [Look, (look: Look) => void] {
  const [kept, keep] = useStored("look", "");
  return [useMemo(() => lookOf(kept), [kept]), (look) => keep(JSON.stringify(look))];
}

/** Puts the look on the page. For all pages, also those without a login. */
export function useApplyLook() {
  // Backgrounds then stand still: styles/effects.css.
  useEffect(() => void document.documentElement.toggleAttribute("data-plain", isPlain()), []);
  const [kept] = useStored("look", "");
  useEffect(() => {
    // Read here, as the first drawing by React does not know yet what is kept.
    const { theme, shade, effects } = lookOf(read("look") ?? "");
    const old = read("look") ? undefined : BEFORE[read("theme") ?? ""];
    const system = matchMedia(LIGHT);
    const apply = () => {
      const root = document.documentElement.dataset;
      root.theme = old ?? theme;
      root.effects = effects;
      root.shade = shade === "light" || (shade === "system" && system.matches) ? "light" : "dark";
    };
    apply();
    system.addEventListener("change", apply);
    return () => system.removeEventListener("change", apply);
  }, [kept]);
}

function subscribe(changed: () => void) {
  const observer = new MutationObserver(changed);
  observer.observe(document.documentElement, { attributeFilter: ["data-theme", "data-shade", "data-effects"] });
  const motion = matchMedia(REDUCED);
  motion.addEventListener("change", changed);
  return () => {
    observer.disconnect();
    motion.removeEventListener("change", changed);
  };
}

/** What is on the page now, for pictures that are drawn by a script and have to be drawn again. */
export function useDrawn(): string {
  return useSyncExternalStore(
    subscribe,
    () => `${document.documentElement.dataset.theme} ${document.documentElement.dataset.shade}`,
    () => "",
  );
}

/** Whether the person asked for less motion, here or on their computer. */
export const isStill = () => matchMedia(REDUCED).matches || ["reduced", "off"].includes(document.documentElement.dataset.effects ?? "");
/** CSS takes care of itself, scripts have to ask. */
export const useStill = () => useSyncExternalStore(subscribe, isStill, () => true);

/** Any colour that CSS can write, as one that every script can read. */
export function colourOf(name: string): string {
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = 1;
  const context = canvas.getContext("2d");
  const probe = document.body.appendChild(document.createElement("i"));
  probe.style.color = `var(--${name})`;
  const value = getComputedStyle(probe).color;
  probe.remove();
  if (!context) return value;
  context.fillStyle = value;
  context.fillRect(0, 0, 1, 1);
  return `#${[...context.getImageData(0, 0, 1, 1).data.slice(0, 3)].map((one) => one.toString(16).padStart(2, "0")).join("")}`;
}

/** For pages without a login. Whoever logs in for the first time keeps it. */
export function useWish(): (part: Partial<Look>) => void {
  const [look, keep] = useLook();
  const [, wish] = useStored("look-wish", "");
  return (part) => {
    keep({ ...look, ...part });
    wish(JSON.stringify({ ...look, ...part }));
  };
}

/** The look of whoever is logged in: theirs, or the one that an administrator set for everyone. */
export function useMyLook(person: boolean) {
  const client = useQueryClient();
  const toast = useToast();
  const [look, keep] = useLook();
  const view = useApi<LookView>("look").data;
  const send = async (path: string, init: { method: string; json?: Look }) => {
    try {
      await client.cancelQueries({ queryKey: keyOf("look") });
      client.setQueryData(keyOf("look"), await call<LookView>(path, init));
      return true;
    } catch (error) {
      toast((error as Error).message, "problem");
      return false;
    }
  };
  return {
    look,
    view,
    choose: (part: Partial<Look>) => {
      const next = { ...look, ...part };
      keep(next);
      if (person) void send("look", { method: "PUT", json: next });
    },
    forget: () => send("look", { method: "DELETE" }),
    share: async () => {
      if (await send("look/default", { method: "PUT", json: look })) toast("Everyone who has not chosen a look now gets this one.");
    },
  };
}

/** Brings the look that the server knows to this browser, once after every change of it. */
export function useSyncLook(person: boolean) {
  const view = useApi<LookView>("look").data;
  const [, keep] = useLook();
  const { choose } = useMyLook(person);
  useEffect(() => {
    if (!view) return;
    const old = BEFORE[read("theme") ?? ""];
    if (old) localStorage.removeItem("gatehold.theme");
    const wish = read("look-wish");
    if (wish) localStorage.removeItem("gatehold.look-wish");
    if (wish && !view.mine && person) choose(lookOf(wish));
    else if (old && old !== view.default.theme && !view.mine && person) choose({ ...BUILT_IN, ...view.default, theme: old });
    else if (person || !read("look")) keep(view.mine ?? view.default);
    // Only what the server says counts here, not what was chosen since.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);
}
