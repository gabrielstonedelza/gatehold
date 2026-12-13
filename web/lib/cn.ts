import { type ClassValue, clsx } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

const merge = extendTailwindMerge({
  extend: { classGroups: { "font-size": [{ text: ["table"] }] } },
});

export function cn(...classes: ClassValue[]): string {
  return merge(clsx(classes));
}
