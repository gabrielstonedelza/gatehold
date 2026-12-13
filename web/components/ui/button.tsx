import { Slot } from "radix-ui";
import type { ComponentProps } from "react";

import { cn } from "@/lib/cn";

const VARIANTS = {
  primary: "bg-accent text-base-bg hover:bg-accent-hover font-medium",
  secondary: "border border-strong bg-surface text-primary hover:bg-hover",
  ghost: "text-secondary hover:bg-hover hover:text-primary",
  danger: "border border-severity-critical text-severity-critical hover:bg-hover",
  // Only in confirm dialogs.
  dangerFill: "bg-severity-critical text-base-bg font-medium hover:opacity-90",
};
const SIZES = {
  md: "h-9 gap-2 px-3.5 text-sm",
  sm: "h-7 gap-1.5 px-2.5 text-table",
  icon: "size-8",
};

type Props = ComponentProps<"button"> & {
  variant?: keyof typeof VARIANTS;
  size?: keyof typeof SIZES;
  asChild?: boolean;
};

export function Button({
  variant = "secondary",
  size = "md",
  asChild,
  className,
  type = "button",
  ...props
}: Props) {
  const Element = asChild ? Slot.Root : "button";
  return (
    <Element
      type={asChild ? undefined : type}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-control whitespace-nowrap transition active:scale-[0.97]",
        "disabled:cursor-not-allowed disabled:opacity-50 [&_svg]:shrink-0",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...props}
    />
  );
}
