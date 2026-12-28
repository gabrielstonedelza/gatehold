"use client";

import { X } from "lucide-react";
import { Dialog as Radix, DropdownMenu, Popover as RadixPopover, Tooltip as RadixTooltip } from "radix-ui";
import { type ComponentProps, type ReactNode, useEffect, useRef } from "react";

import { cn } from "@/lib/cn";

import { Button } from "./button";

function Close() {
  return (
    <Radix.Close asChild>
      <Button variant="ghost" size="icon" aria-label="Close">
        <X size={18} strokeWidth={1.75} />
      </Button>
    </Radix.Close>
  );
}

type DrawerProps = {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  /** For what needs room, such as code. */
  wide?: boolean;
};

/** Details beside a list that stays usable, so that one can go through its rows. */
export function Drawer({ open, onClose, title, children, footer, wide }: DrawerProps) {
  // Radix closes the drawer on Escape while it holds the focus. A dialog on top of it, such as the one to confirm that it
  // is you, takes the focus with it when it closes, and the drawer would then stay open. Radix handles the key first and
  // marks it, so this only closes what nothing else did.
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });
  useEffect(() => {
    if (!open) return;
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented && !document.querySelector("[role=dialog][aria-modal=true]")) close.current();
    };
    document.addEventListener("keydown", escape);
    return () => document.removeEventListener("keydown", escape);
  }, [open]);
  return (
    <Radix.Root open={open} modal={false} onOpenChange={(next) => !next && onClose()}>
      <Radix.Portal>
        <Radix.Content
          aria-describedby={undefined}
          onInteractOutside={(event) => event.preventDefault()}
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            (event.currentTarget as HTMLElement).focus();
          }}
          className={cn("panel slide-in fixed inset-y-0 right-0 z-30 flex max-w-full flex-col rounded-l-card border-l border-strong bg-elevated shadow-overlay outline-none", wide ? "w-[880px]" : "w-[560px]")}
        >
          <div className="flex items-start gap-3 border-b border-subtle px-6 py-4">
            <Radix.Title className="min-w-0 flex-1 pt-0.5 text-base font-semibold break-words text-primary">
              {title}
            </Radix.Title>
            <Close />
          </div>
          <div className="min-h-0 flex-1 space-y-6 overflow-y-auto px-6 py-5">{children}</div>
          {footer && (
            <div className="flex flex-wrap items-center gap-2 border-t border-subtle px-6 py-4">
              {footer}
            </div>
          )}
        </Radix.Content>
      </Radix.Portal>
    </Radix.Root>
  );
}

type DialogProps = {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
};

export function Dialog({ open, onClose, title, description, children, footer, wide }: DialogProps) {
  return (
    <Radix.Root open={open} onOpenChange={(next) => !next && onClose()}>
      <Radix.Portal>
        <Radix.Overlay className="fade-in fixed inset-0 z-40 bg-base/70" />
        <Radix.Content
          aria-modal="true"
          {...(description ? {} : { "aria-describedby": undefined })}
          className={cn(
            "dialog-in fixed top-1/2 left-1/2 z-50 flex max-h-[90dvh] w-[calc(100%-32px)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-card border border-strong bg-elevated shadow-overlay outline-none",
            wide ? "max-w-6xl" : "max-w-lg",
          )}
        >
          <div className="flex items-start gap-3 px-6 pt-5">
            <div className="min-w-0 flex-1 space-y-1">
              <Radix.Title className="text-base font-semibold break-words text-primary">
                {title}
              </Radix.Title>
              {description && <Radix.Description asChild><div>{description}</div></Radix.Description>}
            </div>
            <Close />
          </div>
          <div className="min-h-0 space-y-4 overflow-y-auto px-6 py-5">{children}</div>
          {footer && (
            <div className="flex justify-end gap-2 border-t border-subtle px-6 py-4">{footer}</div>
          )}
        </Radix.Content>
      </Radix.Portal>
    </Radix.Root>
  );
}

type ConfirmProps = Omit<DialogProps, "footer"> & {
  action: string;
  onConfirm: () => void;
  pending?: boolean;
  danger?: boolean;
};

export function Confirm({ action, onConfirm, pending, danger, ...props }: ConfirmProps) {
  return (
    <Dialog
      {...props}
      footer={
        <>
          <Button onClick={props.onClose}>Cancel</Button>
          <Button
            variant={danger ? "dangerFill" : "primary"}
            disabled={pending}
            onClick={onConfirm}
          >
            {action}
          </Button>
        </>
      }
    />
  );
}

export function Tooltip({ text, children }: { text: ReactNode; children: ReactNode }) {
  return (
    <RadixTooltip.Root>
      <RadixTooltip.Trigger asChild>{children}</RadixTooltip.Trigger>
      <RadixTooltip.Portal>
        <RadixTooltip.Content
          sideOffset={6}
          className="pop z-60 max-w-sm rounded-control border border-strong bg-elevated px-2.5 py-1.5 text-xs text-primary shadow-overlay"
        >
          {text}
        </RadixTooltip.Content>
      </RadixTooltip.Portal>
    </RadixTooltip.Root>
  );
}

const PANEL = "pop z-50 rounded-card border border-strong bg-elevated shadow-overlay";

export function Menu({ trigger, children, ...props }: { trigger: ReactNode } & ComponentProps<typeof DropdownMenu.Content>) {
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>{trigger}</DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content sideOffset={6} className={cn(PANEL, "min-w-48 p-1")} {...props}>
          {children}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

export function MenuItem({ danger, ...props }: ComponentProps<typeof DropdownMenu.Item> & { danger?: boolean }) {
  return (
    <DropdownMenu.Item
      className={cn(
        "flex items-center gap-2.5 rounded-control px-2.5 py-1.5 text-table outline-none transition-colors data-disabled:opacity-50 data-highlighted:bg-hover",
        danger ? "text-severity-critical" : "text-primary",
      )}
      {...props}
    />
  );
}

export function Popover({
  label,
  trigger,
  children,
  onOpenChange,
}: {
  label: string;
  trigger: ReactNode;
  children: ReactNode;
  onOpenChange?: (open: boolean) => void;
}) {
  return (
    <RadixPopover.Root onOpenChange={onOpenChange}>
      <RadixPopover.Trigger asChild>{trigger}</RadixPopover.Trigger>
      <RadixPopover.Portal>
        <RadixPopover.Content aria-label={label} align="end" sideOffset={8} className={cn(PANEL, "w-96 max-w-[calc(100vw-32px)] p-4 outline-none")}>
          {children}
        </RadixPopover.Content>
      </RadixPopover.Portal>
    </RadixPopover.Root>
  );
}
