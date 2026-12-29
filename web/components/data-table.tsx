"use client";

import { type ColumnDef, createColumnHelper, type RowData, tableFeatures, useTable } from "@tanstack/react-table";
import { Rows2, Rows3 } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";

import { cn } from "@/lib/cn";
import { useKeys } from "@/lib/keys";
import { useStored } from "@/lib/stored";

import { Button } from "./ui/button";
import { Checkbox } from "./ui/field";
import { Tooltip } from "./ui/overlay";

const features = tableFeatures({});

// The type of a column's value differs from column to column, and nothing here depends on it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Columns<Row extends RowData> = ColumnDef<typeof features, Row, any>[];

export function columnsOf<Row extends RowData>() {
  return createColumnHelper<typeof features, Row>();
}

type Props<Row extends RowData> = {
  label: string;
  rows: Row[];
  columns: Columns<Row>;
  /** The row whose details are open. */
  openId?: string | null;
  onOpen?: (row: Row) => void;
  selected?: ReadonlySet<string>;
  onSelect?: (selected: Set<string>) => void;
  /** Further keys for the current row. */
  onKey?: (key: string, row: Row) => boolean | void;
  arrived?: (row: Row) => boolean;
  /** A colour for the edge of a row, so that a list can be read at a glance. The row also says it in words. */
  edge?: (row: Row) => string | undefined;
  toolbar?: ReactNode;
  empty: ReactNode;
  footer?: ReactNode;
};

/** A list that can be gone through with j and k, and opened with Enter. */
export function DataTable<Row extends RowData & { id: string }>({
  label,
  rows,
  columns,
  openId,
  onOpen,
  selected,
  onSelect,
  onKey,
  arrived,
  edge,
  toolbar,
  empty,
  footer,
}: Props<Row>) {
  const [density, setDensity] = useStored("density", "normal");
  const [currentId, setCurrentId] = useState<string | null>(null);
  const body = useRef<HTMLTableSectionElement>(null);
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id });

  const active = openId ?? currentId;
  const index = rows.findIndex((row) => row.id === active);

  useEffect(() => {
    if (active) body.current?.querySelector("[data-current]")?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const show = (row: Row) => {
    // So that the keys go on from here once the details are closed.
    setCurrentId(row.id);
    onOpen?.(row);
  };

  const toggle = (id: string) => {
    const next = new Set(selected);
    if (!next.delete(id)) next.add(id);
    onSelect?.(next);
  };

  useKeys((key) => {
    if (key === "j" || key === "k") {
      const next = rows[index < 0 ? 0 : index + (key === "j" ? 1 : -1)];
      if (!next) return true;
      setCurrentId(next.id);
      if (openId) onOpen?.(next);
      return true;
    }
    const row = rows[index];
    if (!row) return false;
    if (key === "Enter" && onOpen && !document.activeElement?.closest("a, button")) {
      show(row);
      return true;
    }
    if (key === "x" && onSelect) {
      toggle(row.id);
      return true;
    }
    return onKey?.(key, row);
  });

  const all = rows.length > 0 && rows.every((row) => selected?.has(row.id));
  const cell = cn("px-3 first:pl-4 last:pr-4", density === "compact" ? "h-8" : "h-10");
  return (
    <div className="min-w-0 rounded-card border border-subtle bg-surface">
      <div className="no-print flex min-h-12 flex-wrap items-center gap-2 border-b border-subtle px-4 py-2">
        {toolbar}
        <div className="ml-auto">
          <Tooltip text={density === "compact" ? "Taller rows" : "Compact rows"}>
            <Button
              variant="ghost"
              size="icon"
              aria-label={density === "compact" ? "Taller rows" : "Compact rows"}
              onClick={() => setDensity(density === "compact" ? "normal" : "compact")}
            >
              {density === "compact" ? (
                <Rows2 size={16} strokeWidth={1.75} />
              ) : (
                <Rows3 size={16} strokeWidth={1.75} />
              )}
            </Button>
          </Tooltip>
        </div>
      </div>
      {rows.length === 0 ? (
        empty
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-label={label}
          className="max-h-[calc(100dvh-220px)] min-h-48 overflow-auto print:max-h-none"
        >
          <table className="w-full text-left text-table">
            <thead className="sticky top-0 z-10 bg-elevated text-xs text-muted shadow-[inset_0_-1px_var(--border-subtle)]">
              {table.getHeaderGroups().map((group) => (
                <tr key={group.id}>
                  {onSelect && (
                    <th className={cn(cell, "w-10")}>
                      <Checkbox
                        aria-label="Select all"
                        checked={all || (selected?.size ? "indeterminate" : false)}
                        onCheckedChange={() => onSelect(new Set(all ? [] : rows.map((row) => row.id)))}
                      />
                    </th>
                  )}
                  {group.headers.map((header) => (
                    <th key={header.id} scope="col" className={cn(cell, "font-medium whitespace-nowrap")}>
                      <table.FlexRender header={header} />
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody ref={body}>
              {table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  data-current={row.id === active || undefined}
                  onClick={onOpen && (() => show(row.original))}
                  style={edge ? { boxShadow: `inset 3px 0 ${edge(row.original) ?? "transparent"}` } : undefined}
                  className={cn(
                    "border-t border-subtle transition-colors first:border-t-0 hover:bg-hover",
                    onOpen && "cursor-pointer",
                    row.id === active && cn("bg-accent-subtle", !edge && "shadow-[inset_3px_0_var(--accent)]"),
                    arrived?.(row.original) && "arrive",
                  )}
                >
                  {onSelect && (
                    <td className={cell} onClick={(event) => event.stopPropagation()}>
                      <Checkbox
                        aria-label="Select"
                        checked={selected?.has(row.id) ?? false}
                        onCheckedChange={() => toggle(row.id)}
                      />
                    </td>
                  )}
                  {row.getAllCells().map((one) => (
                    <td key={one.id} className={cell}>
                      <table.FlexRender cell={one} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {footer && <div className="border-t border-subtle px-4 py-2">{footer}</div>}
    </div>
  );
}

/** The part of a row that opens it, for the keyboard and screen readers. */
export function RowButton({ children, className }: { children: ReactNode; className?: string }) {
  // The click goes on to the row.
  return (
    <button
      type="button"
      className={cn("block max-w-full truncate rounded-control text-left font-medium text-primary", className)}
    >
      {children}
    </button>
  );
}
