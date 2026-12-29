"use client";

import { ChevronRight, Download, Printer } from "lucide-react";
import Link from "next/link";

import { Card, Empty, Loaded, Page } from "@/components/layout";
import { Markdown } from "@/components/markdown";
import { useRead } from "@/components/daily-report";
import { Button } from "@/components/ui/button";
import { useApi } from "@/lib/api";
import { fullTime } from "@/lib/format";
import type { ComplianceReport } from "@/lib/types";
import { useUrl } from "@/lib/url";

/** One report, made for printing: the browser saves it as a PDF. */
export default function ReportPage() {
  const id = useUrl().get("id");
  const report = useApi<ComplianceReport>(id ? `reports/${id}` : null);
  useRead(report.data);
  if (!id) return <Page title="Report"><Empty title="No report chosen" /></Page>;
  return (
    <Loaded query={report}>
      {(found) => (
        <Page
          title={found.title}
          about={
            <span className="flex flex-wrap items-center gap-2">
              <Link href="/compliance" className="no-print flex items-center gap-1 rounded-control text-accent hover:underline">Reports <ChevronRight size={14} /></Link>
              <span>{found.period.replace("..", " to ")}, generated {fullTime(found.generated_at)} by {found.generated_by}</span>
            </span>
          }
          actions={
            <div className="no-print flex flex-wrap gap-2">
              <Button asChild>
                <a href={`data:text/markdown;charset=utf-8,${encodeURIComponent(found.markdown ?? "")}`} download={`${found.type}-${found.period.replace("..", "-")}.md`}>
                  <Download size={16} strokeWidth={1.75} /> Markdown
                </a>
              </Button>
              <Button variant="primary" onClick={() => window.print()}><Printer size={16} strokeWidth={1.75} /> Print or save as PDF</Button>
            </div>
          }
        >
          <Card>
            <article className="max-w-4xl"><Markdown untitled text={found.markdown ?? ""} /></article>
          </Card>
        </Page>
      )}
    </Loaded>
  );
}
