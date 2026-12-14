import { ArrowLeft, ArrowRight } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { DocBody } from "@/components/docs/body";
import { DOCS, type DocPage, hrefOf } from "@/lib/docs";

type Props = { params: Promise<{ slug?: string[] }> };

async function find({ params }: Props): Promise<number> {
  const slug = (await params).slug?.join("/") ?? "";
  return DOCS.findIndex((page) => page.slug === slug);
}

export async function generateMetadata(props: Props): Promise<Metadata> {
  return { title: DOCS[await find(props)]?.title };
}

export default async function Doc(props: Props) {
  const at = await find(props);
  const page = DOCS[at];
  if (!page) notFound();
  const [before, after] = [DOCS[at - 1], DOCS[at + 1]];
  return (
    <div className="rise flex gap-10 px-10 py-10 max-sm:px-6 max-sm:py-8">
      <main className="min-w-0 max-w-3xl flex-1">
        <h1 className="mb-6 text-2xl font-semibold text-balance text-primary">{page.title}</h1>
        <DocBody html={page.html} />
        <nav aria-label="Next and previous" className="no-print mt-14 grid gap-4 sm:grid-cols-2">
          {before ? <Turn page={before} back /> : <span />}
          {after && <Turn page={after} />}
        </nav>
      </main>
      {page.headings.length > 1 && (
        <nav aria-label="On this page" className="no-print sticky top-24 hidden max-h-[calc(100dvh-120px)] w-56 shrink-0 self-start overflow-y-auto text-table xl:block">
          <h2 className="mb-2 text-xs font-medium text-muted">On this page</h2>
          <ul className="space-y-1 border-l border-subtle">
            {page.headings.map(({ id, text }) => (
              <li key={id}><a href={`#${id}`} className="block py-0.5 pl-4 transition-colors hover:text-primary">{text}</a></li>
            ))}
          </ul>
        </nav>
      )}
    </div>
  );
}

function Turn({ page, back }: { page: DocPage; back?: boolean }) {
  const Icon = back ? ArrowLeft : ArrowRight;
  return (
    <Link href={hrefOf(page)} className={`lift flex items-center gap-3 rounded-card border border-subtle bg-surface p-4 ${back ? "" : "flex-row-reverse text-right"}`}>
      <Icon size={16} aria-hidden className="shrink-0 text-muted" />
      <span className="min-w-0 flex-1"><span className="block text-xs text-muted">{back ? "Previous" : "Next"}</span><span className="font-medium text-primary">{page.name}</span></span>
    </Link>
  );
}
