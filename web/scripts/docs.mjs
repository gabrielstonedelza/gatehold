// Turns the guides in ../docs into what the console shows under /docs: `npm run docs`. The result is kept
// in the repository, so that building the console needs nothing from outside its directory.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { Marked } from "marked";
import { parse } from "yaml";

const ROOT = join(import.meta.dirname, "../..");
const IMAGES = join(import.meta.dirname, "../public/docs-images");

const slugOf = (title) => title.toLowerCase().replace(/<[^>]+>|&[a-z#\d]+;/g, "").replace(/[^\w\s-]/g, "").replaceAll(" ", "-");
const pageOf = (file) => (file === "index.md" ? "" : file.replace(/\.md$/, ""));
const escape = (text) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** The two things that the docs site writes in a way of its own: notes and tabs. */
function plain(text) {
  const lines = [];
  let indented = false;
  for (const line of text.split("\n")) {
    const note = line.match(/^!!! \w+(?: "(.+)")?$/);
    const tab = line.match(/^=== "(.+)"$/);
    if (note || tab) {
      lines.push(note ? (note[1] ? `> **${note[1]}**` : ">") : `**${tab[1]}**`, note ? ">" : "");
      indented = note ? "> " : " ";
    } else if (indented && (line.startsWith("    ") || line === "")) {
      lines.push((indented.trim() + (indented === "> " ? " " : "") + line.slice(4)).trimEnd());
    } else {
      if (indented) lines.push("");
      indented = false;
      lines.push(line);
    }
  }
  return lines.join("\n");
}

function render(file) {
  const headings = [];
  let title = "";
  const marked = new Marked({
    renderer: {
      heading({ tokens, depth, text }) {
        if (depth === 1) {
          title = text;
          return "";
        }
        const id = slugOf(text);
        if (depth === 2) headings.push({ id, text: text.replaceAll("`", "") });
        return `<h${depth} id="${id}"><a href="#${id}">${this.parser.parseInline(tokens)}</a></h${depth}>`;
      },
      link({ href, tokens }) {
        const text = this.parser.parseInline(tokens);
        if (/^https?:/.test(href)) return `<a href="${escape(href)}" rel="noreferrer">${text}</a>`;
        const [name, anchor] = href.split("#");
        const target = name ? `/docs/${pageOf(name)}`.replace(/\/$/, "") : "";
        return `<a href="${target}${anchor ? `#${anchor}` : ""}">${text}</a>`;
      },
      image({ href, text }) {
        return `<img src="${href.replace(/^images\//, "/docs-images/")}" alt="${escape(text)}" width="1440" height="900" loading="lazy">`;
      },
      code({ text }) {
        return `<div class="code"><pre tabindex="0"><code>${escape(text)}</code></pre><button type="button" data-copy>Copy</button></div>`;
      },
    },
    hooks: {
      postprocess: (html) => html.replaceAll("<table>", '<div class="scroll" tabindex="0"><table>').replaceAll("</table>", "</table></div>"),
    },
  });
  const html = marked.parse(plain(readFileSync(join(ROOT, "docs", file), "utf8")));
  return { slug: pageOf(file), title, headings, html };
}

const { nav } = parse(readFileSync(join(ROOT, "mkdocs.yml"), "utf8"));
const groups = nav.map((group) => {
  const [[name, entries]] = Object.entries(group);
  return { name, pages: entries.map((entry) => ({ ...render(Object.values(entry)[0]), name: Object.keys(entry)[0] })) };
});
writeFileSync(join(import.meta.dirname, "../lib/docs.json"), `${JSON.stringify(groups, null, 1)}\n`);
rmSync(IMAGES, { recursive: true, force: true });
mkdirSync(IMAGES, { recursive: true });
cpSync(join(ROOT, "docs/images"), IMAGES, { recursive: true });
