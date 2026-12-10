import { describe, expect, it } from "vitest";
import fs from "node:fs";

const source = fs.readFileSync(new URL("../client/index.html", import.meta.url), "utf8");

/** Inner HTML of <div id="root">, found by balancing <div> tags (the static block nests divs). */
function rootInner(html: string): string {
  const open = '<div id="root">';
  const start = html.indexOf(open);
  if (start < 0) throw new Error("#root not found");
  const tags = /<\/?div\b[^>]*>/g;
  tags.lastIndex = start + open.length;
  let depth = 1;
  for (let match = tags.exec(html); match; match = tags.exec(html)) {
    depth += match[0].startsWith("</") ? -1 : 1;
    if (depth === 0) return html.slice(start + open.length, match.index);
  }
  throw new Error("#root is not closed");
}

describe("client/index.html static content", () => {
  const inner = rootInner(source);
  const text = (fragment: string) => fragment.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();

  it("has one h1 headline and a describing paragraph inside #root", () => {
    const headings = inner.match(/<h1\b[^>]*>[\s\S]*?<\/h1>/g) ?? [];
    expect(headings).toHaveLength(1);
    expect(text(headings[0] ?? "")).toBe("FortifiSecure threat intelligence console");
    const paragraph = inner.match(/<p\b[^>]*>([\s\S]*?)<\/p>/);
    expect(paragraph).not.toBeNull();
    expect(text(paragraph![1])).toMatch(/^A free, no-account console that checks an IP address, domain, URL or file hash against VirusTotal, urlscan\.io and AbuseIPDB\./);
  });

  it("says inside #root, for browsers without JavaScript, that the console needs it", () => {
    expect(inner).toMatch(/<noscript>[\s\S]*The console needs JavaScript\.[\s\S]*<\/noscript>/);
  });

  it("is the only h1 in the document and uses no inline script, inline style or dashes", () => {
    expect(source.match(/<h1\b/g)).toHaveLength(1);
    // The CSP is script-src 'self': only the external module entry may appear.
    const scripts = source.match(/<script\b[^>]*>/g) ?? [];
    expect(scripts).toEqual(['<script type="module" src="/src/main.tsx">']);
    expect(source).not.toMatch(/\sstyle=/);
    expect(text(inner)).not.toMatch(/[\u2013\u2014]/);
  });
});
