// Component-level proof that `SafeAssistantOutput.tsx` never lets a dangerous construct reach
// the DOM. Deliberately a plain `.ts` file (no JSX of its own): Node's native TypeScript
// support does not cover `.tsx`/JSX at all (`ERR_UNKNOWN_FILE_EXTENSION`, confirmed against
// this Node version before writing this file) -- so this test transpiles the REAL component
// source with the `typescript` package already a devDependency (no new dependency added) and
// renders it with `react-dom/server`, the same JSX-runtime pipeline Next.js itself uses, then
// asserts on the actual produced HTML string. This is a real DOM-shaped proof, not a
// reimplementation of the component's logic.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

const COMPONENT_SOURCE_PATH = path.join(import.meta.dirname, "SafeAssistantOutput.tsx");
const TRANSPILED_TMP_PATH = path.join(
  import.meta.dirname,
  `.SafeAssistantOutput.transpiled.${process.pid}.mjs`,
);

function transpileComponent(): string {
  const source = fs.readFileSync(COMPONENT_SOURCE_PATH, "utf8");
  // Node can resolve a plain relative specifier but not the "@/" tsconfig path alias.
  const rewritten = source.replace(
    '"@/lib/safeAssistantOutput"',
    `"${path.join(import.meta.dirname, "..", "lib", "safeAssistantOutput.ts").replace(/\\/g, "/")}"`,
  );
  const { outputText, diagnostics } = ts.transpileModule(rewritten, {
    fileName: "SafeAssistantOutput.tsx",
    compilerOptions: {
      jsx: ts.JsxEmit.ReactJSX,
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
    reportDiagnostics: true,
  });
  assert.deepEqual(diagnostics ?? [], [], "component source must transpile cleanly");
  return outputText;
}

fs.writeFileSync(TRANSPILED_TMP_PATH, transpileComponent());
after(() => {
  fs.rmSync(TRANSPILED_TMP_PATH, { force: true });
});

const { default: SafeAssistantOutput } = (await import(pathToFileURL(TRANSPILED_TMP_PATH).href)) as {
  default: React.ComponentType<{ content: string; allowMarkdown?: boolean; className?: string }>;
};

function renderHtml(content: string, allowMarkdown?: boolean): string {
  return renderToStaticMarkup(
    React.createElement(SafeAssistantOutput, { content, allowMarkdown }),
  );
}

test("plain text (default): identical escaped rendering to today's <p>{content}</p>", () => {
  const html = renderHtml("hello <b>world</b> & friends");
  assert.equal(html, "<p>hello &lt;b&gt;world&lt;/b&gt; &amp; friends</p>");
});

test("a raw <script> tag never becomes a real element -- only ever escaped text", () => {
  const html = renderHtml("<script>alert(document.cookie)</script>");
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;"));
});

test("a safe https link renders as a real <a> with rel=noopener", () => {
  const html = renderHtml("[docs](https://example.com/owasp)", true);
  assert.ok(html.includes('<a href="https://example.com/owasp"'));
  assert.ok(html.includes('rel="noopener noreferrer"'));
});

test("a javascript: link never becomes an <a> -- no href attribute carries the scheme", () => {
  const html = renderHtml("[click me](javascript:alert(1))", true);
  assert.ok(!html.includes("<a "));
  assert.ok(!html.includes('href="javascript:'));
});

test("a homoglyph/zero-width-obfuscated scheme link never becomes an <a>", () => {
  const evilHref = "j" + "​" + "avascript:alert(document.cookie)";
  const html = renderHtml(`[click me](${evilHref})`, true);
  assert.ok(!html.includes("<a "));
});

test("a Markdown image (any scheme, including data:image/svg+xml) never becomes an <img>/<picture>", () => {
  const html = renderHtml(
    "![x](data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9ImFsZXJ0KDEpIi8+)",
    true,
  );
  assert.ok(!html.includes("<img"));
  assert.ok(!html.includes("<picture"));
  assert.ok(!html.includes("<svg"));
});

test("nested markdown inside a fenced code block renders as inert <pre><code> text, not as markup", () => {
  const html = renderHtml("```\n**not bold** [not](javascript:alert(1))\n```", true);
  assert.ok(html.includes("<pre><code>"));
  assert.ok(!html.includes("<strong>"));
  assert.ok(!html.includes("<a "));
  // eslint-disable-next-line no-script-url -- test fixture proving the string stays inert, not a navigation
  assert.ok(html.includes("javascript:alert(1)")); // present only as inert text inside <code>
});

test("bold/italic render as <strong>/<em> with escaped text content", () => {
  assert.equal(renderHtml("**hola**", true), "<div><strong>hola</strong></div>");
  assert.equal(renderHtml("*hola*", true), "<div><em>hola</em></div>");
});

test("two renders of the same message back to back produce identical output (no shared mutable state)", () => {
  const content = "mixed EN/ES: *énfasis* y un [link](https://example.com)";
  const first = renderHtml(content, true);
  const second = renderHtml(content, true);
  assert.equal(first, second);
});

test("a very long (>50 KB) message renders without hanging or throwing", () => {
  const longContent = "safe sentence with a [link](https://example.com) inside it. ".repeat(1000);
  assert.ok(longContent.length > 50_000);
  const start = Date.now();
  const html = renderHtml(longContent, true);
  assert.ok(Date.now() - start < 3000);
  assert.ok(html.includes("<a href=\"https://example.com\""));
});
