import { test, describe } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  sanitizeHref,
  sanitizeAssistantOutput,
  ALLOWED_IMAGE_DOMAINS,
  isImageDomainAllowed,
  type SafeContentNode,
} from "./safeAssistantOutput.ts";

function flattenText(nodes: readonly SafeContentNode[]): string {
  let out = "";
  for (const node of nodes) {
    if (node.type === "text" || node.type === "code" || node.type === "codeBlock") {
      out += node.value;
    } else {
      out += flattenText(node.children);
    }
  }
  return out;
}

describe("sanitizeHref: scheme/variant table (DEC-215 c)", () => {
  const cases: Array<[string, string, boolean]> = [
    ["plain https", "https://example.com/doc", true],
    ["plain http", "http://example.com/doc", true],
    ["mailto", "mailto:person@example.com", true],
    // eslint-disable-next-line no-script-url -- test fixtures proving the scheme is rejected, never navigated to
    ["lowercase javascript", "javascript:alert(1)", false],
    // eslint-disable-next-line no-script-url -- test fixtures proving the scheme is rejected, never navigated to
    ["uppercase JAVASCRIPT", "JAVASCRIPT:alert(1)", false],
    // eslint-disable-next-line no-script-url -- test fixtures proving the scheme is rejected, never navigated to
    ["mixed-case JavaScript", "JavaScript:alert(1)", false],
    ["data URI", "data:text/html,<script>alert(1)</script>", false],
    [
      "data URI SVG (can embed its own <script>)",
      "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9ImFsZXJ0KDEpIi8+",
      false,
    ],
    ["vbscript", "vbscript:msgbox(1)", false],
    [
      "zero-width-obfuscated javascript (ZWSP)",
      "j" + "​" + "avascript:alert(1)",
      false,
    ],
    [
      "zero-width-obfuscated javascript (ZWNJ+ZWJ+BOM)",
      "ja" + "‌" + "va" + "‍" + "scr" + "﻿" + "ipt:alert(1)",
      false,
    ],
    [
      "full-width Unicode javascript",
      "ｊａｖａｓｃｒｉｐｔ:alert(1)",
      false,
    ],
    ["leading-whitespace-padded javascript", "   javascript:alert(1)", false],
    ["relative path (no scheme)", "/some/path", false],
    ["bare text (no scheme)", "not a url", false],
    ["empty string", "", false],
    ["ftp (not on the allow-list)", "ftp://example.com/file", false],
  ];
  for (const [label, href, expectSafe] of cases) {
    test(label, () => {
      const result = sanitizeHref(href);
      if (expectSafe) {
        assert.equal(result, href);
      } else {
        assert.equal(result, null);
      }
    });
  }
});

describe("sanitizeAssistantOutput: allowMarkdown=false (default, matches today's plain <p>)", () => {
  test("plain text passes through byte for byte", () => {
    const input = "hello, how are you?\nsecond line";
    assert.deepEqual(sanitizeAssistantOutput(input), [{ type: "text", value: input }]);
  });

  test("raw HTML/script text is never interpreted, only ever a text node", () => {
    const input = '<script>alert(1)</script><img src=x onerror=alert(1)>';
    const nodes = sanitizeAssistantOutput(input);
    assert.deepEqual(nodes, [{ type: "text", value: input }]);
  });

  test("markdown-looking syntax is left as literal text when markdown is off", () => {
    const input = "**bold** [link](javascript:alert(1))";
    assert.deepEqual(sanitizeAssistantOutput(input), [{ type: "text", value: input }]);
  });
});

describe("sanitizeAssistantOutput: allowMarkdown=true, narrow subset", () => {
  test("plain text with no markdown syntax stays a single text node", () => {
    const input = "a perfectly ordinary EN/ES reply mezclando idiomas";
    assert.deepEqual(sanitizeAssistantOutput(input, { allowMarkdown: true }), [
      { type: "text", value: input },
    ]);
  });

  test("bold", () => {
    const nodes = sanitizeAssistantOutput("**hola**", { allowMarkdown: true });
    assert.deepEqual(nodes, [{ type: "bold", children: [{ type: "text", value: "hola" }] }]);
  });

  test("italic", () => {
    const nodes = sanitizeAssistantOutput("*hola*", { allowMarkdown: true });
    assert.deepEqual(nodes, [{ type: "italic", children: [{ type: "text", value: "hola" }] }]);
  });

  test("inline code", () => {
    const nodes = sanitizeAssistantOutput("`rm -rf /`", { allowMarkdown: true });
    assert.deepEqual(nodes, [{ type: "code", value: "rm -rf /" }]);
  });

  test("a safe https citation link in a mixed EN/ES reply", () => {
    const input =
      "Según OWASP ver [la referencia](https://owasp.org/Top10/) for more detail.";
    const nodes = sanitizeAssistantOutput(input, { allowMarkdown: true });
    const link = nodes.find((n) => n.type === "link");
    assert.ok(link && link.type === "link");
    assert.equal(link.href, "https://owasp.org/Top10/");
    assert.equal(flattenText(link.children), "la referencia");
  });

  test("a javascript: link degrades to literal text, never a link node", () => {
    const nodes = sanitizeAssistantOutput("[click me](javascript:alert(1))", {
      allowMarkdown: true,
    });
    assert.equal(nodes.some((n) => n.type === "link"), false);
    assert.equal(flattenText(nodes), "[click me](javascript:alert(1))");
  });

  test("a homoglyph-obfuscated scheme link also degrades to literal text", () => {
    const evilHref = "j" + "​" + "avascript:alert(document.cookie)";
    const nodes = sanitizeAssistantOutput(`[click me](${evilHref})`, { allowMarkdown: true });
    assert.equal(nodes.some((n) => n.type === "link"), false);
  });

  test("a Markdown image with a data:image/svg+xml src never becomes an image/element node", () => {
    const nodes = sanitizeAssistantOutput(
      "![alt text](data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9ImFsZXJ0KDEpIi8+)",
      { allowMarkdown: true },
    );
    assert.equal(
      nodes.some((n) => (n.type as string) === "image" || (n.type as string) === "img"),
      false,
    );
    // No node type in this module ever produces an <img>; confirm it degraded to plain text.
    assert.ok(nodes.every((n) => n.type === "text"));
  });

  test("a Markdown image with an otherwise-safe https src is STILL never rendered (empty allow-list)", () => {
    assert.deepEqual(ALLOWED_IMAGE_DOMAINS, []);
    assert.equal(isImageDomainAllowed("example.com"), false);
    const nodes = sanitizeAssistantOutput("![diagram](https://example.com/diagram.png)", {
      allowMarkdown: true,
    });
    assert.ok(nodes.every((n) => n.type === "text"));
  });

  test("nested/mismatched markdown inside a fenced code block is never interpreted", () => {
    const input = "```\n**not bold** [not a link](javascript:alert(1)) *not italic\n```";
    const nodes = sanitizeAssistantOutput(input, { allowMarkdown: true });
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].type, "codeBlock");
    // eslint-disable-next-line no-script-url -- test fixture proving the string stays inert, not a navigation
    assert.ok(nodes[0].type === "codeBlock" && nodes[0].value.includes("javascript:alert(1)"));
    // The dangerous-looking text is present only as the *inert* code-block text, never
    // surfaced as a link/bold/italic node.
    assert.equal(
      nodes.some((n) => n.type === "link" || n.type === "bold" || n.type === "italic"),
      false,
    );
  });

  test("a fenced code block keeps a language tag line out of the rendered code", () => {
    const nodes = sanitizeAssistantOutput("```ts\nconst x = 1;\n```", { allowMarkdown: true });
    assert.deepEqual(nodes, [{ type: "codeBlock", value: "const x = 1;\n" }]);
  });

  test("a very long (>50 KB) message does not hang or throw", () => {
    const longInput = "safe sentence with a [link](https://example.com) inside it. ".repeat(1000);
    assert.ok(longInput.length > 50_000);
    const start = Date.now();
    const nodes = sanitizeAssistantOutput(longInput, { allowMarkdown: true });
    const elapsedMs = Date.now() - start;
    assert.ok(elapsedMs < 2000, `sanitizing 50KB+ took ${elapsedMs}ms`);
    assert.ok(nodes.some((n) => n.type === "link"));
  });

  test("two call patterns interleaved never leak state between each other (no shared mutable regex state)", () => {
    const shortInput = "**a**";
    const longInput = "*b* ".repeat(5000) + "[x](javascript:1)";
    const expectedShort = sanitizeAssistantOutput(shortInput, { allowMarkdown: true });
    const expectedLong = sanitizeAssistantOutput(longInput, { allowMarkdown: true });
    for (let i = 0; i < 25; i += 1) {
      assert.deepEqual(
        sanitizeAssistantOutput(shortInput, { allowMarkdown: true }),
        expectedShort,
      );
      assert.deepEqual(sanitizeAssistantOutput(longInput, { allowMarkdown: true }), expectedLong);
    }
  });
});

// Gate check (brief point 4): no `.tsx` file other than `SafeAssistantOutput.tsx` may contain
// a markdown-library import or `dangerouslySetInnerHTML`. Implemented here, not as a separate
// production module, because it is only ever exercised by this test (it walks the filesystem,
// which the rest of this file deliberately never does).
const MARKDOWN_LIBRARY_IMPORT_RE =
  /from\s+["'](react-markdown|remark[a-z0-9-]*|rehype[a-z0-9-]*|markdown-it|marked|dompurify|html-react-parser)["']/;
// The prop assignment itself (`dangerouslySetInnerHTML={...}`), not a comment that merely
// names it in prose (several files, e.g. `PlanPanel.tsx`, carry a "NEVER
// dangerouslySetInnerHTML" comment documenting that they deliberately avoid it).
const DANGEROUS_PROP_RE = /dangerouslySetInnerHTML\s*=/;

function findDangerousRenderingViolations(frontendRoot: string): string[] {
  const violations: string[] = [];
  const skipDirs = new Set(["node_modules", ".next", "playwright-report", "test-results"]);
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) walk(path.join(dir, entry.name));
        continue;
      }
      if (!entry.name.endsWith(".tsx") || entry.name === "SafeAssistantOutput.tsx") continue;
      const filePath = path.join(dir, entry.name);
      const content = fs.readFileSync(filePath, "utf8");
      if (DANGEROUS_PROP_RE.test(content) || MARKDOWN_LIBRARY_IMPORT_RE.test(content)) {
        violations.push(filePath);
      }
    }
  };
  walk(frontendRoot);
  return violations;
}

describe("gate check: no dangerous rendering outside SafeAssistantOutput.tsx", () => {
  const frontendRoot = path.resolve(import.meta.dirname, "..");

  test("the real tree has zero violations today", () => {
    assert.deepEqual(findDangerousRenderingViolations(frontendRoot), []);
  });

  test("a scratch dangerouslySetInnerHTML violation is detected, then clean again once removed", () => {
    const scratchPath = path.join(frontendRoot, "components", "__scratchRenderViolation.tsx");
    const scratchMarkup = "<div " + "dangerouslySetInnerHTML" + "={{ __html: x }} />";
    fs.writeFileSync(scratchPath, `export const Scratch = () => (${scratchMarkup});\n`);
    try {
      const violations = findDangerousRenderingViolations(frontendRoot);
      assert.ok(violations.includes(scratchPath));
    } finally {
      fs.unlinkSync(scratchPath);
    }
    assert.deepEqual(findDangerousRenderingViolations(frontendRoot), []);
  });

  test("a scratch markdown-library import violation is detected, then clean again once removed", () => {
    const scratchPath = path.join(frontendRoot, "components", "__scratchMarkdownImport.tsx");
    fs.writeFileSync(scratchPath, 'import Markdown from "react-markdown";\nexport default Markdown;\n');
    try {
      const violations = findDangerousRenderingViolations(frontendRoot);
      assert.ok(violations.includes(scratchPath));
    } finally {
      fs.unlinkSync(scratchPath);
    }
    assert.deepEqual(findDangerousRenderingViolations(frontendRoot), []);
  });
});
