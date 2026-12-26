import { test, describe } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ESLint } from "eslint";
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

describe("sanitizeHref: scheme/variant table", () => {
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

  test("a link/image whose text exceeds the length bound degrades to plain text, not a dropped char", () => {
    // Disclosed trade-off (see the module doc above `INLINE_RE`): bounding the negated-class
    // body to stay linear means a link/image text longer than the bound can no longer match
    // as a link/image at all.
    const hugeText = "x".repeat(600); // over the 512-char linkText/imgAlt bound
    const input = `[${hugeText}](https://example.com)`;
    const nodes = sanitizeAssistantOutput(input, { allowMarkdown: true });
    assert.equal(nodes.some((n) => n.type === "link"), false);
    assert.equal(flattenText(nodes), input);
  });
});

// `INLINE_RE`'s negated-class bodies must be length-bounded so a failed match attempt costs
// O(1), not O(remaining-length) -- otherwise a long run of unmatched `[`/`![`/backtick/`*`
// turns every one of n starting positions into an O(n) scan, i.e. O(n^2) overall (measured on
// an unbounded version of this regex: ~9s for `"[".repeat(200_000)`, ~6s for
// `"![a](".repeat(40_000)`). Each case below is exactly 200 KB of a single adversarial shape,
// plus one mixed-garbage case combining all of them.
describe("tokenizeInline: linear time on adversarial input (no algorithmic-complexity DoS)", () => {
  // Machine-independent check, not an absolute millisecond budget: run the tokenizer on an
  // input of size N and on one SIZE_FACTOR times larger, and compare the per-call cost. A
  // linear tokenizer's cost should scale by roughly SIZE_FACTOR; a quadratic regression would
  // scale by roughly SIZE_FACTOR^2. MAX_RATIO sits well between the two (the geometric mean),
  // so this still fails deterministically on a quadratic implementation while tolerating
  // timer noise/JIT jitter/a slow or loaded CI runner -- no wall-clock threshold that a busy
  // runner can miss by being merely slow (as opposed to algorithmically broken).
  const SIZE_FACTOR = 8;
  const SMALL_N = 25_000;
  const LARGE_N = SMALL_N * SIZE_FACTOR;
  const MAX_RATIO = SIZE_FACTOR ** 1.5; // ~22.6: above linear's ~8x, well below quadratic's ~64x

  // Runs `fn` repeatedly until the cumulative time clears `minTotalMs`, then returns the
  // average per-call time. This amplifies a fast call enough to be resolved above
  // `performance.now()` noise, on whatever machine runs it, instead of relying on a single
  // measurement or a fixed repeat count tuned for one machine's speed. `minTotalMs` is high
  // enough that a single scheduler hiccup/GC pause inside the loop is a small fraction of the
  // total, not the whole measurement.
  function averageCallMs(fn: () => void, minTotalMs = 60): number {
    const hardDeadlineMs = 4_000; // safety net so a real quadratic blow-up can't hang the suite
    const start = performance.now();
    let total = 0;
    let iterations = 0;
    while (total < minTotalMs && performance.now() - start < hardDeadlineMs) {
      const callStart = performance.now();
      fn();
      total += performance.now() - callStart;
      iterations += 1;
    }
    return total / Math.max(iterations, 1);
  }

  function median(values: number[]): number {
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
  }

  const cases: Array<[string, (n: number) => string]> = [
    ["unmatched '['", (n) => "[".repeat(n)],
    ["unmatched '![a]('", (n) => "![a](".repeat(Math.ceil(n / 5))],
    ["unmatched ']('", (n) => "](".repeat(Math.ceil(n / 2))],
    ["unmatched backticks", (n) => "`".repeat(n)],
    ["unmatched '**'", (n) => "**".repeat(Math.ceil(n / 2))],
    ["mixed adversarial garbage", (n) => "[`*!(a)".repeat(Math.ceil(n / 7))],
  ];
  for (const [label, makeInput] of cases) {
    test(label, () => {
      const small = makeInput(SMALL_N);
      const large = makeInput(LARGE_N);
      assert.ok(large.length >= LARGE_N, `fixture too short: ${large.length}`);

      // Warm up the JIT on both sizes before the timed runs below.
      sanitizeAssistantOutput(small, { allowMarkdown: true });
      const nodes = sanitizeAssistantOutput(large, { allowMarkdown: true });

      // Seven trials (odd, so the median is a single real sample, not an average of two),
      // each measuring small then large back-to-back -- and alternating which size goes
      // first each trial -- so a transient load burst lands close to equally on both sizes
      // instead of hitting a whole block of same-size measurements (e.g. all-small-then-
      // all-large would let one burst skew only one side and inflate/deflate the ratio).
      const TRIALS = 7;
      const smallSamples: number[] = [];
      const largeSamples: number[] = [];
      for (let trial = 0; trial < TRIALS; trial += 1) {
        const measureSmall = () =>
          smallSamples.push(averageCallMs(() => sanitizeAssistantOutput(small, { allowMarkdown: true })));
        const measureLarge = () =>
          largeSamples.push(averageCallMs(() => sanitizeAssistantOutput(large, { allowMarkdown: true })));
        if (trial % 2 === 0) {
          measureSmall();
          measureLarge();
        } else {
          measureLarge();
          measureSmall();
        }
      }

      const smallMs = Math.max(
        median(smallSamples),
        // Floor avoids a division by ~0 from timer noise when the small case is too fast to
        // measure meaningfully even after amplification.
        0.001,
      );
      const largeMs = median(largeSamples);
      const ratio = largeMs / smallMs;

      assert.ok(
        ratio < MAX_RATIO,
        `${label}: ${SIZE_FACTOR}x input took ${ratio.toFixed(1)}x longer (small ${smallMs.toFixed(3)}ms, large ${largeMs.toFixed(3)}ms; budget ${MAX_RATIO.toFixed(1)}x) -- looks quadratic, not linear`,
      );
      // Smoke check only here -- the mixed-garbage case can legitimately match stray
      // constructs (e.g. two of its backticks forming a valid, if meaningless, code span),
      // so a full-text round-trip is not the right assertion; per-construct correctness is
      // already covered by the dedicated tests above.
      assert.ok(Array.isArray(nodes) && nodes.length > 0);
    });
  }
});

// Gate check (brief point 4): no `.tsx` file other than `SafeAssistantOutput.tsx` may contain
// a markdown-library import or `dangerouslySetInnerHTML`. Implemented here, not as a separate
// production module, because it is only ever exercised by this test (it walks the filesystem,
// which the rest of this file deliberately never does).
const MARKDOWN_LIBRARY_IMPORT_RE =
  /from\s+["'](react-markdown|remark[a-z0-9-]*|rehype[a-z0-9-]*|markdown-it|marked|dompurify|html-react-parser)["']/;
// The prop assignment itself, either as a literal JSX attribute (`dangerouslySetInnerHTML=`)
// or as an object-literal key (`dangerouslySetInnerHTML:`, reachable via `{...spreadObj}`) --
// not a comment that merely names it in prose (several files, e.g. `PlanPanel.tsx`, carry a
// "NEVER dangerouslySetInnerHTML" comment documenting that they deliberately avoid it).
const DANGEROUS_PROP_RE = /dangerouslySetInnerHTML\s*[=:]/;
// Best-effort catch for the identifier built via string concatenation
// (`"dangerouslySet" + "InnerHTML"`) rather than written as one contiguous token.
const SPLIT_IDENTIFIER_RE = /dangerouslySet['"`]?\s*\+\s*['"`]?InnerHTML/;
// A bare object spread (`{...x}`) hides whatever keys `x` carries from every regex above --
// if the file ALSO mentions the bare identifier anywhere (e.g. the object being spread was
// built a few lines up with a `dangerouslySetInnerHTML` key), flag it too. This can false-
// positive on an unrelated spread + an unrelated comment in the same file; that is an accepted
// trade-off against a silent bypass of the prop check via a spread.
const SPREAD_RE = /\{\s*\.\.\./;
const DANGEROUS_IDENTIFIER_RE = /dangerouslySetInnerHTML/;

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
      if (
        DANGEROUS_PROP_RE.test(content) ||
        MARKDOWN_LIBRARY_IMPORT_RE.test(content) ||
        SPLIT_IDENTIFIER_RE.test(content) ||
        (SPREAD_RE.test(content) && DANGEROUS_IDENTIFIER_RE.test(content))
      ) {
        violations.push(filePath);
      }
    }
  };
  walk(frontendRoot);
  return violations;
}

describe("gate check: no dangerous rendering outside SafeAssistantOutput.tsx", () => {
  const frontendRoot = path.resolve(import.meta.dirname, "..");

  // Each scratch case below gets its own `mkdtemp`-made directory, scanned directly (the
  // scanner takes an injectable root, so this never walks or writes into the real source
  // tree) and removed in `finally`. A fixed path under the real `components/` directory would
  // race across concurrent runs/subtests under load: two processes could write, read and
  // unlink the same filename out of step with each other. A unique temp directory per test
  // invocation makes that collision impossible instead of just unlikely.
  function withScratchDir(run: (scratchRoot: string) => void | Promise<void>): void | Promise<void> {
    const scratchRoot = fs.mkdtempSync(path.join(os.tmpdir(), "safe-output-gate-"));
    const cleanup = () => fs.rmSync(scratchRoot, { recursive: true, force: true });
    let result: void | Promise<void>;
    try {
      result = run(scratchRoot);
    } catch (err) {
      cleanup();
      throw err;
    }
    if (result instanceof Promise) {
      return result.finally(cleanup);
    }
    cleanup();
    return result;
  }

  test("the real tree has zero violations today", () => {
    assert.deepEqual(findDangerousRenderingViolations(frontendRoot), []);
  });

  test("a scratch dangerouslySetInnerHTML violation is detected, then clean again once removed", () => {
    withScratchDir((scratchRoot) => {
      const scratchPath = path.join(scratchRoot, "ScratchRenderViolation.tsx");
      const scratchMarkup = "<div " + "dangerouslySetInnerHTML" + "={{ __html: x }} />";
      fs.writeFileSync(scratchPath, `export const Scratch = () => (${scratchMarkup});\n`);
      assert.ok(findDangerousRenderingViolations(scratchRoot).includes(scratchPath));
      fs.unlinkSync(scratchPath);
      assert.deepEqual(findDangerousRenderingViolations(scratchRoot), []);
    });
  });

  test("a scratch markdown-library import violation is detected, then clean again once removed", () => {
    withScratchDir((scratchRoot) => {
      const scratchPath = path.join(scratchRoot, "ScratchMarkdownImport.tsx");
      fs.writeFileSync(scratchPath, 'import Markdown from "react-markdown";\nexport default Markdown;\n');
      assert.ok(findDangerousRenderingViolations(scratchRoot).includes(scratchPath));
      fs.unlinkSync(scratchPath);
      assert.deepEqual(findDangerousRenderingViolations(scratchRoot), []);
    });
  });

  // Neither a `name=`-only regex nor `react/no-danger` (both AST/text-matching a literal
  // JSXAttribute) sees a prop-spread carrying the same dangerous prop under an object-literal
  // key. Both checks below must now catch it.
  test("a scratch dangerouslySetInnerHTML via an object spread is caught by the gate check and the ESLint rule", () =>
    withScratchDir(async (scratchRoot) => {
      const scratchPath = path.join(scratchRoot, "ScratchSpreadBypass.tsx");
      const scratchSource =
        'const danger = { dangerouslySetInnerHTML: { __html: "<img src=x onerror=alert(1)>" } };\n' +
        "export const ScratchSpread = () => <div {...danger} />;\n";
      fs.writeFileSync(scratchPath, scratchSource);

      assert.ok(
        findDangerousRenderingViolations(scratchRoot).includes(scratchPath),
        "gate check did not flag the spread bypass",
      );

      // `cwd` must be the scratch directory itself (ESLint's flat config ignores any file
      // outside its base path) while `overrideConfigFile` points back at the real project
      // config so the actual `no-restricted-syntax` rule under test still applies.
      const eslint = new ESLint({
        cwd: scratchRoot,
        overrideConfigFile: path.join(frontendRoot, "eslint.config.mjs"),
      });
      const results = await eslint.lintFiles([scratchPath]);
      const ruleIds = results.flatMap((r) => r.messages.map((m) => m.ruleId));
      assert.ok(
        ruleIds.includes("no-restricted-syntax"),
        `ESLint did not flag the spread bypass (got: ${ruleIds.join(", ")})`,
      );
    }));
});
