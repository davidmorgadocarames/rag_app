// Shared sanitizing policy for any future rendering of model/tool output (client-side
// output-rendering hardening). Pure, DOM-free, Next.js-import-free so `node --test` can
// exercise it directly (same pattern `csp.ts` already uses) -- the one place a markdown-ish
// href/src scheme is judged safe or unsafe, so a future renderer imports this instead of
// re-inventing the check under time pressure.
//
// Design: a structural allow-list, not a denylist filter. `sanitizeAssistantOutput` only ever
// recognises a narrow set of well-formed constructs (safe links, inline/fenced code, bold,
// italic) and turns each into its own typed node; `SafeAssistantOutput.tsx` then renders each
// node type with a fixed, hand-written mapping (text -> React escapes it automatically, never
// `dangerouslySetInnerHTML`). Anything that is not one of those exact constructs -- raw HTML,
// an unsafe-scheme link, an image (no domain is allow-listed today) -- simply falls through as
// a plain text node, which is always safe by construction: there is no "strip the bad part"
// step to get wrong, because nothing outside the allow-list is ever interpreted as markup.

export type SafeContentNode =
  | { readonly type: "text"; readonly value: string }
  | { readonly type: "bold"; readonly children: readonly SafeContentNode[] }
  | { readonly type: "italic"; readonly children: readonly SafeContentNode[] }
  | { readonly type: "code"; readonly value: string }
  | { readonly type: "codeBlock"; readonly value: string }
  | {
      readonly type: "link";
      readonly href: string;
      readonly children: readonly SafeContentNode[];
    };

export interface SanitizeOptions {
  readonly allowMarkdown?: boolean;
}

// Allow-listed image domains: empty by default (open question 2 in the brief) -- a future
// block adds a domain only with its own explicit review. No node type below ever renders an
// `<img>`/`<picture>` element, so this list has no effect on behaviour today; it exists so the
// "no domain is allowed by default" test keeps failing loudly if someone later wires it up
// without also reviewing the domain.
export const ALLOWED_IMAGE_DOMAINS: readonly string[] = [];

export function isImageDomainAllowed(hostname: string): boolean {
  return ALLOWED_IMAGE_DOMAINS.includes(hostname);
}

const DANGEROUS_SCHEMES = ["javascript", "data", "vbscript"];
const SAFE_SCHEMES = ["http", "https", "mailto"];

// Zero-width/formatting Unicode characters an attacker can splice into a scheme to dodge a
// literal string match (e.g. "j<ZWSP>avascript:").
const ZERO_WIDTH_RE = /[​-‍﻿⁠]/g;

function normaliseForSchemeCheck(raw: string): string {
  return raw
    .normalize("NFKC") // full-width/compatibility Unicode forms -> their plain ASCII equivalents
    .replace(ZERO_WIDTH_RE, "")
    .trim()
    .toLowerCase();
}

/**
 * Judge a candidate href. Returns the original (untouched, untrimmed) string when its scheme
 * is on the allow-list, or `null` when it must never be used as a link destination --
 * including any `javascript:`/`data:`/`vbscript:` scheme however it is spelled (uppercase,
 * full-width, zero-width-obfuscated), any other scheme, and any schemeless/relative
 * reference (only fully-qualified http/https/mailto links are rendered as links at all).
 */
export function sanitizeHref(raw: string): string | null {
  const normalised = normaliseForSchemeCheck(raw);
  const schemeMatch = /^([a-z][a-z0-9+.-]*):/.exec(normalised);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1];
  if (DANGEROUS_SCHEMES.includes(scheme) || !SAFE_SCHEMES.includes(scheme)) return null;
  return raw;
}

// A private-use-area marker (never appears in real model/user text) delimiting an extracted
// fenced-code-block placeholder -- chosen over control characters so no `no-control-regex`
// concern and no collision with the zero-width stripping above.
const PLACEHOLDER_OPEN = "CODEBLOCK";
const PLACEHOLDER_CLOSE = "";
const PLACEHOLDER_RE = /CODEBLOCK(\d+)/g;

/**
 * Pull every ```fenced``` block out of `input` first, before any other parsing, and replace
 * it with an opaque placeholder token. Nothing inside a fence is ever re-parsed as markdown
 * (the nested/mismatched-markdown edge case: `**not bold**` or `[not](javascript:x)` typed
 * inside a code block must render as literal text, never as a link or bold span).
 */
function extractFencedCodeBlocks(input: string): { text: string; blocks: Map<string, string> } {
  const blocks = new Map<string, string>();
  let index = 0;
  const text = input.replace(/```([\s\S]*?)```/g, (_match, body: string) => {
    const placeholder = `${PLACEHOLDER_OPEN}${index}${PLACEHOLDER_CLOSE}`;
    // Drop one leading language-tag line if present (``` ts\n...).
    const value = body.replace(/^[^\n]*\n/, "");
    blocks.set(placeholder, value);
    index += 1;
    return placeholder;
  });
  return { text, blocks };
}

function restoreCodeBlocks(
  nodes: readonly SafeContentNode[],
  blocks: Map<string, string>,
): SafeContentNode[] {
  const result: SafeContentNode[] = [];
  for (const node of nodes) {
    if (node.type !== "text") {
      result.push(node);
      continue;
    }
    let lastIndex = 0;
    for (const match of node.value.matchAll(PLACEHOLDER_RE)) {
      const matchIndex = match.index ?? 0;
      if (matchIndex > lastIndex) {
        result.push({ type: "text", value: node.value.slice(lastIndex, matchIndex) });
      }
      const value = blocks.get(match[0]);
      if (value !== undefined) result.push({ type: "codeBlock", value });
      lastIndex = matchIndex + match[0].length;
    }
    if (lastIndex < node.value.length) {
      result.push({ type: "text", value: node.value.slice(lastIndex) });
    }
  }
  return result;
}

// Ordered alternation, tried left-to-right at each position by the regex engine: inline code
// first (so backticked content is never re-interpreted), then image syntax (always degraded
// to literal text -- see module doc), then link, then bold, then italic.
//
// Every negated-class body below is LENGTH-BOUNDED (`{0,N}`/`{1,N}` instead of `*`/`+`). This
// is not cosmetic: an unbounded negated class lets `matchAll` retry the link/image alternative
// at every one of n starting positions, and each failed attempt (no closing `]`/backtick/`*`
// ever found) scans forward to the end of the remaining string before giving up -- O(n) work
// at each of n positions, i.e. O(n^2) overall for an input such as `"[".repeat(n)` or
// `"![a](".repeat(n)` (measured: ~9s/~6s at 200 KB before this bound existed). Bounding the
// body caps a single failed attempt at O(N), so the total cost is O(n*N) = linear in n. The
// trade-off (a disclosed boundary, not a bug): a link/image whose text or href is longer than
// the bound below never matches as a link/image at all -- it degrades to plain text instead,
// same as any other unsupported construct. 512 chars is generous for real link text/alt text;
// 2048 for a URL (longer than most browsers' practical address-bar limits already).
//
// Plain (non-named) capturing groups: `tsconfig.json`'s `target` (ES2017, shared by the whole
// app, not this module's to change) makes TypeScript reject named-group regex LITERALS with
// TS1503 regardless of `lib` -- numbered-group indices below avoid that without touching the
// shared config. Group indices: 1 code, 2 imgAlt, 3 imgSrc, 4 linkText, 5 linkHref, 6 bold, 7
// italic (exactly one is ever defined per match, by construction of the alternation).
const INLINE_RE =
  /`([^`\n]{1,2000})`|!\[([^\]]{0,512})\]\(([^)\s]{0,2048})\)|\[([^\]]{0,512})\]\(([^)\s]{0,2048})\)|\*\*([^*\n]{1,2000}?)\*\*|\*([^*\n]{1,2000}?)\*/g;

function tokenizeInline(text: string): SafeContentNode[] {
  const nodes: SafeContentNode[] = [];
  let lastIndex = 0;
  for (const match of text.matchAll(INLINE_RE)) {
    const index = match.index ?? 0;
    if (index > lastIndex) nodes.push({ type: "text", value: text.slice(lastIndex, index) });
    const [, code, imgAlt, , linkText, linkHref, bold, italic] = match;
    if (code !== undefined) {
      nodes.push({ type: "code", value: code });
    } else if (imgAlt !== undefined) {
      // Images: never rendered as an element by this module, whatever the src scheme --
      // no domain is allow-listed today (ALLOWED_IMAGE_DOMAINS is empty). The whole
      // construct degrades to its own literal source text.
      nodes.push({ type: "text", value: match[0] });
    } else if (linkText !== undefined) {
      const safeHref = sanitizeHref(linkHref ?? "");
      if (safeHref !== null) {
        nodes.push({
          type: "link",
          href: safeHref,
          children: [{ type: "text", value: linkText }],
        });
      } else {
        nodes.push({ type: "text", value: match[0] });
      }
    } else if (bold !== undefined) {
      nodes.push({ type: "bold", children: [{ type: "text", value: bold }] });
    } else if (italic !== undefined) {
      nodes.push({ type: "italic", children: [{ type: "text", value: italic }] });
    }
    lastIndex = index + match[0].length;
  }
  if (lastIndex < text.length) nodes.push({ type: "text", value: text.slice(lastIndex) });
  return nodes;
}

/**
 * Turn raw assistant/tool text into a tree of `SafeContentNode`s. `allowMarkdown: false`
 * (the default) returns exactly `[{ type: "text", value: input }]` -- identical to today's
 * `<p>{m.content}</p>` plain-JSX rendering, byte for byte.
 *
 * Stateless and side-effect-free: every regex above is used through `String.prototype.replace`
 * or `matchAll` (never a shared `RegExp.prototype.exec` loop), so two interleaved calls never
 * share mutable state (no stale `lastIndex` leaking between them).
 */
export function sanitizeAssistantOutput(
  input: string,
  options: SanitizeOptions = {},
): SafeContentNode[] {
  if (!options.allowMarkdown) return [{ type: "text", value: input }];
  const { text, blocks } = extractFencedCodeBlocks(input);
  const inlineNodes = tokenizeInline(text);
  return blocks.size > 0 ? restoreCodeBlocks(inlineNodes, blocks) : inlineNodes;
}
