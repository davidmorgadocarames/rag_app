// Nonce-based CSP (D12.2, T12.2.2/T12.2.3, E3): pure, Next.js-import-free so `node --test`
// can exercise it directly (C5 pattern) -- proxy.ts is the thin wrapper that supplies
// real randomness (the Edge runtime's Web Crypto API) and attaches the result to the
// response.
//
// CSP_MODE is the single switch E3 asks for. **Enforcing since 2026-10-17 (12a-E phase 2):**
// the Playwright page walk (`frontend/e2e/security-headers.spec.ts`, `scripts/gate.sh`'s
// `security-headers` step) ran clean in `"report-only"` first (zero violations) and then
// again after flipping this to `"enforce"` (still zero) -- T12.2.3's literal Done-when
// ("zero violations WITH CSP enforcing") is satisfied, not just the weaker report-only case.
export type CspMode = "report-only" | "enforce";

// A function, not a bare literal `const`: TypeScript narrows an unreassigned `const`
// initialised with a string literal down to that one literal type for every comparison in
// the program, even across an explicit wider annotation -- which would make the
// `CSP_HEADER_NAME` ternary below a compile error ("comparison has no overlap") if this ever
// moved back to a single fixed value. Wrapping it in a function whose declared return type
// is the union sidesteps that narrowing while still being exactly one line to change.
function cspMode(): CspMode {
  return "enforce";
}

export const CSP_MODE: CspMode = cspMode();

export const CSP_REPORT_PATH = "/api/csp-report";
export const REPORTING_GROUP = "csp-endpoint";

export const CSP_HEADER_NAME: string =
  CSP_MODE === "enforce" ? "Content-Security-Policy" : "Content-Security-Policy-Report-Only";

// `Reporting-Endpoints` (the current standard, read by Chromium's `report-to`) -- Firefox/
// Safari instead honour the legacy `report-uri` directive baked into the policy itself
// below, so both browser families reach the same backend route either way.
export const REPORTING_ENDPOINTS_HEADER = `${REPORTING_GROUP}="${CSP_REPORT_PATH}"`;

/** Base64-encode `randomBytes` (16 bytes of real randomness from the caller, T12.2.2). */
export function generateNonce(randomBytes: Uint8Array): string {
  let binary = "";
  for (const byte of randomBytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * The CSP directive string for one request's `nonce`.
 *
 * `script-src 'nonce-…' 'strict-dynamic'`: only the nonce'd Next.js runtime scripts (and
 * whatever they load) may execute -- no inline/`unsafe-inline` fallback.
 *
 * Styles are split by kind:
 * - `<style>` ELEMENTS (`style-src-elem`, and `style-src` for browsers without the split
 *   directives) need the same per-request nonce: Next.js puts it on every stylesheet
 *   `<link>`/inlined `<style>` it renders itself (the nonce is read from the request's CSP
 *   header, see proxy.ts), and the app's CSS is a `'self'` stylesheet. An injected `<style>`
 *   block -- the CSS-injection / exfiltration vector -- is refused.
 * - `style="..."` ATTRIBUTES (`style-src-attr`) keep `'unsafe-inline'`: a nonce or hash can
 *   never apply to an attribute (a hash only with `'unsafe-hashes'`, which breaks on every
 *   value change). React renders a `style={{...}}` prop as an HTML attribute in the
 *   server-rendered HTML (only client-side updates go through the CSSOM), and three
 *   components use one: `VaultDoor.tsx` and `NotFoundVault.tsx` (ASCII-art font sizing on the
 *   logged-out landing / 404 pages) and `LatencyPanel.tsx` (computed bar offsets). Dropping
 *   it would change those approved screens. An attribute cannot load anything or run script;
 *   it can only restyle the element it is on.
 *
 * Known boundaries: Next's BUILT-IN error pages (used because the app has no `error.tsx` /
 * `global-error.tsx`) render a nonce-less `<style>` with their dark-mode theme -- under this
 * policy that block is refused (and reported), so they render in their light theme only.
 * Browsers without `style-src-attr` support (pre-2022 Firefox/Safari) fall back to
 * `style-src` and refuse the three attributes above too (cosmetic only).
 *
 * `base-uri 'none'`: the app never uses `<base>`, so an injected one can never re-point
 * relative URLs. Everything else defaults to `'self'`. `report-uri`/`report-to` both point
 * at the SAME backend route so every browser, old or new, reports to it.
 */
export function buildCsp(nonce: string): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    `style-src 'self' 'nonce-${nonce}'`,
    `style-src-elem 'self' 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    `report-uri ${CSP_REPORT_PATH}`,
    `report-to ${REPORTING_GROUP}`,
  ].join("; ");
}
