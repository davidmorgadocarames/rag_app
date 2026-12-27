// TOTP code generation for e2e tests (T13.2.10): the backend hands enrolment a real base32
// secret (``pyotp.random_base32()``, see ``rag_app.mfa.generate_totp_secret``) and verifies
// with ``pyotp`` defaults (SHA1, 30s step, 6 digits, RFC 6238) -- this computes the SAME
// code from that secret so a Playwright spec can complete MFA enrolment/confirm/step-up for
// real, with no backend test hook and no secret ever hand-typed into a test.
//
// Node-only (``node:crypto``): this file runs inside Playwright's own Node test process,
// never in the browser -- there is nothing here for the browser bundle/CSP to see.

import { createHmac } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32 decode (no padding required) -- the shape pyotp's secrets use. */
export function base32Decode(input: string): Buffer {
  // A falsy `input` (undefined/empty) means some earlier step never actually produced a
  // secret -- failing here with a clear message beats a bare `TypeError: Cannot read
  // properties of undefined (reading 'replace')` that gives no hint which caller passed it.
  if (!input) throw new Error(`base32Decode needs a non-empty secret, got: ${JSON.stringify(input)}`);
  const clean = input.replace(/=+$/, "").toUpperCase();
  let bits = "";
  for (const char of clean) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value === -1) throw new Error(`invalid base32 character: ${char}`);
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export interface TotpOptions {
  nowMs?: number; // defaults to Date.now()
  stepSeconds?: number; // pyotp default: 30
  digits?: number; // pyotp default: 6
}

/** RFC 6238 TOTP (HMAC-SHA1, pyotp's defaults) from a base32 secret. */
export function totpCode(secretBase32: string, options: TotpOptions = {}): string {
  const stepSeconds = options.stepSeconds ?? 30;
  const digits = options.digits ?? 6;
  const nowMs = options.nowMs ?? Date.now();
  const counter = Math.floor(nowMs / 1000 / stepSeconds);

  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));

  const hmac = createHmac("sha1", base32Decode(secretBase32)).update(counterBuffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const code = (binary % 10 ** digits).toString().padStart(digits, "0");
  return code;
}

/** T15.2.12/DEBT-052: a code for the step BEFORE `.totpCode()`'s current one -- for the
 * FIRST of a same-secret pair (confirm, immediately followed by step-up) that needs two
 * DISTINCT, increasing steps under the backend's anti-replay
 * (``rag_app.api.admin.claim_totp_step``). Deliberately a step in the PAST, never the
 * future: an earlier version of this helper advanced the SECOND call instead, which claims
 * a step real wall-clock time has not reached yet -- any THIRD, independent caller (e.g.
 * `stepUpOnlyMfa` re-using the same secret in a LATER, separate test) computing the
 * genuinely current code then finds its own real "now" step still behind the artificially
 * future one already claimed, and gets refused as a replay it never was (found failing for
 * real in `admin-dashboard.spec.ts`'s step-up-only test). Advancing the FIRST call
 * backwards instead keeps every claimed step at or behind real time, so later callers using
 * the genuinely current code are always >= the last claim, never blocked. */
export function previousTotpCode(secretBase32: string, options: TotpOptions = {}): string {
  const stepSeconds = options.stepSeconds ?? 30;
  const nowMs = options.nowMs ?? Date.now();
  return totpCode(secretBase32, { ...options, nowMs: nowMs - stepSeconds * 1000 });
}

/** T15.2.12/DEBT-052: blocks (Node-side `setTimeout`, never a browser action) until the
 * START of a FRESH TOTP step. For a caller that re-uses an ALREADY-ENROLLED secret a test
 * suite may have just stepped up with moments ago (`stepUpOnlyMfa`, re-using
 * `enrolAndStepUpMfa`'s secret in a later, separate `test()`): headless Playwright runs
 * fast enough that the "genuinely current" code can literally be the SAME code an earlier
 * test already submitted successfully for the SAME secret, within the SAME 30s step --
 * that is not a bug in the backend's anti-replay (the real TOTP app would show the exact
 * same digits too; the earlier use would legitimately replay), it is this helper assuming
 * "current" always means "unused". Waiting for a fresh step removes the assumption instead
 * of guessing an offset that could itself race a different caller (see `previousTotpCode`'s
 * own history). Worst case adds a full `stepSeconds` to the test; `playwright.config.ts`'s
 * 90s per-test timeout already allows for it. */
export async function waitForFreshTotpStep(options: TotpOptions = {}): Promise<void> {
  const stepSeconds = options.stepSeconds ?? 30;
  const nowMs = options.nowMs ?? Date.now();
  const msIntoStep = nowMs % (stepSeconds * 1000);
  const msUntilNextStep = stepSeconds * 1000 - msIntoStep;
  await new Promise((resolve) => setTimeout(resolve, msUntilNextStep));
}
