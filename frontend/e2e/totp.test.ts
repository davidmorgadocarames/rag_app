// `admin-dashboard.spec.ts` crashed with a bare
// `TypeError: Cannot read properties of undefined (reading 'replace')` when an earlier test
// in the same file failed before ever setting the module-level `adminSecret` it reuses --
// `base32Decode` got `undefined` straight through. These cover the guard added at the
// source (totp.ts) so any future caller gets a clear, actionable error instead.
import assert from "node:assert/strict";
import { test } from "node:test";

import { base32Decode, previousTotpCode, totpCode } from "./totp.ts";

test("base32Decode throws a clear error for undefined input, not a bare TypeError", () => {
  assert.throws(
    () => base32Decode(undefined as unknown as string),
    /base32Decode needs a non-empty secret, got: undefined/,
  );
});

test("base32Decode throws a clear error for an empty string", () => {
  assert.throws(
    () => base32Decode(""),
    /base32Decode needs a non-empty secret, got: ""/,
  );
});

test("base32Decode still decodes a real secret (regression, no change to the happy path)", () => {
  // "JBSWY3DPEHPK3PXP" is the well-known RFC 4648 / Google Authenticator example secret for
  // the bytes "Hello!" followed by 0xDE 0xAD 0xBE 0xEF -- compared as hex (not utf8) since
  // those trailing bytes are not valid standalone utf8.
  const decoded = base32Decode("JBSWY3DPEHPK3PXP");
  assert.equal(decoded.toString("hex"), "48656c6c6f21deadbeef");
});

test("base32Decode accepts lower-case input and trailing padding (both legal base32)", () => {
  assert.deepEqual(base32Decode("jbswy3dpehpk3pxp"), base32Decode("JBSWY3DPEHPK3PXP"));
  assert.deepEqual(base32Decode("MFRGG==="), base32Decode("MFRGG"));
});

test("totpCode/previousTotpCode still compute distinct, deterministic codes for a fixed secret", () => {
  const secret = "JBSWY3DPEHPK3PXP";
  const now = 1_700_000_000_000;
  const code = totpCode(secret, { nowMs: now });
  assert.match(code, /^\d{6}$/);
  assert.equal(code, totpCode(secret, { nowMs: now }));
  assert.notEqual(code, previousTotpCode(secret, { nowMs: now }));
});
