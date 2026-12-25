// `app/login/sso/page.tsx` deliberately uses a plain `<a href="/api/auth/sso/login">`
// (with an `eslint-disable-next-line @next/next/no-html-link-for-pages` right above it),
// never `next/link`'s `<Link>`: `/api/auth/sso/login` is a BFF route, not a Next.js page, so
// the client-side router has no route component to navigate to, and the OIDC redirect round
// trip (bffProxy.ts's own `redirect: "manual"`) needs a real browser navigation so the
// eventual 302 reaches the browser rather than being intercepted client-side. This guards
// that intentional choice against a future "helpful" swap to `<Link>` (which would silently
// break the SSO login button once the feature is launched) and against the lint suppression
// drifting away from the line it is meant to cover.
//
// No component-render harness exists in this repo (no @testing-library/react/jsdom
// dependency -- see lib/chatSendGuard.test.ts's own header) -- this checks the real source
// the same way that file does.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const PAGE_PATH = path.join(import.meta.dirname, "page.tsx");

test("the SSO entry point is a plain <a>, not next/link's <Link>, to the BFF login route", () => {
  const source = readFileSync(PAGE_PATH, "utf8");
  assert.match(
    source,
    /<a\s+href="\/api\/auth\/sso\/login"/,
    "app/login/sso/page.tsx must link to /api/auth/sso/login with a plain <a>, not <Link> --" +
      " <Link> cannot navigate to a BFF route that is not a Next.js page, and the OIDC redirect" +
      " round trip needs a real browser navigation.",
  );
  assert.doesNotMatch(
    source,
    /<Link[\s>]/,
    "app/login/sso/page.tsx must not import/use next/link's <Link> for the SSO entry point.",
  );
});

test("the no-html-link-for-pages lint suppression sits directly above the <a>, not orphaned", () => {
  const source = readFileSync(PAGE_PATH, "utf8");
  const disableIdx = source.indexOf(
    "eslint-disable-next-line @next/next/no-html-link-for-pages",
  );
  assert.ok(disableIdx >= 0, "the lint-suppression comment is missing");
  const afterDisable = source.slice(disableIdx, disableIdx + 200);
  assert.match(
    afterDisable,
    /<a\s/,
    "the eslint-disable-next-line comment must sit immediately above the <a> it covers",
  );
});
