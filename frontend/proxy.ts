// T12.1.8 (D8) + T12.2.2/T12.2.3 (E3) + T15.5.2 (Next 16 upgrade): two independent jobs on
// every HTML route. Renamed from `middleware.ts` to `proxy.ts` (Next 16 deprecated the
// `middleware` file convention/export name in favour of `proxy`, same `nodejs`-runtime
// behaviour -- this file never used the `edge` runtime). Not to be confused with the BFF
// forwarder (`app/api/[...path]/route.ts`), which this repo's comments call "the BFF proxy":
// that is a different, pre-existing concept with the same English word.
//
// 1. A UX-ONLY redirect for the protected paths, run before a protected page's shell is ever
//    sent. Authorisation lives entirely in the backend: every /api/... call still goes
//    through the BFF to it, which is the only place a session (or a forged/expired/revoked
//    cookie) is actually verified -- this file only avoids flashing the app shell to a
//    visitor who plainly has no session cookie at all. The real logic (lib/authGuard.ts) is
//    Next.js-import-free and tested directly with `node --test`.
// 2. A fresh per-request CSP nonce (lib/csp.ts, also Next.js-import-free/tested): set on
//    BOTH the outgoing request headers (so the App Router can apply it to the scripts it
//    injects itself -- Next's documented nonce mechanism, see
//    https://nextjs.org/docs/app/guides/content-security-policy) and the response. Every
//    page under the matcher below renders dynamically (D12.2): a nonce baked into a
//    statically-generated page would be reused by every visitor, defeating the point.
//
// This file is an intentionally thin wrapper around both pure modules, like the BFF's own
// route handlers (C5 pattern) -- never unit-tested directly, only wired.
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

import { shouldRedirectToLogin } from "@/lib/authGuard";
import { CSP_HEADER_NAME, REPORTING_ENDPOINTS_HEADER, buildCsp, generateNonce } from "@/lib/csp";

export function proxy(request: NextRequest): NextResponse {
  const { pathname } = request.nextUrl;

  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = generateNonce(nonceBytes);
  const csp = buildCsp(nonce);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = shouldRedirectToLogin(pathname, request.headers.get("cookie"))
    ? NextResponse.redirect(new URL("/login", request.url))
    : NextResponse.next({ request: { headers: requestHeaders } });

  response.headers.set(CSP_HEADER_NAME, csp);
  response.headers.set("Reporting-Endpoints", REPORTING_ENDPOINTS_HEADER);
  return response;
}

export const config = {
  // Every HTML route EXCEPT the paths below. None of them is ever a document a browser runs
  // script in, so a document CSP on them would protect nothing; the static headers
  // (HSTS, nosniff, Referrer-Policy, Permissions-Policy) still reach all of them through
  // next.config.mjs's `headers()`.
  // - `_next/static`: hashed, immutable JS/CSS/font build output. A browser applies CSP
  //   from a document's (or worker's) own response, never from a script/stylesheet
  //   subresource's -- and the app starts no workers -- so a header here would be ignored,
  //   while running this function for every asset byte would cost a nonce per file.
  // - `_next/image`: the image optimizer's output. The app does not use next/image, and Next
  //   sends its own sandboxing CSP (`script-src 'none'; frame-src 'none'; sandbox`) on that
  //   route regardless.
  // - `favicon.ico`: an image.
  // - `api/`: the BFF and its JSON route handlers. A nonce-based document policy on JSON is
  //   meaningless; every proxied backend response already carries the backend's own strict
  //   API policy (`default-src 'none'; frame-ancestors 'none'`, forwarded by the BFF), and
  //   the policy's own report target, /api/csp-report, must stay reachable unconditionally
  //   rather than depend on this same function running first.
  matcher: ["/((?!_next/static|_next/image|favicon.ico|api/).*)"],
};
