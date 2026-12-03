// Next.js' own server-boot hook (15-F-fix3, re-check on c73f835/DA-15-F re-check).
//
// Stable since Next 15 with no config flag needed -- confirmed on this repo's own
// `"next": "15.5.29"` (frontend/package.json): `next/dist/server/config.js` only *warns*
// that `experimental.instrumentationHook` is now a no-op ("no longer needed, because
// instrumentation.js is available by default"), it is not required to opt in.
//
// Why this closes the DA's re-check finding: before this file existed, `bffConfig()`'s
// `NODE_ENV=production` + empty `CLIENT_IP_HMAC_KEYS` guard (lib/bffConfig.ts, 15-F-fix)
// only ran LAZILY, inside each route handler's own function body (api/health, api/wake,
// api/[...path], admin/page.tsx) -- `node server.js` (the standalone image's entrypoint,
// frontend/Dockerfile) started fine, the port opened, and Azure saw a Running/Healthy
// replica that then answered every real request with a 500 (or, on /admin, a misleading
// never-resolving "waking" banner -- see lib/adminLoadFeatures.ts). Not the "crash-loop"
// every doc describing this guard claimed.
//
// **Measured, not assumed, boot behaviour (important correction vs. Next's own docs, which
// say a `register()` throw simply "fails to start"):** on this repo's actual built
// standalone server (`.next/standalone/server.js`, `next build` then
// `NODE_ENV=production CLIENT_IP_HMAC_KEYS= node server.js`, verified live during
// 15-F-fix3), a plain throw from `register()` does NOT crash the process. This Next
// version's standalone server uses an eager, fire-and-forget `this.prepare().catch((err) =>
// console.error('Failed to prepare server', err))` (next/dist/server/next-server.js) --
// the rejection is only ever logged, never re-thrown to `start-server.js`'s own fatal
// `catch`, and a lazily-initialized "render server" keeps happily answering every
// subsequent request with its own per-request 500 (confirmed: `/` and `/api/health` both
// still returned HTTP 500 after the logged failure, the process stayed up, `curl` kept
// connecting). So: **`register()` calls `process.exit(1)` itself** after logging, rather
// than relying on Next to propagate the throw -- the only way to guarantee "exits non-zero
// before serving anything" on this exact Next version/config, verified by re-running the
// same build+boot with the fix in place (process exits immediately, before any request
// could be sent). `next build` never calls `register()` at all (Next skips it for
// `NEXT_PHASE === "phase-production-build"`, confirmed by reading the same file) -- this
// guard is boot-time only, matching `BACKEND_URL`'s own pre-existing unconditional throw in
// the same file never having broken a build either.
//
// **Scoped to NODE_ENV=production only (15-F-fix4, DA re-check on e8c4390/medium).**
// `bffConfig()`'s own throw conditions are not uniformly production-gated: the
// `CLIENT_IP_HMAC_KEYS` check IS gated on `NODE_ENV=production`, but the pre-existing
// `BACKEND_URL` check is unconditional (throws in every `NODE_ENV` whenever it's unset) --
// before this file existed that was harmless because the check only ran lazily, inside a
// route handler, so `next dev` without `BACKEND_URL` set just failed on first use. Once
// `register()` started calling `bffConfig()` at BOOT (15-F-fix3) with no `NODE_ENV` guard of
// its own, that unconditional `BACKEND_URL` check became a boot-time `process.exit(1)` in
// EVERY `NODE_ENV`, including `next dev` -- a materially worse first-run failure for a
// contributor who has not yet created `frontend/.env.local`, never mentioned by 15-F-fix3's
// own commit/docs/tests (flagged by the DA's re-check on e8c4390, not caught before). Fix:
// `register()` itself only calls `exitProcess` when `env.NODE_ENV === "production"` --
// catching and exiting on ANY `bffConfig()` error in production (keep: a missing
// `BACKEND_URL` in prod is just as fatal as an empty `CLIENT_IP_HMAC_KEYS`, and Azure's built
// image always sets `NODE_ENV=production`, so this still guards both conditions there); in
// dev/test, a `bffConfig()` boot-time error is logged as a warning only, with no process
// side effect -- restoring the pre-15-F-fix3 behaviour of "starts, fails lazily on first
// request" for anything that is not a production boot.
//
// A relative import, not the "@/" alias: `node --test` (lib/instrumentation.test.ts) runs
// this file's TypeScript directly without Next's own bundler/alias resolution, same reason
// every other lib/*.test.ts-covered module uses relative imports.
import { bffConfig } from "./lib/bffConfig.ts";

export function register(
  env: Record<string, string | undefined> = process.env,
  // Injectable (same DI pattern as bffProxy.ts's `fetchImpl`): the real default really ends
  // the process; tests inject a recording stub instead so `node --test` itself never dies.
  exitProcess: (code: number) => void = (code) => process.exit(code),
): void {
  // `NEXT_RUNTIME` is "nodejs" or "edge"; this app defines no edge runtime anywhere, but the
  // guard is explicit so a future edge route never silently re-runs (or skips) a Node-only
  // env-var check by accident. Treat an unset value (e.g. this test file importing the
  // function directly, outside any real Next process) the same as "nodejs" -- the only
  // runtime that actually exists here today.
  if (env.NEXT_RUNTIME !== undefined && env.NEXT_RUNTIME !== "nodejs") return;
  try {
    // Throws when NODE_ENV=production and CLIENT_IP_HMAC_KEYS is empty/missing/
    // whitespace-only, OR (in every NODE_ENV, unconditionally) when BACKEND_URL is unset --
    // see lib/bffConfig.ts for the check itself (not duplicated here on purpose: one place
    // decides what "a bad BFF config" means, boot-time and per-request callers both use it).
    bffConfig(env);
  } catch (err) {
    // 15-F-fix4: only a PRODUCTION boot gets the hard exit -- any bffConfig() error there
    // (missing BACKEND_URL, empty CLIENT_IP_HMAC_KEYS) is equally fatal before serving.
    // In dev/test, never exit: log a warning and keep the pre-15-F-fix3 behaviour of
    // failing lazily on first use (see the file header above).
    if (env.NODE_ENV === "production") {
      // Never swallow/soften the message -- log it in full, then exit non-zero immediately
      // (see the file header above for why a plain throw/rejection is not enough here).
      console.error(err);
      exitProcess(1);
    } else {
      console.warn(
        "bffConfig() failed at boot (non-production -- not exiting; this will still fail " +
          "on the first request that needs it):",
        err,
      );
    }
  }
}
