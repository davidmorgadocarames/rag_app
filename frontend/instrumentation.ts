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
    // whitespace-only -- see lib/bffConfig.ts for the check itself (not duplicated here on
    // purpose: one place decides what "a bad BFF config" means, boot-time and per-request
    // callers both use it).
    bffConfig(env);
  } catch (err) {
    // Never swallow/soften the message -- log it in full, then exit non-zero immediately
    // (see the file header above for why a plain throw/rejection is not enough here).
    console.error(err);
    exitProcess(1);
  }
}
