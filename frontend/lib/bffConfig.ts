// Server-only configuration for the BFF route handlers (P12-D1). BACKEND_URL is deliberately
// NOT a NEXT_PUBLIC_ variable: it must never be baked into the client bundle (the browser
// talks only to this server, which talks to the backend).

import type { ProxyConfig } from "./bffProxy.ts";

// T15.11.3 (15-H-containers): server-only guard -- this module reads BACKEND_URL/secrets
// from `process.env` and must never execute in a browser (a bundler mistake that pulled it
// into a client component would otherwise leak that configuration into the client bundle).
// `window` only ever exists in a browser/jsdom-like environment, never under Next's server
// runtime or `node --test` (both of which exercise this file today) -- same defence-in-depth
// reasoning as the npm `server-only` package, without adding a new dependency to a file this
// repo deliberately keeps "plain TypeScript, no Next.js imports" (see the header above).
if (typeof window !== "undefined") {
  throw new Error("bffConfig.ts is server-only and must never run in the browser");
}

// DEC-006: the Azure ingress's own ~240s cutoff must stay the only limit a slow upstream
// (a cold backend, a slow answer) hits -- the BFF's own timeout must never be shorter.
export const MIN_TIMEOUT_MS = 240_000;

export function bffConfig(env: Record<string, string | undefined> = process.env): ProxyConfig {
  const backendUrl = env.BACKEND_URL;
  if (!backendUrl) {
    throw new Error("BACKEND_URL is not set (server-side only -- never NEXT_PUBLIC_BACKEND_URL)");
  }
  const requested = Number(env.BFF_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(requested) && requested > 0
    ? Math.max(MIN_TIMEOUT_MS, requested)
    : MIN_TIMEOUT_MS; // fmt: skip
  const clientIpKeys = (env.CLIENT_IP_HMAC_KEYS ?? "")
    .split(",")
    .map((key) => key.trim())
    .filter((key) => key.length > 0);
  // DA-15-F-1 (DEBT-074 raised the stakes: register() now also depends on signing being
  // live). Mirrors the backend's validate_api_settings (config.py, `ENV=prod` requires a
  // non-empty CLIENT_IP_HMAC_KEYS) -- but the BFF has no equivalent `ENV` variable of its
  // own, so this reuses the ONLY production signal that already exists anywhere in the BFF:
  // `NODE_ENV`, which `frontend/Dockerfile` bakes to "production" for every built image
  // (the one CD deploys to Azure). Dev (`next dev`) and `node --test` never set it, so
  // today's unsigned/fallback behaviour is unchanged there (negative control test below).
  // Never log/echo the key itself -- only its absence is reported.
  if (env.NODE_ENV === "production" && clientIpKeys.length === 0) {
    throw new Error(
      "CLIENT_IP_HMAC_KEYS is not set (or empty/whitespace-only) with NODE_ENV=production -- " +
        "the BFF must sign the client IP in production (see backend's ENV=prod check in " +
        "rag_app.config.validate_api_settings); refusing to start rather than silently " +
        "falling back to the unsigned connection-IP bucket.",
    );
  }
  const trustedHops = Number(env.CLIENT_IP_TRUSTED_HOPS ?? "0");
  return {
    backendUrl,
    timeoutMs,
    clientIpKeys,
    trustedHops: Number.isFinite(trustedHops) ? trustedHops : 0,
  };
}
