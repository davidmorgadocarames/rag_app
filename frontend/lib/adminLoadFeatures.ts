// Plain TypeScript, no Next.js imports (same C5 pattern as lib/wakeUp.ts/lib/clientIp.ts) --
// extracted out of app/admin/page.tsx (15-F-fix3) so `node --test` can exercise the real
// logic directly, and so the config-load step is a provable, separate step rather than
// something only readable by eye inside a Server Component.
import { FORCED_PASSWORD_CHANGE_DETAIL, type AdminFeaturesResponse } from "./api.ts";
import { classifyWakeSignal } from "./wakeUp.ts";

export type AdminLoadResult =
  | { ok: true; data: AdminFeaturesResponse }
  // T13.9.1 (DEBT-056): distinguishes "really not an admin" (a real 4xx: show today's
  // message) from a cold-start-shaped failure (never show it as "you do not have access" --
  // that would be a 4xx-shaped lie about a user who may well be an admin).
  // T15.9.5: `forcedChangeRequired` is its OWN third case, never folded into `waking` --
  // app/admin/page.tsx redirects to /change-password on it instead of showing either the
  // "no access" or the "waking" message (this is a real, authenticated account that is
  // simply blocked everywhere else until it changes its password, rag_app.api.auth's
  // FORCED_CHANGE_ALLOWED_ROUTES).
  | { ok: false; waking: boolean; forcedChangeRequired: boolean };

/**
 * 15-F-fix3 (DA re-check on c73f835): `loadConfig()` is called and awaited OUTSIDE the
 * try/catch below, on purpose. Before this fix, `app/admin/page.tsx`'s own `loadFeatures()`
 * called `bffConfig()` *inside* the same try that wraps the network call to the backend, so
 * a thrown config error (e.g. `CLIENT_IP_HMAC_KEYS` empty with `NODE_ENV=production`,
 * lib/bffConfig.ts) was caught by the same catch-all that handles a genuine cold start and
 * silently mapped to `{ ok: false, waking: true }` -- the one place this project's
 * production fail-fast was supposed to be LOUD instead rendered the exact same
 * "Admin... waking, reload this page in a little while" banner a real cold start shows.
 * Reloading would never fix a missing secret, and an operator reading that banner has no
 * reason to suspect one. A config error here must propagate (never be swallowed into
 * "waking"); only a failure of the actual network call to the backend (connect refused,
 * timeout -- the real cold-start signature) is "maybe waking up".
 */
export async function loadAdminFeatures<Config>(
  loadConfig: () => Config,
  callBackend: (config: Config) => Promise<Response>,
): Promise<AdminLoadResult> {
  const config = loadConfig(); // a config error throws HERE -- never caught below
  try {
    const response = await callBackend(config);
    if (response.ok) return { ok: true, data: (await response.json()) as AdminFeaturesResponse };
    let detail: string | null = null;
    try {
      const body = await response.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      // keep detail null
    }
    const forcedChangeRequired =
      response.status === 403 && detail === FORCED_PASSWORD_CHANGE_DETAIL;
    return {
      ok: false,
      waking: !forcedChangeRequired && classifyWakeSignal(response.status, detail) !== "none",
      forcedChangeRequired,
    };
  } catch {
    // The BFF's own fetch to the backend never got a response at all -- the same signature
    // as a cold start with no replica listening yet.
    return { ok: false, waking: true, forcedChangeRequired: false };
  }
}
