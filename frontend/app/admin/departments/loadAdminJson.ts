// Plain TypeScript, no Next.js imports (same C5 pattern as lib/adminLoadFeatures.ts, which
// this generalises over the response TYPE -- that file stays fixed to AdminFeaturesResponse
// for its own single caller, app/admin/page.tsx; duplicating the small wrapper here keeps
// this page self-contained rather than widening a shared file for a second caller).

// Relative, not "@/..." -- this module is loaded directly by `node --test` via its own
// loadAdminJson.test.ts (no alias resolution outside Next.js's bundler, same reason
// api.test.ts's own import is relative).
import { FORCED_PASSWORD_CHANGE_DETAIL } from "../../../lib/api.ts";
import { classifyWakeSignal } from "../../../lib/wakeUp.ts";

export type AdminJsonLoadResult<T> =
  | { ok: true; data: T }
  | { ok: false; waking: boolean; forcedChangeRequired: boolean };

/** Same config-error-propagates-uncaught discipline as `loadAdminFeatures` (15-F-fix3):
 * `loadConfig()` runs OUTSIDE the try/catch, so a real config error (not a cold start) is
 * never laundered into `{ waking: true }`. */
export async function loadAdminJson<Config, T>(
  loadConfig: () => Config,
  callBackend: (config: Config) => Promise<Response>,
): Promise<AdminJsonLoadResult<T>> {
  const config = loadConfig();
  try {
    const response = await callBackend(config);
    if (response.ok) return { ok: true, data: (await response.json()) as T };
    let detail: string | null = null;
    try {
      const body = await response.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      // keep detail null
    }
    const forcedChangeRequired = response.status === 403 && detail === FORCED_PASSWORD_CHANGE_DETAIL;
    return {
      ok: false,
      waking: !forcedChangeRequired && classifyWakeSignal(response.status, detail) !== "none",
      forcedChangeRequired,
    };
  } catch {
    return { ok: false, waking: true, forcedChangeRequired: false };
  }
}
