// The frontend's own copy of the dormant-code gate (T15.10.1, DEC-076) -- mirrors
// `rag_app.stage` on the backend exactly (same three values, same rule), so a BFF
// route-allow-list fragment or an admin-dashboard section filters itself the SAME way a
// backend router does. See `docs/DORMANT_FEATURES.md`.
//
// Plain TypeScript, no Next.js imports, so `node --test` can exercise it directly (same
// style as bffRoutes.ts).

export type Stage = "dormant" | "launched" | "retired";

export const STAGES: readonly Stage[] = ["dormant", "launched", "retired"];

/** Whether a feature at `stage` should be mounted/shown right now -- identical rule to the
 * backend's `rag_app.stage.is_mounted`:
 * - "launched" -> always true.
 * - "dormant" -> true only with `previewAll` (review/testing shape).
 * - "retired" -> always false.
 */
export function isMounted(stage: Stage, previewAll = false): boolean {
  if (stage === "launched") return true;
  if (stage === "dormant") return previewAll;
  return false;
}
