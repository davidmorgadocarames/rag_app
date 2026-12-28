// Pure decision logic behind `components/
// FeatureGate.tsx` -- same C5 extraction pattern as every admin panel's own `lib/adminX.ts`
// (see `lib/adminSwitches.ts`'s own header comment: `*.test.ts` files never render a
// component, this repo has no component-rendering harness). Deliberately in `lib/` (not
// `components/`) purely so the existing `node --test lib/*.test.ts` glob already in
// `package.json` picks it up with no change there.

import { isFeatureVisible, type MeFeaturesResponse } from "./features.ts";

export type FeatureGateState = "loading" | "hidden" | "visible";

/** `response === null` means the `/me/features` call has not settled yet (neither resolved
 * nor failed) -- `"loading"`: nothing renders, never a flash of the real page before the
 * check completes. `failed` (a network error, or the caller is not even authenticated) fails
 * CLOSED -- `"hidden"`, the exact same outcome a caller the feature is off for gets, never a
 * different message that would itself leak the feature's existence (checked BEFORE
 * `response`, since a failed call never has one). Otherwise reads `enabled_for_me` straight
 * off the server's own per-caller decision via `isFeatureVisible` -- never a second,
 * independently-computed answer here. */
export function resolveFeatureGateState(
  featureId: string,
  response: MeFeaturesResponse | null,
  failed: boolean,
): FeatureGateState {
  if (failed) return "hidden";
  if (response === null) return "loading";
  return isFeatureVisible(response.features, featureId) ? "visible" : "hidden";
}
