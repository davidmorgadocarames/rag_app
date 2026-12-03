// T15.10.6 (DEC-076): the frontend's own `/me/features` client + UI-gating helper. Only ever
// called with the session cookie already set (same same-origin-cookie contract as every
// other call in `lib/api.ts`) -- `isFeatureVisible` below is UI gating only, never a
// substitute for the backend's own authorisation (a dormant/off feature's backend route is
// not reachable at all regardless of what this reports).

import { request } from "./api.ts";

export type RolloutState = "off" | "percentage" | "groups" | "on";

export interface MeFeature {
  id: string;
  name: string;
  rollout: RolloutState;
}

export interface MeFeaturesResponse {
  features: MeFeature[];
}

export function meFeatures(): Promise<MeFeaturesResponse> {
  return request("/me/features");
}

/** Whether a UI element gated on `featureId` should render at all -- `false` for an id this
 * caller's `/me/features` response never listed (not launched, i.e. dormant/retired/unknown
 * -- "no public feature list" extends to "never even named" here) AND for a listed feature
 * whose own `rollout` is `"off"`. `"percentage"`/`"groups"` are reported as visible here
 * (THIS boundary is UI-only convenience, not the per-user rollout decision itself -- a
 * feature using `"percentage"`/`"groups"` needs its OWN, server-computed per-user answer,
 * not built in this block; see this block's ADR section). */
export function isFeatureVisible(features: readonly MeFeature[], featureId: string): boolean {
  const feature = features.find((f) => f.id === featureId);
  if (!feature) return false;
  return feature.rollout !== "off";
}
