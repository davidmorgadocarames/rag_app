// T15.9.5: pure, testable logic behind the admin "Accounts" panel -- same C5 extraction
// pattern this codebase already uses for every other panel (adminKpi.ts/adminTriage.ts/
// adminAudit.ts etc.), and the reason this repo has no component-test runner at all (no
// jsdom/testing-library dependency): the panel's own behaviour is proven here with plain
// `node --test`, the actual rendering/clicking is proven by the real browser in
// e2e/access-modes.spec.ts.
//
// The one-time invite/set-password link itself is never passed through anything here --
// AccountsPanel.tsx holds it in React state only, for the one render right after creation,
// and never writes it to localStorage/sessionStorage or passes it to console.* anywhere
// (changes-since-plan item (b)). This module only derives DISPLAY text from data the
// backend already considers safe to keep around (`AdminInviteOut`'s own fields, never a
// token).

import type { AdminInviteStatus } from "./api.ts";
import { formatCompletedAt } from "./adminTime.ts";

/** `StatusBadge`'s tone prop -- same four-value vocabulary as every other admin panel. */
export type InviteStatusTone = "ok" | "warn" | "crit" | "off";

export function inviteStatusTone(status: AdminInviteStatus): InviteStatusTone {
  if (status === "pending") return "ok";
  if (status === "redeemed") return "off"; // a settled, past fact -- same "off" convention
  if (status === "revoked") return "crit";
  return "warn"; // "expired"
}

export function inviteStatusLabel(status: AdminInviteStatus): string {
  return status.length === 0 ? status : status[0].toUpperCase() + status.slice(1);
}

/** Only a `pending` invite can still be revoked -- every other status is already settled. */
export function inviteIsRevocable(status: AdminInviteStatus): boolean {
  return status === "pending";
}

export function formatInviteExpiresAt(iso: string): string {
  return formatCompletedAt(iso);
}

/** A pre-existing invite backfilled before the department column existed (or a row whose
 * department was since deleted) has no name to show -- the table falls back to an em dash
 * rather than leaving the cell blank. */
export function formatInviteDepartment(departmentName: string | null): string {
  return departmentName ?? "—";
}

/** The one-time note shown right next to the link (changes-since-plan item (b)) -- a single
 * shared string so the panel and its test agree on the exact wording. */
export const ONE_TIME_LINK_NOTE =
  "Shown once -- copy it now. You will not be able to see this link again.";
