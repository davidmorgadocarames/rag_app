// T15.3.6 (15-C-fix): pure helpers for the audit panel (components/admin/AuditPanel.tsx) --
// split out so `node --test lib/*.test.ts` (this repo's ONLY unit-test convention; no
// component-rendering harness exists here) can exercise the actual logic, not just read it
// off the component.

import type { AuditEventOut } from "./api";

/** The panel's "Actor" column: "system" for an event that never carries an actor by design
 * (`lockout`/`csp_report`, see `rag_app/api/auth.py`'s own comment), the live role
 * ("admin"/"user") when the backend's LEFT JOIN found one, or "unknown" for a user_id whose
 * account no longer exists (already-erased/pseudonymised) -- never the raw id itself here
 * (the id is a separate, deliberately pseudonymous value, never shown as if it were a name). */
export function actorCellText(userId: string | null, actorRole: string | null): string {
  if (userId === null) return "system";
  return actorRole ?? "unknown";
}

/** The "Audit" nav tag (AdminDashboard.tsx's `navTag`): "n/a" before the lazily-fetched
 * section has ever been opened (never a fabricated 0), the real recent-event count after. */
export function auditNavTag(events: AuditEventOut[] | null): string {
  return events === null ? "n/a" : `${events.length} recent`;
}

/** FE-M3 (bugs-now, 2026-12-23): AdminDashboard's lazy-load effect decides whether to fire
 * `refreshAudit()` again. Before this fix the condition was only `section === "audit" &&
 * events === null && !loading`: a failed fetch leaves `events` at `null` forever, so on a
 * persistent 4xx (an expired MFA step-up, a 429, ...) the effect re-ran at round-trip speed
 * for as long as the Audit tab stayed open. `error` (set by `refreshAudit`'s own catch, null
 * once more on a successful fetch) breaks that loop: a failed attempt stays failed until the
 * panel's own "Refresh" button is clicked again, never retried automatically. */
export function shouldAutoLoadAudit(
  section: string,
  events: unknown | null,
  loading: boolean,
  error: string | null,
): boolean {
  return section === "audit" && events === null && !loading && !error;
}
