"use client";

// T15.3.6 (15-C-fix): the security audit log panel -- NOT in the approved mockup at all (no
// "Audit" section exists in it), so this reuses the EXISTING panel pattern/styles
// (ErasurePanel.tsx's card/table shape, LatencyPanel.tsx's header/subtitle line) instead of
// inventing a new one, per the brief ("if the mockup has no audit section, reuse the
// existing panel pattern/styles consistently and say so"). Data is `GET /admin/audit/events`
// (AdminDashboard.tsx fetches it lazily, only once this section is actually opened -- it
// never rides the hot poll/SSE path every other section's data uses). Every column is
// already opaque by construction (the backend's own "no PII" rule, `rag_app.audit`): event
// type, time, actor ROLE (never the raw account), a pseudonymous actor id, and the result/
// detail -- `ip_hmac` (a keyed digest, never a raw address) is deliberately not rendered at
// all here, on top of never being a raw IP in the first place.

import type { AdminAuditEventsResponse } from "@/lib/api";
import { actorCellText } from "@/lib/adminAudit";
import { formatCompletedAt } from "@/lib/adminTime";

interface AuditPanelProps {
  events: AdminAuditEventsResponse | null;
  loading: boolean;
  // FE-M3 (bugs-now, 2026-12-23): the last `onRefresh` failure's message, if any -- shown
  // instead of silently staying on whatever was rendered before (or forever "Refreshing…").
  error?: string | null;
  onRefresh: () => void;
}

// Same `<th>` shape as ErasurePanel.tsx's own `Th` (12px uppercase, muted, a `--line`
// bottom border) -- not shared via import (two small, independently-styled tables, same
// convention) to avoid a cross-panel dependency neither one otherwise needs.
function Th({ children, right }: { children: React.ReactNode; right?: boolean }) {
  return (
    <th
      scope="col"
      className={`border-b border-vault-line px-1.5 py-2 text-xs font-medium uppercase tracking-[0.06em] text-vault-text-muted ${
        right ? "text-right" : "text-left"
      }`}
    >
      {children}
    </th>
  );
}

export default function AuditPanel({ events, loading, error, onRefresh }: AuditPanelProps) {
  const rows = events?.events ?? [];
  // A soft signal, rendered in its OWN labelled block -- never merged into the dashboard's
  // "Active alerts" incidents banner (a separate component elsewhere), so a reader can never
  // mistake telemetry for a real incident.
  const telemetry = events?.telemetry ?? [];

  return (
    <section
      data-testid="admin-audit-panel"
      aria-label="Security audit log"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">
          SECURITY AUDIT LOG &middot; LAST {rows.length === 200 ? "200+" : rows.length} EVENTS
        </h2>
        <span className="text-xs text-vault-text-muted">
          Pseudonymous ids only &mdash; no IP addresses or e-mail
        </span>
      </div>

      <button
        type="button"
        data-testid="audit-refresh"
        onClick={onRefresh}
        disabled={loading}
        className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
      >
        {loading ? "Refreshing…" : "Refresh"}
      </button>

      {error && (
        <p data-testid="audit-error" role="alert" className="text-xs text-vault-danger-text">
          {error}
        </p>
      )}

      {telemetry.length > 0 && (
        <div
          data-testid="audit-telemetry"
          aria-label="Audit telemetry (soft signal, never a block)"
          className="flex flex-col gap-1 rounded-admin-btn border border-vault-steel-dark bg-vault-surface-raised p-2.5"
        >
          <span className="text-xs tracking-[0.1em] text-vault-text-muted">
            TELEMETRY &middot; SOFT SIGNAL, NEVER A BLOCK
          </span>
          {telemetry.map((t) => (
            <p
              key={t.code}
              data-testid="audit-telemetry-entry"
              className="text-xs text-vault-text-strong"
            >
              {t.message}
            </p>
          ))}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-collapse text-left text-sm">
          <thead>
            <tr>
              <Th>Event</Th>
              <Th>Time</Th>
              <Th>Actor</Th>
              <Th>Result</Th>
              <Th>Detail</Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} data-testid="audit-event-row">
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
                  {row.event_type}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-muted">
                  {formatCompletedAt(row.created_at)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-steel-light">
                  {actorCellText(row.user_id, row.actor_role)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-strong">
                  {row.result}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-xs text-vault-text-muted">
                  {row.target ?? "—"}
                </td>
              </tr>
            ))}
            {!loading && rows.length === 0 && (
              <tr>
                <td colSpan={5} className="px-1.5 py-2 text-vault-text-muted">
                  No audit events recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
