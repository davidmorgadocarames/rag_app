"use client";

// DEC-212 P39 (backend ``rag_app.hidden_text``) / DEC-211 frame 7 ("Admin -- hidden-text
// events"). DEC-213 (layered model): this is the "incident" view -- a flagged citation
// actually shown to a user -- kept separate from the generic SECURITY AUDIT LOG's own
// telemetry table right above it in the same Audit section, same split frame 7's own mockup
// draws between a normal citation and the admin's dedicated card. Fed by the SAME
// already-fetched `/admin/audit/events` list AuditPanel.tsx uses (no new backend call, same
// C5 pattern as SwitchesPanel.tsx's `switchAuditTrail`).

import type { AdminAuditEventsResponse } from "@/lib/api";
import { hiddenTextAuditTrail, hiddenTextReasonsLabel } from "@/lib/adminHiddenText";
import { formatCompletedAt } from "@/lib/adminTime";

interface HiddenTextPanelProps {
  events: AdminAuditEventsResponse | null;
}

export default function HiddenTextPanel({ events }: HiddenTextPanelProps) {
  const rows = hiddenTextAuditTrail(events?.events ?? []);

  return (
    <section
      data-testid="admin-hidden-text-panel"
      aria-label="Hidden-text detector events"
      className="flex flex-col gap-2.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <p className="text-sm tracking-[0.18em] text-vault-text-strong">
        ADMIN &middot; HIDDEN-TEXT EVENTS
      </p>
      <p className="text-xs text-vault-text-muted">
        A source cited in an answer whose document the hidden-text detector flagged at
        ingestion time. Chunk content is never copied into this log -- only its opaque id and
        the reason code(s).
      </p>

      {rows.length === 0 ? (
        <p data-testid="hidden-text-empty" className="text-xs text-vault-text-muted">
          No flagged citation has reached a user in this replica yet.
        </p>
      ) : (
        <div className="flex flex-col">
          {rows.map((row) => (
            <div
              key={row.id}
              data-testid="hidden-text-row"
              className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 border-b border-vault-row-divider py-2.5 last:border-b-0"
            >
              <span className="rounded-full border border-vault-warn-border bg-vault-warn-bg px-2 py-0.5 text-[11px] text-vault-warn">
                Flagged
              </span>
              <span className="min-w-0 flex-1 truncate font-mono text-xs text-vault-text-strong">
                {row.target ?? "—"}
              </span>
              <span className="font-mono text-[11px] text-vault-text-muted">
                {hiddenTextReasonsLabel(row.result)}
              </span>
              <span className="min-w-[140px] text-right font-mono text-[11px] text-vault-text-muted">
                {formatCompletedAt(row.created_at)}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
