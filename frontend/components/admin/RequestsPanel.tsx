"use client";

// T15.15.2 (block 15-reqpanel-fe; backend T15.15.1/15-reqpanel-be, wiring T15.15.3/
// reqpanel-wire): the admin "Requests" section -- a metadata-only live request log
// (login/MFA/chat turns; NEVER request/response content -- the backend's own
// RequestLogOut/record_request contract has no content field or parameter to serialise,
// see admin_requests.py's own docstring), filters, and the three actions the backend
// exposes (suspend user, block IP, switch off a feature), each step-up + CSRF gated exactly
// like SwitchesPanel.tsx's own mutations.
//
// No mockup exists for this section -- same "no mockup, reuse the existing style"
// precedent AuditPanel.tsx/AccountsPanel.tsx/SwitchesPanel.tsx already set: the same
// Th/ErrorLine/StatusBadge/table/confirm-button shapes, never a new one invented here.
//
// Live refresh (DEC-123, 2026-12-13: SSE only, no Azure-polling fallback -- Azure is
// frozen/final so this panel never needs the dual-target split AdminDashboard.tsx's own
// features/erasure/alerts stream still carries). See lib/adminRequests.ts's own header
// comment for why this reuses the SAME generic `/admin/stream` connection as a liveness
// "tick" rather than a dedicated backend endpoint, and reconnects with an explicit,
// increasing backoff instead of the browser's default retry.
import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "@/lib/api";
import {
  adminRequestAction,
  adminRequestsList,
  type RequestAction,
  type RequestLogFilters,
  type RequestLogOut,
} from "@/lib/api/requests";
import { closedReasonMessage, parseAdminStreamData } from "@/lib/adminStream";
import { filtersToQuery, reconnectDelayMs, resultTone } from "@/lib/adminRequests";
// `expiryInputToIso`/`isoToExpiryInput` + `enforcedTone`/`enforcedLabel` are generic
// datetime-local<->ISO and honest-enforcement-badge helpers, not switches-specific despite
// living in this file (SwitchesPanel.tsx's own expiry picker + `enforced` badge) -- reused
// here rather than duplicated (DEC-100).
import {
  enforcedLabel,
  enforcedTone,
  expiryInputToIso,
  isoToExpiryInput,
} from "@/lib/adminSwitches";
import { formatCompletedAt } from "@/lib/adminTime";

import StatusBadge from "./StatusBadge";

const STEP_UP_MESSAGE =
  "Admin routes require a fresh two-factor step-up. Verify again in Account security, then retry.";

function stepUpAwareMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return STEP_UP_MESSAGE;
    return err.message;
  }
  return "Something went wrong.";
}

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

function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <p className="text-xs text-vault-danger-text">
      {error}
      {error === STEP_UP_MESSAGE && (
        <>
          {" "}
          <a href="/account/security" className="underline">
            Account security
          </a>
        </>
      )}
    </p>
  );
}

const EMPTY_FILTERS: RequestLogFilters = {};

/** The filter form -- exactly the six filters `GET /admin/requests` exposes (kind, result,
 * user_id, suspicious_only, since, until); "Apply" re-fetches with the current values,
 * "Clear" resets to no filter at all. */
function FiltersForm({
  filters,
  onApply,
}: {
  filters: RequestLogFilters;
  onApply: (next: RequestLogFilters) => void;
}) {
  const [kind, setKind] = useState(filters.kind ?? "");
  const [result, setResult] = useState(filters.result ?? "");
  const [userId, setUserId] = useState(filters.user_id ?? "");
  const [suspiciousOnly, setSuspiciousOnly] = useState(filters.suspicious_only ?? false);
  const [since, setSince] = useState(isoToExpiryInput(filters.since));
  const [until, setUntil] = useState(isoToExpiryInput(filters.until));

  function apply(e: React.FormEvent) {
    e.preventDefault();
    onApply({
      kind: kind || undefined,
      result: result || undefined,
      user_id: userId || undefined,
      suspicious_only: suspiciousOnly,
      since: expiryInputToIso(since),
      until: expiryInputToIso(until),
    });
  }

  function clear() {
    setKind("");
    setResult("");
    setUserId("");
    setSuspiciousOnly(false);
    setSince("");
    setUntil("");
    onApply(EMPTY_FILTERS);
  }

  return (
    <form
      data-testid="requests-filters-form"
      onSubmit={apply}
      className="flex flex-wrap items-end gap-3"
    >
      <label className="text-xs text-vault-text-muted">
        Kind
        <input
          type="text"
          value={kind}
          onChange={(e) => setKind(e.target.value)}
          placeholder="login, chat, mfa_step_up..."
          className="mt-1 w-40 border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="text-xs text-vault-text-muted">
        Result
        <input
          type="text"
          value={result}
          onChange={(e) => setResult(e.target.value)}
          placeholder="success, locked..."
          className="mt-1 w-40 border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="text-xs text-vault-text-muted">
        User id
        <input
          type="text"
          value={userId}
          onChange={(e) => setUserId(e.target.value)}
          className="mt-1 w-56 border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="text-xs text-vault-text-muted">
        Since
        <input
          type="datetime-local"
          value={since}
          onChange={(e) => setSince(e.target.value)}
          className="mt-1 w-48 border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="text-xs text-vault-text-muted">
        Until
        <input
          type="datetime-local"
          value={until}
          onChange={(e) => setUntil(e.target.value)}
          className="mt-1 w-48 border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="flex items-center gap-1.5 pb-1.5 text-xs text-vault-text-muted">
        <input
          type="checkbox"
          checked={suspiciousOnly}
          onChange={(e) => setSuspiciousOnly(e.target.checked)}
        />
        Suspicious only
      </label>
      <button
        type="submit"
        className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-amber px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber"
      >
        Apply
      </button>
      <button
        type="button"
        onClick={clear}
        className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel"
      >
        Clear
      </button>
    </form>
  );
}

/** One row's own action cell -- only the actions the backend can actually apply to THIS row
 * are offered (suspend user needs a user_id, block IP needs an ip_hmac); "switch off a
 * feature" is always offered but needs a feature id typed in first. Same confirm-then-act
 * shape as SwitchRow's own Clear button (SwitchesPanel.tsx). */
function RequestActionsCell({
  record,
  onDone,
}: {
  record: RequestLogOut;
  onDone: () => void;
}) {
  const [confirming, setConfirming] = useState<RequestAction | null>(null);
  const [featureId, setFeatureId] = useState("");
  const [acting, setActing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // DA-15-reqpanel-fe-2 / DEBT-104: "Block IP" is a real, audited switches.store write, but
  // `accounts:block_ip:*` is explicitly in `admin_switches.NOT_YET_ENFORCED_PREFIXES` --
  // nothing in a request path checks it yet. Tracked so the note below still shows after a
  // successful call (the row itself never changes, so there is nothing else to re-render).
  const [blockIpApplied, setBlockIpApplied] = useState(false);

  async function act(action: RequestAction) {
    setError(null);
    setActing(true);
    try {
      await adminRequestAction(record.id, {
        action,
        feature_id: action === "switch_off_feature" ? featureId : null,
      });
      setConfirming(null);
      setFeatureId("");
      if (action === "block_ip") setBlockIpApplied(true);
      onDone();
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setActing(false);
    }
  }

  // Same honesty discipline resultTone's "never mask a flagged row" rule already applies to
  // the table itself -- the backend's own `enforced: false` fact (SwitchesPanel.tsx's own
  // badge, same `NOT_YET_ENFORCED_PREFIXES` entry) is shown here too, never hidden behind a
  // generic "Action applied." success message (DA-15-reqpanel-fe-2).
  const blockIpNote = (
    <span className="flex items-center gap-1.5 text-xs text-vault-text-muted">
      <StatusBadge tone={enforcedTone(false)} label={enforcedLabel(false)} />
      Recorded for audit only -- not yet enforced in any request path.
    </span>
  );

  if (confirming === "switch_off_feature") {
    return (
      <span className="flex flex-col items-end gap-1">
        <span className="flex items-center gap-1.5">
          <input
            type="text"
            aria-label="Feature id"
            value={featureId}
            onChange={(e) => setFeatureId(e.target.value)}
            placeholder="feature id"
            className="w-28 border border-vault-steel-dark bg-transparent px-1.5 py-1 text-xs text-vault-steel-light"
          />
          <button
            type="button"
            disabled={acting || !featureId}
            onClick={() => void act("switch_off_feature")}
            className="cursor-pointer border border-vault-danger px-2 py-1 text-xs text-vault-danger-text disabled:opacity-50"
          >
            Confirm
          </button>
          <button
            type="button"
            onClick={() => setConfirming(null)}
            className="cursor-pointer border border-vault-steel-dark px-2 py-1 text-xs"
          >
            Cancel
          </button>
        </span>
        <ErrorLine error={error} />
      </span>
    );
  }

  if (confirming) {
    const label = confirming === "suspend_user" ? "Confirm suspend?" : "Confirm block?";
    return (
      <span className="flex flex-col items-end gap-1">
        {confirming === "block_ip" && blockIpNote}
        <span className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={acting}
            onClick={() => void act(confirming)}
            className="cursor-pointer border border-vault-danger px-2 py-1 text-xs text-vault-danger-text disabled:opacity-50"
          >
            {label}
          </button>
          <button
            type="button"
            onClick={() => setConfirming(null)}
            className="cursor-pointer border border-vault-steel-dark px-2 py-1 text-xs"
          >
            Cancel
          </button>
        </span>
        <ErrorLine error={error} />
      </span>
    );
  }

  return (
    <span className="flex flex-col items-end gap-1">
      <span className="flex justify-end gap-2">
        {record.user_id && (
          <button
            type="button"
            onClick={() => setConfirming("suspend_user")}
            className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-2.5 py-1.5 text-xs text-vault-amber-bright hover:border-vault-steel"
          >
            Suspend user
          </button>
        )}
        {record.ip_hmac && (
          <button
            type="button"
            onClick={() => setConfirming("block_ip")}
            className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-2.5 py-1.5 text-xs text-vault-amber-bright hover:border-vault-steel"
          >
            Block IP
          </button>
        )}
        <button
          type="button"
          onClick={() => setConfirming("switch_off_feature")}
          className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-2.5 py-1.5 text-xs text-vault-amber-bright hover:border-vault-steel"
        >
          Switch off feature
        </button>
      </span>
      {blockIpApplied && blockIpNote}
      <ErrorLine error={error} />
    </span>
  );
}

function RequestRow({ record, onChanged }: { record: RequestLogOut; onChanged: () => void }) {
  return (
    <tr data-testid={`request-row-${record.id}`}>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-xs text-vault-text-muted">
        {formatCompletedAt(record.created_at)}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
        {record.kind}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5">
        <StatusBadge
          testId={`request-result-${record.id}`}
          tone={resultTone(record.result, record.suspicion_reason)}
          label={record.suspicion_reason ? `${record.result} (${record.suspicion_reason})` : record.result}
        />
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-xs text-vault-text-muted">
        {record.user_id ?? "—"}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-muted">
        {record.latency_ms != null ? `${record.latency_ms} ms` : "—"}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-right">
        <RequestActionsCell record={record} onDone={onChanged} />
      </td>
    </tr>
  );
}

export default function RequestsPanel() {
  const [filters, setFilters] = useState<RequestLogFilters>(EMPTY_FILTERS);
  const [requests, setRequests] = useState<RequestLogOut[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const attemptRef = useRef(0);
  const filtersRef = useRef(filters);
  // Kept fresh in an effect, never assigned during render (react-hooks/refs) -- the live-
  // refresh tick effect below reads `filtersRef.current` so it never needs `filters` itself
  // as a dependency (see that effect's own comment for why).
  useEffect(() => {
    filtersRef.current = filters;
  }, [filters]);

  const refresh = useCallback(async (nextFilters: RequestLogFilters) => {
    setLoading(true);
    setError(null);
    try {
      const response = await adminRequestsList(filtersToQuery(nextFilters));
      setRequests(response.requests);
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Deliberate fetch-on-filter-change effect (same accepted pattern as SwitchesPanel.tsx's
    // own lazy-load effect) -- `refresh` sets `loading` synchronously as its own in-flight
    // guard, which the `set-state-in-effect` rule's static analysis flags.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh(filters);
  }, [filters, refresh]);

  // Live refresh (DEC-123): subscribe to the existing /admin/stream SSE connection as a
  // liveness tick (see lib/adminRequests.ts's own header comment) -- never a setInterval
  // poll. On any error/close the connection is torn down and reopened after an explicit,
  // increasing backoff (reconnectDelayMs), never the browser's own constant retry.
  useEffect(() => {
    let cancelled = false;

    function tick() {
      void refresh(filtersRef.current);
    }

    function scheduleReconnect() {
      if (cancelled) return;
      const delay = reconnectDelayMs(attemptRef.current);
      attemptRef.current += 1;
      reconnectTimerRef.current = setTimeout(connect, delay);
    }

    function connect() {
      if (cancelled) return;
      const source = new EventSource("/api/admin/stream", { withCredentials: true });
      eventSourceRef.current = source;

      source.addEventListener("snapshot", () => {
        attemptRef.current = 0;
        tick();
      });
      source.addEventListener("heartbeat", () => {
        attemptRef.current = 0;
        tick();
      });
      source.addEventListener("closed", (event) => {
        const data = parseAdminStreamData((event as MessageEvent).data);
        const reason = typeof data?.reason === "string" ? data.reason : "unknown";
        setBanner(closedReasonMessage(reason));
        source.close();
        scheduleReconnect();
      });
      source.onerror = () => {
        source.close();
        scheduleReconnect();
      };
    }

    connect();

    return () => {
      cancelled = true;
      eventSourceRef.current?.close();
      eventSourceRef.current = null;
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
    };
    // Intentionally no `filters` dependency: the live tick always re-fetches whatever
    // filters are CURRENT (filtersRef), re-subscribing to a brand-new SSE connection on
    // every filter change would be wasteful and is not needed.
  }, [refresh]);

  return (
    <section
      data-testid="admin-requests-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">REQUESTS</h2>
        <button
          type="button"
          data-testid="requests-refresh"
          onClick={() => void refresh(filters)}
          disabled={loading}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {banner && (
        <p
          data-testid="requests-stream-banner"
          className="border border-vault-danger p-2 text-xs text-vault-danger-text"
        >
          {banner}
        </p>
      )}

      <FiltersForm filters={filters} onApply={setFilters} />
      <ErrorLine error={error} />

      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] border-collapse text-left text-sm">
          <thead>
            <tr>
              <Th>Time</Th>
              <Th>Kind</Th>
              <Th>Result</Th>
              <Th>User</Th>
              <Th right>Latency</Th>
              <th scope="col" className="border-b border-vault-line px-1.5 py-2">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {(requests ?? []).map((record) => (
              <RequestRow
                key={record.id}
                record={record}
                onChanged={() => void refresh(filters)}
              />
            ))}
            {!loading && requests !== null && requests.length === 0 && (
              <tr>
                <td colSpan={6} className="px-1.5 py-2 text-vault-text-muted">
                  No requests match these filters yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
