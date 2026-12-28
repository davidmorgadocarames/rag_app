"use client";

// T15.14.2 (block 15-switches-fe; backend T15.14.1/15-switches-be): the admin "Switches"
// section -- emergency switches (Chat, Agent tools, Accounts, E-mail, Models, General) plus
// feature rollout (launched ids only), each with an optional reason + auto-expiry, and a
// "Recent switch changes" audit trail view. No mockup exists for this section (same
// no-mockup precedent AuditPanel.tsx/AccountsPanel.tsx already set): reuses their exact
// card/table/confirm-button shapes rather than inventing a new style.
//
// Step-up re-auth: no modal here -- the whole `/admin` page already redirects to
// `/account/security` unless the session has a FRESH step-up (app/admin/page.tsx), so this
// panel is never reached without one. The one gap a page-load gate cannot close is the
// step-up TTL decaying mid-session, between page load and a later click here -- a 403 from
// a set/clear call is shown with a link back to `/account/security`, the exact wording
// app/admin/page.tsx itself already uses, instead of a generic error.
//
// Honesty about `enforced` (X13/DA-15-switches-be-2-r1): every row renders the backend's OWN
// `enforced` boolean via the shared StatusBadge -- never inferred client-side, never hidden.
// `agent_tools:`/`models:` ids always read `enforced: false` today (no real target to gate
// yet -- Phase 17's agent/MCP tools, 15-model-be's model catalogue).

import { useEffect, useState } from "react";

import {
  type AdminSwitchesListResponse,
  type AdminSwitchOut,
  type AuditEventOut,
  ApiError,
  adminAuditEvents,
  adminClearSwitch,
  adminSetSwitch,
  adminSwitchesList,
} from "@/lib/api";
import {
  CATEGORY_LABEL,
  enforcedLabel,
  enforcedTone,
  expiryInputToIso,
  isoToExpiryInput,
  kindsForCategory,
  parseGroupsInput,
  rolloutSwitchId,
  ROLLOUT_MODES,
  switchAuditTrail,
  switchModeTone,
  SWITCH_CATEGORIES,
  type RolloutMode,
  type SwitchCategory,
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

/** One already-set switch row + its Clear button (confirm-then-delete, AccountsPanel.tsx's
 * own revoke pattern). */
function SwitchRow({ record, onChanged }: { record: AdminSwitchOut; onChanged: () => void }) {
  const [confirming, setConfirming] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onClear() {
    setError(null);
    setClearing(true);
    try {
      await adminClearSwitch(record.switch_id);
      onChanged();
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setClearing(false);
      setConfirming(false);
    }
  }

  return (
    <tr data-testid={`switch-row-${record.switch_id}`}>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
        {record.switch_id}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5">
        <StatusBadge
          tone={switchModeTone(record.mode)}
          label={record.mode === "on" ? "Engaged" : record.mode}
        />
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5">
        <StatusBadge
          testId={`switch-enforced-${record.switch_id}`}
          tone={enforcedTone(record.enforced)}
          label={enforcedLabel(record.enforced, record.category)}
        />
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-muted">
        {record.reason ?? "—"}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-xs text-vault-text-muted">
        {record.expires_at ? formatCompletedAt(record.expires_at) : "never"}
      </td>
      <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-right">
        {confirming ? (
          <span className="flex justify-end gap-2">
            <button
              type="button"
              disabled={clearing}
              onClick={onClear}
              className="cursor-pointer border border-vault-danger px-2 py-1 text-vault-danger-text disabled:opacity-50"
            >
              Confirm clear?
            </button>
            <button
              type="button"
              onClick={() => setConfirming(false)}
              className="cursor-pointer border border-vault-steel-dark px-2 py-1"
            >
              Cancel
            </button>
          </span>
        ) : (
          <button
            type="button"
            onClick={() => setConfirming(true)}
            className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
          >
            Clear
          </button>
        )}
        {error && <ErrorLine error={error} />}
      </td>
    </tr>
  );
}

/** The "Set a switch" form for one emergency-switch category (never rollout -- that has its
 * own form below). */
function SetSwitchForm({
  category,
  knownToolIds,
  onSet,
}: {
  category: SwitchCategory;
  knownToolIds: readonly string[];
  onSet: () => void;
}) {
  const kinds = kindsForCategory(category);
  const [kind, setKind] = useState(kinds[0]?.kind ?? "");
  const [id, setId] = useState("");
  const [mode, setMode] = useState<"on" | "off">("on");
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selected = kinds.find((k) => k.kind === kind) ?? kinds[0];
  const toolChoicesAvailable = category !== "agent_tools" || kind !== "tool" || knownToolIds.length > 0;

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    setSubmitting(true);
    try {
      const switchId = selected.buildId(selected.needsId ? id : undefined);
      await adminSetSwitch({
        switch_id: switchId,
        category,
        mode,
        reason: reason || null,
        expires_at: expiryInputToIso(expiry),
      });
      setId("");
      setReason("");
      setExpiry("");
      onSet();
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form
      data-testid={`switch-set-form-${category}`}
      onSubmit={onSubmit}
      className="flex flex-col gap-2"
    >
      <label className="text-xs text-vault-text-muted">
        Switch
        {/* T15.14.2 fix round 4 (DA-15-switches-fe-1): same label-wrap defect fix round 2
           already fixed on the rollout Mode select -- a <select> implicitly wrapped by its
           own <label> computes its accessible name from the label's FULL subtree text,
           including every rendered <option> ("Switch" + every kind label concatenated). An
           explicit aria-label makes the real accessible name just "Switch". */}
        <select
          aria-label="Switch"
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setId("");
          }}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        >
          {kinds.map((k) => (
            <option key={k.kind} value={k.kind}>
              {k.label}
            </option>
          ))}
        </select>
      </label>

      {selected?.needsId && category === "agent_tools" && kind === "tool" ? (
        <label className="text-xs text-vault-text-muted">
          {selected.idLabel}
          {/* T15.14.2 fix round 4 (DA-15-switches-fe-1): same fix as the Switch select above --
             aria-label makes the accessible name just selected.idLabel, not idLabel + every
             tool-id option concatenated. */}
          <select
            aria-label={selected.idLabel}
            value={id}
            onChange={(e) => setId(e.target.value)}
            disabled={knownToolIds.length === 0}
            className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
          >
            <option value="" disabled>
              {knownToolIds.length === 0 ? "No tools registered yet" : "Choose a tool"}
            </option>
            {knownToolIds.map((toolId) => (
              <option key={toolId} value={toolId}>
                {toolId}
              </option>
            ))}
          </select>
        </label>
      ) : (
        selected?.needsId && (
          <label className="text-xs text-vault-text-muted">
            {selected.idLabel}
            <input
              type="text"
              required
              value={id}
              onChange={(e) => setId(e.target.value)}
              className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
            />
          </label>
        )
      )}

      <fieldset className="flex items-center gap-4 text-xs text-vault-text-muted">
        <legend className="sr-only">Mode</legend>
        <label className="flex items-center gap-1.5">
          <input
            type="radio"
            name={`${category}-mode`}
            checked={mode === "on"}
            onChange={() => setMode("on")}
          />
          Engage (on)
        </label>
        <label className="flex items-center gap-1.5">
          <input
            type="radio"
            name={`${category}-mode`}
            checked={mode === "off"}
            onChange={() => setMode("off")}
          />
          Off
        </label>
      </fieldset>

      <label className="text-xs text-vault-text-muted">
        Reason (optional)
        <input
          type="text"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>

      <label className="text-xs text-vault-text-muted">
        Auto-expire at (optional)
        <input
          type="datetime-local"
          value={expiry}
          onChange={(e) => setExpiry(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>

      <button
        type="submit"
        disabled={submitting || (selected?.needsId ? !id : false) || !toolChoicesAvailable}
        className="w-fit cursor-pointer border border-vault-amber px-3 py-1 text-xs tracking-[0.1em] text-vault-amber disabled:opacity-50"
      >
        Set switch
      </button>
      <ErrorLine error={error} />
    </form>
  );
}

/** The rollout form -- launched, non-dev_only feature ids only (the backend's own
 * `rollout_eligible_feature_ids`, never a free-typed id). */
function RolloutForm({
  featureIds,
  current,
  onSet,
}: {
  featureIds: readonly string[];
  current: AdminSwitchOut[];
  onSet: () => void;
}) {
  const [featureId, setFeatureId] = useState(featureIds[0] ?? "");
  const [mode, setMode] = useState<RolloutMode>("on");
  const [percentage, setPercentage] = useState("50");
  const [groups, setGroups] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!featureId) return;
    setError(null);
    setSubmitting(true);
    try {
      await adminSetSwitch({
        switch_id: rolloutSwitchId(featureId),
        category: "rollout",
        mode,
        percentage: mode === "percentage" ? Number(percentage) : null,
        groups: mode === "groups" ? parseGroupsInput(groups) : null,
      });
      onSet();
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  const currentById = new Map(current.map((r) => [r.switch_id, r]));

  if (featureIds.length === 0) {
    return (
      <p className="text-xs text-vault-text-muted">No launched, rollout-eligible feature yet.</p>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <ul className="flex flex-col gap-1 text-xs text-vault-text-muted" data-testid="rollout-current-list">
        {featureIds.map((id) => {
          const record = currentById.get(rolloutSwitchId(id));
          return (
            <li key={id} className="font-mono">
              {id}: {record ? record.mode : "on (default)"}
              {record?.mode === "percentage" ? ` (${record.percentage}%)` : ""}
              {record?.mode === "groups" ? ` (${record.groups.join(", ")})` : ""}
            </li>
          );
        })}
      </ul>
      <form data-testid="rollout-set-form" onSubmit={onSubmit} className="flex flex-col gap-2">
        <label className="text-xs text-vault-text-muted">
          Feature
          <select
            value={featureId}
            onChange={(e) => setFeatureId(e.target.value)}
            className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
          >
            {featureIds.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-vault-text-muted">
          Mode
          {/* T15.14.2 fix round 2: a <select> implicitly wrapped by its own <label> computes
             its accessible name from the label's FULL subtree text -- here "Mode" plus every
             rendered <option> ("off"/"percentage"/"groups"/"on"), i.e. the real (buggy)
             computed name is "Modeoffpercentagegroupson". That is a genuine a11y defect (a
             screen reader announces the garbled string, not "Mode") which also broke
             e2e/switches.spec.ts for real: Playwright's default getByLabel("Percentage")
             substring-matches that polluted name as well as the actual Percentage <input>,
             a strict-mode "resolved to 2 elements" failure (idle e2e: 10 failed/33 passed,
             switches.spec.ts:69). `aria-label` takes precedence over the label-wrap's
             content-derived name, fixing both the real defect and the test ambiguity --
             never worked around by weakening the test's selector instead. */}
          <select
            aria-label="Mode"
            value={mode}
            onChange={(e) => setMode(e.target.value as RolloutMode)}
            className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
          >
            {ROLLOUT_MODES.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </label>
        {mode === "percentage" && (
          <label className="text-xs text-vault-text-muted">
            Percentage
            <input
              type="number"
              min={0}
              max={100}
              value={percentage}
              onChange={(e) => setPercentage(e.target.value)}
              className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
            />
          </label>
        )}
        {mode === "groups" && (
          <label className="text-xs text-vault-text-muted">
            Groups (comma separated)
            <input
              type="text"
              value={groups}
              onChange={(e) => setGroups(e.target.value)}
              className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
            />
          </label>
        )}
        <button
          type="submit"
          disabled={submitting}
          className="w-fit cursor-pointer border border-vault-amber px-3 py-1 text-xs tracking-[0.1em] text-vault-amber disabled:opacity-50"
        >
          Set rollout
        </button>
        <ErrorLine error={error} />
      </form>
    </div>
  );
}

/** "Recent switch changes" -- the generic security audit log (the SAME `/admin/audit/events`
 * the existing Audit section reads), filtered client-side to switch_set/switch_clear rows
 * only. Lazily fetched (loaded the first time this panel itself mounts, never on the hot
 * poll/SSE path), same "fetch when needed" precedent AuditPanel.tsx's own lazy load set. */
function SwitchAuditTrail({
  events,
  loading,
  onRefresh,
}: {
  events: AuditEventOut[] | null;
  loading: boolean;
  onRefresh: () => void;
}) {
  const rows = switchAuditTrail(events ?? []);
  return (
    <section
      data-testid="switch-audit-trail"
      aria-label="Recent switch changes"
      className="flex flex-col gap-2 border-t border-vault-line pt-3"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">RECENT SWITCH CHANGES</h3>
        <button
          type="button"
          data-testid="switch-audit-refresh"
          onClick={onRefresh}
          disabled={loading}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[480px] border-collapse text-left text-sm">
          <thead>
            <tr>
              <Th>Action</Th>
              <Th>Time</Th>
              <Th>Result</Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} data-testid="switch-audit-row">
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
                  {row.target}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-muted">
                  {formatCompletedAt(row.created_at)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-strong">
                  {row.result}
                </td>
              </tr>
            ))}
            {!loading && rows.length === 0 && (
              <tr>
                <td colSpan={3} className="px-1.5 py-2 text-vault-text-muted">
                  No switch changes recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default function SwitchesPanel() {
  const [data, setData] = useState<AdminSwitchesListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEventOut[] | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      setData(await adminSwitchesList());
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function refreshAudit() {
    setAuditLoading(true);
    try {
      setAuditEvents((await adminAuditEvents()).events);
    } finally {
      setAuditLoading(false);
    }
  }

  // Load once, the first time this section is actually opened (AdminDashboard.tsx only
  // mounts SwitchesPanel when its own nav item is selected) -- never again automatically
  // after that; the "Refresh" buttons above cover a manual re-fetch. Same lazy-load-once
  // shape as AdminDashboard.tsx's own Audit effect.
  useEffect(() => {
    // Same accepted lazy-load-once pattern as AdminDashboard.tsx's own Audit effect; the
    // in-flight guard (loading/auditLoading) prevents a render loop.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
    void refreshAudit();
  }, []);

  const emergencySwitches = (data?.switches ?? []).filter((s) => s.category !== "rollout");
  const rolloutSwitches = (data?.switches ?? []).filter((s) => s.category === "rollout");

  return (
    <section
      data-testid="admin-switches-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">SWITCHES</h2>
        <button
          type="button"
          data-testid="switches-refresh"
          onClick={() => void refresh()}
          disabled={loading}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      <ErrorLine error={error} />

      {emergencySwitches.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-left text-sm">
            <thead>
              <tr>
                <Th>Switch</Th>
                <Th>State</Th>
                <Th>Enforcement</Th>
                <Th>Reason</Th>
                <Th>Expires</Th>
                <th scope="col" className="border-b border-vault-line px-1.5 py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {emergencySwitches.map((record) => (
                <SwitchRow key={record.switch_id} record={record} onChanged={() => void refresh()} />
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 border-t border-vault-line pt-3 sm:grid-cols-2 lg:grid-cols-3">
        {SWITCH_CATEGORIES.map((category) => (
          <div key={category} className="flex flex-col gap-2">
            <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">
              {CATEGORY_LABEL[category].toUpperCase()}
            </h3>
            <SetSwitchForm
              category={category}
              knownToolIds={data?.known_tool_ids ?? []}
              onSet={() => void refresh()}
            />
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-2 border-t border-vault-line pt-3">
        <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">
          ROLLOUT &middot; LAUNCHED FEATURES ONLY
        </h3>
        <RolloutForm
          featureIds={data?.rollout_eligible_feature_ids ?? []}
          current={rolloutSwitches}
          onSet={() => void refresh()}
        />
      </div>

      <SwitchAuditTrail events={auditEvents} loading={auditLoading} onRefresh={() => void refreshAudit()} />
    </section>
  );
}
