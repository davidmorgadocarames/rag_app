// T15.14.2 (block 15-switches-fe): pure, testable logic behind the admin "Switches" panel --
// same C5 extraction pattern as every other panel (adminAccounts.ts/adminAudit.ts/adminKpi.ts
// etc.: this repo's only unit-test convention, `node --test`, no component-rendering harness
// exists). The real rendering/clicking is proven by the real browser in e2e/switches.spec.ts.
//
// Every "kind" below mirrors one of `rag_app.switches.store`'s own switch_id builders
// (chat_pause_all_id, chat_pause_user_id, agent_tools_all_id, agent_tools_tool_id,
// accounts_freeze_creation_id, accounts_suspend_user_id, email_pause_sends_id,
// models_retire_id, general_lockdown_id) EXACTLY -- this module intentionally never imports
// the backend, so the two must be read side by side whenever a new switch kind is added on
// that end (see store.py's own "switch_id builders" section).

import type { AuditEventOut } from "./api.ts";
import type { FeatureStatusKey } from "./adminTriage.ts";

export type SwitchCategory = "chat" | "agent_tools" | "accounts" | "email" | "models" | "general";

export const SWITCH_CATEGORIES: readonly SwitchCategory[] = [
  "chat",
  "agent_tools",
  "accounts",
  "email",
  "models",
  "general",
];

export const CATEGORY_LABEL: Record<SwitchCategory, string> = {
  chat: "Chat",
  agent_tools: "Agent tools",
  accounts: "Accounts",
  email: "E-mail",
  models: "Models",
  general: "General",
};

export interface SwitchKind {
  category: SwitchCategory;
  kind: string;
  label: string;
  needsId: boolean;
  idLabel?: string;
  buildId: (id?: string) => string;
}

export const SWITCH_CATALOGUE: readonly SwitchKind[] = [
  {
    category: "chat",
    kind: "pause_all",
    label: "Pause all chat",
    needsId: false,
    buildId: () => "chat:pause_all",
  },
  {
    category: "chat",
    kind: "pause_user",
    label: "Pause one user's chat",
    needsId: true,
    idLabel: "User id",
    buildId: (id) => `chat:pause_user:${id}`,
  },
  {
    category: "agent_tools",
    kind: "all",
    label: "Disable all agent tools",
    needsId: false,
    buildId: () => "agent_tools:all",
  },
  {
    category: "agent_tools",
    kind: "tool",
    label: "Disable one tool",
    needsId: true,
    idLabel: "Tool id",
    buildId: (id) => `agent_tools:tool:${id}`,
  },
  {
    category: "accounts",
    kind: "freeze_creation",
    label: "Freeze new accounts & invites",
    needsId: false,
    buildId: () => "accounts:freeze_creation",
  },
  {
    category: "accounts",
    kind: "suspend_user",
    label: "Suspend a user",
    needsId: true,
    idLabel: "User id",
    buildId: (id) => `accounts:suspend_user:${id}`,
  },
  {
    category: "email",
    kind: "pause_sends",
    label: "Pause outgoing e-mail",
    needsId: false,
    buildId: () => "email:pause_sends",
  },
  {
    category: "models",
    kind: "retire",
    label: "Retire a model",
    needsId: true,
    idLabel: "Model id",
    buildId: (id) => `models:retire:${id}`,
  },
  {
    category: "general",
    kind: "lockdown",
    label: "Lockdown (admins only)",
    needsId: false,
    buildId: () => "general:lockdown",
  },
];

export function kindsForCategory(category: SwitchCategory): readonly SwitchKind[] {
  return SWITCH_CATALOGUE.filter((k) => k.category === category);
}

/** `StatusBadge`'s tone prop for an engaged/clear toggle -- "on" (the emergency action is
 * CURRENTLY ENGAGED, same convention as `rag_app.switches.store`'s own docstring) reads as
 * "crit" (red), "off" reads as "ok" (green, normal operation). */
export function switchModeTone(mode: string): FeatureStatusKey {
  return mode === "on" ? "crit" : "ok";
}

/** Whether a switch category is actually wired into a real request path yet
 * (`SwitchOut.enforced`, the backend's own honest signal) -- "off" (the same muted tone an
 * off-by-design feature already uses) when it is not, so the panel never implies a switch
 * with no real effect is doing anything. */
export function enforcedTone(enforced: boolean): FeatureStatusKey {
  return enforced ? "ok" : "off";
}

/** A `rollout` row's own `enforced: false` means something
 * DIFFERENT from every other category's -- it is never "not wired up yet" (every rollout
 * row IS wired, `rag_app.rollout.require_rollout`), it means the TARGET feature is a
 * security/privacy/stack/admin control (or has simply not opted in) and the backend read
 * side (`is_enabled_for`) is correctly IGNORING whatever this row says. `category` decides
 * which label applies -- `"rollout"` with `enforced=false` always reads "Ignored", never
 * "Not yet enforced" (which stays for `agent_tools`/any future not-yet-wired category). */
export function enforcedLabel(enforced: boolean, category: string): string {
  if (enforced) return "Enforced";
  return category === "rollout" ? "Ignored — security control" : "Not yet enforced";
}

// --- expiry picker: <input type="datetime-local"> <-> ISO ----------------------------------

/** `datetime-local`'s own value has no timezone -- interpreted (and redisplayed) as the
 * browser's LOCAL time. `""` (left blank, the default) maps to `null` (no expiry), matching
 * `SetSwitchRequest.expires_at`'s own optional-null shape. An unparsable string also maps to
 * `null` rather than throwing -- the browser's own date input never actually produces one. */
export function expiryInputToIso(value: string): string | null {
  if (!value) return null;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

/** The reverse -- an ISO string (or null/absent) back to `datetime-local`'s own format
 * (`YYYY-MM-DDTHH:mm`, local time, no seconds/offset), so an already-set switch's expiry
 * re-populates the picker when it is edited. */
export function isoToExpiryInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}`
  );
}

// --- rollout (`rag_app.rollout.ROLLOUT_MODES` -- MUST stay in sync; see that module's own
// "launched + non-dev_only only" validation, enforced server-side regardless of what this
// picker offers) --------------------------------------------------------------------------

export type RolloutMode = "off" | "percentage" | "groups" | "on";
export const ROLLOUT_MODES: readonly RolloutMode[] = ["off", "percentage", "groups", "on"];

export function rolloutSwitchId(featureId: string): string {
  return `rollout:${featureId}`;
}

/** A comma-separated groups textarea -> the trimmed, non-empty list `SetSwitchRequest.groups`
 * expects. */
export function parseGroupsInput(value: string): string[] {
  return value
    .split(",")
    .map((g) => g.trim())
    .filter((g) => g.length > 0);
}

// --- audit trail view: filter the generic security audit log to switch-only rows -----------

/** `target` is `"switch_set:<switch_id>"`/`"switch_clear:<switch_id>"` for a switch mutation
 * (`rag_app.admin_audit.record_admin_action`, called with `action="switch_set"/"switch_clear"`
 * from `rag_app.api.admin_switches`) -- every other admin action writes a DIFFERENT action
 * prefix, so this is a narrow filter over the SAME already-fetched `/admin/audit/events` list
 * the existing Audit section uses, never a new backend call. */
export function isSwitchAuditEvent(event: AuditEventOut): boolean {
  const target = event.target ?? "";
  return target.startsWith("switch_set:") || target.startsWith("switch_clear:");
}

export function switchAuditTrail(events: readonly AuditEventOut[]): AuditEventOut[] {
  return events.filter(isSwitchAuditEvent);
}
