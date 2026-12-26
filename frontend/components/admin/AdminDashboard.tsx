"use client";

// T13.2.1-T13.2.8/T13.8.4-T13.8.6: the admin dashboard's CSR half. The SSR shell
// (app/admin/page.tsx) already proved role+MFA server-side and did the first
// `/admin/features` load (T13.2.1); everything from here on is client-rendered and kept
// live either by SSE (T13.4.1, local) or low-frequency polling + a manual refresh (T13.4.2,
// Azure) -- the MODE itself comes from the backend's own `live_mode` field (TF14), never a
// frontend build-time variable.
//
// 13-G2 redesign: a header + alert banner + up to four KPI tiles + a left-hand section menu
// (Triage/Pipeline/Quality/Erasure/Defence lab) replace the old always-on card stack. Triage
// (T13.8.5/T13.8.6) is the only section redesigned this block; Pipeline/Quality/Erasure/
// Defence lab render their EXISTING panels unchanged inside the new shell (13-G3 redesigns
// those). Deliberately no "MFA verified" badge here (reviewed, approved mockup change): every
// `/admin/*` request already re-proves the step-up server-side, so a client-side badge would
// just echo a point-in-time fact the UI cannot itself keep guaranteeing mid-session.

import { useCallback, useEffect, useRef, useState } from "react";

import {
  adminAuditEvents,
  adminErasure,
  adminEval,
  adminFeatures,
  adminLatency,
  type AdminAlertOut,
  type AdminAuditEventsResponse,
  type AdminErasureResponse,
  type AdminEvalResponse,
  type AdminFeaturesResponse,
  type AdminLatencyResponse,
  ApiError,
  type FeatureHealthOut,
} from "@/lib/api";
import { auditNavTag, shouldAutoLoadAudit } from "@/lib/adminAudit";
import {
  alertSeverityCounts,
  chatLatencySummary,
  erasureQueueSummary,
  featuresHealthySummary,
  qualityNavTag,
} from "@/lib/adminKpi";
import { closedReasonMessage, parseAdminStreamData, sortAlertsBySeverity } from "@/lib/adminStream";
import { resolveAlertJump, sortFeaturesWorstFirst, type TriageFilterKey } from "@/lib/adminTriage";
import { createRetryGuard } from "@/lib/retryGuard";
import { isMounted, type Stage } from "@/lib/stage";
import { useWakeState } from "@/lib/useWakeState";
import { WakeUpError } from "@/lib/wakeUp";

import WakeBanner from "../WakeBanner";
import AccountsPanel from "./AccountsPanel";
import AuditPanel from "./AuditPanel";
import DefenceLabPanel from "./DefenceLabPanel";
import DocBucketPanel from "./DocBucketPanel";
import ErasurePanel from "./ErasurePanel";
import FeatureDrawer from "./FeatureDrawer";
import HiddenTextPanel from "./HiddenTextPanel";
import InactiveAccountsPanel from "./InactiveAccountsPanel";
import LatencyPanel from "./LatencyPanel";
import ModelsPanel from "./ModelsPanel";
import QualityPanel from "./QualityPanel";
import RequestsPanel from "./RequestsPanel";
import StatusBadge from "./StatusBadge";
import SwitchesPanel from "./SwitchesPanel";
import TriagePanel from "./TriagePanel";

// Azure (T13.4.2): low frequency + a manual "Refresh now" button, never a tight loop --
// Container Apps scale-to-zero + internal ingress make this the server-side-decided mode.
const POLL_INTERVAL_MS = 60_000;

// FE-M3 (bugs-now, 2026-12-23): same message/shape as SwitchesPanel.tsx/RequestsPanel.tsx/
// DocBucketPanel.tsx's own `stepUpAwareMessage` (not shared via import -- each panel keeps
// its own small, independently-styled copy, same precedent those three already set).
const STEP_UP_MESSAGE =
  "Admin routes require a fresh two-factor step-up. Verify again in Account security, then retry.";

function stepUpAwareMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return STEP_UP_MESSAGE;
    return err.message;
  }
  return "Something went wrong.";
}

interface AdminDashboardProps {
  initial: AdminFeaturesResponse;
  // T15.10.1 (DEC-076): review/testing only, never read from live state -- see
  // `docs/DORMANT_FEATURES.md`'s "two test shapes". No real caller passes this yet
  // (`app/admin/page.tsx` does not); plumbed through now so the filter below has something
  // real to key on once a reviewer needs the preview-all shape.
  previewAll?: boolean;
}

type Section =
  | "triage"
  | "pipeline"
  | "quality"
  | "erasure"
  | "audit"
  | "accounts"
  | "switches"
  | "inactive"
  | "requests"
  | "lab"
  // T17.3b.6 (block docgen-bucket, dormant/X13): the document-request token bucket --
  // stage "dormant" below, same reason as dummy-feature (no consumer, no real
  // account-type signal yet) but a REAL panel/routes once previewed, not a fixture.
  | "doc-bucket"
  // The model catalogue's admin read-only list -- `stage: "dormant"` below, same reason as
  // doc-bucket just above: the backend routes this panel calls are themselves dormant.
  | "models"
  // T15.10.1: the dummy feature's own admin-section fixture (stage "dormant" below) --
  // proves SECTION_DEFS filters a dormant entry out of the nav exactly like a dormant
  // backend route/BFF fragment, never rendered in the normal (previewAll=false) shape.
  | "dummy-feature";

const SECTION_DEFS: { key: Section; label: string; stage: Stage }[] = [
  { key: "triage", label: "Triage", stage: "launched" },
  { key: "pipeline", label: "Pipeline", stage: "launched" },
  { key: "quality", label: "Quality", stage: "launched" },
  { key: "erasure", label: "Erasure", stage: "launched" },
  // T15.3.6 (15-C-fix): not in the approved mockup (no "Audit" section exists in it) --
  // appended after the mockup's own five sections, never inserted between them.
  { key: "audit", label: "Audit", stage: "launched" },
  // T15.9.5 (DEC-072 = E1 + D1): same "no mockup, append after the existing sections"
  // precedent as Audit above -- admin-created accounts + one-time invite links.
  { key: "accounts", label: "Accounts", stage: "launched" },
  // T15.14.2 (block 15-switches-fe): same "no mockup, append after the existing sections"
  // precedent as Audit/Accounts above -- emergency switches + feature rollout.
  { key: "switches", label: "Switches", stage: "launched" },
  // T15.19.2 fix round 1 (DA finding 1): same "no mockup, append after the existing
  // sections" precedent as Audit/Accounts/Switches above -- the "expiring accounts" list.
  { key: "inactive", label: "Inactive accounts", stage: "launched" },
  // T15.15.2 (block 15-reqpanel-fe): same "no mockup, append after the existing sections"
  // precedent as Audit/Accounts/Switches/Inactive accounts above -- the metadata-only live
  // request log + its three actions.
  { key: "requests", label: "Requests", stage: "launched" },
  { key: "lab", label: "Defence lab", stage: "launched" },
  // T17.3b.6 (block docgen-bucket): dormant -- no document-generation consumer exists yet
  // (17-doc-gen/17-mcp-docgen), so there is nothing for an admin to usefully configure
  // ahead of real traffic; the backend routes it calls are themselves stage="dormant".
  { key: "doc-bucket", label: "Doc bucket", stage: "dormant" },
  { key: "models", label: "Models", stage: "dormant" },
  { key: "dummy-feature", label: "Dummy feature", stage: "dormant" },
];

// T13.8.4/T13.8.7: a severity badge (icon + text, never colour alone) plus a jump action to
// the related feature (AdminAlertOut.feature_ids, T13.8.3a) -- or, for the two erasure-shaped
// alert codes (DEC-043/DA-13-G2-1), always to the Erasure section regardless of feature_ids
// (see adminTriage.ts::resolveAlertJump for why `feature_ids` alone is not enough here).
function AlertBanner({
  alerts,
  features,
  onJumpToFeature,
  onJumpToSection,
}: {
  alerts: AdminAlertOut[];
  features: FeatureHealthOut[];
  onJumpToFeature: (id: string) => void;
  onJumpToSection: (section: Section) => void;
}) {
  if (alerts.length === 0) return null;
  return (
    <section
      aria-label="Active alerts"
      data-testid="admin-alert-banner"
      className="flex flex-col gap-2"
    >
      {sortAlertsBySeverity(alerts).map((alert) => {
        const tone = alert.severity === "red" ? "crit" : "warn";
        const target = resolveAlertJump(alert, features);
        return (
          <div
            key={alert.code}
            data-testid={`admin-alert-${alert.code}`}
            // T13.12.2: `px-3.5 py-2.5` (14/10px) matches the mockup's own alert box padding
            // exactly (Main.dc.html `al.boxStyle`: `padding: 10px 14px`).
            className={`flex flex-wrap items-center gap-3 rounded-admin-card border px-3.5 py-2.5 text-xs ${
              tone === "crit" ? "border-vault-crit-border bg-vault-crit-bg" : "border-vault-warn-border bg-vault-warn-bg"
            }`}
          >
            <StatusBadge tone={tone} label={alert.severity === "red" ? "Critical" : "Warning"} />
            <span className="flex-1 text-vault-text-strong">{alert.message}</span>
            {target.featureId ? (
              <button
                type="button"
                data-testid={`admin-alert-${alert.code}-open`}
                onClick={() => onJumpToFeature(target.featureId as string)}
                className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
              >
                Open feature
              </button>
            ) : target.section ? (
              <button
                type="button"
                data-testid={`admin-alert-${alert.code}-open`}
                onClick={() => onJumpToSection(target.section as Section)}
                className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
              >
                Open erasure
              </button>
            ) : null}
          </div>
        );
      })}
    </section>
  );
}

// T13.J.1: `subClass` colours the sub-line the same way the mockup's own KPI tiles do (a
// severity-tinted sub-line, never the tile value/label itself) -- always derived from the real
// counts already computed by the caller below, never a client-side threshold of its own.
function KpiTile({
  label,
  value,
  sub,
  subClass = "text-vault-text-muted",
}: {
  label: string;
  value: string;
  sub: string;
  subClass?: string;
}) {
  return (
    // T13.12.2: `px-[18px] py-4` (18/16px) matches the mockup's own KPI tile padding exactly
    // (Main.dc.html's kpis section: `padding: 16px 18px`) -- the pre-13-J3 `p-3` (12px all
    // round) never matched it.
    <div className="flex flex-col gap-1.5 rounded-admin-card border border-vault-line bg-vault-surface px-[18px] py-4">
      <span className="text-xs uppercase tracking-[0.08em] text-vault-text-muted">{label}</span>
      <span className="font-mono text-2xl font-semibold text-vault-text-strong">{value}</span>
      <span className={`text-xs ${subClass}`}>{sub}</span>
    </div>
  );
}

// T13.8.4: at most four KPI tiles, every number a direct read of real `/admin/*` data (never
// a client-side threshold of its own) -- same "aggregate, this replica only" caveat as the
// rest of the dashboard.
function KpiTiles({
  features,
  alerts,
  latency,
  erasure,
}: {
  features: FeatureHealthOut[];
  alerts: AdminAlertOut[];
  latency: AdminLatencyResponse | null;
  erasure: AdminErasureResponse | null;
}) {
  const health = featuresHealthySummary(features);
  const severity = alertSeverityCounts(alerts);
  const chat = chatLatencySummary(latency?.stages ?? []);
  const queue = erasureQueueSummary(erasure?.requests ?? []);

  return (
    <section
      aria-label="Key indicators"
      data-testid="admin-kpi-tiles"
      className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4"
    >
      <KpiTile
        label="Features healthy"
        value={`${health.healthy} / ${health.countedTotal}`}
        sub={`${health.critical} critical · ${health.warning} warning · ${health.offByDesign} off by design`}
        subClass={health.critical > 0 ? "text-vault-crit" : health.warning > 0 ? "text-vault-warn" : undefined}
      />
      <KpiTile
        label="Active alerts"
        value={String(alerts.length)}
        sub={`${severity.red} red · ${severity.amber} amber`}
        subClass={severity.red > 0 ? "text-vault-crit" : severity.amber > 0 ? "text-vault-warn" : undefined}
      />
      <KpiTile
        label="Chat latency (avg)"
        value={chat.avgSeconds !== null ? `${chat.avgSeconds.toFixed(2)}s` : "n/a"}
        sub={chat.slowestStage ? `slowest stage: ${chat.slowestStage}` : "no data yet"}
      />
      <KpiTile
        label="Erasure queue"
        value={String(queue.pending)}
        // T13.12.2: the mockup's own sub-line always shows BOTH clauses ("0 overdue · 1 near
        // deadline", Main.dc.html kpis[3]) -- the pre-13-J3 text dropped the near-deadline
        // count entirely, and so never coloured the sub-line amber for a queue with nothing
        // overdue yet but something about to be.
        sub={`${queue.overdue} overdue · ${queue.nearDeadline} near deadline`}
        subClass={
          queue.overdue > 0
            ? "text-vault-crit"
            : queue.nearDeadline > 0
              ? "text-vault-warn"
              : undefined
        }
      />
    </section>
  );
}

export default function AdminDashboard({ initial, previewAll = false }: AdminDashboardProps) {
  const [features, setFeatures] = useState<FeatureHealthOut[]>(initial.features);
  const [liveMode] = useState(initial.live_mode);
  const [erasure, setErasure] = useState<AdminErasureResponse | null>(null);
  const [latency, setLatency] = useState<AdminLatencyResponse | null>(null);
  const [evalResult, setEvalResult] = useState<AdminEvalResponse | null>(null);
  // T15.3.6 (15-C-fix): lazily fetched -- unlike every other section's data, this never
  // rides the hot poll/SSE path (fetched once the "audit" nav item is actually opened, via
  // the effect below, same "fetch when needed" shape as refreshErasure's own manual re-fetch
  // after an action, not the eager initial-load effect every other section uses).
  const [auditEvents, setAuditEvents] = useState<AdminAuditEventsResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  // FE-M3 (bugs-now, 2026-12-23): set on a failed `refreshAudit()`, cleared on success --
  // the lazy-load effect below stops retrying once this is non-null (see its own comment).
  const [auditError, setAuditError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<AdminAlertOut[]>(initial.alerts ?? []);
  const [banner, setBanner] = useState<string | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const [section, setSection] = useState<Section>("triage");
  const [triageFilter, setTriageFilter] = useState<TriageFilterKey>("all");
  const [selectedFeatureId, setSelectedFeatureId] = useState<string | null>(
    () => sortFeaturesWorstFirst(initial.features)[0]?.id ?? null,
  );
  // T13.8.4: "refreshed Ns ago" -- a plain wall-clock tick, display-only, never influences
  // when data is actually re-fetched (that stays SSE/poll-interval driven below).
  const [lastSync, setLastSync] = useState<number>(() => Date.now());
  const [now, setNow] = useState<number>(() => Date.now());
  // T13.9.1 (DEBT-056): every /admin/* call here is a GET -- idempotent by construction, so
  // lib/wakeUp.ts always retries a cold-start-shaped failure automatically, whatever its
  // "safe"/"unsafe" classification; this hook only drives the shared banner around that
  // already-safe retry loop. If the retry budget is exhausted, "Refresh now" below retries
  // explicitly on the user's own click (polling will also pick it back up on its own tick).
  const wake = useWakeState();
  // DA-13-H-1 fix (13-H-fix): same gap as ChatPage/LoginPanel's Retry button -- "Refresh now"
  // below calls `refreshAll()` with no guard of its own, so a double click could fire two
  // concurrent fetch rounds. These GETs have no side effect to duplicate, but the overlapping
  // requests/state updates are still wasted work; guarded the same way for consistency.
  const retryGuardRef = useRef(createRetryGuard());
  const [retrying, setRetrying] = useState(false);

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // wake's onWaking/onRecovered/onFailed/reset(/startPending/clearPending) are stable
  // (useCallback, no deps) -- used directly rather than the `wake` object itself so this
  // callback's own identity does not change every time the waking banner toggles (which
  // would otherwise restart the poll interval below on every wake/recover).
  const { onWaking, onRecovered, onFailed, reset: resetWake, startPending, clearPending } = wake;
  const refreshAll = useCallback(async () => {
    try {
      // DA-13-E-2: alerts come with /admin/features (same probe sweep) -- no separate poll.
      const [f, e, l, ev] = await Promise.all([
        adminFeatures({ onWaking, onRecovered }),
        adminErasure({ onWaking, onRecovered }),
        adminLatency({ onWaking, onRecovered }),
        adminEval({ onWaking, onRecovered }),
      ]);
      setFeatures(f.features);
      setErasure(e);
      setLatency(l);
      setEvalResult(ev);
      setAlerts(f.alerts ?? []);
      setLastSync(Date.now());
      resetWake();
    } catch (err) {
      if (err instanceof WakeUpError) {
        onFailed();
        return;
      }
      throw err;
    }
  }, [onWaking, onRecovered, onFailed, resetWake]);

  const onRetryRefresh = useCallback(async () => {
    await retryGuardRef.current.run(async () => {
      setRetrying(true);
      try {
        await refreshAll();
      } finally {
        setRetrying(false);
      }
    });
  }, [refreshAll]);

  const refreshErasure = useCallback(async () => {
    setErasure(await adminErasure());
    setLastSync(Date.now());
  }, []);

  // T15.3.6 (15-C-fix): no `onWaking`/`onRecovered` wiring here on purpose -- this section
  // is opened occasionally, never part of the page-load wake-up race the trio below guards
  // (deliberately NOT using the shared `wake` banner for a section nobody is staring at on
  // first paint); a failure here sets `auditError` (FE-M3) instead of rendering nothing new.
  const refreshAudit = useCallback(async () => {
    setAuditLoading(true);
    try {
      const events = await adminAuditEvents();
      setAuditEvents(events);
      setAuditError(null);
    } catch (err) {
      // FE-M3 (bugs-now, 2026-12-23): without this catch, the rejection was unhandled AND
      // `auditEvents` stayed `null` -- the lazy-load effect below re-ran on every
      // auditLoading true->false flip, at round-trip speed, for as long as the Audit tab
      // stayed open (a step-up-expired admin, or a 429/403, retried forever).
      setAuditError(stepUpAwareMessage(err));
    } finally {
      setAuditLoading(false);
    }
  }, []);

  // Lazy load: the FIRST time the Audit nav item is opened, never before (and never again
  // automatically after that -- the panel's own "Refresh" button covers a manual re-fetch,
  // and a failed attempt stays failed until that explicit retry -- see `auditError` above).
  useEffect(() => {
    if (shouldAutoLoadAudit(section, auditEvents, auditLoading, auditError)) {
      // T15.5.2 (Next 16 upgrade, eslint-plugin-react-hooks v7): deliberate lazy-load-once
      // effect (see the comment above) -- `refreshAudit` sets `auditLoading` synchronously as
      // its own in-flight guard, which the new `set-state-in-effect` rule's static analysis
      // flags; `shouldAutoLoadAudit`'s own `loading`/`error` checks already prevent a render
      // loop (FE-M3, lib/adminAudit.ts). Accepted pattern, not a behaviour change.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      void refreshAudit();
    }
  }, [section, auditEvents, auditLoading, auditError, refreshAudit]);

  // First client-side load (SSR only fetched /admin/features) -- regardless of live mode.
  // T13.9.1: wired to the same wake hooks as refreshAll, so a cold-start-shaped failure
  // right on this very first render (e.g. the first admin visit after a long idle period)
  // shows the banner too, in both SSE and polling mode -- these three GETs are not gated by
  // `liveMode` at all.
  // T13.11.5 (DEBT-060): ALSO the "admin dashboard loads" pending-visual case -- armed once
  // for the whole trio, cleared only once all three have settled (success or an already-
  // handled WakeUpError), via Promise.allSettled on their own (already-caught) promises.
  // Deliberately NOT wired into `refreshAll`/the poll interval/"Refresh now" below: this
  // block's scope is page LOAD only, never touching the existing polling behaviour.
  useEffect(() => {
    startPending();
    const erasureDone = adminErasure({ onWaking, onRecovered })
      .then((e) => {
        setErasure(e);
        setLastSync(Date.now());
        resetWake();
      })
      .catch((err) => {
        if (err instanceof WakeUpError) onFailed();
      });
    const latencyDone = adminLatency({ onWaking, onRecovered })
      .then((l) => {
        setLatency(l);
        setLastSync(Date.now());
        resetWake();
      })
      .catch((err) => {
        if (err instanceof WakeUpError) onFailed();
      });
    const evalDone = adminEval({ onWaking, onRecovered })
      .then((ev) => {
        setEvalResult(ev);
        setLastSync(Date.now());
        resetWake();
      })
      .catch((err) => {
        if (err instanceof WakeUpError) onFailed();
      });
    void Promise.allSettled([erasureDone, latencyDone, evalDone]).then(() => clearPending());
  }, [onWaking, onRecovered, onFailed, resetWake, startPending, clearPending]);

  // T13.4.1: SSE, local only.
  useEffect(() => {
    if (liveMode !== "sse") return undefined;
    const source = new EventSource("/api/admin/stream", { withCredentials: true });
    eventSourceRef.current = source;

    function applySnapshot(event: MessageEvent) {
      const data = parseAdminStreamData(event.data);
      if (!data) return;
      const parsedFeatures = data.features;
      const parsedErasure = data.erasure;
      const parsedAlerts = data.alerts;
      if (Array.isArray(parsedFeatures)) setFeatures(parsedFeatures as FeatureHealthOut[]);
      if (parsedErasure && typeof parsedErasure === "object") {
        setErasure(parsedErasure as AdminErasureResponse);
      }
      if (Array.isArray(parsedAlerts)) setAlerts(parsedAlerts as AdminAlertOut[]);
      setLastSync(Date.now());
    }

    source.addEventListener("snapshot", applySnapshot);
    source.addEventListener("heartbeat", applySnapshot);
    source.addEventListener("closed", (event) => {
      const data = parseAdminStreamData((event as MessageEvent).data);
      const reason = typeof data?.reason === "string" ? data.reason : "unknown";
      setBanner(closedReasonMessage(reason));
      source.close();
    });

    return () => {
      source.close();
      eventSourceRef.current = null;
    };
  }, [liveMode]);

  // T13.4.2: polling, Azure -- low frequency + a manual "Refresh now" button.
  useEffect(() => {
    if (liveMode !== "polling") return undefined;
    const id = setInterval(() => {
      refreshAll().catch(() => undefined);
    }, POLL_INTERVAL_MS);
    return () => clearInterval(id);
  }, [liveMode, refreshAll]);

  const jumpToFeature = useCallback((featureId: string) => {
    setSection("triage");
    setTriageFilter("all");
    setSelectedFeatureId(featureId);
  }, []);
  const jumpToSection = useCallback((target: Section) => setSection(target), []);

  const sortedFeatures = sortFeaturesWorstFirst(features);
  const selectedFeature =
    features.find((f) => f.id === selectedFeatureId) ?? sortedFeatures[0] ?? null;

  const labFeature = features.find((f) => f.id === "admin-defence-lab");
  // T13.3.1 precedent: same gate DefenceLabPanel itself already uses -- the lab tab only
  // exists when the lab's own routes are actually mounted here (local), never on Azure.
  const labAvailable = labFeature?.probe_status === "ok";

  const health = featuresHealthySummary(features);
  const queueSummary = erasureQueueSummary(erasure?.requests ?? []);
  const navTag: Record<Section, string> = {
    triage: `${health.critical + health.warning} to look at`,
    pipeline: `${latency?.stages.length ?? 0} stages`,
    quality: qualityNavTag(evalResult),
    erasure: `${queueSummary.pending} pending`,
    // T15.3.6 (15-C-fix): lazily fetched, so "n/a" until the section has been opened at
    // least once -- never a fabricated 0 before the real count is actually known.
    audit: auditNavTag(auditEvents?.events ?? null),
    // T15.9.5: never fetched on the hot poll/SSE path (same lazy-load precedent as "audit"
    // above) -- the panel loads its own invite list the first time it is opened.
    accounts: "manage",
    switches: "manage",
    // T15.19.2 fix round 1: same "fetches its own data, never the hot poll/SSE path"
    // precedent as accounts/switches above -- the panel loads its own list the first time
    // it is opened.
    inactive: "manage",
    // T15.15.2: same "fetches its own data, never the hot poll/SSE path" precedent as
    // accounts/switches/inactive above for the INITIAL load -- the panel's own live refresh
    // (DEC-123) subscribes to this same /admin/stream connection itself, independently.
    requests: "live",
    lab: "local",
    // T17.3b.6: never shown in the normal shape (filtered out below) -- only reachable with
    // previewAll, same reason as dummy-feature right below.
    "doc-bucket": "dormant",
    // Same "never shown in the normal shape" reason as doc-bucket just above.
    models: "dormant",
    // T15.10.1: never shown in the normal shape (filtered out below) -- only reachable with
    // previewAll.
    "dummy-feature": "dormant",
  };

  const elapsedSeconds = Math.max(0, Math.round((now - lastSync) / 1000));
  const refreshText =
    liveMode === "polling"
      ? `refreshed ${elapsedSeconds}s ago · polling every ${POLL_INTERVAL_MS / 1000}s`
      : `refreshed ${elapsedSeconds}s ago · live stream`;

  return (
    // T13.12.2: `max-w-[1440px]` matches the mockup's own page max-width exactly
    // (Main.dc.html line 21) -- Tailwind's `max-w-6xl` (1152px) never matched it.
    <main className="mx-auto flex max-w-[1440px] flex-col gap-4 px-4 py-6 sm:px-6 sm:py-8">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-vault-line pb-4">
        <div className="flex items-center gap-3.5">
          {/* T13.12.2: the mockup's own header target/radar icon (Main.dc.html line 26,
              28x28, amber stroke, aria-hidden) -- missing entirely pre-13-J3. */}
          <svg
            width="28"
            height="28"
            viewBox="0 0 24 24"
            fill="none"
            stroke="#d99a3f"
            strokeWidth={1.6}
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <circle cx="12" cy="12" r="9" />
            <circle cx="12" cy="12" r="3.5" />
            <path d="M12 3v3M12 18v3M3 12h3M18 12h3" />
          </svg>
          <div>
            <h1
              data-testid="admin-header-title"
              className="font-mono text-xl font-semibold tracking-[0.12em] text-vault-text-strong"
            >
              SECRAG &middot; ADMIN
            </h1>
            <p className="text-xs text-vault-text-muted">Operations dashboard</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs text-vault-text-muted">
          <span className="rounded-full border border-vault-steel-dark px-2.5 py-1 font-mono">
            live mode: <span className="text-vault-text-strong">{liveMode}</span>
          </span>
          <span data-testid="admin-refresh-text" className="font-mono">
            {refreshText}
          </span>
          {liveMode === "polling" && (
            // T13.12.2: styled as the mockup's own secondary button (Main.dc.html's shared
            // button style: `min-height: 36px; padding: 6px 12px; border-radius: 6px;
            // color: #f0b968; border: 1px solid #454c56;`) -- the pre-13-J3 version used the
            // plain (non-tinted) steel colour and had no radius/min-height at all.
            <button
              type="button"
              onClick={() => refreshAll()}
              className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
            >
              Refresh now
            </button>
          )}
        </div>
      </header>

      <WakeBanner state={wake.state} onRetry={() => void onRetryRefresh()} retrying={retrying} />

      {/* T13.4.3/R6-4 (DA-13-C-2): no managed Prometheus on Azure -- every metric value on
          this dashboard is "now" only, never a time series. Shown whenever the backend's own
          live_mode says "polling" (the Azure indicator, TF14) -- never a frontend build-time
          check. Relocated here from the old standalone OverviewPanel, 13-G2. */}
      {liveMode === "polling" && (
        <p data-testid="admin-history-note" className="text-xs text-vault-text-muted">
          History: <span className="text-vault-text-strong">Azure: n/a</span> -- every metric
          value below is this replica&apos;s current state only, never a cross-replica time
          series.
        </p>
      )}

      {banner && (
        <p
          data-testid="admin-stream-banner"
          className="border border-vault-danger p-2 text-xs text-vault-danger-text"
        >
          {banner}
        </p>
      )}

      <AlertBanner
        alerts={alerts}
        features={features}
        onJumpToFeature={jumpToFeature}
        onJumpToSection={jumpToSection}
      />

      <KpiTiles features={features} alerts={alerts} latency={latency} erasure={erasure} />

      <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
        <nav
          aria-label="Dashboard sections"
          className="flex w-full flex-col gap-1 rounded-admin-card border border-vault-line bg-vault-surface p-2 lg:w-56 lg:flex-shrink-0"
        >
          {SECTION_DEFS.filter((s) => s.key !== "lab" || labAvailable)
            .filter((s) => isMounted(s.stage, previewAll))
            .map((s) => (
            <button
              key={s.key}
              type="button"
              data-testid={`admin-nav-${s.key}`}
              aria-current={section === s.key ? "page" : undefined}
              onClick={() => setSection(s.key)}
              // T13.12.1/T13.12.2: `rounded-admin-nav` (8px, the mockup's own nav-item radius
              // -- a DIFFERENT value from the generic 6px `admin-btn` 13-J2 used here) +
              // `min-h-11` (44px, Main.dc.html `sections[].style`) + `bg-vault-amber-wash-12`
              // (replaces the pre-13-J3 `bg-vault-amber with a /10 modifier`, an opacity modifier on a var()
              // colour that compiled to no rule at all, AND was the wrong tint: the mockup's
              // own active-nav tint is 0.12, not 0.10).
              className={`flex min-h-11 items-center justify-between gap-2 rounded-admin-nav px-3 py-2 text-left text-sm ${
                section === s.key
                  ? "bg-vault-amber-wash-12 font-semibold text-vault-amber-bright"
                  : "text-vault-steel-light hover:text-vault-amber-bright"
              }`}
            >
              <span>{s.label}</span>
              <span className="font-mono text-xs text-vault-text-muted">{navTag[s.key]}</span>
            </button>
          ))}
          {!labAvailable && (
            <p className="px-3 py-2 text-xs text-vault-text-muted">
              Defence lab appears only on a local stack; it is hidden on Azure.
            </p>
          )}
          {/* T21.1.3 (block 21-B): its own page (app/admin/departments/**), not an in-place
              section -- a plain nav link rather than a new SECTION_DEFS entry so this file
              does not grow a `section === "departments"` branch for a page that already
              does its own SSR guard + data load. */}
          <a
            href="/admin/departments"
            data-testid="admin-nav-departments"
            className="flex min-h-11 items-center rounded-admin-nav px-3 py-2 text-left text-sm text-vault-steel-light hover:text-vault-amber-bright"
          >
            Users &amp; departments
          </a>
        </nav>

        <div className="flex min-w-0 flex-1 flex-col gap-4">
          {section === "triage" && (
            <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
              <TriagePanel
                features={features}
                filter={triageFilter}
                onFilterChange={setTriageFilter}
                selectedId={selectedFeature?.id ?? null}
                onSelect={setSelectedFeatureId}
              />
              {selectedFeature && (
                <FeatureDrawer
                  feature={selectedFeature}
                  relatedAlerts={alerts.filter((a) =>
                    (a.feature_ids ?? []).includes(selectedFeature.id),
                  )}
                />
              )}
            </div>
          )}
          {section === "pipeline" && <LatencyPanel latency={latency} />}
          {section === "quality" && <QualityPanel evalResult={evalResult} features={features} />}
          {section === "erasure" && (
            <ErasurePanel erasure={erasure} onChanged={refreshErasure} />
          )}
          {section === "audit" && (
            <div className="flex flex-col gap-4">
              <AuditPanel
                events={auditEvents}
                loading={auditLoading}
                error={auditError}
                onRefresh={refreshAudit}
              />
              <HiddenTextPanel events={auditEvents} />
            </div>
          )}
          {section === "accounts" && <AccountsPanel />}
          {section === "switches" && <SwitchesPanel />}
          {section === "inactive" && <InactiveAccountsPanel />}
          {section === "requests" && <RequestsPanel />}
          {section === "lab" && <DefenceLabPanel features={features} />}
          {/* T17.3b.6 (block docgen-bucket): stage "dormant" -- never reachable (and never in
              the nav) outside previewAll, same as the dummy-feature fixture right below, but
              this one is a real panel making real (dormant) backend calls once previewed. */}
          {section === "doc-bucket" && <DocBucketPanel />}
          {section === "models" && <ModelsPanel />}
          {/* T15.10.1: the dummy feature's fixture panel -- stage "dormant", never reachable
              (and never in the nav) outside previewAll; proves the section filter above has
              teeth without needing a real backend call. */}
          {section === "dummy-feature" && (
            <p className="text-sm text-vault-steel-light">
              Dummy feature (dormant) -- preview-all only, not a real admin section.
            </p>
          )}
        </div>
      </div>
    </main>
  );
}
