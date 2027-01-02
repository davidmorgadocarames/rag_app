"""Admin-grade routes: the placeholder ``/admin/ping`` (T12.3.2/T12.3.2b), the admin
dashboard API (T13.1.1-T13.1.8: features, metrics, eval, erasure, erase-account) and MFA
enrolment/confirm/step-up (T12.3.4/T12.3.5).

Every route here resolves through ``rag_app.authz`` (permission map, never a role string
comparison) and, where noted, also requires a fresh MFA step-up on the CURRENT session.
``role`` itself is never writable through any route in this file or anywhere else in the
API -- the admin bootstrap CLI (``rag_app.admin``) is the only writer (T12.3.3).

**Dashboard API routes (DEC-028 A1):** GET -> ``admin:read``, mutating POST -> ``admin:users``
(no new permission); ``/admin/features``, ``/admin/metrics``, ``/admin/eval`` and
``/admin/erasure`` (the list) take no body/path parameter, so they are registered with the
DEFAULT ``matrix=True`` -- the route walker AND the ``PROTECTED_ROUTES`` role x route
tampering matrix (``backend/tests/security/test_client_tampering.py``) cover them with NO
hand-written 403 test (T13.1.1). The three mutating actions below (purge-now, retry,
erase-account) need either a path parameter or a request body a bare matrix probe cannot
supply, so they declare ``matrix=False`` (still covered by the walker -- see
``rag_app.authz.DECLARED_PERMISSION_ROUTES`` -- just not by the generic bare-probe matrix)
and get their own explicit 403 tests instead (T13.1.5/T13.1.8's own Gate line).

**T13.4.1 (SSE, local only):** ``GET /admin/stream`` is also ``matrix=False`` -- not because
it needs a body/path parameter, but because the client-tampering matrix's bare probe
(``client.request(method, path)``) blocks until the response completes, which would hang
forever against this route's open-ended body. Explicit 403 tests cover it instead."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import StreamingResponse
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, joinedload

from rag_app import audit, metrics, spray_guard
from rag_app import mfa as mfa_service
from rag_app import sessions as session_service
from rag_app.admin_audit import record_admin_action
from rag_app.api.auth import (
    CurrentUserDep,
    require_fresh_reauth,
    set_csrf_cookie,
    set_session_cookie,
)
from rag_app.api.deps import (
    RATE_LIMIT_BLOCK_ACTION_WAKE,
    RATE_LIMIT_DEPENDENCIES,
    MetricsBackendDep,
    SessionDep,
    _client_ip,
    _record_rate_limit_block,
    get_rate_limiter,
    get_session_factory,
    rate_limit_account,
)
from rag_app.api.schemas import (
    AdminAlertOut,
    AdminAlertsResponse,
    AdminAssignDepartmentRequest,
    AdminAuditEventsResponse,
    AdminCreateInviteRequest,
    AdminCreateInviteResponse,
    AdminCreateUserRequest,
    AdminCreateUserResponse,
    AdminDepartmentChangeResponse,
    AdminDepartmentsResponse,
    AdminEraseUserRequest,
    AdminEraseUserResponse,
    AdminErasureResponse,
    AdminEvalResponse,
    AdminFeaturesResponse,
    AdminInviteOut,
    AdminInvitesResponse,
    AdminLatencyResponse,
    AdminMetricsResponse,
    AdminPendingGrantOut,
    AdminRevokeInviteResponse,
    AdminUserOut,
    AdminUsersResponse,
    AuditEventOut,
    DepartmentOut,
    ErasureActionResponse,
    ErasureRequestOut,
    EvalMetricOut,
    FeatureHealthOut,
    LastPurgerRunOut,
    MessageResponse,
    MfaConfirmRequest,
    MfaConfirmResponse,
    MfaEnrollRequest,
    MfaEnrollResponse,
    MfaStepUpRequest,
    PipelineStageLatencyOut,
    StageLatencyOut,
    StepLatencyOut,
)
from rag_app.authz import ROLE_PERMISSIONS, require_permission, require_permission_and_mfa
from rag_app.config import get_settings
from rag_app.crypto import generate_user_key, unwrap_key, wrap_key
from rag_app.csrf import require_csrf
from rag_app.db.models import (
    AuditEvent,
    DeletionRequest,
    Department,
    DepartmentGrantPending,
    MfaRecoveryCode,
    PasswordResetToken,
    PurgerRun,
    SignupInvite,
    User,
    UserDepartment,
    UserKey,
    UserMfa,
)
from rag_app.emailer import password_reset_link, send_account_created_email
from rag_app.erasure import (
    ERASURE_ACCEPTED_MESSAGE,
    ERASURE_RETRY_AFTER_SECONDS,
    ERASURE_RETRYABLE_SQLSTATES,
    OPEN_STATUSES,
    PURGE_DEADLINE_HOURS,
    PURGE_STEPS,
    REQUEST_LOCK_TIMEOUT,
    REQUEST_STATEMENT_TIMEOUT,
    refresh_erasure_gauges,
    request_erasure,
)
from rag_app.eval.gate import BASELINE_PATH, RESULTS_PATH, THRESHOLDS_PATH
from rag_app.features import REGISTRY, feature_expected_here, run_health_probe
from rag_app.invites import create_invite, list_invites, revoke_invite
from rag_app.keyrewrap_guard import acquire_writer_lock, rotation_in_progress
from rag_app.metrics_backend import MetricsBackend
from rag_app.mfa import claim_recovery_code, claim_totp_step, hash_recovery_code
from rag_app.purger import run_one_in_background
from rag_app.ratelimit import RateLimiter
from rag_app.request_log.store import record_request_safe
from rag_app.security import generate_verification_token, hash_token
from rag_app.signup_cap import release_new_account, reserve_new_account
from rag_app.switches.store import is_account_creation_frozen
from rag_app.usage_cap import today_answers

# The eval gate's own metric keys/regression epsilon (rag_app.eval.gate): kept as a local
# constant rather than importing the module-private ``_METRIC_KEYS``/``_REGRESSION_EPSILON``
# so a refactor of that CLI tool's internals cannot silently change what the dashboard shows.
EVAL_METRIC_KEYS = ("retrieval_recall", "faithfulness", "correctness", "correct_abstention")
EVAL_REGRESSION_EPSILON = 0.02

# T13.1.8: the exact phrase an admin must type to erase another account -- never the target's
# email re-typed (already identifies the target; typing it twice would only duplicate PII in
# the request body, not add safety).
ERASE_CONFIRMATION_PHRASE = "ERASE"

# T15.9.2: longer-lived than PASSWORD_RESET_TOKEN_TTL (30 min, rag_app.api.auth) -- an
# admin-created account's set-password link may sit in an inbox (or be handed over by the
# admin) for a while before the new user acts on it; still single-use, hashed, expiring --
# the SAME password_reset_tokens table/consume function (X10), just a different TTL at
# creation time.
ACCOUNT_SETUP_TOKEN_TTL = dt.timedelta(hours=72)

logger = logging.getLogger("rag_app.api.admin")

router = APIRouter()


# --- T13.4.1: SSE (local) tuning -----------------------------------------------------------
# Code constants (B6 precedent, rag_app.sessions): a connection budget/cadence is a resource
# policy, not an Azure configuration value -- SSE is local-only (T13.4.2's Azure path is
# polling, never this route). Overridable per-test via `app.dependency_overrides[
# get_admin_stream_settings]` (the same pattern as every other `get_*` dependency in this
# codebase), so expiry/idle-close/cap tests run in well under a second.


@dataclass(frozen=True)
class AdminStreamSettings:
    tick_seconds: float = 5.0
    idle_close_seconds: float = 15 * 60
    max_connections: int = 10


def get_admin_stream_settings() -> AdminStreamSettings:
    return AdminStreamSettings()


AdminStreamSettingsDep = Annotated[AdminStreamSettings, Depends(get_admin_stream_settings)]

# A per-PROCESS connection count (Azure never runs this route at all -- T13.4.2 is polling --
# so "per-process" never differs from "per-replica" in practice). Not a prometheus_client
# metric on purpose: an attacker-visible *count* of currently-connected admins is not
# information this dashboard needs to publish, even internally.
_admin_stream_connections = 0


def _rate_limit_mfa(
    request: Request,
    user: CurrentUserDep,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """Bounds TOTP/recovery-code guessing per account, independently of the general
    chat/login limits (T12.3.5). Keyed by user id only here -- the real-IP dimension joins
    once 12b-B's lockout work (T12.4.2) lands alongside this."""
    if not limiter.allow(f"mfa:{user.id}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="mfa").inc()
        _record_rate_limit_block("mfa", user.id, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(_rate_limit_mfa)


# T15.24.1 (asvs-auth-mfa): claim_recovery_code/claim_totp_step moved to rag_app.mfa
# (imported above) so rag_app.api.auth's /auth/login/mfa route can reuse the SAME atomic
# claims without a circular import (admin.py imports from auth.py already).


@router.get(
    "/admin/ping",
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/ping"))),
        Depends(rate_limit_account("admin_ping")),
    ],
)
def admin_ping() -> MessageResponse:
    """Placeholder admin route (T12.3.2/T12.3.2b/T12.3.5), proving the permission map + MFA
    step-up gate a real route end to end: an ordinary user -> 403 (no ``admin:read``); an
    admin without step-up -> 403 (MFA required); a stepped-up admin -> 200."""
    return MessageResponse(detail="pong")


@router.get(
    "/account/is-admin",
    tags=["identity"],
    dependencies=[
        Depends(require_permission("admin:read", route=("GET", "/account/is-admin"))),
        Depends(rate_limit_account("account_is_admin")),
    ],
)
def account_is_admin() -> MessageResponse:
    """T15.2.10 (DEBT-055e): a role-only probe -- ``admin:read``, deliberately NO MFA
    step-up requirement (unlike ``/admin/ping``) -- the frontend's ``/chat`` page calls this
    to decide whether to render the "Admin" button AT ALL, before any step-up has happened;
    gating it on step-up too would hide the very button that leads to step-up. Same
    discipline ``UserOut.mfa_enabled``'s docstring (T13.7.4) already established: the role
    string itself is never returned by any response body, only this route's own pass
    (admin, 200) / fail (anyone else, a plain 403 raised by ``require_permission`` before
    this body ever runs) -- the same "reuse an admin-permissioned route's pass/fail"
    pattern ``/account/security`` already uses for its post-step-up "Admin panel" link
    (``adminPing``), just without the MFA half of that gate."""
    return MessageResponse(detail="admin")


# --- T13.0.2/T13.1.2: feature registry (list + detail in one response) --------------------


def _refresh_erasure_gauges(session: Session) -> None:
    """DEBT-046: ``session.get_bind()`` is typed ``Engine | Connection`` -- ``refresh_
    erasure_gauges`` only ever wants the former (same ``isinstance`` guard as its other
    caller, ``rag_app.erasure.request_erasure``); a ``Connection`` (e.g. a test running
    inside one shared transaction) is never seen here since every admin route gets its own
    session off the plain engine-backed factory, but the guard keeps this honest either way
    rather than asserting."""
    bind = session.get_bind()
    if isinstance(bind, Engine):
        refresh_erasure_gauges(bind)


def _features_payload(metrics_backend: MetricsBackend) -> list[FeatureHealthOut]:
    """Shared by the REST route below and the T13.4.1 SSE stream's snapshot/heartbeat (so
    the two never drift into two different shapes of "what a feature card shows")."""
    settings = get_settings()
    out = []
    for entry in REGISTRY:
        probe = run_health_probe(entry.health_probe) if entry.health_probe is not None else None
        values = metrics_backend.current_values(entry.metrics) if entry.metrics else {}
        out.append(
            FeatureHealthOut(
                id=entry.id,
                name=entry.name,
                phase=entry.phase,
                status=entry.status,
                probe_status=probe.status if probe is not None else None,
                probe_detail=probe.detail if probe is not None else None,
                metrics=values,
                dev_only=entry.dev_only,
                azure_only=entry.azure_only,
                expected_here=feature_expected_here(entry, settings),
                docs=entry.docs,
                stage=entry.stage,
            )
        )
    return out


@router.get(
    "/admin/features",
    response_model=AdminFeaturesResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/features"))),
        Depends(rate_limit_account("admin_features")),
    ],
)
def admin_features(
    session: SessionDep, metrics_backend: MetricsBackendDep
) -> AdminFeaturesResponse:
    """T13.1.2: list AND detail in the same response (health, metrics summary, enabled
    flags) -- the registry is small enough (``rag_app.features.REGISTRY``) that a separate
    by-id detail route would only add a path-parameterised route the client-tampering
    matrix cannot bare-probe (see this module's docstring) for no real benefit.

    DEBT-046: refreshes the D-ER erasure gauges from the database on every call, same as
    ``admin_erasure``/``admin_metrics`` below -- see ``refresh_erasure_gauges``'s own
    docstring for why a value the purger Job sets in ITS process never reaches this one
    without a trigger like this.

    ``live_mode`` (T13.4.1/T13.4.2, TF14): the server-side decision the CSR dashboard reads
    to pick SSE vs. polling -- never a frontend build-time variable.

    ``alerts`` (DA-13-E-2): the T13.5.2 banner alerts built from the SAME ``features``
    sweep, so the dashboard's polling tick (Azure) runs the registry probes once, not once
    here and again in ``/admin/alerts``."""
    _refresh_erasure_gauges(session)
    features = _features_payload(metrics_backend)
    return AdminFeaturesResponse(
        features=features,
        live_mode=get_settings().admin_live_mode,
        alerts=_banner_alerts(session, metrics_backend, features),
    )


# --- T13.1.3: MetricsBackend (local), exposed as one admin route --------------------------


@router.get(
    "/admin/metrics",
    response_model=AdminMetricsResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/metrics"))),
        Depends(rate_limit_account("admin_metrics")),
    ],
)
def admin_metrics(session: SessionDep, metrics_backend: MetricsBackendDep) -> AdminMetricsResponse:
    """Every metric name any registry entry declares, queried through ``MetricsBackend``
    (never Prometheus exposed through the BFF directly, the project plan's phase 13.1) -- unlabelled
    counters/gauges only; the latency panel's per-stage histogram is a 13-C concern with its
    own query shape.

    DEBT-046: refreshes the D-ER erasure gauges from the database first -- see
    ``admin_features``'s docstring."""
    _refresh_erasure_gauges(session)
    names = sorted({name for entry in REGISTRY for name in entry.metrics})
    return AdminMetricsResponse(values=metrics_backend.current_values(names))


# --- T13.2.5: latency panel (per-stage p50/p95, in-process -- see metrics.py) --------------


@router.get(
    "/admin/latency",
    response_model=AdminLatencyResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/latency"))),
        Depends(rate_limit_account("admin_latency")),
    ],
)
def admin_latency() -> AdminLatencyResponse:
    """``rag_app.metrics.stage_latency_summary`` reads THIS process's own
    ``secrag_chat_stage_seconds`` histogram directly -- never through ``MetricsBackend``
    (percentiles are not an unlabelled counter/gauge value); the same computation local and
    on Azure, "this replica since it last started", no history (R6-4).

    T13.8.2: ``pipeline`` is the SAME in-process approach applied to the new
    ``secrag_chat_step_seconds`` histogram (``metrics.step_latency_summary``), grouped by UI
    pipeline stage in ``metrics.STEP_ALLOWLIST``'s fixed order -- an unobserved (stage, step)
    pair (nothing has exercised it yet this process) still appears, with ``count=0`` and
    ``None`` averages, so the waterfall's rows never shuffle as traffic arrives."""
    summary = metrics.stage_latency_summary()
    stages = [
        StageLatencyOut(
            stage=stage,
            count=values["count"] or 0.0,
            avg_seconds=values["avg_seconds"],
            p50_seconds=values["p50_seconds"],
            p95_seconds=values["p95_seconds"],
        )
        for stage, values in sorted(summary.items())
    ]
    step_summary = metrics.step_latency_summary()

    def _step_latency(pipeline_stage: str, step: str) -> StepLatencyOut:
        values = step_summary.get((pipeline_stage, step))
        return StepLatencyOut(
            stage=pipeline_stage,
            step=step,
            count=(values["count"] or 0.0) if values else 0.0,
            avg_seconds=values["avg_seconds"] if values else None,
            p50_seconds=values["p50_seconds"] if values else None,
            p95_seconds=values["p95_seconds"] if values else None,
        )

    pipeline = [
        PipelineStageLatencyOut(
            stage=pipeline_stage,
            steps=[_step_latency(pipeline_stage, step) for step in steps],
        )
        for pipeline_stage, steps in metrics.STEP_ALLOWLIST
    ]
    # T14.5.4: the SAME in-process reasoning as `stages`/`pipeline` above, read via
    # `metrics.counter_value` -- never through the generic `MetricsBackend` (which on the
    # local stack would query the SHARED Prometheus container, a different, cross-replica
    # number this panel deliberately avoids for everything else it shows too).
    estimated_cost_total = metrics.counter_value("secrag_estimated_cost_total")
    return AdminLatencyResponse(
        stages=stages,
        pipeline=pipeline,
        estimated_cost_total=estimated_cost_total,
        cost_currency=get_settings().cost_currency,
    )


# --- T13.1.4: last eval run vs baseline and floors -----------------------------------------


def _read_json(path: Path) -> dict[str, float]:
    if not path.exists():
        return {}
    data: dict[str, float] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _read_results_metrics(path: Path) -> dict[str, float]:
    """``eval/results.json`` is ``{"metrics": {...}, "items": [...]}`` -- a DIFFERENT shape
    from ``_read_json``'s flat ``dict[str, float]`` (baseline/thresholds); this reads only
    the aggregate ``metrics`` sub-dict (T13.1.7: ``items`` -- the per-question golden-set
    text -- is never touched here)."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    metrics = data.get("metrics", {})
    return metrics if isinstance(metrics, dict) else {}


@router.get(
    "/admin/eval",
    response_model=AdminEvalResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/eval"))),
        Depends(rate_limit_account("admin_eval")),
    ],
)
def admin_eval() -> AdminEvalResponse:
    """Aggregate metrics only (T13.1.7): ``eval/results.json``'s per-item golden-set
    question/answer text is never read into the response, only the ``metrics`` summary --
    see ``rag_app.eval.gate`` for where/how that file is written (the ``eval`` gate step)."""
    current = _read_results_metrics(RESULTS_PATH)
    baseline = _read_json(BASELINE_PATH)
    thresholds = _read_json(THRESHOLDS_PATH)
    last_run_at = (
        dt.datetime.fromtimestamp(RESULTS_PATH.stat().st_mtime, tz=dt.UTC)
        if RESULTS_PATH.exists()
        else None
    )
    rows = []
    passed = True
    for key in EVAL_METRIC_KEYS:
        value = current.get(key)
        floor = thresholds.get(key)
        base = baseline.get(key)
        below_floor = value is not None and floor is not None and value < floor
        regressed = (
            value is not None and base is not None and value < base - EVAL_REGRESSION_EPSILON
        )
        if below_floor or regressed:
            passed = False
        rows.append(
            EvalMetricOut(
                key=key,
                value=value,
                floor=floor,
                baseline=base,
                below_floor=below_floor,
                regressed=regressed,
            )
        )
    return AdminEvalResponse(last_run_at=last_run_at, metrics=rows, passed=passed)


# --- T13.1.5: erasure panel (list + purge-now/retry in the background) --------------------


def _rows_remaining(session: Session, user_id: uuid.UUID) -> dict[str, int]:
    return {
        step.name: session.execute(text(step.remaining_count), {"uid": user_id}).scalar_one()
        for step in PURGE_STEPS
    }


def _erasure_payload(session: Session) -> AdminErasureResponse:
    """Shared by the REST route below and the T13.4.1 SSE stream's snapshot/heartbeat."""
    now = dt.datetime.now(dt.UTC)
    rows = session.scalars(
        select(DeletionRequest).order_by(DeletionRequest.requested_at.desc()).limit(500)
    ).all()
    out = []
    for row in rows:
        age = (now - row.requested_at).total_seconds()
        seconds_left = PURGE_DEADLINE_HOURS * 3600 - age
        out.append(
            ErasureRequestOut(
                id=str(row.id),
                requested_at=row.requested_at,
                age_seconds=age,
                seconds_left=seconds_left,
                status=row.status,
                rows_remaining=_rows_remaining(session, row.user_id),
                attempts=row.attempts,
                last_error_class=row.last_error,
                overdue=seconds_left < 0 and row.status != "done",
                completed_at=row.completed_at,
            )
        )
    last_run = session.scalars(
        select(PurgerRun).order_by(PurgerRun.started_at.desc()).limit(1)
    ).first()
    last_run_out = (
        LastPurgerRunOut(
            started_at=last_run.started_at,
            finished_at=last_run.finished_at,
            requests_processed=last_run.requests_processed,
            errors=last_run.errors,
        )
        if last_run is not None
        else None
    )
    return AdminErasureResponse(requests=out, last_purger_run=last_run_out)


@router.get(
    "/admin/erasure",
    response_model=AdminErasureResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/erasure"))),
        Depends(rate_limit_account("admin_erasure")),
    ],
)
def admin_erasure(session: SessionDep) -> AdminErasureResponse:
    """DEBT-046: refreshes the D-ER erasure gauges from the database first -- see
    ``admin_features``'s docstring."""
    _refresh_erasure_gauges(session)
    return _erasure_payload(session)


# T15.3.6: the security audit log panel's own read, same matrix=True shape as the GET
# routes above (no path/body parameter a bare matrix probe cannot supply).
AUDIT_EVENTS_LIMIT = 200


@router.get(
    "/admin/audit/events",
    response_model=AdminAuditEventsResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/audit/events"))),
        Depends(rate_limit_account("admin_audit_events")),
    ],
)
def admin_audit_events(session: SessionDep) -> AdminAuditEventsResponse:
    """T15.3.6: the most recent security audit events, newest first -- every field here is
    already opaque by construction (``rag_app.audit``'s own "no PII" rule), so there is
    nothing further to redact before handing this to the dashboard. 15-C-fix: a LEFT JOIN
    against ``users`` adds ``actor_role`` for the audit panel (T15.3.6's own Done-when) --
    ``audit_events.user_id`` has no FK (by design, T15.3.1), so this is a plain LEFT JOIN,
    never an inner one: a row whose actor has no user_id, or whose account no longer exists
    (role_change's own admin-bootstrap writer never calls this with a deleted account, but
    erasure legitimately nulls ``user_id`` on a LIVE account afterwards), gets ``None``."""
    rows = session.execute(
        select(AuditEvent, User.role)
        .outerjoin(User, User.id == AuditEvent.user_id)
        .order_by(AuditEvent.created_at.desc())
        .limit(AUDIT_EVENTS_LIMIT)
    ).all()
    return AdminAuditEventsResponse(
        events=[
            AuditEventOut(
                id=str(row.id),
                event_type=row.event_type,
                user_id=str(row.user_id) if row.user_id is not None else None,
                actor_role=actor_role,
                target=row.target,
                result=row.result,
                ip_hmac=row.ip_hmac,
                created_at=row.created_at,
            )
            for row, actor_role in rows
        ],
        # A soft, clearly-separate signal, read alongside the SAME panel's own event list --
        # never merged into `_banner_alerts`' incidents list (`/admin/alerts`, the SSE
        # snapshot/heartbeat).
        telemetry=_admin_action_telemetry(session) + _injection_detector_telemetry(),
    )


# --- T13.5.2: banner alerts (R6-1, P13-D4) --------------------------------------------------
#
# Every condition is pre-computed SERVER-SIDE (never a client-side threshold), so the exact
# same business logic covers both live-update modes: the SSE snapshot/heartbeat (local) and
# the `/admin/alerts` REST route below (Azure polling, T13.4.2). Every value read here is
# already available through `MetricsBackend` (in-process on Azure, R6-4), a direct cheap
# query, or the already-computed `features` payload (never a second probe sweep per tick).

ERASURE_ALERT_RED_HOURS = PURGE_DEADLINE_HOURS  # 24h: the purge promise itself (D-ER)
ERASURE_ALERT_AMBER_HOURS = 20  # T13.5.2: an early warning before the 24h promise is missed
# A developer-chosen, documented floor (no history/rate available on Azure, R6-4, so this is
# an absolute count since the replica started, never a rate): more than a handful of
# lockouts in one replica's lifetime is worth an admin's attention.
LOCKOUT_SPIKE_THRESHOLD = 5

# T15.21.6 (block guardrail-fix-2, guardrail-confirm item 5): a canary-token leak means the
# model's own reply echoed the per-process secret back -- a single occurrence is already a
# real finding (the per-call `record_security_event_safe` alert e-mail, see `generation.py`,
# fires on the FIRST hit too), so the admin banner's own threshold is 1, unlike the
# "spike" style thresholds above. Jailbreak attempts are noisier (automated scanners probe
# constantly) -- same documented threshold style as LOCKOUT_SPIKE_THRESHOLD, amber not red.
CANARY_LEAK_ALERT_THRESHOLD = 1
JAILBREAK_BLOCKED_SPIKE_THRESHOLD = 5

# T15.3.6: unlike LOCKOUT_SPIKE_THRESHOLD above, audit_events HAS timestamps -- this alert
# is a real WINDOWED rate (query, not a per-replica Prometheus counter), so it is meaningful
# even across a restart/multiple replicas.
AUDIT_ANOMALY_WINDOW_MINUTES = 15
AUDIT_ANOMALY_THRESHOLD = 10

# 15-C-fix (gate --full, gate-20261130T035948Z): the FIRST version of this query summed
# every qualifying event SYSTEM-WIDE in the window, with no notion of "from where"/"against
# whom". That counts correctly when a single account/IP is actually under attack, but
# equally counts N UNRELATED, low-level failures from N DIFFERENT people/tests as if they
# were one incident -- exactly what `scripts/gate.sh --full`'s own `e2e` step does by design
# (10 parallel Playwright workers each independently exercising failed-login/MFA-failure/
# rate-limit/CSP negative controls against a SHARED gate database): the raw SYSTEM-WIDE
# total legitimately crossed 10 in that run even though no single source produced more than
# a couple of events, firing `frontend/e2e/admin-dashboard.spec.ts`'s "a freshly seeded
# stack has nothing to alert on" assertion for real. A fixed, dev-chosen window/threshold
# over an UNGROUPED aggregate can never tell "one attacker, many attempts" apart from "many
# unrelated people, one attempt each" -- the second case is background noise in both
# production and this test suite, not an anomaly. Grouped by a best-available identity key
# (`user_id` when authenticated, else the hashed `ip_hmac`, else the CSP report's own
# `target` -- itself a (directive, origin) pair, so repeat reports about the SAME page/
# directive still group together, else a shared 'unscoped' bucket for `EVENT_LOCKOUT`, which
# deliberately records neither by design, see `api/auth.py`'s own comment) and alerts on the
# LARGEST single group, not the grand total: a real brute-force/credential-stuffing burst
# (many attempts concentrated on one account or from one IP) still crosses the threshold on
# its own group; unrelated, independently-below-threshold noise from many different sources
# never sums together into a false positive. `test_admin_api.py`'s
# `test_admin_alerts_audit_anomaly_*` tests prove both directions plus the exact regression
# this fixes (many distinct actors, each below threshold, never trips it even though their
# system-wide total would).
# 15-C-fix3 (gate --full, gate-20261130T062309Z): the per-group fix above (15-C-fix/fix2)
# was real but incomplete -- it never reproduced under the REAL `--full` step order because
# the actual largest group in that run was never login_failure/lockout at all. Reproduced
# with every `STEP_TABLE` step before `e2e` in order (`scripts/gate.sh --only
# environment,...,restart-check,eval,latency,e2e`): `e2e` FAILED again, `admin-alert-banner`
# now reporting its own alert text (this fix's other half, the spec message) --
# `audit_anomaly`, count 12. The real `e2e` backend log
# (`.gate/e2e/backend.log`) showed the cause directly: `GET /wake` returned **57× 429, 1×
# 204** in that single run -- `POST /auth/login` had ZERO 429s. `/wake`'s own rate limiter
# (`rag_app.api.deps.rate_limit_wake_narrow`/`get_wake_rate_limiter`, DEC-050/T13.13.2) is
# DELIBERATELY a single, GLOBAL 1-request-per-60-seconds bucket keyed ONLY by client IP (no
# account exists for an unauthenticated ping) -- correct and unchanged by 15-C. Every one of
# `e2e`'s 10 parallel Playwright workers reaches the backend through the SAME BFF/reverse-
# proxy hop (ADR `adr_phase15_security_advanced.md`'s own "Deliberately target, not ip_hmac"
# paragraph already names this exact "no source-distinguishing IP in this harness" property,
# just never checked against this UNCHANGED, pre-existing route): `sendWakePing`
# (`frontend/lib/wakePing.ts`) fires once per `/login`/`/chat` mount, and with ~36 tests
# across 10 workers all sharing one apparent IP, nearly every ping after the very first loses
# the bucket's single token and gets blocked -- each blocked call writes its own
# `rate_limit_block` audit row, ALL coalescing into ONE group (`ip_hmac`, the only key `wake`
# ever has) regardless of which of the many unrelated tests triggered it. This is background
# test-harness noise, not a security signal: the 429 itself is already the full mitigation
# (DEC-050 -- a blocked `/wake` call touches nothing, costs nothing, and proves nothing
# beyond "the rate limiter is working"), so excluding it from THIS alert's aggregate loses no
# real detection -- `rate_limit_block` from `login`/`chat`/`account`/`csp_report` (every
# action that still has, or could have, a REAL distinguishing key) is unaffected.
_AUDIT_ANOMALY_COUNT_SQL = """
    SELECT COALESCE(MAX(group_count), 0) FROM (
        SELECT count(*) AS group_count
          FROM audit_events
         WHERE event_type = ANY(:types)
           AND created_at > now() - make_interval(mins => :mins)
           AND NOT (event_type = 'rate_limit_block' AND target = :wake_action)
         GROUP BY event_type, COALESCE(user_id::text, ip_hmac, target, 'unscoped')
    ) grouped
"""

# --- Admin-action telemetry (soft dashboard signal, never a hard block on an admin) --------
#
# A SEPARATE, narrower window/threshold from AUDIT_ANOMALY_WINDOW_MINUTES/
# AUDIT_ANOMALY_THRESHOLD above: those are calibrated for high-volume event types (failed
# logins, CSP reports); a destructive admin action (erase a user, block an IP, suspend a
# user, switch off a feature) is rare even during a real incident-response session -- a
# single/few-admin install normally performs at most a couple of these per day. 5 within 10
# minutes already means several back-to-back destructive calls from the SAME admin account,
# well above any plausible single incident-response click-through; picked as a documented,
# conservative default pending real production numbers (no Azure history to calibrate against
# yet, see the block's own report).
ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES = 10
ADMIN_DESTRUCTIVE_ACTION_THRESHOLD = 5

# Grouped by the acting admin's own user_id (``record_admin_action`` always passes one) so
# many DIFFERENT admins, each below the threshold, never sum into a false positive -- same
# per-group-max shape as ``_AUDIT_ANOMALY_COUNT_SQL`` above, for the same reason. Two DIFFERENT
# destructive kinds from the SAME admin (e.g. an erase + a block-IP) sum together -- GROUP BY
# is `user_id` alone, never also `event_type`/`target`, so the count is "how many destructive
# actions did this admin take", not "how many of exactly one kind". The second disjunct
# (`EXISTS ... unnest(:switch_prefixes, :switch_modes)`) matches the generic ``/admin/
# switches`` route's own audit shape (``target = 'switch_set:<switch_id>'``, ``result =
# <mode>``) for the SAME switches the first disjunct's ``request_action:*`` entries name --
# see ``audit.ADMIN_DESTRUCTIVE_SWITCH_PREFIXES``' own comment for why only one mode per kind
# counts.
_ADMIN_DESTRUCTIVE_ACTION_BURST_SQL = """
    SELECT COALESCE(MAX(group_count), 0) FROM (
        SELECT count(*) AS group_count
          FROM audit_events
         WHERE event_type = :admin_action_type
           AND (
             target LIKE ANY(:action_prefixes)
             OR EXISTS (
                 SELECT 1 FROM unnest(
                     CAST(:switch_prefixes AS text[]), CAST(:switch_modes AS text[])
                 ) AS sw(prefix, mode)
                 WHERE audit_events.target LIKE sw.prefix AND audit_events.result = sw.mode
             )
           )
           AND created_at > now() - make_interval(mins => :mins)
         GROUP BY user_id
    ) grouped
"""


def _admin_action_telemetry(session: Session) -> list[AdminAlertOut]:
    """Soft signal only (telemetry, never `_banner_alerts`' incident list, never a throttle
    on the admin making the calls): a burst of destructive admin actions -- via either the
    request-log action route or the generic switch-set route, same effect either way -- from
    one admin account in a short window. The message carries only an aggregate count and the
    window -- never a target id, an admin id or any other identifying/opaque value, so it
    cannot leak which account or record was affected.

    Read-only and best-effort: a DB error here must never fail the audit panel's own read
    (`GET /admin/audit/events`) that calls this -- caught, logged (the exception TYPE only,
    never its content, which could otherwise echo a bound parameter), and treated as "nothing
    to report" rather than propagating."""
    try:
        count = session.execute(
            text(_ADMIN_DESTRUCTIVE_ACTION_BURST_SQL),
            {
                "admin_action_type": audit.EVENT_ADMIN_ACTION,
                "action_prefixes": [f"{a}:%" for a in audit.ADMIN_DESTRUCTIVE_ACTIONS],
                "switch_prefixes": [
                    f"switch_set:{prefix}%"
                    for prefix, _mode in audit.ADMIN_DESTRUCTIVE_SWITCH_PREFIXES
                ],
                "switch_modes": [mode for _prefix, mode in audit.ADMIN_DESTRUCTIVE_SWITCH_PREFIXES],
                "mins": ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES,
            },
        ).scalar_one()
    except Exception as exc:  # noqa: BLE001 - best-effort telemetry, never fails the read.
        logger.warning(
            "admin action telemetry query failed; reporting no signal: %s", type(exc).__name__
        )
        return []
    if count < ADMIN_DESTRUCTIVE_ACTION_THRESHOLD:
        return []
    return [
        AdminAlertOut(
            code="admin_destructive_action_burst",
            severity="amber",
            message=(
                f"{count} destructive admin action(s) (erase/block-IP/suspend/feature-off)"
                f" from one admin account in the last"
                f" {ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES} min. Soft signal only -- no"
                " action was blocked."
            ),
            feature_ids=["admin-api"],
        )
    ]


# The injection detector's own soft signal -- raw detector scores, benign down-ranks,
# soft-signal counts -- appended to the SAME `telemetry` list `_admin_action_telemetry`
# already populates, so the panel's existing "TELEMETRY -- SOFT SIGNAL, NEVER A BLOCK" box
# shows both with no new frontend component (reuse the existing panel pattern, don't invent
# a new one). A high-confidence hit is a DIFFERENT tier (an incident,
# `audit.EVENT_INJECTION_DETECTED` row, already in the events table above it) -- never
# double-counted here.
def _injection_detector_telemetry() -> list[AdminAlertOut]:
    """Best-effort, in-process only (Prometheus `CollectorRegistry`, never multiprocess-
    aggregated) -- see :func:`rag_app.metrics.injection_signal_count`'s own docstring for
    why this is a soft, approximate count, never a precise one."""
    try:
        count = metrics.injection_signal_count()
    except Exception as exc:  # noqa: BLE001 - best-effort telemetry, never fails the read.
        logger.warning(
            "injection detector telemetry read failed; reporting no signal: %s",
            type(exc).__name__,
        )
        return []
    if count <= 0:
        return []
    return [
        AdminAlertOut(
            code="injection_detector_signal",
            severity="amber",
            message=(
                f"{count} planted-instruction detector signal(s) recorded since this"
                " process started (soft signal, never a block -- see the audit log above"
                " for calibrated incidents)."
            ),
            feature_ids=["admin-api"],
        )
    ]


def _banner_alerts(
    session: Session, metrics_backend: MetricsBackend, features: list[FeatureHealthOut]
) -> list[AdminAlertOut]:
    """T13.8.3(a): every alert below now carries ``feature_ids`` -- the registry feature(s)
    (``rag_app.features.REGISTRY`` ids) a drawer for that feature should list it under. A
    fixed, reviewed mapping per alert code, except ``probe_failures`` (dynamic: the actual
    failing features' own ids, never a single static guess)."""
    alerts: list[AdminAlertOut] = []

    oldest_open_at = session.scalars(
        select(DeletionRequest.requested_at)
        .where(DeletionRequest.status.in_(OPEN_STATUSES))
        .order_by(DeletionRequest.requested_at.asc())
        .limit(1)
    ).first()
    if oldest_open_at is not None:
        age_hours = (dt.datetime.now(dt.UTC) - oldest_open_at).total_seconds() / 3600
        if age_hours > ERASURE_ALERT_RED_HOURS:
            alerts.append(
                AdminAlertOut(
                    code="erasure_overdue",
                    severity="red",
                    message=(
                        f"An erasure request has been open for over"
                        f" {ERASURE_ALERT_RED_HOURS}h (the purge deadline)."
                    ),
                    feature_ids=["privacy-asynchronous-erasure"],
                )
            )
        elif age_hours > ERASURE_ALERT_AMBER_HOURS:
            alerts.append(
                AdminAlertOut(
                    code="erasure_approaching",
                    severity="amber",
                    message=(
                        f"An erasure request has been open for over"
                        f" {ERASURE_ALERT_AMBER_HOURS}h (deadline: {ERASURE_ALERT_RED_HOURS}h)."
                    ),
                    feature_ids=["privacy-asynchronous-erasure"],
                )
            )

    lockout_hits = metrics_backend.current_value("secrag_lockout_hits_total")
    if lockout_hits is not None and lockout_hits >= LOCKOUT_SPIKE_THRESHOLD:
        alerts.append(
            AdminAlertOut(
                code="lockout_spike",
                severity="amber",
                message=f"Login lockouts: {int(lockout_hits)} since this replica started.",
                feature_ids=["identity-lockout"],
            )
        )

    # T15.21.6 (block guardrail-fix-2, guardrail-confirm item 5): no dedicated "LLM security
    # controls" registry entry exists -- "rag-generation-groundedness" is the closest EXISTING
    # one (DA-13-G1-5's own precedent for reusing the closest match rather than inventing a
    # new id), since both a canary leak and a blocked jailbreak are about the generation
    # pipeline's own output/input integrity.
    canary_leaks = metrics_backend.current_value("secrag_canary_leak_total")
    if canary_leaks is not None and canary_leaks >= CANARY_LEAK_ALERT_THRESHOLD:
        alerts.append(
            AdminAlertOut(
                code="canary_leak_detected",
                severity="red",
                message=(
                    f"Canary-token leak(s) blocked: {int(canary_leaks)} since this replica"
                    " started."
                ),
                feature_ids=["rag-generation-groundedness"],
            )
        )

    jailbreak_hits = metrics_backend.current_value("secrag_jailbreak_blocked_total")
    if jailbreak_hits is not None and jailbreak_hits >= JAILBREAK_BLOCKED_SPIKE_THRESHOLD:
        alerts.append(
            AdminAlertOut(
                code="jailbreak_blocked_spike",
                severity="amber",
                message=(
                    f"Jailbreak attempts blocked: {int(jailbreak_hits)} since this replica"
                    " started."
                ),
                feature_ids=["rag-generation-groundedness"],
            )
        )

    # T13.8.9 (DEBT-053): a feature NOT expected to run here reports "down" BY DESIGN (e.g.
    # the defence lab with LAB_ENABLED off, T13.3.1) -- never a real failure. Gated on
    # `expected_here` (computed from the LIVE settings), not the static `dev_only`/
    # `azure_only` flags alone -- a dev_only feature the admin explicitly turned ON here
    # (e.g. LAB_ENABLED=true locally) that is still "down" IS a real failure and must alert
    # (DA-13-G2-2: the old static check hid exactly this case).
    failing_probes = [f for f in features if f.probe_status == "down" and f.expected_here]
    if failing_probes:
        names = ", ".join(f.name for f in failing_probes)
        alerts.append(
            AdminAlertOut(
                code="probe_failures",
                severity="red",
                message=f"{len(failing_probes)} health probe(s) down: {names}.",
                feature_ids=[f.id for f in failing_probes],
            )
        )

    email_failed = metrics_backend.current_value("secrag_email_failed_total")
    if email_failed is not None and email_failed > 0:
        alerts.append(
            AdminAlertOut(
                code="email_failures",
                severity="amber",
                message=(
                    f"Email delivery failures: {int(email_failed)} since this replica started."
                ),
                feature_ids=["identity-email-verification-reset"],
            )
        )

    cap = get_settings().daily_answer_cap
    if cap > 0:
        answers = today_answers(session)
        if answers >= cap:
            alerts.append(
                AdminAlertOut(
                    code="daily_cap_reached",
                    severity="red",
                    message=f"Daily answer cap reached today ({answers}/{cap}).",
                    # T13.8.9 (DA-13-G1-5): "abuse-rate-limiting" is the closest EXISTING
                    # registry entry, not a dedicated one invented for this alert --
                    # usage_cap.py's own docstring frames the daily cap as bounding "what one
                    # day of abuse can cost", the same abuse-mitigation role rate limiting
                    # already plays, just at a global/daily granularity instead of per-route.
                    # "rag-generation-groundedness" (the original mapping) is about
                    # hallucination checking, unrelated to cost control -- confusing for an
                    # admin following this alert's drawer link. No entry is an exact match
                    # (no registry id exists for usage_cap.py itself, and this block does not
                    # add a probe for one, per the brief) -- a dedicated "cost control/daily
                    # cap" entry remains a fair follow-up for 15.2 if this mapping still reads
                    # as confusing in practice.
                    feature_ids=["abuse-rate-limiting"],
                )
            )

    # T15.3.6 (redesigned 15-C-fix, see _AUDIT_ANOMALY_COUNT_SQL's own comment): the LARGEST
    # single-source concentration of security-anomaly events (failed logins, lockouts, MFA
    # failures, rate-limit blocks, CSP reports -- rag_app.audit.ANOMALY_EVENT_TYPES) in the
    # window, never the raw system-wide total. feature_ids="admin-api": the closest existing
    # registry entry (DA-13-G1-5's own precedent above) -- no dedicated "security audit log"
    # registry id exists yet.
    anomaly_count = session.execute(
        text(_AUDIT_ANOMALY_COUNT_SQL),
        {
            "types": list(audit.ANOMALY_EVENT_TYPES),
            "mins": AUDIT_ANOMALY_WINDOW_MINUTES,
            "wake_action": RATE_LIMIT_BLOCK_ACTION_WAKE,
        },
    ).scalar_one()
    if anomaly_count >= AUDIT_ANOMALY_THRESHOLD:
        alerts.append(
            AdminAlertOut(
                code="audit_anomaly",
                severity="amber",
                message=(
                    f"{anomaly_count} security anomaly event(s) from a single source"
                    f" (failed logins, lockouts, MFA failures, rate-limit blocks, CSP"
                    f" reports) in the last {AUDIT_ANOMALY_WINDOW_MINUTES} min."
                ),
                feature_ids=["admin-api"],
            )
        )
    return alerts


@router.get(
    "/admin/alerts",
    response_model=AdminAlertsResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/alerts"))),
        Depends(rate_limit_account("admin_alerts")),
    ],
)
def admin_alerts(session: SessionDep, metrics_backend: MetricsBackendDep) -> AdminAlertsResponse:
    """T13.5.2 (R6-1, P13-D4): erasure > 24h (amber > 20h), lockout spikes, probe failures,
    email send failures, daily answer cap reached -- the same ``_banner_alerts`` the SSE
    stream's snapshot/heartbeat also calls (below), so local (SSE) and Azure (polling,
    T13.4.2) show identical alerts for identical underlying state.

    DA-13-E-2: the dashboard itself no longer polls this route -- it reads ``alerts`` from
    ``/admin/features`` (one probe sweep per tick); kept as the stand-alone read for API/CLI
    consumers."""
    _refresh_erasure_gauges(session)
    features = _features_payload(metrics_backend)
    return AdminAlertsResponse(alerts=_banner_alerts(session, metrics_backend, features))


@router.post(
    "/admin/erasure/{request_id}/purge-now",
    response_model=ErasureActionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("POST", "/admin/erasure/{request_id}/purge-now"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_erasure_action")),
    ],
)
def admin_erasure_purge_now(
    request_id: uuid.UUID,
    background_tasks: BackgroundTasks,
    admin: CurrentUserDep,
    session: SessionDep,
) -> ErasureActionResponse:
    """TF16: runs the purger for ONLY this tombstone in the background (its own engine, see
    ``rag_app.purger.run_one_in_background``) -- resumable if the process stops mid-way, the
    hourly Job finishes it."""
    row = session.get(DeletionRequest, request_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such erasure request")
    if row.status not in OPEN_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"request is already {row.status}")
    record_admin_action(
        session, admin.id, "erasure_purge_now", target=str(request_id), result="accepted"
    )
    session.commit()
    background_tasks.add_task(run_one_in_background, request_id)
    return ErasureActionResponse(
        detail="Purge started in the background; the hourly job finishes it if this process"
        " stops first.",
        request_id=str(request_id),
    )


@router.post(
    "/admin/erasure/{request_id}/retry",
    response_model=ErasureActionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/erasure/{request_id}/retry"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_erasure_action")),
    ],
)
def admin_erasure_retry(
    request_id: uuid.UUID,
    background_tasks: BackgroundTasks,
    admin: CurrentUserDep,
    session: SessionDep,
) -> ErasureActionResponse:
    """Same mechanism as "purge now" (``rag_app.purger.Purger.purge_one`` is idempotent and
    resumes from wherever ``progress`` left off regardless of status), but only offered for a
    tombstone the purger already marked ``failed`` -- a distinct route so the UI/CLI action
    matches what actually happened (T13.1.5)."""
    row = session.get(DeletionRequest, request_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such erasure request")
    if row.status != "failed":
        raise HTTPException(status.HTTP_409_CONFLICT, "only a failed request can be retried")
    record_admin_action(
        session, admin.id, "erasure_retry", target=str(request_id), result="accepted"
    )
    session.commit()
    background_tasks.add_task(run_one_in_background, request_id)
    return ErasureActionResponse(
        detail="Retry started in the background; the hourly job finishes it if this process"
        " stops first.",
        request_id=str(request_id),
    )


# --- T13.4.1: SSE (local only) --------------------------------------------------------------


def _sse_frame(event: str, data: dict[str, Any]) -> str:
    # default=str: datetimes (requested_at, last_run.started_at, ...) are not JSON-native --
    # the REST routes above get this for free from FastAPI's own response encoder, this is
    # the SSE generator's equivalent. `default=str` renders them as ISO-ish Python reprs,
    # not quite RFC 3339 -- acceptable for an admin-only diagnostic stream; a polished format
    # would route through the same pydantic ``.model_dump(mode="json")`` as the dict's
    # values already do (see ``_stream_snapshot`` below), which this merely backstops for
    # any other datetime one of them might someday grow.
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def _stream_snapshot(session: Session, metrics_backend: MetricsBackend) -> dict[str, Any]:
    _refresh_erasure_gauges(session)  # DEBT-046, same as every REST route above
    features = _features_payload(metrics_backend)
    return {
        "features": [f.model_dump(mode="json") for f in features],
        "erasure": _erasure_payload(session).model_dump(mode="json"),
        # T13.5.2: computed from the SAME `features` sweep above -- never a second probe run
        # per tick.
        "alerts": [
            a.model_dump(mode="json") for a in _banner_alerts(session, metrics_backend, features)
        ],
    }


async def _admin_stream_events(
    cookie_raw: str, stream_settings: AdminStreamSettings, metrics_backend: MetricsBackend
) -> AsyncIterator[str]:
    """One snapshot immediately, then a "heartbeat" (fresh data, doubling as the
    liveness ping -- TF14/T13.4.1 "snapshot + heartbeat") every ``tick_seconds``.

    Every tick opens a FRESH, short-lived session (never one held open for the stream's
    whole lifetime -- would starve the pool) and re-checks, WITHOUT refreshing
    ``last_seen_at`` (``rag_app.sessions.check_still_valid``, a read-only twin of
    ``authenticate``): the session is still live, the role still grants ``admin:read``, and
    the MFA step-up is still set. Any of the three failing sends a terminal ``closed`` event
    and ends the generator -- the browser's own ``EventSource`` reconnect logic then re-runs
    the full page load, which re-proves all three for real. Idle-closes after
    ``idle_close_seconds`` regardless (bounds one connection's lifetime even if everything
    above keeps checking out)."""
    global _admin_stream_connections
    started = time.monotonic()
    first = True
    try:
        while True:
            if time.monotonic() - started >= stream_settings.idle_close_seconds:
                yield _sse_frame("closed", {"reason": "idle_timeout"})
                return
            factory = get_session_factory()
            with factory() as session:
                user = session_service.check_still_valid(session, cookie_raw)
                if user is None:
                    yield _sse_frame("closed", {"reason": "session_expired"})
                    return
                if "admin:read" not in ROLE_PERMISSIONS.get(user.role, frozenset()):
                    yield _sse_frame("closed", {"reason": "role_lost"})
                    return
                if session_service.mfa_verified_at(session, cookie_raw) is None:
                    yield _sse_frame("closed", {"reason": "mfa_step_up_lost"})
                    return
                payload = _stream_snapshot(session, metrics_backend)
            yield _sse_frame("snapshot" if first else "heartbeat", payload)
            first = False
            await asyncio.sleep(stream_settings.tick_seconds)
    finally:
        _admin_stream_connections -= 1


@router.get(
    "/admin/stream",
    tags=["admin"],
    dependencies=[
        Depends(
            require_permission_and_mfa("admin:read", route=("GET", "/admin/stream"), matrix=False)
        ),
        Depends(rate_limit_account("admin_stream")),
    ],
)
async def admin_stream(
    http: Request,
    stream_settings: AdminStreamSettingsDep,
    metrics_backend: MetricsBackendDep,
) -> StreamingResponse:
    """T13.4.1: SSE, local only -- T13.4.2's Azure path polls the REST routes above instead
    (TF14: which of the two a session uses is decided server-side, see ``admin_features``'s
    ``live_mode`` field, never a frontend build-time variable).

    ``matrix=False`` despite being a bare GET -- see this module's docstring: the
    client-tampering matrix's bare probe blocks on the full response body, which this
    route's open-ended stream would never deliver."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if not cookie_raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    global _admin_stream_connections
    if _admin_stream_connections >= stream_settings.max_connections:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "too many live admin connections open right now; please try again shortly",
        )
    _admin_stream_connections += 1
    return StreamingResponse(
        _admin_stream_events(cookie_raw, stream_settings, metrics_backend),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- T15.9.2: admin creates an account (DEC-072 = E1) ----------------------------------------


@router.post(
    "/admin/users",
    response_model=AdminCreateUserResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa("admin:users", route=("POST", "/admin/users"), matrix=False)
        ),
        Depends(rate_limit_account("admin_create_user")),
    ],
)
def admin_create_user(
    request: AdminCreateUserRequest, admin: CurrentUserDep, session: SessionDep
) -> AdminCreateUserResponse:
    """T15.9.1/T15.9.2 (DEC-072 = E1): the only way to get a new account while public signup
    is closed, today. No usable password (``password_hash`` stays ``NULL`` -- login always
    fails, same code path as an unknown/erased account, T12.4.1's dummy-hash branch) and
    ``must_change_password=True`` until the one-time set-password link below is consumed
    (``rag_app.api.auth.reset_password``, which clears it). MFA enrolment is not forced
    HERE -- it is already mandatory for every admin at the point any admin-grade route is
    first reached (``rag_app.authz.require_permission_and_mfa``: a session can never pass
    MFA step-up without first enrolling), and T15.2.6 already enforces that for every
    existing admin account.

    **No account-existence oracle**: duplicate email and daily-cap-reached both reuse the
    SAME generic 400 wording below -- the admin learns "this did not create an account",
    never WHY, so this route cannot be used to probe which emails already exist (same
    discipline as ``register``'s own enumeration-safe contract, just scoped to an
    authenticated admin caller instead of the public).

    T15.14.1 (block 15-switches-be): refused while the ``accounts:freeze_creation``
    emergency switch is engaged -- checked first, before the daily-cap reservation below,
    so a frozen period never consumes any of that cap.

    **gaps-sec fix (2026-12-15, DEBT/ADR ~865-870, closed for real in DA-gaps-sec-2,
    2026-12-16):** also refused (503) while a ``rag_app.keyrewrap`` key rotation currently
    holds the maintenance advisory lock -- checked before anything else is
    reserved/written, same reasoning as the freeze-creation check just above. The actual
    `UserKey` write further below additionally takes `keyrewrap_guard.acquire_writer_lock`
    (SHARED), which is what closes the race for real; it is taken AFTER
    `reserve_new_account` (which commits its own, separate, daily-cap transaction) rather
    than here, so it is held in the SAME transaction as the real write, not released early
    by that unrelated commit -- see `keyrewrap_guard`'s module docstring."""
    if rotation_in_progress(session):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "maintenance: key rotation in progress"
        )
    if is_account_creation_frozen(session):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account creation is frozen")
    # T21.1.4 (block 21-B): mandatory department, checked before anything is reserved --
    # a `requires_approval` department (``hr`` in this demo) is never granted by a single
    # admin at account-creation time (see AdminCreateUserRequest's own docstring).
    department = session.get(Department, request.department_id)
    if department is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown department")
    if department.requires_approval:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "this department requires a second admin's approval -- create the account"
            " with another department first, then request it",
        )
    settings = get_settings()
    if not reserve_new_account(session, settings.new_account_daily_cap):
        metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap").inc()
        # Telemetry-only: `reserve_new_account` already committed its own cap check above,
        # so a failure writing just this audit row must never turn the already-decided 429
        # into an unrelated 500.
        audit.record_event_safe(session, audit.EVENT_NEW_ACCOUNT_CAP_HIT, result="blocked")
        session.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "daily new-account limit reached")

    # DA-gaps-sec-2: deliberately AFTER reserve_new_account's own commit above (see the
    # docstring) -- nothing commits between here and this function's own `session.commit()`
    # below, so the SHARED lock is held for the whole of the real write.
    acquire_writer_lock(session)

    # X10 (no TOCTOU): no upfront "does this email exist" SELECT -- the UNIQUE index on
    # users.email (0002) is what actually decides it, caught below, exactly like
    # ``rag_app.api.auth.register``'s own enumeration-safe insert.
    raw_token = generate_verification_token()
    try:
        user = User(
            email=request.email,
            password_hash=None,
            email_verified=True,  # an admin already vouches for the address (trusted path)
            # No `role=` here (T12.3.3): the column's own DB default ('user') applies --
            # the offline CLI (rag_app.admin) is the only writer of role='admin', anywhere.
            must_change_password=True,
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        # T21.1.4: the mandatory department, assigned in the SAME transaction as the
        # account itself -- "no account left without a department" by construction, never
        # a follow-up step that could be skipped.
        session.add(UserDepartment(user_id=user.id, department_id=department.id))
        session.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=dt.datetime.now(dt.UTC) + ACCOUNT_SETUP_TOKEN_TTL,
            )
        )
    except IntegrityError as exc:
        session.rollback()
        release_new_account(session, settings.new_account_daily_cap)
        orig = exc.orig
        sqlstate = getattr(orig, "sqlstate", None)
        diag = getattr(orig, "diag", None)
        constraint = getattr(diag, "constraint_name", None) if diag is not None else None
        # Same email-conflict detection as rag_app.api.auth._is_duplicate_email_conflict --
        # only the users.email unique-constraint violation is treated as "already exists";
        # anything else (a NOT NULL/FK problem on user_keys/password_reset_tokens) is a real
        # bug and must surface as a 500, never be swallowed into this generic 400.
        if sqlstate != "23505" or constraint != "users_email_key":
            logger.error(
                "admin_create_user: unexpected integrity error, not the email-conflict case"
                " (%s)",
                type(exc).__name__,
            )
            raise
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "could not create the account") from None

    audit.record_event(
        session, audit.EVENT_ACCOUNT_CREATED_BY_ADMIN, user_id=user.id, result="success"
    )
    record_admin_action(session, admin.id, "create_user", target=str(user.id), result="success")
    # DA-21-B-2: the department set at creation is a grant like any other -- audited with
    # the same rows as admin_assign_department, so "who gave whom which department" can be
    # rebuilt from the audit trail alone.
    _audit_department_change(
        session,
        admin_id=admin.id,
        user_id=user.id,
        code=department.code,
        action="assign_department",
        event_result="department_assigned",
    )
    session.commit()

    # T12.1.11 discipline: the link only ever travels by email -- UNLESS SMTP is not
    # configured at all, the task's own explicit "no-mail case" (local dev with no SMTP, or
    # an operator who has not wired a mailbox yet) -- then, and only then, it is shown once
    # in this response for the admin to copy/hand over directly.
    link_shown = settings.smtp_host == ""
    send_account_created_email(request.email, raw_token)

    return AdminCreateUserResponse(
        detail="Account created. A set-password link has been emailed.",
        set_password_link=password_reset_link(raw_token) if link_shown else None,
    )


# --- T15.9.4: one-time expiring invite links (DEC-072 = D1) --------------------------------


def _invite_register_link(raw_token: str) -> str:
    """``/register?invite=...`` -- the FRONTEND's own page (T12.4.5/T12.4.6's own discipline:
    every token link points at the frontend, never the backend directly), built the same way
    as ``password_reset_link``. Invites are never emailed (changes-since-plan item (f)): the
    admin always gets the raw link back in the create response, to copy or hand over
    however they choose."""
    base = get_settings().public_app_url.rstrip("/")
    return f"{base}/register?invite={raw_token}"


def _invite_status(invite: SignupInvite) -> str:
    if invite.revoked_at is not None:
        return "revoked"
    if invite.redeemed_at is not None:
        return "redeemed"
    if invite.expires_at <= dt.datetime.now(dt.UTC):
        return "expired"
    return "pending"


@router.post(
    "/admin/invites",
    response_model=AdminCreateInviteResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/invites"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_create_invite")),
    ],
)
def admin_create_invite(
    request: AdminCreateInviteRequest, admin: CurrentUserDep, session: SessionDep
) -> AdminCreateInviteResponse:
    """T15.9.4 (DEC-072 = D1): the only way a visitor registers while ``AUTH_MODE=invite`` --
    see ``rag_app.api.auth.register``. The raw token is returned here ONCE (never emailed,
    never logged, never audited or metric-labelled -- the audit row below carries only the
    invite's own opaque id, same discipline as ``EVENT_ACCOUNT_CREATED_BY_ADMIN``).

    T15.14.1 (block 15-switches-be): the SAME ``accounts:freeze_creation`` switch as
    ``admin_create_user`` above also freezes invite creation -- one switch for "no new
    accounts right now", whichever of the two paths an admin would otherwise use."""
    if is_account_creation_frozen(session):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account creation is frozen")
    invite_id, raw_token, expires_at = create_invite(session, admin.id, ttl_hours=request.ttl_hours)
    audit.record_event(
        session,
        audit.EVENT_INVITE_CREATED,
        user_id=admin.id,
        target=str(invite_id),
        result="success",
    )
    record_admin_action(session, admin.id, "create_invite", target=str(invite_id), result="success")
    session.commit()
    return AdminCreateInviteResponse(
        detail="Invite created.",
        invite_id=str(invite_id),
        register_link=_invite_register_link(raw_token),
        expires_at=expires_at,
    )


@router.get(
    "/admin/invites",
    response_model=AdminInvitesResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:users", route=("GET", "/admin/invites"))),
        Depends(rate_limit_account("admin_list_invites")),
    ],
)
def admin_list_invites(session: SessionDep) -> AdminInvitesResponse:
    """No token, no hash, anywhere in this response (T15.9.4's own "list endpoint shows no
    token or hash" requirement) -- only each invite's own opaque id and timestamps."""
    rows = list_invites(session)
    return AdminInvitesResponse(
        invites=[
            AdminInviteOut(
                id=str(row.id),
                created_at=row.created_at,
                expires_at=row.expires_at,
                redeemed_at=row.redeemed_at,
                revoked_at=row.revoked_at,
                status=_invite_status(row),
            )
            for row in rows
        ]
    )


@router.post(
    "/admin/invites/{invite_id}/revoke",
    response_model=AdminRevokeInviteResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/invites/{invite_id}/revoke"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_revoke_invite")),
    ],
)
def admin_revoke_invite(
    invite_id: uuid.UUID, admin: CurrentUserDep, session: SessionDep
) -> AdminRevokeInviteResponse:
    """X10: ``revoke_invite`` is ONE atomic ``UPDATE`` -- an invite already redeemed or
    revoked, or an unknown id, gets the SAME 409/404-free generic failure response (no
    existence oracle beyond "this did not revoke anything")."""
    if not revoke_invite(session, invite_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "invite could not be revoked")
    audit.record_event(
        session,
        audit.EVENT_INVITE_REVOKED,
        user_id=admin.id,
        target=str(invite_id),
        result="success",
    )
    record_admin_action(session, admin.id, "revoke_invite", target=str(invite_id), result="success")
    session.commit()
    return AdminRevokeInviteResponse(detail="Invite revoked.")


# --- T21.1.1/T21.1.3: departments + role administration (block 21-B) ----------------------

# DA-21-B-8: the only integrity errors a department change can race into -- two admins
# granting/requesting the same department for the same user at the same moment. Anything
# else (an FK/NOT NULL problem) is a real bug and must still surface as a 500.
_DEPARTMENT_RACE_CONSTRAINTS = frozenset(
    {"user_departments_pkey", "department_grants_pending_user_id_department_id_key"}
)

ADMIN_USERS_PAGE_MAX = 200


def _department_out(department: Department) -> DepartmentOut:
    return DepartmentOut(
        id=str(department.id),
        code=department.code,
        name=department.name,
        is_demo=department.is_demo,
        requires_approval=department.requires_approval,
    )


def _audit_department_change(
    session: Session,
    *,
    admin_id: uuid.UUID,
    user_id: uuid.UUID,
    code: str,
    action: str,
    event_result: str,
) -> None:
    """DA-21-B-2: every department change names the department. ``audit_events`` keeps the
    user in its own ``user_id`` column (nulled by the erasure purge step) and only the
    department code in ``target`` -- never the user id there, or erasure's pseudonymisation
    of that row would be undone. ``admin_actions.target`` follows its existing "opaque
    user id" convention, now suffixed with the department code."""
    audit.record_event(
        session, audit.EVENT_ROLE_CHANGE, user_id=user_id, target=code, result=event_result
    )
    record_admin_action(session, admin_id, action, target=f"{user_id}:{code}", result="success")


def _flush_department_change(session: Session) -> None:
    """DA-21-B-8: a concurrent identical grant/request loses on the table's own unique key
    and gets a 409, never an unhandled 500. Flushed explicitly (not left to commit) so the
    conflict surfaces before any session is revoked -- and called by every caller
    IMMEDIATELY after its own ``add``/``delete``, before any other write helper runs (e.g.
    one that queries or flushes the session for its own bookkeeping): that helper's own
    flush would otherwise be the first one to hit this table's unique key, unprotected by
    this function's `except` at all."""
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        diag = getattr(exc.orig, "diag", None)
        constraint = getattr(diag, "constraint_name", None) if diag is not None else None
        if constraint not in _DEPARTMENT_RACE_CONSTRAINTS:
            raise
        raise HTTPException(
            status.HTTP_409_CONFLICT, "another admin changed this department at the same time"
        ) from None


@router.get(
    "/admin/departments",
    response_model=AdminDepartmentsResponse,
    tags=["admin"],
    dependencies=[
        # DA-21-B-1: same step-up as every other admin GET.
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/departments"))),
        Depends(rate_limit_account("admin_list_departments")),
    ],
)
def admin_list_departments(session: SessionDep) -> AdminDepartmentsResponse:
    rows = session.scalars(select(Department).order_by(Department.code)).all()
    return AdminDepartmentsResponse(departments=[_department_out(d) for d in rows])


@router.get(
    "/admin/users",
    response_model=AdminUsersResponse,
    tags=["admin"],
    dependencies=[
        # DA-21-B-1: the whole account directory (emails + departments) -- admin:users +
        # step-up, exactly like GET /admin/invites.
        Depends(require_permission_and_mfa("admin:users", route=("GET", "/admin/users"))),
        Depends(rate_limit_account("admin_list_users")),
    ],
)
def admin_list_users(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=ADMIN_USERS_PAGE_MAX)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AdminUsersResponse:
    """T21.1.3's "Users & departments" page: one page of live (non-erased) accounts, newest
    first, with their role, active department memberships and any still-open four-eyes
    request. No password, MFA secret or session data -- same "admin panel never shows more
    than it needs to" rule ``GET /admin/invites`` already follows.

    DA-21-B-9: a constant number of queries per page (count, users + departments in one
    joined query, pending grants for just this page's users) -- never one lazy load per
    user."""
    live = User.deleted_at.is_(None)
    total = session.scalar(select(func.count()).select_from(User).where(live)) or 0
    users = (
        session.scalars(
            select(User)
            .where(live)
            .options(joinedload(User.departments))
            .order_by(User.created_at.desc(), User.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .unique()
        .all()
    )
    pending_by_user: dict[uuid.UUID, list[AdminPendingGrantOut]] = {}
    if users:
        for grant, code in session.execute(
            select(DepartmentGrantPending, Department.code)
            .join(Department, Department.id == DepartmentGrantPending.department_id)
            .where(DepartmentGrantPending.user_id.in_([u.id for u in users]))
        ).all():
            pending_by_user.setdefault(grant.user_id, []).append(
                AdminPendingGrantOut(
                    department_id=str(grant.department_id),
                    department_code=code,
                    requested_by_admin_id=str(grant.requested_by_admin_id),
                    requested_at=grant.requested_at,
                )
            )
    return AdminUsersResponse(
        users=[
            AdminUserOut(
                id=str(u.id),
                email=u.email,
                role=u.role,
                departments=[_department_out(d) for d in u.departments],
                pending_grants=pending_by_user.get(u.id, []),
            )
            for u in users
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/admin/users/{user_id}/departments",
    response_model=AdminDepartmentChangeResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/users/{user_id}/departments"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_assign_department")),
    ],
)
def admin_assign_department(
    user_id: uuid.UUID,
    request: AdminAssignDepartmentRequest,
    admin: CurrentUserDep,
    session: SessionDep,
) -> AdminDepartmentChangeResponse:
    """T21.1.3: no self-assignment (403); a ``requires_approval`` department (``hr`` in this
    demo) is never granted directly -- a pending four-eyes request is created instead,
    inert until a SECOND, different admin approves it (``admin_approve_department``
    below). Every change (immediate grant or a new pending request) is audited; sessions
    are revoked only once access actually changes (an immediate grant), never for a
    request that grants nothing yet."""
    if user_id == admin.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "an admin may not assign their own department"
        )
    target = session.get(User, user_id)
    if target is None or target.deleted_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    department = session.get(Department, request.department_id)
    if department is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "department not found")
    if session.get(UserDepartment, (user_id, department.id)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "already a member of that department")

    if department.requires_approval:
        existing_pending = session.scalar(
            select(DepartmentGrantPending).where(
                DepartmentGrantPending.user_id == user_id,
                DepartmentGrantPending.department_id == department.id,
            )
        )
        if existing_pending is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "already pending approval")
        session.add(
            DepartmentGrantPending(
                user_id=user_id, department_id=department.id, requested_by_admin_id=admin.id
            )
        )
        # Flush (and convert a race on this table to 409) BEFORE anything else touches the
        # session: a write helper called afterwards may do its own querying/flushing for
        # unrelated bookkeeping, and that must never be the point where THIS table's own
        # race first surfaces, unprotected, to the caller.
        _flush_department_change(session)
        _audit_department_change(
            session,
            admin_id=admin.id,
            user_id=user_id,
            code=department.code,
            action="request_department",
            event_result="department_requested",
        )
        session.commit()
        return AdminDepartmentChangeResponse(
            detail="Pending a second admin's approval.", active=False
        )

    session.add(UserDepartment(user_id=user_id, department_id=department.id))
    _flush_department_change(session)
    _audit_department_change(
        session,
        admin_id=admin.id,
        user_id=user_id,
        code=department.code,
        action="assign_department",
        event_result="department_assigned",
    )
    session_service.revoke_all(session, user_id)
    session.commit()
    return AdminDepartmentChangeResponse(detail="Department assigned.", active=True)


@router.post(
    "/admin/users/{user_id}/departments/{department_id}/approve",
    response_model=AdminDepartmentChangeResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("POST", "/admin/users/{user_id}/departments/{department_id}/approve"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_approve_department")),
    ],
)
def admin_approve_department(
    user_id: uuid.UUID, department_id: uuid.UUID, admin: CurrentUserDep, session: SessionDep
) -> AdminDepartmentChangeResponse:
    """T21.1.3 four-eyes: the approving admin must be a DIFFERENT admin from the one who
    requested it, and never the target themselves (403 on both)."""
    if user_id == admin.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "an admin may not approve their own department"
        )
    # DA-21-B-8: row lock -- a second, concurrent approver waits here and then finds the
    # request already consumed (409 below), instead of racing the same DELETE into a 500.
    pending = session.scalar(
        select(DepartmentGrantPending)
        .where(
            DepartmentGrantPending.user_id == user_id,
            DepartmentGrantPending.department_id == department_id,
        )
        .with_for_update()
    )
    if pending is None:
        if session.get(UserDepartment, (user_id, department_id)) is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "already approved")
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no pending request for that department")
    if pending.requested_by_admin_id == admin.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "a second, different admin must approve this request"
        )
    department = session.get(Department, department_id)
    assert department is not None  # FK + the row lock above: it cannot vanish mid-request
    session.delete(pending)
    session.add(UserDepartment(user_id=user_id, department_id=department_id))
    # Same ordering as admin_assign_department above: flush (and convert a race to 409)
    # before any write helper gets a chance to flush this pending row unprotected.
    _flush_department_change(session)
    _audit_department_change(
        session,
        admin_id=admin.id,
        user_id=user_id,
        code=department.code,
        action="approve_department",
        event_result="department_approved",
    )
    session_service.revoke_all(session, user_id)
    session.commit()
    return AdminDepartmentChangeResponse(detail="Department approved and assigned.", active=True)


@router.delete(
    "/admin/users/{user_id}/departments/{department_id}",
    response_model=MessageResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("DELETE", "/admin/users/{user_id}/departments/{department_id}"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_remove_department")),
    ],
)
def admin_remove_department(
    user_id: uuid.UUID, department_id: uuid.UUID, admin: CurrentUserDep, session: SessionDep
) -> MessageResponse:
    """T21.1.3: removes an ACTIVE membership, or cancels a pending request -- whichever
    exists (never both at once, ``admin_assign_department`` above refuses to create a
    pending request once a membership already exists). Sessions are revoked only when a
    real, active membership is removed -- cancelling a mere request changes no access.

    DA-21-B-3 (T21.1.4 "no account without a department", fail closed): removing the
    user's LAST membership is refused with 409 -- add the replacement first. The user's
    membership rows are locked so two concurrent removals cannot each see "one other
    left" and together empty the set."""
    if user_id == admin.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "an admin may not remove their own department"
        )
    memberships = session.scalars(
        select(UserDepartment).where(UserDepartment.user_id == user_id).with_for_update()
    ).all()
    membership = next((m for m in memberships if m.department_id == department_id), None)
    pending = session.scalar(
        select(DepartmentGrantPending).where(
            DepartmentGrantPending.user_id == user_id,
            DepartmentGrantPending.department_id == department_id,
        )
    )
    if membership is None and pending is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no membership or pending request found")
    department = session.get(Department, department_id)
    assert department is not None  # a membership/pending row references it (FK)

    if membership is not None:
        if len(memberships) == 1:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "this is the account's last department -- assign another one first",
            )
        session.delete(membership)
        _audit_department_change(
            session,
            admin_id=admin.id,
            user_id=user_id,
            code=department.code,
            action="remove_department",
            event_result="department_removed",
        )
        session_service.revoke_all(session, user_id)
    else:
        assert pending is not None
        session.delete(pending)
        _audit_department_change(
            session,
            admin_id=admin.id,
            user_id=user_id,
            code=department.code,
            action="cancel_department_request",
            event_result="department_request_cancelled",
        )
    session.commit()
    return MessageResponse(detail="Department membership updated.")


# --- T13.1.8: admin erases another account (DEBT-002) --------------------------------------


@router.post(
    "/admin/users/erase",
    response_model=AdminEraseUserResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/users/erase"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_erase_user")),
    ],
)
def admin_erase_user(
    request: AdminEraseUserRequest, admin: CurrentUserDep, session: SessionDep
) -> AdminEraseUserResponse:
    """Email + typed confirmation -> server-side lookup -> the SAME asynchronous erasure as
    self-service (``rag_app.erasure.request_erasure``, exactly what ``DELETE /account``
    calls). The response BODY never reveals how much data existed or anything else about the
    match (T13.1.7); ``admin_actions`` gets a row with the opaque request id as its
    pseudonymised target, never the submitted email.

    **DEC-032 = A (accepted trade-off, documented):** the STATUS CODE does distinguish a
    match from a miss -- 404 on an unmatched email, 202 on a match -- which is a real
    account-existence oracle. Accepted because (a) the actor is already an authenticated,
    MFA-stepped-up admin, not a public probe surface, and (b) the confirmation-phrase check
    above runs BEFORE the lookup, so a match is always ALSO erased on the same request --
    there is no way to silently check many emails without actually deleting every hit, which
    substantially limits real-world abuse of the oracle (see DA-13-B-2 / DEC-032 in
    the debt register for the full analysis).

    **DEC-033 = A:** refuses (409, no identifying detail) to erase the target if it is the
    ONLY remaining non-erased ``role='admin'`` account -- erasing every admin would leave no
    in-API recovery path (only the offline ``rag_app.admin`` CLI with direct DB access).
    Self-erase of an admin account stays ALLOWED whenever at least one OTHER admin remains
    (self-service ``DELETE /account`` already allows an admin to erase themselves, so
    blocking the exact same outcome here too would only be inconsistent UX, not a real
    safety gain) -- the guard only ever counts how many live admin rows are left, never who
    the acting admin is."""
    if request.confirmation != ERASE_CONFIRMATION_PHRASE:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "type ERASE to confirm")
    target = session.scalar(select(User).where(User.email == request.email))
    if target is None:
        # Authenticated admin action (already MFA-stepped-up), not a public probe surface --
        # see DEC-032 in the docstring above: a direct 404 here is a documented, accepted
        # trade-off, not an oversight.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account")
    try:
        if target.role == "admin":
            # DEC-033 = A: row-lock every live admin BEFORE counting and hold the lock for the
            # rest of this transaction (through request_erasure's own commit below). Two admins
            # racing to erase each other therefore serialise on this lock instead of both reading
            # "2 admins left" and leaving zero -- the second one only re-reads the (now smaller)
            # locked set once the first has committed its erasure.
            # DEC-035 = A (DA-13-BF-1): the same bounded waits as request_erasure, set BEFORE
            # this blocking lock, so a conflicting lock (e.g. a migration on users) fails fast
            # as the 503 below instead of hanging the worker.
            session.execute(text(f"SET LOCAL lock_timeout = '{REQUEST_LOCK_TIMEOUT}'"))
            session.execute(text(f"SET LOCAL statement_timeout = '{REQUEST_STATEMENT_TIMEOUT}'"))
            live_admin_ids = session.scalars(
                select(User.id)
                .where(User.role == "admin", User.deleted_at.is_(None))
                .with_for_update()
            ).all()
            if len(live_admin_ids) <= 1:
                raise HTTPException(
                    status.HTTP_409_CONFLICT, "cannot erase the only remaining admin account"
                )
        done = request_erasure(session, target.id)
    except OperationalError as exc:
        session.rollback()
        if getattr(exc.orig, "sqlstate", None) in ERASURE_RETRYABLE_SQLSTATES:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "The account is busy right now; nothing was deleted. Please try again.",
                headers={"Retry-After": str(ERASURE_RETRY_AFTER_SECONDS)},
            ) from exc
        raise
    if not done:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account")
    request_id = session.scalar(
        select(DeletionRequest.id).where(DeletionRequest.user_id == target.id)
    )
    assert request_id is not None  # request_erasure just enqueued it in this same session
    record_admin_action(session, admin.id, "erase_user", target=str(request_id), result="accepted")
    session.commit()
    return AdminEraseUserResponse(detail=ERASURE_ACCEPTED_MESSAGE, request_id=str(request_id))


@router.post(
    "/account/mfa/enroll",
    response_model=MfaEnrollResponse,
    tags=["identity"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission("user:base", route=("POST", "/account/mfa/enroll"), matrix=False)
        ),
        Depends(rate_limit_account("mfa_enroll")),
        # DEBT-051/DEC-041: this route now also checks a TOTP/recovery code (see below), so
        # it shares the same per-account guessing budget as /account/mfa/confirm and
        # /account/mfa/step-up -- not just the general per-route limiter above.
        Depends(_rate_limit_mfa),
    ],
)
def mfa_enroll(
    user: CurrentUserDep,
    http: Request,
    session: SessionDep,
    request: MfaEnrollRequest,
) -> MfaEnrollResponse:
    """(Re-)start enrolment: a fresh, PENDING secret -- MFA is OFF (or off again, if it was
    already on) until ``/account/mfa/confirm`` proves the user can generate a valid code.
    Any earlier recovery codes are invalidated at the same time (they belonged to the old
    secret).

    T15.24.2 (ASVS V7.5.1): ``require_fresh_reauth`` now checks the CURRENT password on
    BOTH branches below -- first-time enrolment used to need nothing but a live session;
    DEC-041's own re-enrolment code-check (next paragraph) stays exactly as it was, this is
    an ADDITIONAL check, not a replacement.

    DEBT-051/DEC-041: first-time enrolment (no record, or a record that was started but
    never confirmed) otherwise unchanged -- re-enrolling an ALREADY-ENABLED record is
    different: a session cookie + CSRF
    token alone would let a stolen admin session swap the account's second factor for the
    attacker's and sail straight through step-up next -- found in the 13-P smoke (DEC-041).
    So that path additionally requires a valid CURRENT TOTP code or an unused recovery code
    in the request body, the same proof ``/account/mfa/step-up`` already demands
    (``claim_recovery_code``'s single atomic UPDATE, X10, applies here too -- never a
    SELECT-then-UPDATE). T15.2.12/DEBT-052: the TOTP half also goes through
    ``claim_totp_step`` -- the SAME code cannot be replayed to re-enrol a second time
    either.

    **gaps-sec fix (2026-12-15, DEBT/ADR ~865-870, closed for real in DA-gaps-sec-2,
    2026-12-16):** refused (503) while a ``rag_app.keyrewrap`` rotation holds the
    maintenance advisory lock -- both the first-enrolment INSERT below and the re-enrolment
    UPDATE write a ``user_mfa.secret_encrypted`` wrapped under whichever key is CURRENT at
    that instant, so either one, mid-rotation, risks the same "wrapped under the old key,
    missed by the rotation that already decided which rows to re-wrap" gap this fix closes
    for ``user_keys``. The actual write further below additionally takes
    `keyrewrap_guard.acquire_writer_lock` (SHARED) in the SAME transaction it commits --
    nothing commits between the probe above and that final commit on this path (the
    re-enrolment failure branch commits and returns BEFORE reaching the write), so this is
    what actually closes the race, not just the probe -- see `keyrewrap_guard`'s module
    docstring."""
    if rotation_in_progress(session):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "maintenance: key rotation in progress"
        )
    require_fresh_reauth(user, request.current_password)
    record = session.get(UserMfa, user.id)
    if record is not None and record.enabled:
        code = request.code
        step = (
            mfa_service.verify_totp_code_with_step(
                unwrap_key(record.secret_encrypted).decode(), code
            )
            if code is not None
            else None
        )
        verified = step is not None and claim_totp_step(session, user.id, step)
        if not verified and code is not None:
            # X10 (no TOCTOU): claim_recovery_code is ONE atomic UPDATE -- two concurrent
            # attempts with the same code can never both succeed, and an already-used code
            # can never succeed again.
            verified = claim_recovery_code(session, user.id, code)
        if not verified:
            audit.record_event(session, audit.EVENT_MFA_REENROLL, user_id=user.id, result="failure")
            session.commit()  # persist the (non-)claim attempt either way, same as step-up
            metrics.MFA_REENROLL_TOTAL.labels(result="failure").inc()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid code")
        audit.record_event(session, audit.EVENT_MFA_REENROLL, user_id=user.id, result="success")
        metrics.MFA_REENROLL_TOTAL.labels(result="success").inc()
        # T15.2.3 (DEBT-055 bundle, "revoke on trust change"): proven re-enrolment is as
        # strong a signal as a password reset -- end every OTHER session now, same as
        # `reset_password`'s `revoke_all`. The CURRENT session is kept (`revoke_all_except`,
        # not `revoke_all`): this same request still needs it alive to reach
        # `/account/mfa/confirm` next.
        cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
        if cookie_raw:
            session_service.revoke_all_except(session, user.id, cookie_raw)

    # DA-gaps-sec-2: right before the real write (SAME transaction as this function's own
    # `session.commit()` below) -- see the docstring above.
    acquire_writer_lock(session)
    secret = mfa_service.generate_totp_secret()
    if record is None:
        session.add(UserMfa(user_id=user.id, secret_encrypted=wrap_key(secret.encode())))
    else:
        record.secret_encrypted = wrap_key(secret.encode())
        record.enabled = False
        record.confirmed_at = None
        # T15.2.12/DEBT-052: a brand-new secret has its own, unrelated time-step numbering
        # -- carrying over the OLD secret's last-accepted step would have no security
        # meaning (and could coincidentally block a legitimately fresh code under the new
        # secret).
        record.last_totp_step = None
    session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    audit.record_event(session, audit.EVENT_MFA_ENROLL, user_id=user.id, result="started")
    session.commit()
    # A live, authenticated user always has an email (an erased account cannot authenticate
    # at all -- rag_app.sessions.authenticate filters deleted_at).
    assert user.email is not None
    uri = mfa_service.provisioning_uri(secret, user.email)
    return MfaEnrollResponse(secret=secret, provisioning_uri=uri)


@router.post(
    "/account/mfa/confirm",
    response_model=MfaConfirmResponse,
    tags=["identity"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission("user:base", route=("POST", "/account/mfa/confirm"), matrix=False)
        ),
        Depends(_rate_limit_mfa),
    ],
)
def mfa_confirm(
    request: MfaConfirmRequest, http: Request, user: CurrentUserDep, session: SessionDep
) -> MfaConfirmResponse:
    """T15.24.2 (ASVS V7.5.1): ``require_fresh_reauth`` checks the current password before
    the code below is even looked at -- confirming is the step that actually turns MFA on,
    same reasoning as ``mfa_enroll``'s own new check.

    T15.24.1: the code just proven here ALSO satisfies this session's login-time MFA proof
    (``session_service.set_mfa_verified``) -- a forced-first-enrolment account (ASVS
    V6.3.3) that just confirmed its OWN brand-new secret has already demonstrated
    possession of the second factor for this login; asking it to immediately re-enter
    ANOTHER code through ``/auth/login/mfa`` would add friction with no security benefit."""
    require_fresh_reauth(user, request.current_password)
    record = session.get(UserMfa, user.id)
    if record is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "no pending MFA enrolment")
    secret = unwrap_key(record.secret_encrypted).decode()
    # T15.2.12/DEBT-052: the confirming code is claimed through the SAME atomic anti-replay
    # path as step-up/re-enrolment -- a code already used elsewhere for this secret cannot
    # also confirm the enrolment.
    step = mfa_service.verify_totp_code_with_step(secret, request.code)
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")
    if not claim_totp_step(session, user.id, step):
        # T15.2.12-fix/DA-15-B2-2: `step` matching means this code IS correct for this
        # secret -- it was only refused because it (or a later one) was already claimed.
        # Safe to say so distinctly on this route only because this branch is reachable
        # only for an ALREADY-AUTHENTICATED session with a code that matched a real TOTP
        # window; an attacker who does not know the secret essentially never lands here
        # (step is None instead), so this adds no guessing signal over "invalid code".
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "code already used")
    record.enabled = True
    record.confirmed_at = dt.datetime.now(dt.UTC)
    session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    codes = mfa_service.generate_recovery_codes()
    for code in codes:
        session.add(MfaRecoveryCode(user_id=user.id, code_hash=hash_recovery_code(code)))
    audit.record_event(session, audit.EVENT_MFA_CONFIRM, user_id=user.id, result="success")
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if cookie_raw:
        session_service.set_mfa_verified(session, cookie_raw)
    session.commit()
    return MfaConfirmResponse(recovery_codes=codes)


@router.post(
    "/account/mfa/step-up",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission("user:base", route=("POST", "/account/mfa/step-up"), matrix=False)
        ),
        Depends(_rate_limit_mfa),
    ],
)
def mfa_step_up(
    request: MfaStepUpRequest,
    http: Request,
    response: Response,
    user: CurrentUserDep,
    session: SessionDep,
) -> MessageResponse:
    """A valid TOTP code OR an unused recovery code sets ``mfa_verified_at`` on a FRESH
    session (the old session id is rotated away -- T12.3.5) and reissues the session/CSRF
    cookies. Cookie authentication is the only path (T12.5.3): without a session cookie
    ``get_current_user`` already rejects the call with 401, before this body ever runs."""
    record = session.get(UserMfa, user.id)
    if record is None or not record.enabled:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MFA is not enabled on this account")
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if not cookie_raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    # T15.11.1 (12-attack review req C1): per-account MFA lockout -- checked BEFORE any
    # code is verified (same "fail fast, do not even try" shape as
    # rag_app.api.auth.login's own lockout check), so a locked account's guess costs no
    # TOTP comparison at all.
    lock = mfa_service.mfa_locked_until(session, user.id)
    if lock is not None and lock > dt.datetime.now(dt.UTC):
        retry_after = max(1, int((lock - dt.datetime.now(dt.UTC)).total_seconds()))
        metrics.MFA_LOCKOUT_HITS_TOTAL.inc()
        # Telemetry-only: `mfa_locked_until` above is a read, the lockout state itself was
        # committed earlier by `record_mfa_failure` -- a failure writing just this audit row
        # must never turn the already-decided 429 into an unrelated 500 (same reasoning as
        # the new-account-cap site above).
        audit.record_event_safe(session, audit.EVENT_MFA_LOCKOUT, user_id=user.id, result="blocked")
        session.commit()
        # T15.15.3 (DEC-129): `suspicion_reason="repeated_failures"` only here -- the
        # per-account MFA lockout guard above has already decided this account crossed its
        # own threshold; see `login`'s own lockout branch in `rag_app.api.auth` for the
        # same convention.
        record_request_safe(
            kind="mfa",
            result="locked",
            user_id=user.id,
            suspicion_reason="repeated_failures",
            ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; MFA temporarily locked",
            headers={"Retry-After": str(retry_after)},
        )

    secret = unwrap_key(record.secret_encrypted).decode()
    # T15.2.12/DEBT-052: claim_totp_step is the SAME atomic anti-replay UPDATE as
    # mfa_confirm/mfa_enroll use -- a code already accepted (here or on either of those two
    # routes, since they share one `last_totp_step` column) cannot step up a second time.
    step = mfa_service.verify_totp_code_with_step(secret, request.code)
    verified = step is not None and claim_totp_step(session, user.id, step)
    if not verified:
        # X10 (no TOCTOU, docs/security/THREAT_MODEL.md "X10"): claim_recovery_code is ONE
        # atomic UPDATE -- two concurrent attempts with the same code can never both succeed.
        verified = claim_recovery_code(session, user.id, request.code)

    if not verified:
        audit.record_event(
            session, audit.EVENT_MFA_STEPUP_FAILURE, user_id=user.id, result="failure"
        )
        # T15.11.1 (block 15-H-mfa): the REAL per-account MFA failure-lockout counter --
        # replaces the 15-H-alerts temporary storm-wide `dedup_key="mfa_failure"`
        # substitution (T15.11.2-fix/DA-15-H-alerts-3), which existed only because this
        # counter had not shipped yet. `record_mfa_failure` is one atomic upsert (X10) and
        # only fires its OWN `record_security_event_safe(kind="mfa_lockout", ...)` when
        # THIS call is the one that actually sets `locked_until` -- same conditional shape
        # as `rag_app.lockout.record_failed_login`'s own `account_lockout` alert, never on
        # every mere failure.
        mfa_service.record_mfa_failure(session, user.id)
        session.commit()  # persist the (non-)claim attempt either way
        record_request_safe(
            kind="mfa",
            result="failure",
            user_id=user.id,
            ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
        )
        metrics.MFA_STEP_UP_TOTAL.labels(result="failure").inc()
        # T15.11.1: per-IP spraying guard -- bucketed by the client IP ALONE, across every
        # DIFFERENT account this address has tried, never by the per-account counter
        # above. Raises its OWN 429 once this IP's shared failure budget is exhausted.
        spray_guard.record_spray_failure(http, "mfa")
        # T15.2.12-fix/DA-15-B2-2: `step is not None` here means the code WAS correct for
        # this secret (verify_totp_code_with_step matched a real window) but claim_totp_step
        # already refused it, and the recovery-code fallback above also failed (a TOTP-shaped
        # code never equals a recovery-code hash). Distinguishing this from a genuinely wrong
        # code adds no guessing signal for an attacker who does not know the secret -- only a
        # correct code reaches this branch at all -- and this route already requires an
        # authenticated session.
        detail = "code already used" if step is not None else "invalid code"
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail)

    new_raw = session_service.rotate(session, cookie_raw)
    if new_raw is None:
        session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session no longer valid")
    session_service.set_mfa_verified(session, new_raw)
    audit.record_event(session, audit.EVENT_MFA_STEPUP_SUCCESS, user_id=user.id, result="success")
    # T15.11.1: a successful step-up clears the account's own MFA-lockout counter (the next
    # failure starts fresh), same "success clears the counter" shape as
    # rag_app.lockout.clear_lockout after a successful login.
    mfa_service.clear_mfa_lockout(session, user.id)
    session.commit()
    record_request_safe(
        kind="mfa",
        result="success",
        user_id=user.id,
        ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
    )
    set_session_cookie(response, new_raw)
    set_csrf_cookie(response, new_raw)
    metrics.MFA_STEP_UP_TOTAL.labels(result="success").inc()
    return MessageResponse(detail="MFA verified.")
