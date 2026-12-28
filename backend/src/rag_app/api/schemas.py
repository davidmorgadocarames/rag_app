"""Request/response models for the API."""

from __future__ import annotations

import datetime as dt
import uuid

from pydantic import BaseModel, ConfigDict, Field, model_validator

from rag_app.password_policy import validate_password


class StrictModel(BaseModel):
    """Base for every request BODY (T12.3.6, mass-assignment defence): an unexpected field
    (``role``, ``is_admin``, ``mfa_verified_at``, ``user_id``, ...) is REJECTED with 422
    rather than silently dropped -- explicit, tested proof over pydantic's default
    "ignore extra fields" behaviour. Response models stay plain ``BaseModel`` (never built
    from untrusted client input)."""

    model_config = ConfigDict(extra="forbid")


class HealthResponse(BaseModel):
    status: str


class CitationOut(BaseModel):
    marker: int
    chunk_uid: str
    heading: str
    version: str
    effective_date: str | None
    # New, optional-shaped fields (default falsy) -- an older stored message's decrypted
    # payload has neither key, same backwards compatibility convention as
    # ``MessageOut.abstention_reason``.
    hidden_text: bool = False
    hidden_text_reasons: list[str] = []


class RegisterRequest(StrictModel):
    email: str = Field(min_length=3, max_length=255)
    # The real floor/ceiling (T12.4.3: >= 12, <= 256, NCSC-list check, must not contain the
    # email local part) is `rag_app.password_policy.validate_password`, below -- this Field's
    # own bound is only a cheap backstop against an absurdly long body.
    password: str = Field(min_length=1, max_length=256)
    # T15.9.4 (DEC-072 = D1): AUTH_MODE=invite's only way to register -- a one-time invite
    # token (rag_app.invites). Ignored entirely in enterprise mode and when
    # AUTH_ALLOW_OPEN_SIGNUP is set (changes-since-plan item (b)/(d)). Same length bound as
    # every other raw-token field in this module (VerifyEmailRequest.token, etc.).
    invite: str | None = Field(default=None, min_length=1, max_length=512)

    @model_validator(mode="after")
    def _check_password_policy(self) -> RegisterRequest:
        problems = validate_password(self.password, self.email)
        if problems:
            raise ValueError("; ".join(problems))
        return self


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)


# T15.24.1 (ASVS V6.3.3, DEC-156 Q1): a correct password alone no longer finishes a login --
# `detail` is still shown as before, but a caller must check the two flags below before
# treating the call as "logged in" (both default False, the pre-block "fully logged in"
# shape, for every OTHER route that reuses MessageResponse unchanged).
class LoginResponse(BaseModel):
    detail: str
    # The account has no enabled second factor yet -- forced to enrol (reuses
    # /account/mfa/enroll + /account/mfa/confirm) before anything else works.
    mfa_enrollment_required: bool = False
    # The account already has MFA enabled -- POST /auth/login/mfa with a current TOTP or
    # recovery code finishes this same login.
    mfa_required: bool = False


class LoginMfaRequest(StrictModel):
    # A 6-digit TOTP code OR a recovery code ("XXXX-XXXX-XXXX") -- same bound as
    # MfaStepUpRequest.code.
    code: str = Field(min_length=6, max_length=64)


class ResendVerificationRequest(StrictModel):
    # T12.4.4: resend is now reached by email, not by an authenticated session -- a freshly
    # registered (unverified) account has no session to authenticate with any more (no
    # session on register). Same shape/length bound as RegisterRequest.email.
    email: str = Field(min_length=3, max_length=255)


class VerifyEmailRequest(StrictModel):
    # T12.4.5: POST, not a GET query param -- a mail scanner pre-fetching the frontend's
    # /verify?token=... link (a plain GET) can never consume the token; only the page's own
    # button click issues this POST.
    token: str = Field(min_length=1, max_length=512)


class ForgotPasswordRequest(StrictModel):
    # Same shape/length bound as RegisterRequest.email/ResendVerificationRequest.email.
    email: str = Field(min_length=3, max_length=255)


class ResetPasswordRequest(StrictModel):
    # T12.4.6: POST with the token in the body -- same discipline as VerifyEmailRequest (a
    # mail scanner pre-fetching the frontend's /reset?token=... link can never consume it).
    token: str = Field(min_length=1, max_length=512)
    password: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _check_password_length_and_denylist(self) -> ResetPasswordRequest:
        # The full policy (T12.4.3) also forbids a password containing the ACCOUNT's own
        # email local part -- not knowable here (the token is not resolved to a user yet),
        # so the route handler re-checks that one rule against the real email once the
        # token's owner is known (rag_app.api.auth.reset_password), before consuming the
        # token. The length/denylist checks are email-independent and run here already.
        problems = validate_password(self.password, "")
        if problems:
            raise ValueError("; ".join(problems))
        return self


class ChangePasswordRequest(StrictModel):
    """T15.9.2: an AUTHENTICATED route (unlike ``ResetPasswordRequest``, which consumes an
    unauthenticated token) -- no old password is asked for: the forced-change gate
    (``rag_app.api.auth.get_current_user``) already proves the caller holds a live,
    cookie-authenticated session, the same proof ``/account/mfa/enroll``'s first-time path
    already accepts as sufficient."""

    password: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _check_password_length_and_denylist(self) -> ChangePasswordRequest:
        # Same reasoning as ResetPasswordRequest: the email-substring half of the policy is
        # re-checked server-side once the caller's own email is known.
        problems = validate_password(self.password, "")
        if problems:
            raise ValueError("; ".join(problems))
        return self


class UserOut(BaseModel):
    id: str
    email: str | None  # None once erasure scrubbed it (0005)
    email_verified: bool
    # T13.7.4: the account's OWN MFA status, nothing else -- no role (the frontend never
    # learns "is this account an admin" from this endpoint; it reuses an existing
    # admin-permissioned route's pass/fail for that, see
    # frontend/app/account/security/page.tsx). Lets /account/security show the step-up form
    # by default for a returning account that already enabled MFA, instead of forcing every
    # new session through the enrolment flow again (DEBT-051/DEC-041, 13-F2).
    mfa_enabled: bool


class MessageResponse(BaseModel):
    detail: str


class AccountSessionOut(BaseModel):
    """One row of ``GET /account/sessions`` (T15.2.1): ``id`` is the session's own hashed
    primary key (``rag_app.sessions``'s ``hash_token(raw)`` — a one-way SHA-256 digest of a
    256-bit random value, not a secret itself; it never yields a usable session on its own,
    same reasoning the table's own docstring already applies to a stolen row) so the
    frontend has a stable key for the list and "log out everywhere" has something to point
    at. Never a raw IP (the Done-when's own wording) — ``device_hint`` is the only
    client-recognisable field, and it is coarse by construction
    (``rag_app.sessions.device_hint_from_user_agent``)."""

    id: str
    device_hint: str | None
    created_at: dt.datetime
    last_seen_at: dt.datetime
    # True for the session the CURRENT request authenticated with -- computed server-side
    # from the request's own cookie (the frontend can never read an HttpOnly cookie itself).
    current: bool


class AccountSessionsResponse(BaseModel):
    sessions: list[AccountSessionOut]


class ResendVerificationResponse(BaseModel):
    # T12.1.11: the verification link never travels in an API response (dev or prod) — only
    # by email, now via Mailpit locally (DA-G2-5 taken further: not even ENV=dev is special).
    detail: str


class ChatStreamRequest(StrictModel):
    question: str = Field(min_length=1, max_length=2000)
    conversation_id: str | None = None
    version: str | None = None


class ConversationOut(BaseModel):
    id: str
    title: str
    created_at: dt.datetime
    total_tokens: int
    # True when this conversation cannot be decrypted (data key or one row unreadable):
    # listed with a placeholder title instead of failing the whole list (T11.2.16).
    unreadable: bool = False


class MessageOut(BaseModel):
    role: str
    content: str
    citations: list[CitationOut] = []
    abstained: bool = False
    grounded: bool = True
    # T15.19.3 (abstain-contract): which reason code (rag_app.abstention.ABSTENTION_REASONS)
    # this abstention is, or None (a non-abstained message, a pre-this-block stored message,
    # or a security refusal outside the 5-code contract -- see abstention.py's own docstring).
    # New, optional field (backwards compatible): an older client simply ignores it.
    abstention_reason: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    created_at: dt.datetime
    # An assistant error marker: the turn failed (T11.2.16); content is the message.
    error: bool = False


class ConversationDetailOut(BaseModel):
    id: str
    title: str
    messages: list[MessageOut]


class RenameRequest(StrictModel):
    title: str = Field(min_length=1, max_length=200)


# --- Admin MFA (T12.3.4/T12.3.5) ----------------------------------------------------------


class MfaEnrollRequest(StrictModel):
    # T15.24.2 (ASVS V7.5.1, require_fresh_reauth): the account's CURRENT password, proof
    # that this is not just a stolen session cookie + CSRF token -- required on BOTH the
    # first-time and re-enrolment branches (DEC-041's existing code check, below, stays
    # re-enrolment-only; this field is the new, additional check alongside it).
    current_password: str = Field(min_length=1, max_length=256)
    # DEBT-051/DEC-041: proof of the CURRENT factor, required only when re-enrolling an
    # ALREADY-ENABLED record (a session cookie + CSRF token alone must never be enough to
    # replace an enabled admin's secret and wipe their recovery codes). ``None`` for
    # first-time enrolment, where there is no existing factor to prove. Same bound as
    # ``MfaStepUpRequest.code`` (a 6-digit TOTP code OR an "XXXX-XXXX-XXXX" recovery code).
    code: str | None = Field(default=None, min_length=6, max_length=64)


class MfaEnrollResponse(BaseModel):
    # The PLAINTEXT base32 secret, shown once so the account page can render a manual-entry
    # fallback next to the QR -- never stored in the clear (user_mfa.secret_encrypted is).
    secret: str
    provisioning_uri: str


class MfaConfirmRequest(StrictModel):
    # T15.24.2: same fresh-password proof as MfaEnrollRequest -- confirm is the step that
    # actually turns MFA on, so it gets the same require_fresh_reauth check.
    current_password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=6)


class MfaConfirmResponse(BaseModel):
    # Shown to the user exactly once; never stored in the clear and never logged.
    recovery_codes: list[str]


class MfaStepUpRequest(StrictModel):
    # A 6-digit TOTP code OR a recovery code ("XXXX-XXXX-XXXX", generous upper bound).
    code: str = Field(min_length=6, max_length=64)


# --- Admin dashboard API (T13.1.1-T13.1.8) -----------------------------------------------
# Every response model below is aggregate/system state only (the project plan's Phase 13
# "Privacy rule") -- never conversation content, an email address or any other value a
# client submitted verbatim (T13.1.7). A request model's own field (e.g. the target email
# on the erase-account action) is never echoed back in the response.


class FeatureHealthOut(BaseModel):
    id: str
    name: str
    phase: str
    status: str
    probe_status: str | None
    probe_detail: str | None
    metrics: dict[str, float | None]
    dev_only: bool
    azure_only: bool
    # T13.8.9 (DEBT-053): whether THIS stack is expected to be running this feature right
    # now, computed from the live settings (`rag_app.features.feature_expected_here`) --
    # DIFFERENT from `dev_only`/`azure_only` above, which only say the feature is EVER
    # conditional. A `down` probe with `expected_here=False` is "Off here, by design"; a
    # `down` probe with `expected_here=True` on a dev_only/azure_only feature is a REAL
    # failure the admin explicitly turned the feature on for.
    expected_here: bool
    # T13.8.6 (13-G2): the registry's own docs/ADR reference, straight through -- lets the
    # dashboard's feature drawer show a docs link without a second, possibly-drifting lookup.
    docs: str
    # T15.10.6 (DEC-076): "dormant" | "launched" | "retired" -- straight from
    # `rag_app.features.FeatureEntry.stage`. Lets the admin panel show "Dormant" instead of
    # mistaking a dormant feature's (expected) `down` probe for a real failure.
    stage: str


class MeFeatureOut(BaseModel):
    """T15.10.6 (DEC-076): one row of the AUTHENTICATED `/me/features` response -- only ever
    a LAUNCHED feature (a dormant/retired one is never listed at all, "no public feature
    list" rule), with its current rollout state for UI gating (`frontend/lib/features.ts`).
    Never conversation content or anything the caller submitted (same privacy rule as the
    admin dashboard's own response models)."""

    id: str
    name: str
    rollout: str  # "off" | "percentage" | "groups" | "on" (rag_app.rollout.RolloutMode)
    # `rag_app.rollout.is_enabled_for` computed for
    # THIS caller, server-side -- never derived from `rollout` alone on the client (a
    # "percentage"/"groups" row needs the caller's own id/role/departments, which the
    # frontend never has a second copy of). `frontend/lib/features.ts`'s `isFeatureVisible`
    # reads this field directly.
    enabled_for_me: bool


class MeFeaturesResponse(BaseModel):
    features: list[MeFeatureOut]


class AdminAlertOut(BaseModel):
    """T13.5.2: one banner condition, pre-computed server-side (never a client-side
    threshold) so the same business logic covers both live-update modes (SSE snapshot/
    heartbeat, local; the REST route below, Azure polling). ``severity`` is a small, fixed
    vocabulary -- never free text that could carry PII.

    T13.8.3: ``feature_ids`` names the registry feature(s) (``rag_app.features.REGISTRY``
    ids) this alert relates to, so the dashboard's side drawer for a feature can list its
    related alerts without a second lookup table."""

    code: str
    severity: str  # "amber" | "red"
    message: str
    feature_ids: list[str] = []


class AdminFeaturesResponse(BaseModel):
    features: list[FeatureHealthOut]
    # T13.4.1/T13.4.2 (TF14): the server-side decision ("sse" | "polling") the dashboard's
    # CSR code reads to pick its live-update strategy -- never a frontend build-time variable.
    live_mode: str
    # DA-13-E-2: the banner alerts computed from the SAME probe sweep as `features`, so the
    # Azure polling tick (and the SSR first load) never runs a second registry sweep.
    alerts: list[AdminAlertOut] = []


class AdminMetricsResponse(BaseModel):
    values: dict[str, float | None]


class StageLatencyOut(BaseModel):
    stage: str
    count: float
    avg_seconds: float | None
    p50_seconds: float | None
    p95_seconds: float | None


class StepLatencyOut(BaseModel):
    """T13.8.2: one atomic step's latency (``secrag_chat_step_seconds``), nested under its
    UI-facing pipeline stage below -- see ``rag_app.metrics.STEP_ALLOWLIST``."""

    stage: str
    step: str
    count: float
    avg_seconds: float | None
    p50_seconds: float | None
    p95_seconds: float | None


class PipelineStageLatencyOut(BaseModel):
    """One UI pipeline stage (classifying/retrieving/reranking/generating/checking/
    responding, in ``STEP_ALLOWLIST`` order) with its atomic steps, also in pipeline order --
    the data behind the Pipeline waterfall's expandable rows (13-G mockup). A DIFFERENT,
    higher-level grouping than ``StageLatencyOut.stage`` above (e.g. "retrieving" covers both
    the old "embed" and "hybrid_search" stage names)."""

    stage: str
    steps: list[StepLatencyOut]


class AdminLatencyResponse(BaseModel):
    stages: list[StageLatencyOut]
    # T13.8.2: additive -- `stages` (the pre-existing secrag_chat_stage_seconds view) is
    # unchanged; `pipeline` is the new per-atomic-step waterfall view.
    pipeline: list[PipelineStageLatencyOut] = []
    # T14.5.4: aggregate estimated token cost, this replica since it last started (same
    # "no history, this process only" caveat as `stages`/`pipeline` above) -- an aggregate
    # only, never per-user/per-conversation.
    estimated_cost_total: float = 0.0
    cost_currency: str = "EUR"


class EvalMetricOut(BaseModel):
    key: str
    value: float | None
    floor: float | None
    baseline: float | None
    below_floor: bool
    regressed: bool


class AdminEvalResponse(BaseModel):
    last_run_at: dt.datetime | None
    metrics: list[EvalMetricOut]
    passed: bool


class ErasureRequestOut(BaseModel):
    id: str
    requested_at: dt.datetime
    age_seconds: float
    seconds_left: float
    status: str
    rows_remaining: dict[str, int]
    attempts: int
    last_error_class: str | None
    overdue: bool
    # T13.8.3: when the row is already `done`, its completion timestamp
    # (``DeletionRequest.completed_at``, written by ``rag_app.purger``/``rag_app.erasure``
    # when a request finishes) -- ``None`` while open (never set yet).
    completed_at: dt.datetime | None = None


class LastPurgerRunOut(BaseModel):
    started_at: dt.datetime
    finished_at: dt.datetime | None
    requests_processed: int
    errors: int


class AdminErasureResponse(BaseModel):
    requests: list[ErasureRequestOut]
    last_purger_run: LastPurgerRunOut | None


class AuditEventOut(BaseModel):
    """T15.3.6: one row of the security audit log (``rag_app.audit``) -- ``target`` is
    always the SAME opaque value the emitter wrote (never raw PII); ``user_id``/``ip_hmac``
    are already-opaque identifiers (an account id, a keyed digest), never a raw address.
    ``actor_role`` (15-C-fix, the audit panel): a LEFT JOIN against the live ``users`` table,
    done once per response, never stored on ``audit_events`` itself -- null whenever
    ``user_id`` is null (``lockout``/``csp_report`` never carry one by design, see
    ``rag_app/api/auth.py``'s own comment) or once the actor's account no longer exists
    (erasure already nulls ``user_id`` first)."""

    id: str
    event_type: str
    user_id: str | None
    actor_role: str | None
    target: str | None
    result: str
    ip_hmac: str | None
    created_at: dt.datetime


class AdminAuditEventsResponse(BaseModel):
    events: list[AuditEventOut]
    # Soft signals only, kept separate from the `alerts` list AdminAlertsResponse/
    # AdminFeaturesResponse carry (the dashboard's incident banner) -- same `AdminAlertOut`
    # shape, reused rather than a second, parallel model.
    telemetry: list[AdminAlertOut] = []


class ErasureActionResponse(BaseModel):
    detail: str
    request_id: str


class AdminAlertsResponse(BaseModel):
    alerts: list[AdminAlertOut]


class AdminEraseUserRequest(StrictModel):
    email: str = Field(min_length=3, max_length=320)
    # T13.1.8: a fixed typed phrase, not a re-typed email -- the email is already the one
    # field that identifies the target; requiring it twice would duplicate PII in the body
    # for no extra safety. Checked server-side, case-sensitive.
    confirmation: str = Field(min_length=1, max_length=32)


class AdminEraseUserResponse(BaseModel):
    detail: str
    request_id: str


# --- T15.9.2: admin-created accounts (DEC-072 = E1) ----------------------------------------


class AdminCreateUserRequest(StrictModel):
    """T12.3.3: ``role`` is deliberately NOT a field here -- no request schema anywhere in
    this codebase has one (``test_admin_cli.py::test_no_api_route_ever_sets_role``), so a
    new, always-``role='user'`` account is the only thing this route can ever create. A
    SEPARATE admin account (DEBT-055c, runbook guidance) is still provisioned only through
    the offline CLI (``rag_app.admin``).

    ``department_id`` (T21.1.4, block 21-B): mandatory on every admin-created account --
    there is no "no department" value. Must name a department whose
    ``requires_approval`` is ``False`` (checked in the route, not here: a Pydantic field
    cannot see the database) -- a ``requires_approval`` department (``hr`` in this demo)
    is never granted at account-creation time by a single admin; create the account with
    any other department first, then request ``hr`` through the four-eyes flow
    (``POST /admin/users/{id}/departments``)."""

    email: str = Field(min_length=3, max_length=255)
    department_id: uuid.UUID


class AdminCreateUserResponse(BaseModel):
    detail: str
    # Populated ONLY when the e-mail could not be sent (SMTP not configured) -- the no-mail
    # case the task names explicitly; otherwise None (the link only ever travels by email,
    # same T12.1.11 discipline as every other token link in this codebase).
    set_password_link: str | None = None


# --- T15.9.4: one-time expiring invite links (DEC-072 = D1) --------------------------------


class AdminCreateInviteRequest(StrictModel):
    """Changes-since-plan item (a): default 72h, max 7 days (168h) -- bounded here so an
    out-of-range value is rejected with a plain 422, never reaching
    ``rag_app.invites.create_invite``.

    ``department_id``: mandatory, same invariant as ``AdminCreateUserRequest`` -- every account
    needs a department, including one created through a redeemed invite, so the admin chooses
    it when the invite is created, not after the fact. Must name a department whose
    ``requires_approval`` is ``False`` (checked in the route, not here): an invite can never
    pre-grant an approval-gated department."""

    department_id: uuid.UUID
    ttl_hours: int = Field(default=72, ge=1, le=24 * 7)


class AdminCreateInviteResponse(BaseModel):
    detail: str
    invite_id: str
    # Shown exactly ONCE, here -- never emailed (changes-since-plan item (f): no new e-mail
    # type), never logged, audited or metric-labelled (the audit row below carries only the
    # invite's own opaque id).
    register_link: str
    expires_at: dt.datetime


class AdminInviteOut(BaseModel):
    """No token, no hash -- an opaque id only (T15.9.4's own "list endpoint shows no token or
    hash" requirement). ``status`` is derived server-side from the three timestamps, never
    computed client-side. ``department_code``/``department_name`` let an admin audit what an
    outstanding link grants without a second request; both ``None`` only for the same rare,
    reachable case ``rag_app.api.auth.register`` itself handles (an invite a previous image
    inserted mid-rolling-deploy with no department column set yet)."""

    id: str
    created_at: dt.datetime
    expires_at: dt.datetime
    redeemed_at: dt.datetime | None
    revoked_at: dt.datetime | None
    status: str
    department_code: str | None
    department_name: str | None


class AdminInvitesResponse(BaseModel):
    invites: list[AdminInviteOut]


class AdminRevokeInviteResponse(BaseModel):
    detail: str


# --- T21.1.1/T21.1.3: departments + role administration (block 21-B) ----------------------


class DepartmentOut(BaseModel):
    """One department row (0024) -- data-driven, see ``rag_app.db.models.Department``'s own
    docstring: ``code``/``name`` are never a fixed, hard-coded set."""

    id: str
    code: str
    name: str
    is_demo: bool
    requires_approval: bool


class AdminDepartmentsResponse(BaseModel):
    departments: list[DepartmentOut]


class AdminPendingGrantOut(BaseModel):
    """One open four-eyes request (T21.1.3) -- ``requested_by_admin_id`` is an opaque id,
    never an email (same "no PII beyond what the admin panel already shows" discipline as
    the rest of this file)."""

    department_id: str
    department_code: str
    requested_by_admin_id: str
    requested_at: dt.datetime


class AdminUserOut(BaseModel):
    """One row of the "Users & departments" admin page (T21.1.3) -- ``departments`` is the
    list of ACTIVE memberships only; ``pending_grants`` are open four-eyes requests still
    awaiting a second admin (never already counted in ``departments``)."""

    id: str
    email: str | None
    role: str
    departments: list[DepartmentOut]
    pending_grants: list[AdminPendingGrantOut]


class AdminUsersResponse(BaseModel):
    """One page of accounts (DA-21-B-9): ``total`` counts every live account, so the page
    can offer next/previous without a second round trip."""

    users: list[AdminUserOut]
    total: int
    limit: int
    offset: int


class AdminAssignDepartmentRequest(StrictModel):
    department_id: uuid.UUID


class AdminDepartmentChangeResponse(BaseModel):
    detail: str
    # True once the change is an ACTIVE membership (immediate grant, or an approval); False
    # while it is still only a pending four-eyes request -- the frontend uses this to decide
    # whether to show "assigned" or "pending approval" without re-deriving it.
    active: bool


# --- T13.3.5: defence lab (local only, DEC-028) --------------------------------------------


class DefenceProbeResultOut(BaseModel):
    probe_id: str
    expected_outcome: str
    observed_outcome: str
    passed: bool
    # T13.J4-fix (DA-13-J3J4-2): the mockup's own `p.name`/`p.what` -- a human-readable
    # title and a static one-line "what this attacks" summary, both read from the
    # THREAT_MODEL catalogue source (``rag_app.defence_lab``), never the raw probe id alone.
    name: str = ""
    description: str = ""


class DefenceLabRunResponse(BaseModel):
    detail: str
    git_sha: str
    results: list[DefenceProbeResultOut]
    all_matched: bool


class DefenceRunOut(BaseModel):
    probe_id: str
    git_sha: str
    expected_outcome: str
    observed_outcome: str
    passed: bool
    run_at: dt.datetime
    name: str = ""
    description: str = ""


class DefenceRunsResponse(BaseModel):
    runs: list[DefenceRunOut]
