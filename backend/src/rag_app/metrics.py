"""Prometheus metrics for the chat pipeline (T11.3.2, TF4).

Served on a **separate internal port** (``Settings.metrics_port``), never the API port:
mixing them would expose route/volume/error shape on a port reachable from the browser.
Only the API's own lifespan starts this server (``start_metrics_server``); the FastAPI
app in ``rag_app.api.app`` never registers a ``/metrics`` route itself.

Histograms carry only the ``stage`` label (a small, fixed vocabulary: classify, embed,
hybrid_search, rerank_load, rerank_inference, generate, groundedness, total, ttft) — never
a user id, IP, question text or answer text (see the project plan's appendix "Prometheus in
one page"). The in-flight gauge has no labels at all.

T13.8.1 adds a SECOND histogram, ``secrag_chat_step_seconds``, labelled ``stage``+``step``
with its OWN fixed, reviewed allow-list (``STEP_ALLOWLIST``) of atomic steps within the
UI-facing pipeline stages (classifying/retrieving/reranking/generating/checking/
responding) -- same no-PII discipline, enforced at write time by :func:`observe_step`.

T15.7.5 (block cache-A) adds the answer-cache counters below: ``outcome`` (hit/miss/error, a
closed 3-value vocabulary -- ``error`` added by cache-A-fix's A-1 fail-open) and ``reason``
(``ANSWER_CACHE_BYPASS_REASONS``, T15.7.2's own bypass list) -- never a question, an
answer, a chunk id or a user id. See ``rag_app.cache``'s module docstring for the cache
itself; wired into the live request path (``generation.py``, dormant behind feature stage
+ ``ANSWER_CACHE_ENABLED`` -- X13) by block 15-D; hardened (A-1/M-1/M-3) by cache-A-fix.

T14.5.2 adds the assistant/router telemetry counters below, all labelled ONLY ``intent`` --
the closed, reviewed, 5-value ``rag_app.assistant.router.Intent`` vocabulary (chitchat/
security/followup/ambiguous/off_topic), never a user id, question text or answer text.
``ALLOWED_INTENTS``/:func:`_checked_intent` reject anything outside that vocabulary at write
time (a programmer error, never real-traffic input, same "dev-time bug signal" discipline
:func:`observe_step` already enforces for ``STEP_ALLOWLIST``).
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from wsgiref.simple_server import WSGIServer

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, start_http_server

REGISTRY = CollectorRegistry()

STAGE_SECONDS = Histogram(
    "secrag_chat_stage_seconds",
    "Duration of one chat-pipeline stage (seconds), labelled only by stage name.",
    ["stage"],
    registry=REGISTRY,
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 60, 120),
)

CHAT_IN_FLIGHT = Gauge(
    "secrag_chat_requests_in_flight",
    "Chat requests (streaming or not) currently being answered.",
    registry=REGISTRY,
)

# T12.1.6 / T12.3.0a (DEBT-038): one ``result`` label, a small fixed vocabulary -- never an
# IP or a path (log hygiene) -- counted only once CLIENT_IP_HMAC_KEYS is actually set:
#   verified  a fresh, correctly-signed header was trusted
#   fallback  no X-SecRAG-Client-IP header was present at all
#   stale     a correctly-signed header outside SIGNATURE_WINDOW_SECONDS (e.g. a cold start)
#   forged    a header present but its signature matches no configured key
CLIENT_IP_SIGNATURE_TOTAL = Counter(
    "secrag_client_ip_signature_total",
    "Requests by signed-client-IP outcome (CLIENT_IP_HMAC_KEYS set).",
    ["result"],
    registry=REGISTRY,
)

# T12.4.7 (rag_app.emailer): one ``kind`` label, a small fixed vocabulary (verification /
# already_registered / password_reset / password_reset_unknown) -- never the recipient
# address (log hygiene). SENT counts a completed SMTP send; FAILED counts a caught
# ``OSError`` (transient SMTP error, e.g. Mailpit not accepting connections yet) or SMTP not
# configured at all -- the SAME event emailer.py already logs without the address/exception
# text (T11.2.15, R6-5).
EMAIL_SENT_TOTAL = Counter(
    "secrag_email_sent_total",
    "Emails successfully handed to the SMTP server, by kind.",
    ["kind"],
    registry=REGISTRY,
)
EMAIL_FAILED_TOTAL = Counter(
    "secrag_email_failed_total",
    "Emails NOT sent (SMTP not configured or a transient SMTP error), by kind.",
    ["kind"],
    registry=REGISTRY,
)

# T13.0.6 (DEC-028 A5, D-ER): the security panel, banner alerts and the registry's "≥ 1
# metric per feature" DoD rule need counters/gauges that did not exist before Phase 13 — only
# the five metrics above did. Every label below is a small, fixed, developer-chosen
# vocabulary -- never a user id, e-mail address or IP (log hygiene, same reasoning as
# CLIENT_IP_SIGNATURE_TOTAL's ``result`` label):
#   route_group  chat / login / email / csp_report / account / mfa / wake / spray
#                (RATE_LIMIT_HITS_TOTAL; "spray" = rag_app.spray_guard's per-IP-only
#                bucket, T15.11.1 -- never the account/email-keyed buckets above)
#   reason       disposable_email / signup_velocity / auth_mode_enterprise / auth_mode_invite /
#                new_account_cap (SIGNUP_BLOCKED_TOTAL; the last three added T15.9.1, DEC-072)
#   result       success / failure (MFA_STEP_UP_TOTAL, MFA_REENROLL_TOTAL)
RATE_LIMIT_HITS_TOTAL = Counter(
    "secrag_rate_limit_hits_total",
    "Requests rejected (429) by a token-bucket rate limiter, by route group.",
    ["route_group"],
    registry=REGISTRY,
)

LOCKOUT_HITS_TOTAL = Counter(
    "secrag_lockout_hits_total",
    "Login attempts rejected (429) because the account is currently locked out (T12.4.2).",
    registry=REGISTRY,
)

MFA_LOCKOUT_HITS_TOTAL = Counter(
    "secrag_mfa_lockout_hits_total",
    "MFA step-up attempts rejected (429) because the account is currently MFA-locked "
    "(T15.11.1), mirroring LOCKOUT_HITS_TOTAL for the login path.",
    registry=REGISTRY,
)

SIGNUP_BLOCKED_TOTAL = Counter(
    "secrag_signup_blocked_total",
    "Registrations rejected (risk check or closed signup, T15.9.1), by reason.",
    ["reason"],
    registry=REGISTRY,
)

CSP_REPORTS_TOTAL = Counter(
    "secrag_csp_reports_total",
    "CSP violation reports received at /csp-report (one per logged directive/origin entry).",
    registry=REGISTRY,
)

MFA_STEP_UP_TOTAL = Counter(
    "secrag_mfa_step_up_total",
    "MFA step-up attempts (/account/mfa/step-up), by result.",
    ["result"],
    registry=REGISTRY,
)

# DEBT-051/DEC-041: the proof check that guards re-enrolling an ALREADY-ENABLED record
# (/account/mfa/enroll) -- only incremented on that guarded path, never on a plain
# first-time enrolment (which has no proof to check). Same "audit trail" role for this
# route as MFA_STEP_UP_TOTAL already plays for step-up.
MFA_REENROLL_TOTAL = Counter(
    "secrag_mfa_reenroll_total",
    "Re-enrolment attempts on an already-enabled MFA record (/account/mfa/enroll), by result.",
    ["result"],
    registry=REGISTRY,
)

# T15.24.5 (block asvs-audit, V16.3.2/V16.3.4): "reason" is a small, fixed, developer-chosen
# vocabulary (permission_denied / mfa_required / ownership_404), same hygiene as every other
# label on this page -- never a user id, permission string or path. UNEXPECTED_ERROR_TOTAL
# deliberately carries NO label (an exception class name is not a bounded vocabulary) --
# `audit_events.EVENT_UNEXPECTED_ERROR` carries the per-route/class detail instead.
AUTHZ_DENIED_TOTAL = Counter(
    "secrag_authz_denied_total",
    "Requests denied by require_permission / require_permission_and_mfa / an ownership-404"
    " check, by reason.",
    ["reason"],
    registry=REGISTRY,
)

UNEXPECTED_ERROR_TOTAL = Counter(
    "secrag_unexpected_error_total",
    "Unhandled exceptions caught by the global exception handler (rag_app.api.app).",
    registry=REGISTRY,
)

# D-ER (asynchronous erasure): published by rag_app.erasure.refresh_erasure_gauges, called
# right after a request commits and by the purger's own bookkeeping — see that function's
# docstring for the known cross-process visibility limitation (the purger Job is a separate
# process on Azure; ADR phase 13 "registry" section).
ERASURE_PENDING = Gauge(
    "secrag_erasure_pending",
    "Open erasure tombstones (pending/running/failed) as of the last refresh (D-ER).",
    registry=REGISTRY,
)

ERASURE_OLDEST_AGE_SECONDS = Gauge(
    "secrag_erasure_oldest_age_seconds",
    "Age in seconds of the oldest open erasure tombstone, 0 when none is open (D-ER).",
    registry=REGISTRY,
)

ERASURE_FAILURES_TOTAL = Counter(
    "secrag_erasure_failures_total",
    "Erasure tombstones the purger marked 'failed' (D-ER).",
    registry=REGISTRY,
)

# T13.13.1/T13.13.2 (DEBT-061): a background warm-up embed to Ollama, fired from the API
# lifespan (once, at start-up) and from GET /wake (on a cold `/login`/`/chat` page load) --
# see ``rag_app.warmup``. ``result`` is "ok"/"failed"/"skipped" (a skip means one was already
# in flight, the single-flight guard did its job, not an error). Deliberately NOT the same
# channel as the per-answer ``secrag_chat_stage_seconds``/``secrag_chat_step_seconds``
# histograms -- a warm-up is never a real answer, so it must never be averaged into either.
OLLAMA_WARMUP_TOTAL = Counter(
    "secrag_ollama_warmup_total",
    "Background warm-up embed calls to Ollama (T13.13.1/T13.13.2), by result.",
    ["result"],
    registry=REGISTRY,
)

# T14.5.2: assistant/router telemetry -- intent distribution, rewrite rate, clarification
# rate and router fallback rate (the project plan's 14.5), every one labelled ONLY ``intent``.
# ``ALLOWED_INTENTS`` mirrors ``rag_app.assistant.router.Intent`` (not imported -- this
# module has no dependency on ``assistant`` today and this is the one small, stable, already
# fully-reviewed vocabulary that needs it); :func:`_checked_intent` rejects anything outside
# it before it ever reaches a Prometheus label value, so a programmer error can never turn
# into an unbounded-cardinality label (real user text is never a candidate here -- every
# caller passes an already-classified ``Understanding.intent``/``RouterOutput.intent``, both
# themselves Pydantic ``Literal``-typed, never a raw string).
ALLOWED_INTENTS: frozenset[str] = frozenset(
    {"chitchat", "security", "followup", "ambiguous", "off_topic"}
)


class UnknownIntentError(ValueError):
    """Raised by the understanding/router telemetry counters for an intent value outside
    ``ALLOWED_INTENTS`` -- rejected, never emitted as a label (T14.5.2)."""


def _checked_intent(intent: str) -> str:
    if intent not in ALLOWED_INTENTS:
        raise UnknownIntentError(
            f"{intent!r} is not in metrics.ALLOWED_INTENTS -- refusing to emit it as a label"
        )
    return intent


UNDERSTANDING_INTENT_TOTAL = Counter(
    "secrag_understanding_intent_total",
    "Turns classified by the shared understanding step (fast path or LLM router), by the"
    " turn's final intent (T14.5.2) -- labelled ONLY by the fixed Intent vocabulary, never"
    " user text.",
    ["intent"],
    registry=REGISTRY,
)

UNDERSTANDING_REWRITE_TOTAL = Counter(
    "secrag_understanding_rewrite_total",
    "Turns where the router rewrote the message into a different standalone_query (e.g. a"
    " resolved follow-up or a translation), by the turn's final intent (T14.5.2).",
    ["intent"],
    registry=REGISTRY,
)

UNDERSTANDING_CLARIFICATION_TOTAL = Counter(
    "secrag_understanding_clarification_total",
    "Turns the router sent back a clarifying follow-up for (intent == 'ambiguous'), by"
    " intent (T14.5.2) -- the label is always 'ambiguous' today, kept consistent with the"
    " other understanding counters above rather than a bare, label-less count.",
    ["intent"],
    registry=REGISTRY,
)

ROUTER_FALLBACK_TOTAL = Counter(
    "secrag_router_fallback_total",
    "Router calls that degraded to the conservative security fallback (a chat-client"
    " exception, or a structurally valid but suspicious reply -- rag_app.assistant.router."
    " route's own two explicit fallback paths), by the fallback's own intent (T14.5.2) --"
    " always 'security' today, by construction (assistant.router._security_fallback).",
    ["intent"],
    registry=REGISTRY,
)


def observe_understanding_intent(intent: str) -> None:
    """Record one turn's final routed intent (T14.5.2), fast path or LLM router alike."""
    UNDERSTANDING_INTENT_TOTAL.labels(intent=_checked_intent(intent)).inc()


def observe_understanding_rewrite(intent: str) -> None:
    """Record one turn where the router's ``standalone_query`` genuinely rewrote the message
    (T14.5.2) -- never called for the fast path, which never rewrites anything."""
    UNDERSTANDING_REWRITE_TOTAL.labels(intent=_checked_intent(intent)).inc()


def observe_understanding_clarification(intent: str) -> None:
    """Record one turn the router asked a clarifying question for (T14.5.2)."""
    UNDERSTANDING_CLARIFICATION_TOTAL.labels(intent=_checked_intent(intent)).inc()


def observe_router_fallback(intent: str) -> None:
    """Record one router call that degraded to the conservative fallback (T14.5.2)."""
    ROUTER_FALLBACK_TOTAL.labels(intent=_checked_intent(intent)).inc()


# --- Answer cache (T15.7.5, block cache-A) -------------------------------------------------
#
# Same closed-vocabulary discipline as the understanding counters above: a cache lookup can
# only ever be a "hit", a "miss", an "error" (``ANSWER_CACHE_OUTCOMES`` -- "error" added by
# cache-A-fix's A-1 fail-open: a lookup/store that raised internally and was served without
# the cache, DA-cache-A-fix-1) or a "stale_skip" (cache-A-fix2, DA-cache-A-fix-1: a store
# whose generation had changed since the matching lookup, skipped rather than re-populating
# the cache with an answer generated from now-stale chunks), and a bypass can only ever be
# one of T15.7.2's own five reasons (``ANSWER_CACHE_BYPASS_REASONS``) -- both enforced at
# write time, never a question/answer/chunk-id/user-id label.

ANSWER_CACHE_OUTCOMES: frozenset[str] = frozenset({"hit", "miss", "error", "stale_skip"})

ANSWER_CACHE_BYPASS_REASONS: frozenset[str] = frozenset(
    {
        "follow_up_or_memory",
        "non_security_intent",
        "personal_data",
        "abstention",
        "streaming_error",
    }
)


class UnknownCacheOutcomeError(ValueError):
    """Raised for a cache outcome/bypass-reason value outside the closed vocabularies above."""


ANSWER_CACHE_OUTCOME_TOTAL = Counter(
    "secrag_answer_cache_outcome_total",
    "Permission-safe answer cache lookups, by outcome (T15.7.1/T15.7.5) -- 'hit', 'miss',"
    " 'error' (cache-A-fix A-1 fail-open) or 'stale_skip' (cache-A-fix2, DA-cache-A-fix-1)"
    " only, never the turn's own text or a chunk id.",
    ["outcome"],
    registry=REGISTRY,
)

ANSWER_CACHE_BYPASS_TOTAL = Counter(
    "secrag_answer_cache_bypass_total",
    "Turns that never touched the answer cache at all (T15.7.2), by bypass reason -- a"
    " follow-up/memory turn, a non-security intent, a turn flagged as containing personal"
    " data, an abstention, or a streaming error.",
    ["reason"],
    registry=REGISTRY,
)

ANSWER_CACHE_PROVIDER_CACHED_TOKENS_TOTAL = Counter(
    "secrag_answer_cache_provider_cached_tokens_total",
    "Sum of usage.prompt_tokens_details.cached_tokens reported by the LLM provider"
    " (T15.7.4, Azure OpenAI's own prompt caching) -- 0 for every Ollama answer, and 0 for"
    " an Azure answer the provider did not serve from its own cache.",
    registry=REGISTRY,
)

ANSWER_CACHE_PROVIDER_PROMPT_TOKENS_TOTAL = Counter(
    "secrag_answer_cache_provider_prompt_tokens_total",
    "Sum of usage.prompt_tokens over the same calls as"
    " secrag_answer_cache_provider_cached_tokens_total (T15.7.4) -- the denominator for a"
    " provider-side cache-hit ratio.",
    registry=REGISTRY,
)


def observe_answer_cache_outcome(outcome: str) -> None:
    """Record one cache lookup's outcome (T15.7.1/T15.7.5)."""
    if outcome not in ANSWER_CACHE_OUTCOMES:
        raise UnknownCacheOutcomeError(
            f"{outcome!r} is not in metrics.ANSWER_CACHE_OUTCOMES -- refusing to emit it"
        )
    ANSWER_CACHE_OUTCOME_TOTAL.labels(outcome=outcome).inc()


def observe_answer_cache_bypass(reason: str) -> None:
    """Record one turn that bypassed the cache entirely (T15.7.2)."""
    if reason not in ANSWER_CACHE_BYPASS_REASONS:
        raise UnknownCacheOutcomeError(
            f"{reason!r} is not in metrics.ANSWER_CACHE_BYPASS_REASONS -- refusing to emit it"
        )
    ANSWER_CACHE_BYPASS_TOTAL.labels(reason=reason).inc()


def observe_answer_cache_provider_usage(cached_tokens: int, prompt_tokens: int) -> None:
    """Record one LLM call's provider-side prompt-caching usage (T15.7.4) -- the
    measurement part of option 7; NOT yet called from ``rag_app.llm``'s real response
    handling (that module is out of this block's touches) -- see
    ``rag_app.cache.extract_provider_cache_usage``'s own docstring for the deferred wiring."""
    if cached_tokens < 0 or prompt_tokens < 0:
        raise ValueError("token counts must be >= 0")
    if cached_tokens > 0:
        ANSWER_CACHE_PROVIDER_CACHED_TOKENS_TOTAL.inc(cached_tokens)
    if prompt_tokens > 0:
        ANSWER_CACHE_PROVIDER_PROMPT_TOKENS_TOTAL.inc(prompt_tokens)


# T14.5.4: the aggregate estimated token cost for every answered turn (chat footer + admin
# dashboard), unlabelled by design -- an aggregate, process-wide total, never per-user/
# per-conversation (the project plan's 14.5 own "aggregate, no per-user data" rule). Local
# Ollama answers always add 0.0 (see rag_app.cost.estimate_cost) -- this counter only ever
# grows on a real Azure OpenAI answer.
ESTIMATED_COST_TOTAL = Counter(
    "secrag_estimated_cost_total",
    "Estimated token cost of every answered turn, summed across this replica's own process"
    " lifetime (T14.5.4) -- an aggregate only, never per-user/per-conversation; always 0 for"
    " a local Ollama answer.",
    registry=REGISTRY,
)


def observe_estimated_cost(amount: float) -> None:
    """Add ``amount`` (always >= 0.0) to :data:`ESTIMATED_COST_TOTAL` (T14.5.4)."""
    if amount > 0.0:
        ESTIMATED_COST_TOTAL.inc(amount)


# T15.15.3 fix round 1 (DA-reqpanel-wire-1): ``rag_app.request_log.store.record_request_safe``
# never raises and (since this fix) never blocks the caller for more than its own short
# ``pool_timeout`` -- when its dedicated pool has no connection free in time, the row is
# dropped rather than written, and that drop is counted here so it is visible on a dashboard
# instead of silently vanishing into a per-kind-swallowed log line. Unlabelled: every write
# failure (pool exhaustion or anything else) is one more row the admin panel will never show,
# which is the one fact this counter needs to carry.
REQUEST_LOG_WRITE_FAILED_TOTAL = Counter(
    "secrag_request_log_write_failed_total",
    "record_request_safe calls whose request_log row was NOT written (pool exhausted or any"
    " other failure) -- the real request this row would have described still completed"
    " normally (T15.15.3 fix round 1, DA-reqpanel-wire-1).",
    registry=REGISTRY,
)


# --- T15.4.x (block 15-D): LLM security controls (OWASP LLM Top 10 2025) -------------------

CANARY_LEAK_TOTAL = Counter(
    "secrag_canary_leak_total",
    "Replies blocked because they leaked the per-process canary token (T15.4.2) -- never"
    " the token value or the reply text, only the count.",
    registry=REGISTRY,
)

JAILBREAK_BLOCKED_TOTAL = Counter(
    "secrag_jailbreak_blocked_total",
    "Turns refused because the input matched the jailbreak classifier's imperative"
    " 'override instructions' shape (DEC-023) -- labelled by the matched pattern name only,"
    " never the user's text.",
    ["pattern"],
    registry=REGISTRY,
)

PII_REDACTED_TOTAL = Counter(
    "secrag_pii_redacted_total",
    "Personal-data patterns redacted from an answer before it was returned (DEC-023) --"
    " labelled by pattern kind (email/iban/card_or_id_number/phone) only, never the matched"
    " value.",
    ["kind"],
    registry=REGISTRY,
)

OUTPUT_LANGUAGE_MISMATCH_TOTAL = Counter(
    "secrag_output_language_mismatch_total",
    "Replies whose detected language (rag_app.language_check.classify_language) disagreed"
    " with the expected (router/fast-path) language -- measure-and-log only, never counted"
    " against or used to block/regenerate the reply; labelled by the reply kind only, never"
    " the text.",
    ["kind"],
    registry=REGISTRY,
)

DAILY_TOKEN_BUDGET_BLOCKED_TOTAL = Counter(
    "secrag_daily_token_budget_blocked_total",
    "Turns refused because the asking user already reached their per-day token budget"
    " (T15.4.6) -- unlabelled (no per-user label, same 'aggregate only' discipline as"
    " ESTIMATED_COST_TOTAL).",
    registry=REGISTRY,
)

CORPUS_MANIFEST_VIOLATION_TOTAL = Counter(
    "secrag_corpus_manifest_violation_total",
    "Corpus hash-manifest violations found at index time (T15.4.5), by reason"
    " (missing_from_manifest/hash_mismatch/missing_from_records) -- never the chunk text.",
    ["reason"],
    registry=REGISTRY,
)

# T15.21.7 (block guardrail-fix-2, guardrail-confirm item 7): chunks whose text matched the
# jailbreak classifier's imperative shape at index time. FLAGGED only (indexing.py never
# refuses on this -- see `indexing.scan_for_embedded_instructions`'s own docstring for why);
# this counter is the admin-visible signal that a review may be worthwhile, never a blocker.
CORPUS_INSTRUCTION_SCAN_FLAGGED_TOTAL = Counter(
    "secrag_corpus_instruction_scan_flagged_total",
    "Chunks flagged (never refused) by the index-time instruction scan (T15.21.7) because"
    " their text matched the jailbreak classifier's imperative shape -- never the chunk"
    " text, count only.",
    registry=REGISTRY,
)

# DA-guardrail-fix-2-3 (fix round 1): a chunk whose `classify_jailbreak` call raised an
# exception during the scan above -- caught, logged (id + exception class name only, never
# the chunk text) and counted here, never aborting indexing (fail open is correct for a
# FLAG-never-REFUSE control).
CORPUS_INSTRUCTION_SCAN_ERROR_TOTAL = Counter(
    "secrag_corpus_instruction_scan_error_total",
    "Chunks the index-time instruction scan (T15.21.7) could not classify because"
    " classify_jailbreak raised -- treated as not flagged, indexing continues regardless;"
    " never the chunk text, count only.",
    registry=REGISTRY,
)

# F70 (block answer-empty-citations): the local model occasionally answers with citation
# markers only (e.g. "[1] [2]"), no body text -- a real reply the user must never see as-is.
# Same closed-vocabulary discipline as the answer-cache counters above: the guard either
# recovers on its one bounded retry, or abstains -- nothing else, never the question/answer
# text.
#
# T15.21.1 (guardrail-fix-1, DEC-118): "no_citations" -- an otherwise non-abstained answer
# that carries NO valid citation at all (every bracket marker, if any, pointed outside the
# retrieved chunk range) abstains too, before it ever reaches the groundedness judge or the
# cache (the sufficiency control guardrail-confirm item 3 names) -- a separate outcome from
# "abstained" above (that one is F70's own citation-ONLY/empty-body guard; this is the
# opposite shape: real body text, but nothing in it is actually cited).
EMPTY_ANSWER_OUTCOMES: frozenset[str] = frozenset(
    {"retried_recovered", "abstained", "no_citations"}
)


class UnknownEmptyAnswerOutcomeError(ValueError):
    """Raised for an empty-answer outcome value outside ``EMPTY_ANSWER_OUTCOMES``."""


EMPTY_ANSWER_TOTAL = Counter(
    "secrag_empty_answer_total",
    "Citation-only/empty model replies caught by the guard (F70), by outcome -- "
    "'retried_recovered' (the one bounded retry produced real text) or 'abstained' (it"
    " was still empty after the retry) -- never the reply content, count only.",
    ["outcome"],
    registry=REGISTRY,
)


def observe_canary_leak() -> None:
    CANARY_LEAK_TOTAL.inc()


def observe_jailbreak_blocked(pattern: str) -> None:
    JAILBREAK_BLOCKED_TOTAL.labels(pattern=pattern).inc()


def observe_pii_redacted(kinds: tuple[str, ...]) -> None:
    for kind in kinds:
        PII_REDACTED_TOTAL.labels(kind=kind).inc()


def observe_output_language_mismatch(kind: str) -> None:
    """Record one reply whose detected language disagreed with the expected one --
    telemetry only, never a reason to change the reply itself."""
    OUTPUT_LANGUAGE_MISMATCH_TOTAL.labels(kind=kind).inc()


def observe_daily_token_budget_blocked() -> None:
    DAILY_TOKEN_BUDGET_BLOCKED_TOTAL.inc()


def observe_empty_answer(outcome: str) -> None:
    """Record one empty/citation-only-answer guard outcome (F70)."""
    if outcome not in EMPTY_ANSWER_OUTCOMES:
        raise UnknownEmptyAnswerOutcomeError(
            f"{outcome!r} is not in metrics.EMPTY_ANSWER_OUTCOMES -- refusing to emit it"
        )
    EMPTY_ANSWER_TOTAL.labels(outcome=outcome).inc()


# --- layer-3 soft-signal detector for planted instructions in untrusted text -------------

# TELEMETRY tier: every matched signal CATEGORY on any scored text (chunk/tool-result/pasted
# code), regardless of whether the overall verdict reached the high-confidence incident bar
# -- benign down-ranks, soft-signal counts. Never the matched/scored text itself, count
# only, same discipline as every other counter here.
INJECTION_SIGNAL_TOTAL = Counter(
    "secrag_injection_signal_total",
    "Signal categories matched by rag_app.injection_detector.score, labelled by category"
    " name only -- includes single-signal (telemetry-only) hits, never the scored text.",
    ["category"],
    registry=REGISTRY,
)

# INCIDENT tier: a verdict reached `high_confidence` (>= 2 independent categories) -- the
# down-ranked/quarantined case that also gets a permanent `audit.EVENT_INJECTION_DETECTED`
# row. Labelled by the calling SURFACE (chunk/tool_result/code_snippet) so the admin
# dashboard's telemetry box can report a per-surface breakdown without a second mechanism.
INJECTION_INCIDENT_TOTAL = Counter(
    "secrag_injection_incident_total",
    "High-confidence (>= 2 independent categories) planted-instruction detector hits,"
    " labelled by surface (chunk/tool_result/code_snippet) -- never the scored text.",
    ["surface"],
    registry=REGISTRY,
)


def observe_injection_signal(categories: tuple[str, ...]) -> None:
    for category in categories:
        INJECTION_SIGNAL_TOTAL.labels(category=category).inc()


def injection_signal_count() -> int:
    """The current cumulative total (since process start, this worker only -- ``REGISTRY``
    is an in-process ``CollectorRegistry``, never multiprocess-aggregated) across every
    category label of :data:`INJECTION_SIGNAL_TOTAL`. Read by the admin dashboard's
    telemetry box -- a soft, approximate count, never a precise/audited one (the permanent,
    exact record is the audit log's incident rows, a different tier)."""
    total = 0.0
    for metric in INJECTION_SIGNAL_TOTAL.collect():
        for sample in metric.samples:
            if sample.name.endswith("_total"):
                total += sample.value
    return int(total)


def observe_injection_incident(surface: str) -> None:
    INJECTION_INCIDENT_TOTAL.labels(surface=surface).inc()


def observe_corpus_manifest_violation(reason: str) -> None:
    CORPUS_MANIFEST_VIOLATION_TOTAL.labels(reason=reason).inc()


def observe_corpus_instruction_scan_flagged(count: int) -> None:
    if count > 0:
        CORPUS_INSTRUCTION_SCAN_FLAGGED_TOTAL.inc(count)


def observe_corpus_instruction_scan_error(count: int) -> None:
    if count > 0:
        CORPUS_INSTRUCTION_SCAN_ERROR_TOTAL.inc(count)


def counter_value(name: str, registry: CollectorRegistry = REGISTRY) -> float:
    """The current value of an unlabelled counter/gauge, summed across any label combination
    it might carry -- the SAME in-process computation ``InProcessMetricsBackend.current_value``
    uses for the Azure admin dashboard (T13.4.3), exposed here too for call sites (the latency
    panel, T14.5.4) that want THIS process's own "since start" aggregate directly, consistent
    with :func:`stage_latency_summary`'s identical in-process-only reasoning, rather than
    through the generic ``MetricsBackend`` (which on the local stack queries the SHARED
    Prometheus container instead -- a different, cross-replica number the latency panel
    deliberately avoids, see its own docstring). ``0.0`` for an unregistered name (never
    raises)."""
    total = 0.0
    found = False
    for metric in registry.collect():
        for sample in metric.samples:
            if sample.name == name:
                found = True
                total += sample.value
    return total if found else 0.0


# T13.8.1: the atomic steps WITHIN each UI-facing pipeline stage (``generation.StreamStage``'s
# own vocabulary: classifying/retrieving/reranking/generating/checking/responding -- a
# DIFFERENT, higher-level grouping than STAGE_SECONDS's own ``stage`` label, e.g. "retrieving"
# covers "embed"+"hybrid_search"). A FIXED, reviewed allow-list, in PIPELINE order (the order
# this tuple declares is also the order the admin latency panel lists steps in, T13.8.2) -- a
# (stage, step) pair outside it is REJECTED (``observe_step`` raises), never silently emitted,
# so this histogram can never grow a query-text/user-id/high-cardinality label by a future
# careless call site. Every call site in retrieval.py/reranking.py/generation.py uses only a
# literal pair from here, so the raise is a dev-time bug signal, never a real-traffic outcome.
# DA-14-B2 finding 5 / 14-B2-fix: both entries below were flagged as possibly dead after
# block 14-B2 replaced the live `classify_intent` step with the shared understanding step
# (`rag_app.assistant.core.understand`). Checked (grep across backend/, frontend/, docs/)
# before touching either, per this fix block's own LOW item:
# - ("classifying", "classify_intent"): no backend call site observes this (stage, step)
#   pair any more (`understand()` is only timed at the coarser "classify" STAGE level,
#   T13.8.1's documented mapping choice) -- it IS dead on the backend side. KEPT anyway: the
#   frontend's `LatencyPanel.STEP_LABELS["classify_intent"]` (an admin-UI label) and the
#   `admin-dashboard.spec.ts` e2e fixture both still reference the literal string. Removing
#   the allow-list entry would not break either (they are static/mocked, not read from this
#   module), but a future admin-latency payload CAN still legitimately carry this pair if a
#   later block re-adds fine-grained understanding-step timing (14.5, self-reported in the
#   14-B2 ADR) -- keeping the slot reserved avoids re-litigating this exact grep later.
# - ("responding", "stream_canned_reply"): NOT dead -- `generation.answer_question_stream`'s
#   chit-chat branch still calls `timing.step("responding", "stream_canned_reply")` on every
#   real chit-chat turn (the name predates P14-D1's "the reply is LLM-generated, not canned"
#   change, so it is misleading, but it is live wiring, not a stale leftover). Renaming it
#   would also require updating the frontend's `LatencyPanel.STEP_LABELS` entry and the
#   `admin-dashboard.spec.ts`/`adminPipeline.test.ts` fixtures that assert on the literal
#   string -- out of scope for this LOW item; tracked as a naming cleanup, not acted on here.
STEP_ALLOWLIST: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("classifying", ("classify_intent",)),
    ("retrieving", ("embed_query", "vector_search", "bm25_search", "rrf_fusion", "load_chunks")),
    ("reranking", ("wait_slot", "cross_encoder", "order_by_scores")),
    ("generating", ("build_prompt", "llm_first_token", "token_stream", "parse_answer")),
    ("checking", ("build_check_prompt", "llm_verdict", "parse_verdict")),
    ("responding", ("stream_canned_reply",)),
)

_STEP_ALLOWLIST_LOOKUP: dict[str, frozenset[str]] = {
    stage_name: frozenset(steps) for stage_name, steps in STEP_ALLOWLIST
}


class UnknownPipelineStepError(ValueError):
    """Raised by :func:`observe_step` for a (stage, step) pair outside ``STEP_ALLOWLIST``."""


STEP_SECONDS = Histogram(
    "secrag_chat_step_seconds",
    "Duration of one atomic step within a chat-pipeline stage (seconds), labelled by the"
    " fixed stage/step vocabulary in STEP_ALLOWLIST (T13.8.1).",
    ["stage", "step"],
    registry=REGISTRY,
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 60, 120),
)

# T13.5.1: the reviewed, explicit allow-list of label NAMES any metric in this module may
# ever declare -- every per-metric no-PII-label test above/below (and in
# ``backend/tests/test_metrics.py``) only catches a label on a metric someone remembered to
# write a test for; this allow-list + ``check_no_pii_labels`` instead catches metric N+1
# automatically, the moment a new ``Counter``/``Gauge``/``Histogram`` module-level object
# declares a label name that was never reviewed, without anyone having to add a new test.
SAFE_METRIC_LABELS: frozenset[str] = frozenset(
    {
        "stage",
        "step",
        "result",
        "kind",
        "route_group",
        "reason",
        "intent",
        "outcome",
        "pattern",
        # "category": INJECTION_SIGNAL_TOTAL's fixed category vocabulary (classify_jailbreak/
        # imperative_override_en/imperative_override_es/forged_system_role_label/
        # false_authority_claim/exfiltration_request), never free text. "surface":
        # INJECTION_INCIDENT_TOTAL's fixed caller vocabulary (chunk/tool_result/code_snippet),
        # never free text either.
        "category",
        "surface",
    }
)


def check_no_pii_labels(namespace: dict[str, object] | None = None) -> list[str]:
    """Registry-wide no-PII-label check (T13.5.1). Walks every object in ``namespace`` (this
    module's own globals by default -- every production caller) and, for anything exposing a
    ``prometheus_client`` metric's private ``_labelnames`` tuple (every ``Counter``/``Gauge``/
    ``Histogram`` has one, labelled or not), flags any label name not in
    ``SAFE_METRIC_LABELS``. A test passes a throwaway ``dict`` with a deliberately unsafe
    label instead, so it never has to mutate the real module-level metrics to prove this
    catches something."""
    if namespace is None:
        namespace = globals()
    problems: list[str] = []
    for name, obj in namespace.items():
        labelnames = getattr(obj, "_labelnames", None)
        if not labelnames:
            continue
        for label in labelnames:
            if label not in SAFE_METRIC_LABELS:
                problems.append(
                    f"metric '{name}': label '{label}' is not in the reviewed"
                    " SAFE_METRIC_LABELS allow-list (possible PII -- review before adding)"
                )
    return problems


_lock = threading.Lock()
_server: WSGIServer | None = None
_server_port: int | None = None


def observe_stage(stage: str, elapsed_s: float) -> None:
    """Record one stage duration (``rag_app.timing``'s ``on_stage`` callback)."""
    STAGE_SECONDS.labels(stage=stage).observe(elapsed_s)


def observe_step(stage: str, step: str, elapsed_s: float) -> None:
    """Record one atomic-step duration (``rag_app.timing``'s ``on_step`` callback, T13.8.1).

    Raises :class:`UnknownPipelineStepError` for any ``(stage, step)`` pair outside
    ``STEP_ALLOWLIST`` -- rejected, never emitted (see that constant's docstring)."""
    allowed = _STEP_ALLOWLIST_LOOKUP.get(stage)
    if allowed is None or step not in allowed:
        raise UnknownPipelineStepError(
            f"({stage!r}, {step!r}) is not in metrics.STEP_ALLOWLIST -- refusing to emit it"
        )
    STEP_SECONDS.labels(stage=stage, step=step).observe(elapsed_s)


@contextmanager
def track_in_flight() -> Iterator[None]:
    """Count one chat request (streaming or not) as in-flight for its whole duration."""
    CHAT_IN_FLIGHT.inc()
    try:
        yield
    finally:
        CHAT_IN_FLIGHT.dec()


def _quantile_from_buckets(
    buckets: list[tuple[float, float]], total: float, q: float
) -> float | None:
    """Linear interpolation of the ``q`` quantile (e.g. 0.5, 0.95) from a cumulative
    histogram's buckets -- the same approximation Prometheus's own ``histogram_quantile()``
    PromQL function uses, done by hand here so the admin latency panel (T13.2.5) gets the
    SAME computation whether it is reading the local compose stack or an Azure replica's own
    in-process histogram (R6-4: there is no managed Prometheus on Azure to run
    ``histogram_quantile()`` against at all) -- one code path, not two. ``buckets`` is
    ``[(le, cumulative_count), ...]`` sorted ascending by ``le``, the last one ``+Inf``.
    ``None`` when there are no observations yet (``total == 0``)."""
    if total <= 0:
        return None
    target = q * total
    prev_le, prev_count = 0.0, 0.0
    for le, cumulative in buckets:
        if cumulative >= target:
            if le == float("inf") or cumulative == prev_count:
                return prev_le  # cannot interpolate past the last finite bucket, or a flat run
            fraction = (target - prev_count) / (cumulative - prev_count)
            return prev_le + fraction * (le - prev_le)
        prev_le, prev_count = le, cumulative
    return prev_le  # pragma: no cover - unreachable: the +Inf bucket always covers `target`


def stage_latency_summary(
    registry: CollectorRegistry = REGISTRY, histogram_name: str = "secrag_chat_stage_seconds"
) -> dict[str, dict[str, float | None]]:
    """T13.2.5 (latency panel): p50/p95/count/avg per pipeline stage, read directly from
    ``STAGE_SECONDS``'s own bucket/count/sum samples in THIS process's registry -- never
    through ``MetricsBackend`` (a histogram's percentiles are not an "unlabelled
    counter/gauge", so that interface's ``current_value`` contract does not fit; a remote
    PromQL ``histogram_quantile()`` query would also need its own separate code path on
    Azure, which has no managed Prometheus to query -- R6-4). Same computation, same
    one-process-only caveat as the rest of Phase 13's Azure metrics story: "this replica's
    own stage timings since it last started", never cross-replica or historical.

    ``registry``/``histogram_name`` default to the real process-wide ones (every production
    caller); a test passes its own throwaway ``CollectorRegistry`` instead, so it never has
    to share state with every other test observing ``rag_app.metrics.STAGE_SECONDS`` in the
    same pytest session."""
    buckets: dict[str, list[tuple[float, float]]] = {}
    sums: dict[str, float] = {}
    counts: dict[str, float] = {}
    for metric in registry.collect():
        if metric.name != histogram_name:
            continue
        for sample in metric.samples:
            stage = sample.labels.get("stage")
            if stage is None:
                continue
            if sample.name.endswith("_bucket"):
                le = float(sample.labels["le"])
                buckets.setdefault(stage, []).append((le, sample.value))
            elif sample.name.endswith("_sum"):
                sums[stage] = sample.value
            elif sample.name.endswith("_count"):
                counts[stage] = sample.value
    out: dict[str, dict[str, float | None]] = {}
    for stage, stage_buckets in buckets.items():
        stage_buckets.sort(key=lambda item: item[0])
        count = counts.get(stage, 0.0)
        total = sums.get(stage, 0.0)
        out[stage] = {
            "count": count,
            "avg_seconds": (total / count) if count > 0 else None,
            "p50_seconds": _quantile_from_buckets(stage_buckets, count, 0.5),
            "p95_seconds": _quantile_from_buckets(stage_buckets, count, 0.95),
        }
    return out


def step_latency_summary(
    registry: CollectorRegistry = REGISTRY, histogram_name: str = "secrag_chat_step_seconds"
) -> dict[tuple[str, str], dict[str, float | None]]:
    """T13.8.2 (pipeline waterfall panel): the :func:`stage_latency_summary` computation,
    keyed by ``(stage, step)`` instead of a single ``stage`` label -- same bucket/count/sum
    read, same one-process-only caveat, same test-injected-registry convention."""
    buckets: dict[tuple[str, str], list[tuple[float, float]]] = {}
    sums: dict[tuple[str, str], float] = {}
    counts: dict[tuple[str, str], float] = {}
    for metric in registry.collect():
        if metric.name != histogram_name:
            continue
        for sample in metric.samples:
            stage = sample.labels.get("stage")
            step = sample.labels.get("step")
            if stage is None or step is None:
                continue
            key = (stage, step)
            if sample.name.endswith("_bucket"):
                le = float(sample.labels["le"])
                buckets.setdefault(key, []).append((le, sample.value))
            elif sample.name.endswith("_sum"):
                sums[key] = sample.value
            elif sample.name.endswith("_count"):
                counts[key] = sample.value
    out: dict[tuple[str, str], dict[str, float | None]] = {}
    for key, key_buckets in buckets.items():
        key_buckets.sort(key=lambda item: item[0])
        count = counts.get(key, 0.0)
        total = sums.get(key, 0.0)
        out[key] = {
            "count": count,
            "avg_seconds": (total / count) if count > 0 else None,
            "p50_seconds": _quantile_from_buckets(key_buckets, count, 0.5),
            "p95_seconds": _quantile_from_buckets(key_buckets, count, 0.95),
        }
    return out


def start_metrics_server(port: int, addr: str = "0.0.0.0") -> int:  # noqa: S104 - container-internal port, not published to the host (compose.yml)
    """Start the metrics HTTP server once per process; idempotent (safe to call from every
    ``lifespan`` start, incl. repeated ``TestClient(create_app())`` uses in tests).

    ``port=0`` lets the OS assign a free port (tests); returns the port actually bound.
    """
    global _server, _server_port
    with _lock:
        if _server is not None:
            assert _server_port is not None
            return _server_port
        server, _thread = start_http_server(port, addr=addr, registry=REGISTRY)
        _server = server
        _server_port = server.server_port
        return _server_port
