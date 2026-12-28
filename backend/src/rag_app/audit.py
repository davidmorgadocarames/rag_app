"""The security audit log (0010, T15.3.1-5, DEBT-007).

``record_event`` is the single writer every call site in this codebase uses
(``rag_app.admin_audit.record_admin_action``, ``rag_app.api.auth``, ``rag_app.api.admin``,
``rag_app.api.deps``, ``rag_app.csp_report``, ``rag_app.erasure``, ``rag_app.sessions``,
``rag_app.admin``'s offline CLI) -- never a direct ``session.add(AuditEvent(...))`` anywhere
else, so the event-type vocabulary (``EVENT_TYPES``) stays the single source of truth a test
can pin.

**No PII (X4/T15.3.2).** ``target`` is always an opaque identifier (an id, a bucket/action
name) -- never an email or any other raw value a caller submitted, same convention as
``rag_app.admin_audit.record_admin_action``'s own docstring. An IP, where one is available
and worth recording at all, is only ever ``ip_hmac(...)`` below -- the keyed digest, never
the raw address (same "signed/hashed, never raw" rule as ``rag_app.client_ip``). Reusing
``LOCKOUT_HMAC_SECRET`` for this hash (rather than a brand-new dedicated secret) is a
deliberate, disclosed simplification (see the 15-C block report): it is already a
non-reversible keyed digest used elsewhere in this codebase for a similar purpose
(correlating repeat activity from one source without storing the raw value), never a
signing/authentication key, so reusing it here creates no forgery surface.

**Append-only (T15.3.3).** The restricted app role (``secrag_app``) has ``INSERT, SELECT``
only on ``audit_events`` (0010's migration revokes ``UPDATE``/``DELETE`` right after the
broad grant every other table gets) -- enforced at the database level, not just by this
module never calling ``UPDATE``/``DELETE`` itself.

**Erasure (T15.3.5).** ``rag_app.erasure.PURGE_STEPS`` carries the ``audit_events``
pseudonymisation step -- nulls ``user_id`` AND ``user_id_hmac`` together, in the SAME
statement, row kept -- see that module. A GDPR erasure must leave no durably reversible
link to the erased person: a ``user_id_hmac`` that survived erasure would be exactly that
(a controller holding ``AUDIT_CHAIN_HMAC_SECRET`` and any retained list of historical user
ids -- a backup, a deletion-request record -- could re-derive which row belonged to whom), so
``user_id_hmac`` is pseudonymised in lock-step with ``user_id``, never left behind. The
same erasure step ALSO scrubs ``target`` for ``login_failure``/``lockout`` rows (it carries
a keyed pseudonym of the erased email) -- ``TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES`` below is
the SAME object ``rag_app.erasure`` builds its scrub query from, so the two can never
silently drift apart.

**Tamper-evidence.** ``record_event`` also maintains a per-row keyed hash chain
(``prev_hash``/``hash`` on ``AuditEvent``): the restricted app role's ``REVOKE UPDATE,
DELETE`` (above) stops the *application* from rewriting history, but nothing stops a writer
with direct database credentials (a compromised ``secrag_app`` credential, a mis-scoped
migration, a restored backup). Each new row's ``hash`` chains from the previous row's own
``hash`` -- found by following the link, never by ``created_at``/``id`` order (``id``
carries no implicit ordering guarantee, and two rows can share the same ``created_at`` down
to the column's own resolution) -- and additionally covers ``target``, for every event
type EXCEPT ``TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES`` (``login_failure``/``lockout`` -- the
only two erasure ever pseudonymises); tampering with ``target`` on any OTHER event type
(``role_change``, ``admin_action``, an invite, a session revocation, ...) is now detected.

``user_id``/``user_id_hmac`` are deliberately NOT part of this chained hash -- both are
erasure-mutable (together, see above), and the chain's own hash must stay verifiable
forever even after a legitimate erasure. Instead, :func:`user_id_hmac_problem` is an
INDEPENDENT, separate check :mod:`rag_app.audit_chain_verify` also runs on every row:
``user_id_hmac`` is a per-row ``HMAC(secret, user_id)`` computed once at write time;
whenever ``user_id`` is non-NULL, requiring it to still match a fresh recomputation
detects a row reassigned to a DIFFERENT live user (erasure itself never reassigns, only
nulls both columns together); when ``user_id`` is NULL, ``user_id_hmac`` must ALSO be NULL
(either never had a user, or legitimately erased) -- one NULL and the other not is reported
as an inconsistency (a direct-DB attacker nulling only ``user_id`` while leaving the old
``user_id_hmac`` in place would otherwise recreate exactly the durable-link problem erasure
is meant to close). When both are NULL the check is a no-op: a documented residual
limitation (indistinguishable from "never had a user"), not a gap unique to this field --
see the ADR's wider account of what this control cannot catch.

This uses ``AUDIT_CHAIN_HMAC_SECRET`` (:func:`_chain_secret`, the one place key selection is
decided) -- a DEDICATED key, never ``LOCKOUT_HMAC_SECRET`` (which ``ip_hmac`` below reuses
for a different purpose, a correlation digest). This chain is a security-integrity primitive
protecting a DIFFERENT trust boundary: a leaked ``LOCKOUT_HMAC_SECRET`` must never also let
an attacker silently recompute/falsify the audit log's tamper-evidence chain. :func:`_chain_secret`
isolates the choice to one function so a future rotation never needs a multi-call-site edit.
``rag_app.audit_chain_verify`` (same offline-CLI convention as every other
one-off operational script under ``rag_app``) walks the chain read-only and reports the
first break. A hash chain is tamper-EVIDENCE, never tamper-PREVENTION: an attacker with
both DB write access and the HMAC secret could recompute the whole chain after tampering,
and deleting the newest row(s) outright leaves no internal trace (nothing downstream points
at them) -- see the ADR's own account of both limitations. Pre-migration rows carry
``NULL`` in ``prev_hash``/``hash`` (an honest "unprotected" marker, never a backfilled
chain that would overstate their guarantee); ``record_event`` only ever looks at rows with
a non-``NULL`` ``hash`` when finding the current chain tip, so legacy rows are simply
invisible to new links, never a false break.

**Retention (T15.3.4).** ``retention_sweep`` below is the daily audit-retention Job's own
query (``secrag_retention``, ``DELETE`` only) -- age-based, same shape as
``rag_app.lockout.purge_expired_lockouts``. Retention only ever deletes the OLDEST rows, so
the chain's "first row" moves forward over time -- the verifier never assumes the very
first row ever written still exists.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import uuid

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.db.models import AuditEvent

logger = logging.getLogger("rag_app.audit")

# --- event types (T15.3.2) -----------------------------------------------------------------

EVENT_LOGIN_SUCCESS = "login_success"
EVENT_LOGIN_FAILURE = "login_failure"
EVENT_LOCKOUT = "lockout"
EVENT_MFA_ENROLL = "mfa_enroll"
EVENT_MFA_CONFIRM = "mfa_confirm"
EVENT_MFA_STEPUP_SUCCESS = "mfa_stepup_success"
EVENT_MFA_STEPUP_FAILURE = "mfa_stepup_failure"
EVENT_MFA_REENROLL = "mfa_reenroll"
# T15.11.1 (12-attack review req C1): the account is currently MFA-locked -- a request that
# never even reaches a code check (same split as EVENT_LOCKOUT vs EVENT_LOGIN_FAILURE).
EVENT_MFA_LOCKOUT = "mfa_lockout"
EVENT_ROLE_CHANGE = "role_change"
EVENT_ADMIN_ACTION = "admin_action"
EVENT_ERASURE_REQUESTED = "erasure_requested"
EVENT_PASSWORD_RESET = "password_reset"
EVENT_SESSION_REVOKED = "session_revoked"
EVENT_RATE_LIMIT_BLOCK = "rate_limit_block"
EVENT_CSP_REPORT = "csp_report"
# T15.9.1/T15.9.2 (DEC-072): closed signup. ``EVENT_ACCOUNT_CREATED_BY_ADMIN`` is keyed by
# the NEW account's own user_id (never the admin's, never the e-mail address) -- the admin's
# own identity is already recorded separately by ``rag_app.admin_audit.record_admin_action``
# (``EVENT_ADMIN_ACTION``) in the SAME request. ``EVENT_NEW_ACCOUNT_CAP_HIT`` has no
# user_id/target at all (there is no account to key it by -- the cap refused creation).
EVENT_ACCOUNT_CREATED_BY_ADMIN = "account_created_by_admin"
EVENT_NEW_ACCOUNT_CAP_HIT = "new_account_cap_hit"
# T15.9.4 (DEC-072 = D1, block 15-G2): invite links. EVENT_INVITE_CREATED/EVENT_INVITE_REVOKED
# are keyed by the ADMIN's own user_id (the acting admin -- rag_app.admin_audit.
# record_admin_action also logs the SAME request's admin_action event, same split as
# EVENT_ACCOUNT_CREATED_BY_ADMIN's own docstring above); target is the invite's own opaque id,
# never the token. EVENT_INVITE_REDEEMED is keyed by the NEW account's own user_id (the
# redeeming caller, unauthenticated until this point -- there is no admin in this request).
EVENT_INVITE_CREATED = "invite_created"
EVENT_INVITE_REDEEMED = "invite_redeemed"
EVENT_INVITE_REVOKED = "invite_revoked"
# T15.19.1 (block dsar-export, dormant/X13): "export my data" -- both keyed by the OWNER's own
# user_id (there is no admin involved in either). EVENT_EXPORT_DOWNLOADED is recorded by the
# SAME atomic one-use token-consuming statement's caller, never on a mere status poll.
EVENT_EXPORT_REQUESTED = "export_requested"
EVENT_EXPORT_DOWNLOADED = "export_downloaded"
# A chunk the hidden-text detector flagged at ingestion time was actually CITED in an answer
# shown to a user -- the user-facing incident, kept separate from the detector's own
# document-load telemetry (which never writes to this log, only to the ingestion/report-only
# logs -- see ``rag_app.hidden_text``). Keyed by the ANSWERING user's own user_id (same split
# as every other per-request event here); ``target`` is the cited chunk's own opaque
# ``chunk_uid`` -- never the chunk's text.
EVENT_HIDDEN_TEXT_DETECTED = "hidden_text_detected"
# A canary leak, a blocked jailbreak attempt or an identity/capability override claim
# already trigger a ``rag_app.alerts.record_security_event_safe`` e-mail (30-day dedup row)
# -- these three ALSO get a permanent row here (90-day AUDIT_RETENTION_DAYS, same as every
# other event type) so an attempt older than the alert table's retention still leaves a
# trace. No new mechanism: same call sites, same session, same "caller commits" contract as
# every other ``record_event`` call.
EVENT_CANARY_LEAK = "canary_leak"
EVENT_JAILBREAK_BLOCKED = "jailbreak_blocked"
EVENT_IDENTITY_OVERRIDE = "identity_override"

EVENT_TYPES = frozenset(
    {
        EVENT_LOGIN_SUCCESS,
        EVENT_LOGIN_FAILURE,
        EVENT_LOCKOUT,
        EVENT_MFA_ENROLL,
        EVENT_MFA_CONFIRM,
        EVENT_MFA_STEPUP_SUCCESS,
        EVENT_MFA_STEPUP_FAILURE,
        EVENT_MFA_REENROLL,
        EVENT_MFA_LOCKOUT,
        EVENT_ROLE_CHANGE,
        EVENT_ADMIN_ACTION,
        EVENT_ERASURE_REQUESTED,
        EVENT_PASSWORD_RESET,
        EVENT_SESSION_REVOKED,
        EVENT_RATE_LIMIT_BLOCK,
        EVENT_CSP_REPORT,
        EVENT_ACCOUNT_CREATED_BY_ADMIN,
        EVENT_NEW_ACCOUNT_CAP_HIT,
        EVENT_INVITE_CREATED,
        EVENT_INVITE_REDEEMED,
        EVENT_INVITE_REVOKED,
        EVENT_EXPORT_REQUESTED,
        EVENT_EXPORT_DOWNLOADED,
        EVENT_HIDDEN_TEXT_DETECTED,
        EVENT_CANARY_LEAK,
        EVENT_JAILBREAK_BLOCKED,
        EVENT_IDENTITY_OVERRIDE,
    }
)

# Anomaly alerting (T15.3.6): event types the dashboard banner counts over a recent window.
# Kept here (not re-derived from EVENT_TYPES) so adding a new, non-anomalous event type later
# does not silently start firing the banner.
ANOMALY_EVENT_TYPES = frozenset(
    {
        EVENT_LOGIN_FAILURE,
        EVENT_LOCKOUT,
        EVENT_MFA_STEPUP_FAILURE,
        EVENT_MFA_LOCKOUT,
        EVENT_RATE_LIMIT_BLOCK,
        EVENT_CSP_REPORT,
        EVENT_NEW_ACCOUNT_CAP_HIT,
    }
)

# The ONLY event types whose `target` a legitimate post-write mutation ever touches:
# `rag_app.erasure`'s own scrub step nulls `target` for exactly these two (it carries a
# keyed pseudonym of the erased email -- `auth.py`'s `login()`). `rag_app.erasure` builds
# its own scrub query's parameter list from THIS SAME frozenset object (never a separate,
# re-typed copy), so a future emitter change that starts mutating a THIRD event type's
# `target` is a conscious edit here too, not a silent drift between the two modules. Pinned
# by a dedicated test (`test_target_mutable_on_erasure_event_types_is_pinned`) so widening
# it is always a deliberate, reviewed change.
TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES = frozenset({EVENT_LOGIN_FAILURE, EVENT_LOCKOUT})

# Admin-action telemetry (soft dashboard signal, never a hard block on an admin):
# ``EVENT_ADMIN_ACTION`` is one coarse event type covering every ``record_admin_action`` call
# (``rag_app.admin_audit``), including harmless ones (``create_invite``, ``defence_lab_run``,
# a non-accounts ``switch_set``). Counting the whole type would treat ordinary admin traffic
# as anomalous, so the dashboard filters on the ACTION string this frozenset names instead of
# adding ``EVENT_ADMIN_ACTION`` itself to ``ANOMALY_EVENT_TYPES``. Kept here (single source of
# truth, same discipline as ``ANOMALY_EVENT_TYPES`` above) as the exact, explicit vocabulary of
# destructive actions: erasing a user, blocking an IP, suspending a user and switching off a
# feature via the request-log action route (``rag_app.api.admin_requests``) and the direct
# erase-user route (``rag_app.api.admin``) -- each is stored as the literal action string, with
# ``admin_audit.record_admin_action``'s own ``f"{action}:{target}"`` convention appending the
# opaque target id after a colon, so a consumer matches on a ``"<action>:"`` prefix, never an
# exact string.
ADMIN_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "erase_user",
        "request_action:suspend_user",
        "request_action:block_ip",
        "request_action:switch_off_feature",
    }
)

# The generic ``/admin/switches`` set route (``rag_app.api.admin_switches``) can engage the
# EXACT SAME switches the request-log action route does (``accounts:suspend_user:<id>``,
# ``accounts:block_ip:<ip_hmac>``, a ``rollout:<feature_id>`` turned off) through a different
# action string ("switch_set", audited as ``target=f"switch_set:{switch_id}"``,
# ``result=<mode>``) -- without this, an admin could evade the signal above by using the
# generic path for the same destructive effect. Each pair names the switch id's own prefix
# (``rag_app.switches.store.accounts_suspend_user_id``/``accounts_block_ip_id``/
# ``rollout_id``) and the MODE that actually engages it (turning a switch "on" engages a
# suspend/block; turning a rollout switch "off" is what disables a feature -- the opposite
# mode on either kind is the harmless, non-destructive direction and must not count).
ADMIN_DESTRUCTIVE_SWITCH_PREFIXES: tuple[tuple[str, str], ...] = (
    ("accounts:suspend_user:", "on"),
    ("accounts:block_ip:", "on"),
    ("rollout:", "off"),
)


def ip_hmac(secret: str, ip: str) -> str:
    """``HMAC-SHA256(secret, ip)``, hex-encoded -- never the raw address (see the module
    docstring for why ``LOCKOUT_HMAC_SECRET`` is reused here)."""
    return hmac.new(secret.encode(), ip.encode(), hashlib.sha256).hexdigest()


# --- tamper-evidence hash chain (see the module docstring) --------------------------------

# A fixed, documented sentinel -- never a real HMAC-SHA256 output (collision probability is
# the same as finding a SHA-256 preimage) -- so the very first hash-protected row ever
# written has something deterministic to chain from.
CHAIN_GENESIS_PREV_HASH = "0" * 64

# A fixed advisory-lock key (arbitrary, namespaced to this one purpose): every writer takes
# this transaction-scoped lock before reading the current chain tip and computing its own
# row's hash, serialising concurrent writers so two racing inserts can never both chain off
# the same previous row (a lost-update/fork). Released automatically at commit/rollback.
_CHAIN_ADVISORY_LOCK_KEY = 0x5EC_A0D17

# The current tip: the hash-protected row (``hash IS NOT NULL``) that no other row's
# ``prev_hash`` points at -- i.e. nothing has been chained onto it yet. Deliberately NOT
# ``ORDER BY created_at DESC LIMIT 1`` (see the module docstring: no implicit ordering
# guarantee); a retention sweep deleting the OLDEST rows never changes who the tip is.
_CHAIN_TIP_SQL = """
    SELECT hash FROM audit_events ae
     WHERE hash IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM audit_events child WHERE child.prev_hash = ae.hash)
     ORDER BY created_at DESC
     LIMIT 1
"""


def _chain_secret() -> str:
    """The ONE place the hash chain's HMAC key is decided -- ``AUDIT_CHAIN_HMAC_SECRET``, a
    DEDICATED key, never ``LOCKOUT_HMAC_SECRET`` (see the module docstring for why).
    Isolated here so every caller (``record_event``, ``rag_app.audit_chain_verify``) shares
    the SAME key-selection logic, never a duplicated ``get_settings()`` read that could
    silently drift."""
    return get_settings().audit_chain_hmac_secret


# A fixed domain-separation tag, included first in every payload: anchors the message format
# with an explicit name and version so a future change to the field encoding below is always
# a conscious, versioned decision, never a silent reinterpretation of old bytes under the
# same key.
_CHAIN_HASH_DOMAIN_TAG = b"secrag-audit-chain-v1"


def _encode_chain_field(value: str | None) -> bytes:
    """Unambiguous, length-prefixed encoding of one field going into :func:`chain_hash`.

    A single presence byte (``\\x00`` for ``None``, ``\\x01`` for a present string --
    including an empty one, so ``None``/``""``/a real value are three distinct encodings,
    never collapsed into each other) followed, for a present string, by its UTF-8 byte
    length (4-byte big-endian) and the UTF-8 bytes themselves.

    Length-prefixing -- never a bare separator byte -- is what makes this unambiguous for
    ANY field content, including a value that itself contains the byte a naive
    ``"\\x1f".join(...)`` would use as a delimiter: a direct-DB attacker who reassigns
    content between two adjacent fields (e.g. moving a trailing chunk of ``target`` into
    ``result``) always changes at least one field's encoded length, so the two concatenations
    can never collide, regardless of which bytes either field holds.
    """
    if value is None:
        return b"\x00"
    data = value.encode("utf-8")
    return b"\x01" + len(data).to_bytes(4, "big") + data


def chain_hash(
    secret: str,
    prev_hash: str,
    event_type: str,
    result: str | None,
    ip_hmac_value: str | None,
    target: str | None,
) -> str:
    """``HMAC-SHA256`` over the chained fields, each framed by :func:`_encode_chain_field`
    (length-prefixed, never a bare separator -- see that function's docstring for the
    collision this closes) behind a fixed domain tag (:data:`_CHAIN_HASH_DOMAIN_TAG`).
    ``target`` is included UNLESS ``event_type`` is in
    ``TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES`` (where erasure legitimately nulls it -- hashed
    as a fixed ``"EXCLUDED"`` marker instead, so excluding the field is itself part of what
    the hash commits to, not just a blind spot). ``user_id``/``user_id_hmac`` are
    deliberately NOT inputs here -- erasure pseudonymises both together (see the module
    docstring), and this chain's own hash must stay verifiable forever even after that;
    :func:`user_id_hmac_problem` is the separate, independent check for that pair. ``None``,
    ``""`` and any other value are three distinct inputs for ``result``/``ip_hmac_value``/
    ``target`` (never coerced into each other) -- the row itself may still fail a NOT NULL
    constraint on ``result`` at flush time; this function never raises on that, so the chain
    computation never masks that separate failure."""
    target_component = "EXCLUDED" if event_type in TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES else target
    payload = _CHAIN_HASH_DOMAIN_TAG + b"".join(
        _encode_chain_field(field)
        for field in (prev_hash, event_type, result, ip_hmac_value, target_component)
    )
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def _user_id_hmac(secret: str, user_id: uuid.UUID) -> str:
    """``HMAC-SHA256(secret, user_id)`` -- the value stored in ``AuditEvent.user_id_hmac``
    at write time, and recomputed by :func:`user_id_hmac_problem` from the row's CURRENT
    ``user_id`` at verify time."""
    return hmac.new(secret.encode(), str(user_id).encode(), hashlib.sha256).hexdigest()


def user_id_hmac_problem(
    secret: str, user_id: uuid.UUID | None, user_id_hmac_value: str | None
) -> str | None:
    """Returns ``None`` when the row's ``user_id``/``user_id_hmac`` pair is consistent, else
    a short description of the problem.

    - Both ``NULL``: fine -- either the event never had a user, or ``rag_app.erasure``'s
      ``PURGE_STEPS`` step nulled BOTH together (it always nulls them in the SAME
      statement, never one without the other). Indistinguishable from each other from
      current state alone -- a documented residual limitation, not an oversight.
    - Exactly one ``NULL``: flagged as an inconsistency. Erasure never produces this shape
      (it nulls both at once); a direct-DB attacker nulling only ``user_id`` while leaving
      ``user_id_hmac`` in place (or vice versa) would otherwise go undetected.
    - Both non-``NULL``: requires an EXACT match against a fresh recomputation from the
      CURRENT ``user_id`` -- detects a row reassigned to a DIFFERENT live user, something a
      plain exclusion (the pre-fix design) could never catch."""
    if user_id is None and user_id_hmac_value is None:
        return None
    if user_id is None or user_id_hmac_value is None:
        return "user_id/user_id_hmac inconsistency (one is NULL, the other is not)"
    if _user_id_hmac(secret, user_id) != user_id_hmac_value:
        return "user_id does not match its recorded check (reassigned to a different user?)"
    return None


_AUDIT_TEXT_DISALLOWED = re.compile(r"[^\x20-\x7e]")
_AUDIT_TEXT_MAX_LEN = 256


def sanitize_audit_text(value: str, *, max_len: int = _AUDIT_TEXT_MAX_LEN) -> str:
    """Strip CRLF/ANSI/control characters and cap length -- the same discipline
    ``rag_app.csp_report``'s own directive sanitiser (``_sanitize_directive``) already
    applies. Used by ``rag_app.csp_report.blocked_origin``'s own non-URL fallback (the one
    ``record_event`` ``target`` component built from text an unauthenticated caller fully
    controls) for log/audit-row hygiene: defence in depth, kept independent of
    :func:`chain_hash`'s own unambiguous field framing, which stays correct regardless of
    what a field contains. Reuse it for any OTHER caller whose ``target``/``result`` carries
    free text from an untrusted source, rather than inventing a new ad hoc rule."""
    return _AUDIT_TEXT_DISALLOWED.sub("", value)[:max_len]


def record_event(
    session: Session,
    event_type: str,
    *,
    user_id: uuid.UUID | None = None,
    target: str | None = None,
    result: str = "n/a",
    ip_hmac_value: str | None = None,
) -> None:
    """Adds the row (caller commits, same convention as ``rag_app.admin_audit.
    record_admin_action`` / ``rag_app.erasure._enqueue``). Raises on an event type outside
    ``EVENT_TYPES`` -- a typo here must fail loudly, not silently create a new, unpinned
    vocabulary entry. Also computes and stores this row's place in the tamper-evidence hash
    chain (see the module docstring) -- the event-type check above runs FIRST, so a bad
    event type never even takes the chain's advisory lock. Flushes (never commits) before
    returning: the chain-tip lookup is a raw SQL statement, not an ORM query, so it would
    otherwise never see an EARLIER, still-unflushed row from a previous call in the SAME
    uncommitted session/transaction (e.g. two ``record_event`` calls before one shared
    commit) and both would wrongly chain off the same previous row."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown audit event type: {event_type!r}")
    secret = _chain_secret()
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CHAIN_ADVISORY_LOCK_KEY})
    prev_hash = session.execute(text(_CHAIN_TIP_SQL)).scalar() or CHAIN_GENESIS_PREV_HASH
    user_id_hmac_value = _user_id_hmac(secret, user_id) if user_id is not None else None
    new_hash = chain_hash(secret, prev_hash, event_type, result, ip_hmac_value, target)
    session.add(
        AuditEvent(
            event_type=event_type,
            user_id=user_id,
            target=target,
            result=result,
            ip_hmac=ip_hmac_value,
            prev_hash=prev_hash,
            hash=new_hash,
            user_id_hmac=user_id_hmac_value,
        )
    )
    session.flush()


def record_event_safe(
    session: Session,
    event_type: str,
    *,
    user_id: uuid.UUID | None = None,
    target: str | None = None,
    result: str = "n/a",
    ip_hmac_value: str | None = None,
) -> None:
    """Best-effort wrapper around :func:`record_event` for a hot-path caller that shares ITS
    OWN uncommitted work in the same ``session`` and must never let an audit-row problem
    change its own outcome (same SAVEPOINT pattern as
    ``rag_app.alerts.record_security_event_safe``). Runs the write inside a SAVEPOINT
    (``session.begin_nested()``) and flushes immediately so any failure -- a bad
    ``event_type``, a flush/commit-time DB error -- surfaces and is caught right here,
    rolling back ONLY this row, never the caller's own pending write. Any exception is
    caught, one fixed, PII-free line is logged (the event type literal only, never
    exception args that could echo untrusted text), and the function returns normally."""
    try:
        with session.begin_nested():
            record_event(
                session,
                event_type,
                user_id=user_id,
                target=target,
                result=result,
                ip_hmac_value=ip_hmac_value,
            )
            session.flush()
    except Exception as exc:  # noqa: BLE001 - best-effort audit write, must never change
        # the caller's own outcome or roll back the caller's own pending write.
        logger.warning(
            "record_event failed (event_type=%s); continuing without an audit row: %s",
            event_type,
            type(exc).__name__,
        )


# --- retention (T15.3.4, age-based, no X3 purge step: this is NOT a per-user batch) --------

AUDIT_RETENTION_DAYS = 90

_RETENTION_SQL = """
    WITH victim AS (
        SELECT id FROM audit_events WHERE created_at < now() - make_interval(days => :days)
         LIMIT :n FOR UPDATE SKIP LOCKED)
    DELETE FROM audit_events WHERE id IN (SELECT id FROM victim)
"""


def retention_sweep(
    engine: Engine, *, retention_days: int = AUDIT_RETENTION_DAYS, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (run by the daily audit-retention Job, ``secrag_retention``):
    deletes ``audit_events`` rows older than ``retention_days`` -- same batched, short-
    transaction shape as ``rag_app.lockout.purge_expired_lockouts``. Returns the number
    deleted."""
    deleted = 0
    while True:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            batch = conn.execute(
                text(_RETENTION_SQL), {"days": retention_days, "n": batch_size}
            ).rowcount
        deleted += batch
        if batch < batch_size:
            break
    return deleted


# --- CLI (the local compose loop + the Azure daily Job) -------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    import time

    from rag_app.db.session import make_engine

    parser = argparse.ArgumentParser(prog="python -m rag_app.audit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    retain = sub.add_parser("retain", help="one retention sweep over audit_events")
    retain.add_argument("--retention-days", type=int, default=AUDIT_RETENTION_DAYS)
    retain.add_argument("--batch-size", type=int, default=1000)
    loop = sub.add_parser("loop", help="run the retention sweep every --interval seconds")
    loop.add_argument("--interval", type=int, default=86400)
    loop.add_argument("--retention-days", type=int, default=AUDIT_RETENTION_DAYS)
    loop.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args(argv)

    engine = make_engine()
    try:
        if args.cmd == "retain":
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            print(f"audit retention: {deleted} row(s) deleted (older than {args.retention_days} d)")
            return 0
        while True:  # loop: the local compose runner
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            print(f"audit retention: {deleted} row(s) deleted (older than {args.retention_days} d)")
            sys.stdout.flush()
            time.sleep(max(1, args.interval))
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
