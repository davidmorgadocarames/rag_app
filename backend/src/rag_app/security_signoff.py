"""Per-feature security sign-off (T15.10.6, DEC-076, dormant cascade §4 point 5: "launching
exige revision de seguridad de esa funcion + firma que corresponde al codigo, puesta solo
por mi" -- launching a feature requires a security review of it + a signature that matches
the code, set only by the orchestrator).

**Three facts, never confused:**

1. ``SIGNOFFS`` below -- a plain dict literal, ``feature_id -> sha256 hex digest``. This is
   the sign-off ITSELF: recording an entry here (or updating one after a re-review) is a
   reviewed commit **only the orchestrator makes** -- no coding agent may add or change an
   entry here (the repo's CODEOWNERS zone for this file is the enforcement layer, same
   governance shape as every other "orchestrator-only" file in this project; see this
   module's own follow-up note below).
2. :func:`feature_code_hash` -- a deterministic hash over the ACTUAL source backing an
   entry, so a sign-off becomes **stale automatically** the moment the underlying code
   changes, without anyone having to remember to invalidate it by hand.
3. :func:`check_signoffs` -- the gate's own structural check: every entry that is
   ``stage == "launched"`` and NOT in :data:`_GRANDFATHERED_IDS` (every entry that already
   existed before this mechanism) must have a matching, non-stale entry in ``SIGNOFFS``.

**Follow-up (recorded here, not built in this block):** "only the orchestrator may edit this
file" is a PROCESS rule today (reviewed commit), not yet a CODEOWNERS-enforced one -- 15-OSS-gh
(T15.12.1) adds the CODEOWNERS zones; add ``backend/src/rag_app/security_signoff.py`` to the
orchestrator's own zone there.
"""

from __future__ import annotations

import hashlib
import importlib
import inspect

from rag_app.features import REGISTRY, FeatureEntry, overdue_dormant_features

# feature_id -> sha256 hex digest of `feature_code_hash(entry)` AT THE TIME OF THE SIGN-OFF.
# Empty today: every entry currently `stage == "launched"` predates this mechanism (see
# `_GRANDFATHERED_IDS`) -- the first REAL entry here will be the first feature actually
# LAUNCHED (dormant -> launched) after this block.
SIGNOFFS: dict[str, str] = {}

# Every REGISTRY id that was ALREADY `stage == "launched"` before this mechanism existed --
# retroactively signing off 42 historical features would prove nothing (nobody re-reviewed
# them for this), so they are grandfathered, same pattern/reasoning as
# `rag_app.features._DOD_GRANDFATHERED_IDS`. A FUTURE transition (a currently-dormant feature
# becoming launched) is never added here -- it goes through `SIGNOFFS` for real instead.
#
# FROZEN as a literal: this used to be COMPUTED from REGISTRY at import time, which meant
# flipping any dormant entry's `stage` to `"launched"` grandfathered it automatically -- the
# real sign-off check never fired for it. A literal can only ever be edited by a reviewed
# commit, same discipline as `_DOD_GRANDFATHERED_IDS`;
# `test_the_grandfather_list_is_frozen_and_only_lists_real_entries` pins its exact size so a
# later edit is always a visible diff, and it may only SHRINK (closing a grandfathered entry
# removes its id here AND lowers the pinned count in the same change -- never add a new id).
_GRANDFATHERED_IDS: frozenset[str] = frozenset(
    {
        "abuse-email-abuse-limits",
        "abuse-rate-limiting",
        "abuse-signed-client-ip",
        "abuse-signup-risk",
        "admin-api",
        "admin-defence-lab",
        "assistant-conversational-core",
        # Already live when this list was frozen -- a retroactive sign-off would prove
        # nothing (same reasoning as every other id here).
        "auth-closed-signup",
        "azure-internal-ingress",
        "browser-csp-reports",
        "browser-exposed-files",
        "browser-security-headers",
        "identity-email-verification-reset",
        "identity-lockout",
        "identity-login-sessions",
        "identity-mfa",
        "identity-password-policy-reset",
        "identity-permission-map",
        "identity-registration-verification",
        # Registered `stage="launched"` since it shipped, with no REGISTRY entry at all
        # until this list was frozen (one was added alongside this change) -- grandfathered
        # for the same reason as `auth-closed-signup` just above.
        "inactive-accounts",
        "privacy-asynchronous-erasure",
        "privacy-deletion-replay",
        "privacy-encrypted-conversations",
        "quality-eval-vs-baseline",
        "quality-judge-kappa",
        "quality-misspelling-probe",
        "quality-per-stage-latency",
        "rag-abstention",
        "rag-agentic-router",
        "rag-chitchat",
        "rag-generation-groundedness",
        "rag-hybrid-retrieval",
        "rag-rerank",
        "rag-sse-token-usage",
        "stack-coldstart-warmup",
        "stack-embeddings",
        "stack-health-endpoint",
        "stack-llm-provider",
        "stack-migrations",
        "stack-postgres",
        "stack-prometheus",
        "stack-reranker",
    }
)


def feature_code_hash(entry: FeatureEntry) -> str:
    """A deterministic hash over the concrete source backing ``entry`` -- ``entry.modules``
    sorted (so a change to any of them invalidates the sign-off). An entry with no
    ``modules`` declared (a route-only feature, claimed only via ``router_tags``) falls back
    to a stable identity string (id/name/phase) so this never crashes -- **self-reported
    limitation**: a route-only feature's sign-off does not detect a change to its actual
    route handler code today; giving every route-backed feature a `modules` entry (or
    hashing its router's own module) is a reasonable follow-up, not built here."""
    sources: list[str] = []
    for module_path in sorted(entry.modules):
        module = importlib.import_module(module_path)
        sources.append(inspect.getsource(module))
    if not sources:
        sources.append(f"{entry.id}:{entry.name}:{entry.phase}")
    digest = hashlib.sha256("\n".join(sources).encode("utf-8")).hexdigest()
    return digest


def is_signed_off(entry: FeatureEntry) -> bool:
    """Whether ``entry`` has a sign-off recorded in :data:`SIGNOFFS` that still matches its
    CURRENT code -- ``False`` for no sign-off at all AND for a stale one (code changed since
    the sign-off was written)."""
    expected = SIGNOFFS.get(entry.id)
    if expected is None:
        return False
    return expected == feature_code_hash(entry)


def check_signoffs(entries: tuple[FeatureEntry, ...] = REGISTRY) -> list[str]:
    """T15.10.6's structural half: every NON-grandfathered entry that is ``stage ==
    "launched"`` needs a matching sign-off. A dormant or retired entry never needs one YET
    (the sign-off is what is supposed to gate the dormant -> launched transition itself, not
    an ongoing requirement for every launched feature forever)."""
    problems: list[str] = []
    for entry in entries:
        if entry.id in _GRANDFATHERED_IDS or entry.stage != "launched":
            continue
        expected = SIGNOFFS.get(entry.id)
        if expected is None:
            problems.append(
                f"{entry.id}: launched but has no security sign-off in"
                " rag_app.security_signoff.SIGNOFFS (orchestrator-only entry)"
            )
            continue
        actual = feature_code_hash(entry)
        if expected != actual:
            problems.append(
                f"{entry.id}: security sign-off is STALE (code changed since the sign-off"
                " hash was recorded) -- re-review and update SIGNOFFS"
            )
    return problems


def dormant_gate_report(
    mode: str, entries: tuple[FeatureEntry, ...] = REGISTRY
) -> tuple[int, list[str]]:
    """The single source of truth for `scripts/gate/dormant_check.sh` (DA-15-dormant-1): the
    gate step's own output lines plus the exit code it should use, factored out of the
    shell heredoc so it is directly unit-testable (`entries` is overridable, same convention
    as `check_signoffs`/`overdue_dormant_features` above).

    Three independent checks, combined:

    1. overdue `launch_target` warnings -- printed in every mode, never fail on their own.
    2. "--final" only: zero `stage == "dormant"` entries (T15.10.6's own promotion gate).
    3. :func:`check_signoffs` -- a launched, non-grandfathered entry with a missing or stale
       security sign-off fails the step in EVERY mode (``--warn`` included), not only
       ``--final``: this protects a security control (DEC-076 cascade point 5), not merely a
       process reminder that can wait for the promotion gate."""
    messages: list[str] = []
    exit_code = 0

    for warning in overdue_dormant_features(entries):
        messages.append(f"WARNING: {warning}")

    dormant_ids = sorted(e.id for e in entries if e.stage == "dormant")
    messages.append(
        f"dormant features in REGISTRY: {len(dormant_ids)} ({', '.join(dormant_ids) or 'none'})"
    )
    if mode == "--final" and dormant_ids:
        messages.append(
            "FAIL: --final requires zero dormant features (T15.10.6) -- still dormant: "
            + ", ".join(dormant_ids)
        )
        exit_code = 1

    signoff_problems = check_signoffs(entries)
    for problem in signoff_problems:
        messages.append(f"FAIL: security sign-off -- {problem}")
    if signoff_problems:
        exit_code = 1

    return exit_code, messages
