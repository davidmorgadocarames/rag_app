"""The feature registry (T13.0.2, P13-D3): one typed, importable list that the future admin
dashboard (13.2), the ``registry`` gate step (T13.0.5) and this module's own tests all read
from — never three independent, drifting lists of "what this product does".

Every :class:`FeatureEntry` names: an ``id``/``name``/``phase``; a ``status`` (adopted,
intentionally off, kept-but-not-adopted, or known-to-still-fail); an optional **health
probe** (``≤ 2 s``, status + a short, PII-free detail — T13.0.4); the Prometheus metric
names it claims; defence-catalogue IDs (``docs/security/THREAT_MODEL.md``, may be empty
before 13-D's defence lab exists); quality-probe ids (may be empty); a docs/ADR link;
``dev_only``/``azure_only``/``local_only``/``k8s_only`` flags (the last three are the X12
dual/three-target parity rule's own target-only flags, T15.10.2 -- see
``docs/DEPLOYMENT_TARGETS.md``).

**Two probe kinds, two different budgets.** A *health* probe (``health_probe``) answers
``≤ 2 s`` always, including with no live stack at all (the fast gate's normal case) --
:func:`run_health_probe` enforces the deadline with a hard timeout, and every probe here is
written to degrade to ``down``/``degraded`` rather than block or raise. A *quality* probe
(``QUALITY_PROBES``, keyed by the ids an entry lists in ``quality_probes``) measures whether
the PRODUCT still behaves as expected on a real question -- it needs a live DB/Ollama, is
naturally slower, and is only MEANINGFULLY exercised once a stack is actually reachable (see
``quality_probe_misspelling``); with none, it reports ``skipped``, never a failure.

Registered via ``router_tags``/``modules`` rather than "the" one true module path: a route-
backed feature claims the FastAPI ``tags`` its routes use; a plain-Python feature (no route
of its own, e.g. rate limiting) claims the module(s) that implement it. ``check_registry``
cross-checks both against the real, running app and the real Prometheus registry.
"""

from __future__ import annotations

import concurrent.futures as _cf
import importlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from rag_app.stage import Stage, is_mounted

if TYPE_CHECKING:
    from fastapi import FastAPI
    from prometheus_client import CollectorRegistry

    from rag_app.config import Settings

FeatureStatus = Literal["enabled", "disabled", "retained-not-adopted", "expected-fail"]
ProbeStatus = Literal["ok", "degraded", "down"]
QualityOutcome = Literal["passed", "failed", "skipped"]

HEALTH_PROBE_TIMEOUT_SECONDS = 2.0
# One small pool shared by every probe call (T13.0.4): a probe is CPU/IO-light by design, so
# a handful of worker threads is plenty even when the `registry` gate step runs every health
# probe back to back.
_PROBE_EXECUTOR = _cf.ThreadPoolExecutor(max_workers=4, thread_name_prefix="feature-probe")


@dataclass(frozen=True)
class HealthProbeResult:
    status: ProbeStatus
    detail: str


@dataclass(frozen=True)
class QualityProbeResult:
    outcome: QualityOutcome
    detail: str


HealthProbe = Callable[[], HealthProbeResult]


def run_health_probe(probe: HealthProbe) -> HealthProbeResult:
    """Runs ``probe`` under a hard ``≤ 2 s`` deadline (T13.0.4). A probe that hangs (e.g. a
    dropped TCP connection with no OS-level timeout reached yet) must never block the caller
    past the deadline -- the worker thread may still be stuck in the background, but
    ``run_health_probe`` itself always returns on time. A probe must never crash the caller
    either: any exception it raises becomes a ``down`` result, never a propagated traceback
    (which could otherwise leak a connection string or similar via its message)."""
    future = _PROBE_EXECUTOR.submit(probe)
    try:
        return future.result(timeout=HEALTH_PROBE_TIMEOUT_SECONDS)
    except _cf.TimeoutError:
        return HealthProbeResult("down", f"timed out after {HEALTH_PROBE_TIMEOUT_SECONDS:g}s")
    except Exception as exc:  # noqa: BLE001 - a probe bug must not crash the registry step
        return HealthProbeResult("down", f"probe error: {type(exc).__name__}")


@dataclass(frozen=True)
class FeatureEntry:
    id: str
    name: str
    phase: str
    status: FeatureStatus
    docs: str
    health_probe: HealthProbe | None = None
    metrics: tuple[str, ...] = ()
    defence_probes: tuple[str, ...] = ()
    quality_probes: tuple[str, ...] = ()
    # T14.5.3 (DEBT-049): the subset of `quality_probes` above that must PASS whenever a live
    # DB makes it runnable -- a regression here fails the `registry` gate step, not merely a
    # printed line. Deliberately a SEPARATE, narrower list from `quality_probes` itself: a
    # probe can be listed there (reported, documented) without being must-pass (e.g.
    # `misspelling-tolerance-variants` stays a tracked, honestly-reported partial gap per
    # DEBT-049, never a registry-blocking failure -- see that probe's own docstring).
    must_pass_quality_probes: tuple[str, ...] = ()
    router_tags: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    dev_only: bool = False
    azure_only: bool = False
    # T15.10.2 (X12 dual/three-target parity rule, DEC-073): the OTHER two target-only flags,
    # alongside the pre-existing `azure_only` above -- a PERMANENT property of a feature that
    # genuinely cannot run (or makes no sense) on the other targets, never a stand-in for "not
    # wired up everywhere yet" (that is `dev_only` + a dormant `stage`, X13). Every entry that
    # sets any of the three flags needs a matching row in docs/DEPLOYMENT_TARGETS.md's
    # "Justified exceptions" table -- see `check_target_exceptions_documented` below, the
    # registry half of the gate's own `parity` step.
    local_only: bool = False
    k8s_only: bool = False
    # T13.8.9 (DEBT-053, DA-13-G2-2): whether this feature is expected to be RUNNING on the
    # CURRENT stack, computed from the live settings -- a DIFFERENT, more specific fact than
    # the static `dev_only`/`azure_only` flags above, which only say the feature is EVER
    # conditional, not whether this particular process should have it on right now. `None`
    # means "always expected" (every ordinary, unconditional entry). A `dev_only`/`azure_only`
    # entry that leaves this `None` is a deliberate choice (e.g. `azure-internal-ingress` has
    # no health probe at all, so the distinction never matters for it in practice) -- not an
    # oversight, since the DoD rule only requires a probe/metric, not this field.
    expected_here: Callable[[Settings], bool] | None = None
    # T15.10.1 (DEC-076): the dormant-code mechanism's own layer-1 gate -- see
    # ``rag_app.stage``/``docs/DORMANT_FEATURES.md``. Defaults to ``"launched"`` so every
    # EXISTING entry above is unaffected by this field's addition (no behaviour change for
    # already-shipped features); a feature that ships dormant sets this explicitly, and
    # ``is_live(entry, preview_all=...)`` below is what the dashboard/probes should read
    # instead of assuming "listed in REGISTRY" already means "actually live".
    stage: Stage = "launched"
    # T15.10.6 (DEC-076, dormant cascade §4 point 6: "each dormant function declares in
    # which push it will launch"): the promotion id (one of PROMOTION_ORDER below) this
    # DORMANT feature is expected to launch at. `None` for every non-dormant entry (no
    # meaning once a feature is launched/retired) and for a feature that is dormant ON
    # PURPOSE, forever (e.g. the `dummy-feature` fixture, which is not a REGISTRY entry at
    # all and so never needs one). `overdue_dormant_features` below is the gate's own
    # WARNING (never a hard failure outside `--final`) the moment `CURRENT_PROMOTION` is at
    # or past this id and the feature is still dormant.
    launch_target: str | None = None
    # One (English, Spanish) sentence fragment for the CHAT ASSISTANT's own "what can you
    # do?" answer -- `None` for every entry that is
    # not a conversational capability worth naming there (most of the registry: infra,
    # quality probes, account/auth management, abuse/admin/browser-security concerns are
    # real features, but not something the chat assistant itself would claim when asked what
    # IT can do). `{domain}` is filled in by the caller from the active `CorpusProfile`, same
    # placeholder convention `assistant.identity.identity_reply` already uses. Which ids get
    # one is a reviewed, documented judgment call (`assistant.identity.
    # _USER_FACING_CAPABILITY_IDS`'s own docstring) -- `test_features_capabilities.py`'s
    # drift test fails the moment one of those ids has no sentence here, so the judgment call
    # itself can drift (an id added/removed from that list) without ever silently shipping an
    # empty capability line.
    user_capability: tuple[str, str] | None = None
    # Opt-in, fail-closed -- a rollout row can target
    # this id at all ONLY when ``switchable`` is ``True`` (``rag_app.rollout.
    # validate_rollout_target`` refuses every other id outright, read side ignores a stale
    # row on a non-switchable id too). Defaults to ``False`` so every EXISTING entry stays
    # non-switchable with no change here -- a security/privacy/stack/admin/quality control
    # never opts in (see ``test_rollout_never_switchable.py``'s pinned prefix/id contract);
    # only a genuine, reviewed, PRODUCT feature (never shipped yet, as of this commit) would
    # ever set this ``True``.
    switchable: bool = False


def is_live(entry: FeatureEntry, *, preview_all: bool = False) -> bool:
    """Whether ``entry`` is actually mounted/running right now, in the given test shape --
    the registry-entry-level counterpart of ``rag_app.api.registry.mounted_routers``/
    ``rag_app.purger.active_job_steps`` (same ``stage`` field, same ``is_mounted`` rule).
    Being listed in :data:`REGISTRY` at all never implies this on its own -- a dormant
    feature is documented (so the dashboard/gate can show/warn about it) without being live.
    """
    return is_mounted(entry.stage, preview_all=preview_all)


def feature_stage(feature_id: str) -> Stage:
    """The registered ``stage`` for ``feature_id`` (block 15-D, cache-A follow-up): used by a
    call site with no route/job of its own to unmount (``is_mounted`` only governs those,
    see ``rag_app.stage``'s own docstring) but that still must stay INERT while its feature
    is ``dormant`` -- e.g. ``generation.py``'s own ``rag-answer-cache`` gate. Raises
    ``KeyError`` for an id not in :data:`REGISTRY` (a typo here must never silently read as
    ``"dormant"``/``"retired"``, which would be indistinguishable from the feature being
    deliberately turned off)."""
    for entry in REGISTRY:
        if entry.id == feature_id:
            return entry.stage
    raise KeyError(f"no such feature id in REGISTRY: {feature_id!r}")


# --- generic probe factories (most entries below just plug one of these in) ----------------


def module_probe(module_path: str, attr: str | None = None) -> HealthProbe:
    """Cheap, deterministic "is this feature's code actually shipped and wired" check: an
    import (already cached after the first call anywhere in the process) plus an optional
    attribute lookup. No network, no DB -- used for features that are plain Python, not a
    live external dependency."""

    def _probe() -> HealthProbeResult:
        try:
            module = importlib.import_module(module_path)
        except Exception as exc:  # noqa: BLE001 - report, never raise
            return HealthProbeResult("down", f"import failed: {type(exc).__name__}")
        if attr is not None and not hasattr(module, attr):
            return HealthProbeResult("down", f"{module_path}.{attr} not found")
        return HealthProbeResult("ok", f"{module_path} importable")

    # T13.17.1 (Harness-B): the feature-map generator introspects this instead of a second,
    # independently-maintained "what does this probe check" table -- never executes it.
    _probe.module_path = module_path  # type: ignore[attr-defined]
    return _probe


def iter_routes(app: FastAPI) -> list[object]:
    """Every actual route on ``app``, flattened. Newer FastAPI wraps an
    ``include_router()``'d router lazily as one ``_IncludedRouter`` entry in
    ``app.router.routes`` instead of inlining its routes there directly -- its real routes
    live on ``.original_router.routes``. Both ``check_registry`` and ``route_probe`` need
    the FLAT list (a route's own ``tags``/``path``/``methods``), so this is the one place
    that knows about that wrapper."""
    flat: list[object] = []
    for route in app.router.routes:
        original_router = getattr(route, "original_router", None)
        if original_router is not None:
            flat.extend(original_router.routes)
        else:
            flat.append(route)
    return flat


def route_probe(method: str, path: str, *, preview_all: bool = False) -> HealthProbe:
    """Confirms a route is actually registered on the live app (table lookup only, no HTTP
    call -- building the app does not start the DB/model warm-up a real request would).
    ``preview_all=True`` is for a DORMANT feature's own probe: the prod shape never mounts a
    dormant route at all, so a plain ``route_probe`` on one would always read ``down`` --
    not a real outage, just the feature correctly not being live yet. Checking the
    preview-all shape instead answers the question this probe actually exists for ("is the
    route genuinely wired, code-wise") without the admin dashboard mistaking "not launched"
    for "broken"."""

    def _probe() -> HealthProbeResult:
        from rag_app.api.app import create_app

        app = create_app(preview_all=preview_all)
        for route in iter_routes(app):
            methods = getattr(route, "methods", None) or ()
            if getattr(route, "path", None) == path and method in methods:
                return HealthProbeResult("ok", f"{method} {path} registered")
        return HealthProbeResult("down", f"{method} {path} not found")

    # T13.17.1 (Harness-B): same reasoning as module_probe's own attribute above.
    _probe.route = (method, path)  # type: ignore[attr-defined]
    return _probe


def _short_engine() -> Engine:
    """A Postgres engine with a short ``connect_timeout`` (T13.0.4): the fast gate's
    ``DATABASE_URL`` points at a stopped port, and a probe must still answer in well under
    2 s rather than wait for the OS's own (much longer) TCP timeout."""
    from sqlalchemy import create_engine

    from rag_app.config import get_job_settings

    url = get_job_settings().database_url
    return create_engine(
        url, future=True, hide_parameters=True, connect_args={"connect_timeout": 2}
    )


def probe_postgres() -> HealthProbeResult:
    engine = _short_engine()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return HealthProbeResult("ok", "SELECT 1 succeeded")
    except Exception as exc:  # noqa: BLE001 - never leak a DSN/credential via the message
        return HealthProbeResult("down", f"unreachable ({type(exc).__name__})")
    finally:
        engine.dispose()


def probe_migrations() -> HealthProbeResult:
    engine = _short_engine()
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT version_num FROM alembic_version")).first()
        if row and row[0]:
            return HealthProbeResult("ok", "alembic_version present")
        return HealthProbeResult("degraded", "alembic_version table is empty")
    except Exception as exc:  # noqa: BLE001
        return HealthProbeResult("down", f"unreachable or not migrated ({type(exc).__name__})")
    finally:
        engine.dispose()


def probe_embeddings_configured() -> HealthProbeResult:
    """Configuration-only check (T13.0.4): a real ``/api/embed`` call pays Ollama's own
    model-load/inference latency, which the first call after an idle window can measure in
    SECONDS -- too slow and too flaky for a probe meant to answer well under 2 s every time.
    ``rag_app.embeddings``'s own unit tests already cover the HTTP call's shape without a
    live server."""
    from rag_app.config import get_settings

    settings = get_settings()
    if settings.ollama_host and settings.embed_model:
        return HealthProbeResult("ok", f"configured: {settings.embed_model}")
    return HealthProbeResult("down", "OLLAMA_HOST or EMBED_MODEL not set")


def probe_reranker_configured() -> HealthProbeResult:
    """Configuration-only check, same reasoning as the embeddings probe (T13.0.4): loading
    the cross-encoder is a multi-second, CPU-heavy operation on a cold process. Reports
    whether the ONE process-wide shared instance (T11.4.1) happens to be loaded already, as a
    bonus detail, without ever triggering a load itself."""
    from rag_app.config import get_settings

    settings = get_settings()
    if not (settings.reranker_model and settings.reranker_revision):
        return HealthProbeResult("down", "reranker model/revision not set")
    from rag_app import reranking

    loaded = " (loaded)" if reranking._shared_reranker is not None else ""
    return HealthProbeResult("ok", f"configured: {settings.reranker_model}{loaded}")


def probe_llm_provider_configured() -> HealthProbeResult:
    """Configuration-only check (T13.0.4, "no LLM generation calls"): never a real chat
    completion, which would cost real tokens/latency and, on Azure OpenAI, real money."""
    from rag_app.config import get_settings

    settings = get_settings()
    if settings.llm_provider == "ollama":
        if settings.ollama_host:
            return HealthProbeResult("ok", "configured: ollama")
        return HealthProbeResult("down", "OLLAMA_HOST not set")
    if settings.llm_provider == "azure_openai":
        if settings.azure_openai_endpoint and settings.azure_openai_deployment:
            return HealthProbeResult("ok", "configured: azure_openai")
        return HealthProbeResult("down", "azure OpenAI endpoint/deployment not set")
    if settings.llm_provider == "fake":
        # Test-only provider: `make_chat_client` already refuses it outside ENV=dev, so
        # reporting it "ok" here never hides a real-provider outage in prod/stage -- it only
        # ever fires in the same dev/e2e runs that chose it on purpose.
        return HealthProbeResult("ok", "configured: fake (test-only, ENV=dev)")
    return HealthProbeResult("down", f"unknown LLM_PROVIDER '{settings.llm_provider}'")


def probe_prometheus() -> HealthProbeResult:
    """Accurate only from WITHIN the live API process (where the admin dashboard will call
    it, 13-B); a fresh process (the gate's own devtool run) always sees "not started" here,
    which is the correct, honest answer for that process -- not a bug."""
    from rag_app import metrics

    if metrics._server is not None:
        return HealthProbeResult("ok", f"metrics server bound on port {metrics._server_port}")
    return HealthProbeResult("down", "metrics server not started in this process")


def probe_exposed_files() -> HealthProbeResult:
    """Backend-only half of T12.5.7's exposed-files guard: the backend mounts no
    ``StaticFiles`` app at all (the frontend-facing half, ``scripts/azure/
    exposed_files_check.sh`` against a live frontend URL, is an Azure-smoke/ops check, not an
    in-process probe -- see ``backend/tests/security/test_exposed_files.py``).

    DEBT-047: uses ``iter_routes`` (not ``app.router.routes`` directly) so a ``StaticFiles``
    mount placed inside an ``include_router()``'d sub-router -- which FastAPI wraps as one
    opaque ``_IncludedRouter`` entry in ``app.router.routes``, hiding its real routes on
    ``.original_router.routes`` -- is still found, same blind spot ``route_probe`` above
    already avoids."""
    from starlette.staticfiles import StaticFiles

    from rag_app.api.app import create_app

    app = create_app()
    mounted = [r for r in iter_routes(app) if isinstance(getattr(r, "app", None), StaticFiles)]
    if mounted:
        return HealthProbeResult("down", f"{len(mounted)} StaticFiles mount(s) found")
    return HealthProbeResult("ok", "no StaticFiles mount on the backend")


# --- misspelling tolerance (DEC-037 = A, DEBT-049) -------------------------------------------
#
# 13-A registered this probe `expected-fail`, assuming hybrid retrieval would not survive a
# typo until some future Phase-14 fix. 13-E's `--full` run (live DB + Ollama) showed the
# single golden-set item below actually PASSES today -- `bge-m3`'s embeddings are
# subword/character-robust enough that a one-swap typo barely moves the query vector, and
# RRF fusion with BM25 still surfaces the right chunk. DEC-037 = A (user, 2026-11-16 23:34):
# verify this is real (not a seed/golden-set artefact) and flip the entry off
# `expected-fail` -- done below -- then add typo variants across several items/harder typos
# (`quality_probe_misspelling_variants`) so "one item passes" is never read as "the feature
# is 100% done"; any variant that FAILS is recorded in DEBT-049, not silently dropped.


def _misspell(word: str) -> str:
    """Swap two adjacent middle characters -- a realistic, single fat-finger typo."""
    if len(word) < 4:
        return word
    i = len(word) // 2
    chars = list(word)
    chars[i], chars[i + 1] = chars[i + 1], chars[i]
    return "".join(chars)


def _delete_middle_char(word: str) -> str:
    """Drop one character -- a slightly harder typo than a swap (changes word length)."""
    if len(word) < 4:
        return word
    i = len(word) // 2
    return word[:i] + word[i + 1 :]


def _double_middle_char(word: str) -> str:
    """Repeat one character -- another common fat-finger typo (changes word length)."""
    if len(word) < 4:
        return word
    i = len(word) // 2
    return word[:i] + word[i] + word[i:]


def _scramble_word(word: str) -> str:
    """Shuffle every character -- a deliberately HARD, unrealistic-but-illustrative typo:
    the word keeps its length and character set but not necessarily its recognisability.
    Deterministic (fixed seed) so the probe's result does not flap between runs."""
    import random

    if len(word) < 4:
        return word
    chars = list(word)
    random.Random(1337).shuffle(chars)
    shuffled = "".join(chars)
    return shuffled if shuffled != word else word[::-1]


# Ordered easiest -> hardest; the registered single-item probe below only ever exercises the
# first (easiest) one, matching its original, narrower claim.
_TYPO_STRATEGIES: dict[str, Callable[[str], str]] = {
    "adjacent-swap": _misspell,
    "deleted-char": _delete_middle_char,
    "doubled-char": _double_middle_char,
    "scrambled": _scramble_word,
}


def _apply_typo(question: str, strategy: Callable[[str], str]) -> str:
    words = question.split()
    if not words:
        return question
    longest = max(range(len(words)), key=lambda i: len(words[i]))
    words[longest] = strategy(words[longest])
    return " ".join(words)


def _misspell_question(question: str) -> str:
    return _apply_typo(question, _misspell)


def quality_probe_misspelling(session: Session | None) -> QualityProbeResult:
    """A single-typo version of a real golden-set question, run through the SAME retrieval
    path production uses (``rag_app.retrieval.hybrid_search``), checked against whether the
    expected document is still retrieved. ``session=None`` (no live DB -- the normal case
    for the fast ``registry`` gate step) returns ``skipped`` without attempting a
    connection. Verified genuinely passing in 13-E (DEC-037 = A): this ONE item does not
    prove general typo tolerance -- see ``quality_probe_misspelling_variants``/DEBT-049 for
    the broader check and the recorded remaining gap."""
    if session is None:
        return QualityProbeResult("skipped", "no live DB in this run")
    try:
        from rag_app.eval.dataset import load_golden_set
        from rag_app.retrieval import hybrid_search

        items = [item for item in load_golden_set() if item.answerable and item.expected_doc]
        if not items:
            return QualityProbeResult("skipped", "golden set has no answerable item")
        item = items[0]
        typo_question = _misspell_question(item.question)
        chunks = hybrid_search(session, typo_question, version=item.version)
        retrieved_docs = {chunk.chunk_uid.rsplit("::", 1)[0] for chunk in chunks}
        if item.expected_doc in retrieved_docs:
            return QualityProbeResult("passed", "typo-tolerant retrieval already works")
        return QualityProbeResult(
            "failed", "expected document not retrieved for a misspelled query"
        )
    except Exception as exc:  # noqa: BLE001 - DB/Ollama unreachable mid-probe: skip, don't fail
        return QualityProbeResult("skipped", f"stack unreachable ({type(exc).__name__})")


def quality_probe_misspelling_variants(session: Session | None) -> QualityProbeResult:
    """DEBT-049: the single-item probe above passing is not proof hybrid retrieval tolerates
    typos IN GENERAL -- this exercises several golden-set items x several typo strategies
    (easiest ``adjacent-swap`` up to a full ``scrambled`` word) through the same
    ``hybrid_search`` path and reports how many combinations still retrieve the expected
    document. ``outcome`` is ``failed`` the moment any combination misses (this entry's
    ``status`` stays ``enabled`` regardless -- a partial gap is recorded in DEBT-049, not a
    registry-blocking failure); ``session=None`` returns ``skipped``, same as the probe
    above."""
    if session is None:
        return QualityProbeResult("skipped", "no live DB in this run")
    try:
        from rag_app.eval.dataset import load_golden_set
        from rag_app.retrieval import hybrid_search

        items = [item for item in load_golden_set() if item.answerable and item.expected_doc][:5]
        if not items:
            return QualityProbeResult("skipped", "golden set has no answerable item")
        passed: list[str] = []
        failed: list[str] = []
        for item in items:
            for strategy_name, strategy in _TYPO_STRATEGIES.items():
                typo_question = _apply_typo(item.question, strategy)
                if typo_question == item.question:
                    continue  # longest word too short for this strategy to change anything
                chunks = hybrid_search(session, typo_question, version=item.version)
                retrieved_docs = {c.chunk_uid.rsplit("::", 1)[0] for c in chunks}
                tag = f"{item.id}/{strategy_name}"
                (passed if item.expected_doc in retrieved_docs else failed).append(tag)
        total = len(passed) + len(failed)
        if total == 0:
            return QualityProbeResult("skipped", "no (item, strategy) pair produced a typo")
        failing = ", ".join(failed) if failed else "none"
        detail = f"{len(passed)}/{total} tolerated; failing: {failing}"
        return QualityProbeResult("failed" if failed else "passed", detail)
    except Exception as exc:  # noqa: BLE001 - DB/Ollama unreachable mid-probe: skip, don't fail
        return QualityProbeResult("skipped", f"stack unreachable ({type(exc).__name__})")


QUALITY_PROBES: dict[str, Callable[[Session | None], QualityProbeResult]] = {
    "misspelling-tolerance": quality_probe_misspelling,
    "misspelling-tolerance-variants": quality_probe_misspelling_variants,
}


# --- the registry itself --------------------------------------------------------------------

REGISTRY: tuple[FeatureEntry, ...] = (
    # --- Stack -------------------------------------------------------------------------
    FeatureEntry(
        id="stack-health-endpoint",
        name="Liveness endpoint (/health)",
        phase="11a",
        status="enabled",
        health_probe=route_probe("GET", "/health"),
        router_tags=("stack",),
        # gaps-sec fix (2026-12-15, DORMANT_FEATURES.md ~140-143): a route-only feature with
        # no `modules` fell back to a stable identity string in `security_signoff.
        # feature_code_hash` -- a code change never invalidated its sign-off. `/health` is
        # defined directly in `api.app`.
        modules=("rag_app.api.app",),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="stack-coldstart-warmup",
        name="Cold-start warm-up (background Ollama embed, lifespan + GET /wake)",
        phase="13-J4",
        status="enabled",
        health_probe=route_probe("GET", "/wake"),
        metrics=("secrag_ollama_warmup_total",),
        router_tags=("stack",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above -- `/wake`
        # is defined in `rag_app.wake`.
        modules=("rag_app.wake",),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="stack-postgres",
        name="Postgres",
        phase="11a",
        status="enabled",
        health_probe=probe_postgres,
        modules=("rag_app.db.session",),
        docs="docs/BACKEND_SCHEMA.md",
    ),
    FeatureEntry(
        id="stack-migrations",
        name="Alembic migrations",
        phase="11a",
        status="enabled",
        health_probe=probe_migrations,
        modules=("rag_app.db.models",),
        docs="docs/BACKEND_SCHEMA.md",
    ),
    FeatureEntry(
        id="stack-embeddings",
        name="Embeddings (Ollama bge-m3)",
        phase="11a",
        status="enabled",
        health_probe=probe_embeddings_configured,
        modules=("rag_app.embeddings",),
        docs="docs/adr/adr_phase11_stability.md",
    ),
    FeatureEntry(
        id="stack-reranker",
        name="Cross-encoder reranker (shared, quantized)",
        phase="11b",
        status="enabled",
        health_probe=probe_reranker_configured,
        modules=("rag_app.reranking",),
        docs="docs/adr/adr_phase11_stability.md",
    ),
    FeatureEntry(
        id="stack-llm-provider",
        name="LLM provider (Ollama / Azure OpenAI)",
        phase="10",
        status="enabled",
        health_probe=probe_llm_provider_configured,
        modules=("rag_app.llm",),
        docs="docs/adr/adr_phase10_azure.md",
    ),
    FeatureEntry(
        id="stack-prometheus",
        name="Prometheus metrics (in-process registry)",
        phase="11b",
        status="enabled",
        health_probe=probe_prometheus,
        metrics=(
            "secrag_chat_stage_seconds",
            "secrag_chat_requests_in_flight",
        ),
        modules=("rag_app.metrics",),
        docs="docs/adr/adr_phase13_dashboard.md",
    ),
    # --- RAG -----------------------------------------------------------------------------
    FeatureEntry(
        id="rag-hybrid-retrieval",
        name="Hybrid retrieval (pgvector + BM25, RRF fusion)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.retrieval", "hybrid_search"),
        router_tags=("rag",),
        # gaps-sec fix (2026-12-15): the `rag` tag's own routes live in `api.conversations`
        # (same note as `stack-health-endpoint` above) -- `rag_app.retrieval` is ALSO hashed
        # since the health probe above names it directly as this entry's real backing code.
        modules=("rag_app.api.conversations", "rag_app.retrieval"),
        docs="docs/TRD.md",
        user_capability=(
            "answer questions grounded in {domain}, with citations",
            "responder preguntas basándome en {domain}, con citas",
        ),
    ),
    FeatureEntry(
        id="rag-rerank",
        name="Cross-encoder rerank",
        phase="11b",
        status="enabled",
        health_probe=module_probe("rag_app.reranking", "get_shared_reranker"),
        docs="docs/adr/adr_phase11_stability.md",
    ),
    FeatureEntry(
        id="rag-generation-groundedness",
        name="Generation + groundedness check",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.generation", "answer_question"),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="rag-abstention",
        name="Abstention (no reliable source)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.generation", "_ABSTENTION_TEXT"),
        docs="docs/TRD.md",
        user_capability=(
            "tell you honestly when something is not covered in {domain}, instead of "
            "making an answer up",
            "decirte con honestidad cuando algo no está cubierto en {domain}, en lugar "
            "de inventar una respuesta",
        ),
    ),
    FeatureEntry(
        id="rag-chitchat",
        name="Chit-chat (incl. typo-tolerant small talk)",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.generation", "_CHITCHAT_REPLY"),
        docs="docs/TRD.md",
        user_capability=(
            "chat casually (greetings, thanks, small talk)",
            "charlar de forma distendida (saludos, agradecimientos, charla informal)",
        ),
    ),
    FeatureEntry(
        id="rag-sse-token-usage",
        name="Streaming answers (SSE) + token usage",
        phase="11a",
        status="enabled",
        health_probe=route_probe("POST", "/chat/stream"),
        # T14.5.4: the aggregate estimated token cost counter -- unlabelled, process-wide,
        # never per-user/per-conversation (see metrics.ESTIMATED_COST_TOTAL's own docstring).
        metrics=("secrag_estimated_cost_total",),
        docs="docs/TRD.md",
        user_capability=(
            "stream the answer live, as it is generated",
            "mostrar la respuesta en directo, a medida que se genera",
        ),
    ),
    FeatureEntry(
        id="rag-agentic-router",
        name="Agentic router (query-rewrite retry, CRAG-lite)",
        phase="11b",
        status="retained-not-adopted",
        health_probe=module_probe("rag_app.agentic", "answer_agentic"),
        docs="docs/adr/adr_phase11_stability.md",
    ),
    FeatureEntry(
        id="assistant-conversational-core",
        name="Shared conversational core (fast path + LLM router)",
        phase="14-B2",
        status="enabled",
        health_probe=module_probe("rag_app.assistant.core", "understand"),
        # T13.5.1 DoD rule (this entry is NOT in the frozen `_DOD_GRANDFATHERED_IDS`, DEC-039):
        # the understanding step's own timing is recorded under the pre-existing "classify"/
        # "responding" stage labels (``generation.answer_question``/``answer_question_stream``'s
        # own `timing.stage(...)` calls around `understand()`) rather than a new metric name --
        # see `assistant/core.py`'s own self-reported limitation on why no new fine-grained
        # step metric was added in this block. T14.5.2 adds the four telemetry counters below
        # (intent distribution, rewrite rate, clarification rate, router fallback rate) --
        # every one labelled ONLY `intent` (the bounded, 5-value Intent vocabulary), never
        # user text (see metrics.py's own module docstring).
        metrics=(
            "secrag_chat_stage_seconds",
            "secrag_understanding_intent_total",
            "secrag_understanding_rewrite_total",
            "secrag_understanding_clarification_total",
            "secrag_router_fallback_total",
        ),
        docs="docs/adr/adr_phase14_assistant.md",
        user_capability=(
            "remember the earlier part of this conversation, so you can ask a follow-up "
            "question",
            "recordar la parte anterior de esta conversación, para que puedas hacer una "
            "pregunta de seguimiento",
        ),
    ),
    FeatureEntry(
        id="rag-answer-cache",
        name="Permission-safe answer cache (exact-match, keyed after retrieval)",
        phase="15",
        status="enabled",
        health_probe=module_probe("rag_app.cache", "AnswerCache"),
        metrics=(
            "secrag_answer_cache_outcome_total",
            "secrag_answer_cache_bypass_total",
            "secrag_answer_cache_provider_cached_tokens_total",
            "secrag_answer_cache_provider_prompt_tokens_total",
        ),
        modules=("rag_app.cache", "rag_app.assistant.core", "rag_app.generation"),
        docs="docs/adr/adr_phase15_answer_cache.md",
        # X13 (DEC-076): 15-D (this block) wired answer_cache_lookup/store into
        # generation.answer_question/answer_question_stream -- but every call site is
        # gated by `generation._answer_cache_enabled()`, which reads THIS entry's own
        # `stage` via `features.feature_stage("rag-answer-cache")` and is a no-op (never
        # looks up, never stores) unless it reads back `"launched"`. `stage="dormant"`
        # here is about THIS plain-Python feature having no route/job of its own for
        # `rag_app.stage.is_mounted` to gate -- see that module's own docstring: it only
        # governs routes/lifespan tasks/job steps -- so the wiring's own inertness is
        # enforced by `generation.py`'s explicit stage check, not by `api.registry`/
        # `purger` acting on this entry automatically. Flipping this to `stage="launched"`
        # (a reviewed commit, per X13) is therefore the ONLY change needed to turn the
        # cache on for real traffic.
        stage="dormant",
        # Moved later -- the cache needs the singleflight/shared-store (Valkey) hardening
        # landing before it is safe to turn on for real traffic, so the gate warns, never
        # fails, only once that later promotion is reached and this is still dormant.
        launch_target="16b-P",
    ),
    # --- Quality ---------------------------------------------------------------------
    FeatureEntry(
        id="quality-eval-vs-baseline",
        name="Eval vs baseline (golden set)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.eval.benchmark", "run_pipeline"),
        quality_probes=("eval-vs-baseline",),
        docs="docs/DEFINITION_OF_DONE.md",
    ),
    FeatureEntry(
        id="quality-judge-kappa",
        name="Correctness judge (Cohen's kappa validated)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.eval.judge", "judge_correctness"),
        quality_probes=("judge-kappa",),
        docs="docs/DEFINITION_OF_DONE.md",
    ),
    FeatureEntry(
        id="quality-per-stage-latency",
        name="Per-stage latency benchmark",
        phase="11b",
        status="enabled",
        health_probe=module_probe("rag_app.eval.latency", "run_latency_benchmark"),
        quality_probes=("latency-p95",),
        # T13.8.2: the admin latency panel's atomic-step waterfall (`/admin/latency`'s
        # `pipeline` field) -- closes this entry's DoD rule for real (removed from
        # `_DOD_GRANDFATHERED_IDS` in the same change).
        metrics=("secrag_chat_step_seconds",),
        docs="docs/adr/adr_phase11_stability.md",
    ),
    FeatureEntry(
        id="quality-misspelling-probe",
        name="Misspelling tolerance (query typo robustness)",
        phase="13",
        # DEC-037 = A (user, 2026-11-16 23:34): flipped off `expected-fail` -- verified in
        # 13-E that the single golden-set item genuinely passes with a live DB + Ollama
        # (bge-m3 embeddings + RRF tolerate a one-swap typo). NOT a claim that typo
        # tolerance is complete: `misspelling-tolerance-variants` exercises harder typos
        # across more items and some of those fail -- tracked, not hidden, in DEBT-049.
        status="enabled",
        health_probe=None,
        quality_probes=("misspelling-tolerance", "misspelling-tolerance-variants"),
        # T14.5.3 (DEBT-049): the single-item probe becomes MUST-PASS -- it has genuinely
        # passed on every `--full` run since 13-E (13-E, 14-D2, 14-D2-fix); a future
        # regression now fails the `registry` gate step, not merely a printed line.
        # Deliberately does NOT include `misspelling-tolerance-variants`: that probe's own
        # docstring already documents some (item, typo-strategy) combinations as a KNOWN,
        # tracked gap (DEBT-049) -- making it must-pass would turn an honestly-reported
        # partial result into a gate failure for a gap that was never meant to block.
        must_pass_quality_probes=("misspelling-tolerance",),
        docs="docs/adr/adr_phase13_dashboard.md",
    ),
    # --- Identity ------------------------------------------------------------------------
    FeatureEntry(
        id="identity-registration-verification",
        name="Registration + email verification",
        phase="11a",
        status="enabled",
        health_probe=route_probe("POST", "/auth/register"),
        router_tags=("identity",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `/auth/register` is defined in `api.auth`.
        modules=("rag_app.api.auth",),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-login-sessions",
        name="Login + server-side sessions",
        phase="11a",
        status="enabled",
        health_probe=route_probe("POST", "/auth/login"),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-lockout",
        name="Login lockout (exponential back-off)",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.lockout", "record_failed_login"),
        metrics=("secrag_lockout_hits_total",),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-mfa",
        name="MFA (TOTP enrol/confirm + step-up, recovery codes)",
        phase="12b",
        status="enabled",
        health_probe=route_probe("POST", "/account/mfa/step-up"),
        metrics=("secrag_mfa_step_up_total", "secrag_mfa_reenroll_total"),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-email-verification-reset",
        name="Email verification/reset links (SMTP; ACS SMTP on Azure)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.emailer", "_send"),
        metrics=("secrag_email_sent_total", "secrag_email_failed_total"),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-password-policy-reset",
        name="Password policy + reset",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.password_policy", "validate_password"),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="identity-permission-map",
        name="Permission map (require_permission_and_mfa)",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.authz", "ROLE_PERMISSIONS"),
        docs="docs/TRD.md",
    ),
    # --- Abuse -----------------------------------------------------------------------
    FeatureEntry(
        id="abuse-rate-limiting",
        name="Rate limiting (token bucket)",
        phase="11a",
        status="enabled",
        health_probe=module_probe("rag_app.ratelimit", "RateLimiter"),
        metrics=("secrag_rate_limit_hits_total",),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="abuse-signup-risk",
        name="Signup risk scoring (disposable domains + velocity)",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.risk", "signup_risk_score"),
        metrics=("secrag_signup_blocked_total",),
        docs="docs/adr/adr_phase12_security_baseline.md",
    ),
    FeatureEntry(
        id="abuse-signed-client-ip",
        name="Signed client IP (BFF -> backend)",
        phase="12a",
        status="enabled",
        health_probe=module_probe("rag_app.client_ip", "classify_client_ip_header"),
        metrics=("secrag_client_ip_signature_total",),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="abuse-email-abuse-limits",
        name="Email abuse limits (per-IP/recipient/global)",
        phase="12b",
        status="enabled",
        health_probe=module_probe("rag_app.email_abuse", "EmailAbuseLimiter"),
        docs="docs/security/THREAT_MODEL.md",
    ),
    # --- Privacy ---------------------------------------------------------------------
    FeatureEntry(
        id="privacy-encrypted-conversations",
        name="Encrypted conversations (per-user key)",
        phase="6",
        status="enabled",
        health_probe=module_probe("rag_app.crypto", "wrap_key"),
        docs="docs/adr/adr_phase06_gdpr_erasure.md",
    ),
    FeatureEntry(
        id="privacy-asynchronous-erasure",
        name="Asynchronous erasure (crypto-shred + batched purge)",
        phase="11b",
        status="enabled",
        health_probe=route_probe("DELETE", "/account"),
        metrics=(
            "secrag_erasure_pending",
            "secrag_erasure_oldest_age_seconds",
            "secrag_erasure_failures_total",
        ),
        router_tags=("privacy",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `DELETE /account` is defined in `api.auth`.
        modules=("rag_app.api.auth",),
        docs="docs/adr/adr_phase06_gdpr_erasure.md",
        user_capability=(
            "delete your account and your data on request",
            "eliminar tu cuenta y tus datos si lo solicitas",
        ),
    ),
    FeatureEntry(
        id="privacy-deletion-replay",
        name="Deletion replay (restore safety)",
        phase="11b",
        status="enabled",
        health_probe=module_probe("rag_app.erasure", "replay_deletions"),
        docs="docs/adr/adr_phase06_gdpr_erasure.md",
    ),
    # --- Browser security --------------------------------------------------------------
    FeatureEntry(
        id="browser-security-headers",
        name="Security headers (CSP, nosniff, referrer policy, no-store)",
        phase="12a",
        status="enabled",
        health_probe=module_probe("rag_app.api.app", "_add_security_headers"),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="browser-csp-reports",
        name="CSP violation reports (/csp-report)",
        phase="12a",
        status="enabled",
        health_probe=route_probe("POST", "/csp-report"),
        metrics=("secrag_csp_reports_total",),
        router_tags=("browser-security",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `/csp-report` is defined in `rag_app.csp_report`.
        modules=("rag_app.csp_report",),
        docs="docs/TRD.md",
    ),
    FeatureEntry(
        id="browser-exposed-files",
        name="Exposed-files check (.git/.env/source maps never served)",
        phase="12b",
        status="enabled",
        health_probe=probe_exposed_files,
        docs="docs/TRD.md",
    ),
    # --- Azure-only ---------------------------------------------------------------------
    FeatureEntry(
        id="azure-internal-ingress",
        name="Internal ingress (backend has no public URL)",
        phase="12b",
        status="enabled",
        health_probe=None,
        azure_only=True,
        docs="docs/TRD.md",
    ),
    # --- Admin (13.1+; today only the placeholder route exists) ------------------------
    FeatureEntry(
        id="admin-api",
        name="Admin API (/admin/*, permission + MFA step-up gated)",
        phase="12b",
        status="enabled",
        health_probe=route_probe("GET", "/admin/ping"),
        router_tags=("admin",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `/admin/ping` and the rest of the admin surface are defined in `api.admin`.
        modules=("rag_app.api.admin",),
        docs="docs/adr/adr_phase13_dashboard.md",
    ),
    # --- Defence lab (13-D, local only -- DEC-028) --------------------------------------
    FeatureEntry(
        id="admin-defence-lab",
        name="Defence lab (THREAT_MODEL-catalogue probes, CLI + admin button)",
        phase="13",
        status="enabled",
        # Honestly reflects LAB_ENABLED: the route is only REGISTERED when the flag is on
        # (T13.3.1), so this probe reports "down" (route absent) with the lab off -- the
        # dashboard hides the lab tab on exactly that signal, never a separate flag lookup.
        health_probe=route_probe("GET", "/admin/lab/runs"),
        defence_probes=(
            "OWASP-A02",
            "OWASP-A05",
            "OWASP-A07",
            "API-1",
            "API-2",
            "API-4",
            "API-5",
            "API-6",
            "API-8",
            "API-10",
            "LLM-10",
            "REC-02",
            "REC-04",
            "REC-05",
            "REC-06",
            "REC-08",
            "REC-09",
            "REC-11",
            "REC-12",
        ),  # fmt: skip
        router_tags=("admin-lab",),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `/admin/lab/runs` is defined in `api.lab`.
        modules=("rag_app.api.lab",),
        dev_only=True,
        # T13.8.9 (DEBT-053): a running process can only ever have LAB_ENABLED=True with
        # ENV != "prod" (check_dev_only_flags refuses the combination at startup) -- the
        # explicit `env != "prod"` check is defensive, not load-bearing, in case that
        # invariant is ever relaxed.
        expected_here=lambda s: s.lab_enabled and s.env != "prod",
        docs="docs/adr/adr_phase13_dashboard.md",
    ),
    # --- Access modes (T15.9.1/T15.9.2, DEC-072 = E1 + D1) ------------------------------
    FeatureEntry(
        id="auth-closed-signup",
        name="AUTH_MODE closed signup + admin-created accounts",
        phase="15",
        status="enabled",
        health_probe=route_probe("POST", "/admin/users"),
        metrics=("secrag_signup_blocked_total",),
        router_tags=("admin", "identity"),
        # gaps-sec fix (2026-12-15): see the note on `stack-health-endpoint` above --
        # `POST /admin/users` (`admin_create_user`) is defined in `api.admin`.
        modules=("rag_app.api.admin",),
        docs="docs/security/THREAT_MODEL.md",
    ),
    # --- Watched-list completeness: every `register_router` id that
    # ships real product code now has a matching REGISTRY entry too, so a future launch of
    # any of these is checked by `check_signoffs` instead of being structurally invisible to
    # it (see `NOT_IN_REGISTRY` below for the handful of ids that deliberately stay off this
    # list). Every entry below keeps `stage="dormant"` as it is registered today -- nothing
    # here is launched by this change.
    FeatureEntry(
        id="streaming-v2",
        name="Streaming v2 (durable chat-turn tasks, SSE replay + stop)",
        phase="15",
        status="enabled",
        health_probe=route_probe("POST", "/stream/v2/chat", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        router_tags=("streaming-v2",),
        modules=("rag_app.api.features.stream_v2",),
        docs="docs/adr/adr_phase15_streaming_v2.md",
        stage="dormant",
        # No promotion has actually claimed this feature yet (its own ADR says so
        # explicitly) -- left unset rather than guessed; the gate's overdue-target warning
        # simply never fires for it until a real promotion is named here.
        launch_target=None,
    ),
    FeatureEntry(
        id="models-catalog",
        name="Model catalogue + per-conversation model choice",
        phase="15",
        status="enabled",
        health_probe=route_probe("GET", "/models", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        router_tags=("models-catalog",),
        modules=("rag_app.api.models",),
        docs="docs/adr/adr_phase15_model_catalog.md",
        stage="dormant",
        launch_target="16b-P",
    ),
    FeatureEntry(
        id="docgen-bucket",
        name="Document-generation token bucket (admin-editable, web + MCP)",
        phase="17",
        status="enabled",
        health_probe=route_probe("GET", "/admin/doc-bucket/{user_id}", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        # Both routes already use the pre-existing "admin" tag (claimed by `admin-api`
        # above) rather than a feature-specific one -- no new `router_tags` claim needed.
        modules=("rag_app.api.features.doc_bucket",),
        docs="docs/adr/adr_phase17_docgen_bucket.md",
        stage="dormant",
        launch_target="17-P",
    ),
    FeatureEntry(
        id="jobs",
        name="Generic async job queue + worker (queue, SSE progress, cancel)",
        phase="17",
        status="enabled",
        health_probe=route_probe("POST", "/jobs", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        router_tags=("jobs",),
        modules=("rag_app.api.features.jobs", "rag_app.jobs.queue", "rag_app.jobs.worker"),
        docs="docs/adr/adr_phase17_jobs.md",
        stage="dormant",
        launch_target="16b-P",
    ),
    FeatureEntry(
        id="data-export",
        name='GDPR/UK GDPR "export my data" (ZIP, one-use download link)',
        phase="15",
        status="enabled",
        health_probe=route_probe("POST", "/account/export", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        router_tags=("data-export",),
        modules=("rag_app.api.data_export",),
        docs="docs/adr/adr_data_export.md",
        stage="dormant",
        launch_target="15-P",
    ),
    FeatureEntry(
        id="inactive-accounts",
        name="Inactive-account lifecycle (warn / deactivate / crypto-erase)",
        phase="15",
        status="enabled",
        health_probe=module_probe("rag_app.accounts.inactivity", "account_status"),
        metrics=("secrag_rate_limit_hits_total",),
        # Both routes already use the pre-existing "identity"/"admin" tags -- no new
        # `router_tags` claim needed.
        modules=("rag_app.api.features.inactivity", "rag_app.accounts.inactivity"),
        docs="docs/adr/adr_phase15_inactive_accounts.md",
        # Already live (registered `stage="launched"` since it shipped) -- grandfathered in
        # `rag_app.security_signoff._GRANDFATHERED_IDS` alongside `auth-closed-signup`, not
        # given a real sign-off retroactively (see that module's own comment).
    ),
    FeatureEntry(
        id="sso",
        name="Optional generic OIDC SSO (group -> department mapping, break-glass admin)",
        phase="21",
        status="enabled",
        health_probe=route_probe("GET", "/auth/sso/login", preview_all=True),
        metrics=("secrag_rate_limit_hits_total",),
        router_tags=("sso",),
        modules=("rag_app.api.sso", "rag_app.sso.oidc", "rag_app.sso.login", "rag_app.sso.state"),
        docs="docs/SSO.md",
        stage="dormant",
        # No launch_target yet: docs/SSO.md's "Launch dependency" section names an explicit,
        # still-open precondition (login-time MFA covering this callback) rather than a
        # fixed promotion id -- naming one here would overclaim readiness.
        launch_target=None,
    ),
)

# Every id ever passed to `rag_app.api.registry.register_router` that is deliberately NOT a
# `REGISTRY` entry above -- checked by `test_feature_registry_coverage.py` so a FUTURE
# router can never again launch invisibly to `security_signoff.check_signoffs` (the gap
# this list closes). Two kinds of id live here, never confused:
#   - "dummy-feature": the permanent dormant-forever test fixture (`docs/DORMANT_FEATURES.md`)
#     -- never meant to have a REGISTRY entry, by design.
#   - every "core" router registered directly in `api.app.create_app()` before the
#     per-feature `REGISTRY` convention existed (`auth`, `conversations`, `csp-report`,
#     `wake`, `admin`, `me-features`) plus the two admin-panel features whose own discovery
#     shim predates this fix (`reqpanel`, `switches`) -- all already covered by the OLDER,
#     separate `router_tags` tag-claim check (`check_registry`'s check 1), just never under
#     a 1:1 id match with a `REGISTRY` entry. Frozen here rather than retrofitted (same
#     "freeze what already exists, enforce the rule for what's new" reasoning as
#     `security_signoff._GRANDFATHERED_IDS`): giving each of these eight a full REGISTRY
#     entry (probe + metric + doc) is real, separate product work, not part of this fix.
NOT_IN_REGISTRY: frozenset[str] = frozenset(
    {
        "dummy-feature",
        "auth",
        "conversations",
        "csp-report",
        "wake",
        "admin",
        "me-features",
        "reqpanel",
        "switches",
    }
)


# --- T13.5.1: the DoD rule, enforced for every entry added from here on --------------------

# Every entry here PREDATES the T13.5.1 DoD rule (checked 2026-11-17, 13-E): a registry
# entry needs a probe (health or quality) and >= 1 Prometheus metric; a `defence_probes`
# entry is required too whenever the feature is actually catalogued in
# `docs/security/THREAT_MODEL.md` (judged by review, not by this function -- there is no
# reliable, generic way to tell "should be catalogued but isn't" apart from "genuinely has
# no security-relevant behaviour" without a human reading THREAT_MODEL.md). Listed here as
# an explicit, reviewed exception rather than a silent gap so `check_dod_compliance` can
# fail CI the moment a NEW entry skips the rule, without rewriting 29 historical entries in
# one block. Closing one of these (adding the missing probe/metric) is ordinary product
# work -- remove its id from this set in the same change.
# DEC-039 (DA-13-E-1): this set is FROZEN -- `test_features.py` pins its exact size, so it
# can only ever shrink (lower the pinned number in the same change). Never add an id here:
# a new entry must satisfy the DoD rule instead.
_DOD_GRANDFATHERED_IDS: frozenset[str] = frozenset(
    {
        "stack-health-endpoint",
        "stack-postgres",
        "stack-migrations",
        "stack-embeddings",
        "stack-reranker",
        "stack-llm-provider",
        "rag-hybrid-retrieval",
        "rag-rerank",
        "rag-generation-groundedness",
        "rag-abstention",
        "rag-chitchat",
        "rag-sse-token-usage",
        "rag-agentic-router",
        "quality-eval-vs-baseline",
        "quality-judge-kappa",
        "quality-misspelling-probe",
        "identity-registration-verification",
        "identity-login-sessions",
        "identity-password-policy-reset",
        "identity-permission-map",
        "abuse-email-abuse-limits",
        "privacy-encrypted-conversations",
        "privacy-deletion-replay",
        "browser-security-headers",
        "browser-exposed-files",
        "azure-internal-ingress",
        "admin-api",
        "admin-defence-lab",
    }
)


def check_dod_compliance(entries: tuple[FeatureEntry, ...] = REGISTRY) -> list[str]:
    """T13.5.1: structural half of the DoD rule -- every entry NOT in
    ``_DOD_GRANDFATHERED_IDS`` must declare a probe (``health_probe`` or ``quality_probes``)
    and at least one metric (``entry.metrics``). The "defence probe if the catalogue lists
    it" half of the rule is a review-time judgment call (see the module-level comment above)
    and is intentionally not checked here."""
    problems: list[str] = []
    for entry in entries:
        if entry.id in _DOD_GRANDFATHERED_IDS:
            continue
        if entry.health_probe is None and not entry.quality_probes:
            problems.append(
                f"{entry.id}: DoD rule (T13.5.1) needs a health_probe or a quality_probes" " entry"
            )
        if not entry.metrics:
            problems.append(f"{entry.id}: DoD rule (T13.5.1) needs >= 1 metric")
    return problems


def entries_by_status(status: FeatureStatus) -> tuple[FeatureEntry, ...]:
    return tuple(entry for entry in REGISTRY if entry.status == status)


# --- launch_target / the gate's exceeded-target warning (T15.10.6, DEC-076) -----------------
#
# The ordered list of promotion ids `FeatureEntry.launch_target` refers to, and which one is
# CURRENT (the most recently COMPLETED promotion, as of this commit). Bumped by the
# orchestrator, as a reviewed commit, the moment a promotion actually ships -- same "only a
# reviewed commit changes this" discipline as `stage` itself; never bumped by a coding agent,
# and never inferred automatically (there is no single, generic way to tell "did 15-P ship"
# from inside this module without an Azure/git call this module deliberately never makes).

PROMOTION_ORDER: tuple[str, ...] = (
    "14-close",
    "15-P",
    "16a-release",
    "16-F",
    "16b-P",
    "17-P",
    "19-P",
    "20-P",
    "21-P",
    "22-freeze",
)

# The last promotion that has actually shipped as of this commit -- 15-P has not (see
# the block graph's own promotion nodes); bump this ONE line forward at each real promotion.
CURRENT_PROMOTION: str = "14-close"


def is_launch_target_exceeded(launch_target: str, current: str = CURRENT_PROMOTION) -> bool:
    """True once ``current`` is AT OR PAST ``launch_target`` in :data:`PROMOTION_ORDER`. An
    unknown id (typo, or a promotion genuinely not added to the order yet) is treated as NOT
    exceeded -- fail safe, never a false warning for a name this list has not learned yet;
    see ``test_every_launch_target_is_a_known_promotion_id`` for the check that catches a
    typo structurally instead (a hard failure, not merely a missed warning)."""
    if launch_target not in PROMOTION_ORDER or current not in PROMOTION_ORDER:
        return False
    return PROMOTION_ORDER.index(current) >= PROMOTION_ORDER.index(launch_target)


def overdue_dormant_features(
    entries: tuple[FeatureEntry, ...] = REGISTRY, current: str = CURRENT_PROMOTION
) -> list[str]:
    """Every dormant entry whose own ``launch_target`` has been reached (or passed) by
    ``current`` -- a WARNING line for the gate (``scripts/gate/dormant_check.sh``), never a
    hard failure on its own (only ``--final``'s separate "zero dormant features" rule fails
    the gate; a feature slipping past its OWN declared target is a slip worth flagging early,
    not yet a promotion blocker)."""
    return [
        f"{entry.id}: launch_target {entry.launch_target!r} reached (current promotion:"
        f" {current!r}) but still dormant"
        for entry in entries
        if entry.stage == "dormant"
        and entry.launch_target is not None
        and is_launch_target_exceeded(entry.launch_target, current)
    ]


def feature_expected_here(entry: FeatureEntry, settings: Settings) -> bool:
    """T13.8.9 (DEBT-053): whether ``entry`` is expected to be running on THIS stack right
    now. ``entry.expected_here`` is ``None`` for every ordinary (unconditional) entry, which
    is always expected -- only a `dev_only`/`azure_only` entry that actually DEFINES this
    callable gets a real, settings-derived answer."""
    if entry.expected_here is None:
        return True
    return entry.expected_here(settings)


def _known_metric_names(prometheus_registry: CollectorRegistry) -> set[str]:
    """Both the base name ``collect()`` reports and, for counters, the ``_total``-suffixed
    public name an entry actually declares (T13.0.5) -- see this module's own exploration
    notes: a fresh ``Counter("..._total", ...)``'s ``collect()`` entry is named WITHOUT the
    suffix, but every entry in this registry (and every admin-panel reader) names metrics by
    their real, public ``/metrics`` line."""
    names: set[str] = set()
    for metric in prometheus_registry.collect():
        names.add(metric.name)
        if metric.type == "counter":
            names.add(metric.name + "_total")
    return names


def check_registry(
    app: FastAPI,
    prometheus_registry: CollectorRegistry,
    entries: tuple[FeatureEntry, ...] = REGISTRY,
) -> list[str]:
    """Structural checks (T13.0.5), no stack required:

    1. every FastAPI route's tag(s) are claimed by at least one registry entry's
       ``router_tags`` -- a brand-new, unclaimed tag (someone added a router and forgot the
       registry) fails here;
    1b. every ``APIRoute`` declares AT LEAST ONE tag at all (DA-13-A-2) -- without this, a
        route added with no ``tags=`` contributes nothing to ``used_tags`` and check 1 above
        passes it vacuously, so a forgotten registry entry would never be caught. Framework
        routes FastAPI adds itself (``/docs``, ``/redoc``, ``/openapi.json``, the OAuth2
        redirect) are plain Starlette ``Route``s, not ``APIRoute``s, and have no ``tags``
        concept at all -- only ``APIRoute``s are checked here;
    2. every metric name an entry declares actually exists in the given Prometheus registry;
    3. every module an entry names is importable.

    ``entries`` defaults to the real :data:`REGISTRY` (every caller outside this module's
    own tests); a test passes a throwaway tuple to exercise one check in isolation without
    depending on the real registry's current contents.
    """
    from fastapi.routing import APIRoute

    problems: list[str] = []
    flat_routes = iter_routes(app)
    used_tags = {tag for route in flat_routes for tag in (getattr(route, "tags", None) or [])}
    claimed_tags = {tag for entry in entries for tag in entry.router_tags}
    for tag in sorted(used_tags - claimed_tags):
        problems.append(f"route tag '{tag}' has no registry entry claiming it (router_tags)")

    for route in flat_routes:
        if isinstance(route, APIRoute) and not route.tags:
            methods = ",".join(sorted((route.methods or set()) - {"HEAD", "OPTIONS"}))
            problems.append(
                f"route {methods} {route.path} has no tags -- add tags=[...] so a registry"
                " entry can claim it"
            )

    known_metrics = _known_metric_names(prometheus_registry)
    for entry in entries:
        for metric_name in entry.metrics:
            if metric_name not in known_metrics:
                problems.append(
                    f"{entry.id}: declared metric '{metric_name}' not found in the"
                    " Prometheus registry"
                )
        for module_path in entry.modules:
            try:
                importlib.import_module(module_path)
            except Exception as exc:  # noqa: BLE001 - report, never raise
                problems.append(
                    f"{entry.id}: module '{module_path}' not importable ({type(exc).__name__})"
                )
        if entry.status == "expected-fail":
            # Only an `expected-fail` entry's quality probe is actually RUN by the
            # `registry` gate step (to prove it still fails) -- every other entry's
            # `quality_probes` is documentation (which gate step/golden-set measures it),
            # not something that needs a callable registered here too.
            if not entry.quality_probes:
                problems.append(f"{entry.id}: status 'expected-fail' but no quality_probes listed")
            for probe_id in entry.quality_probes:
                if probe_id not in QUALITY_PROBES:
                    problems.append(f"{entry.id}: quality probe id '{probe_id}' not registered")
    return problems


# --- T15.10.2 (X12 dual/three-target parity rule, DEC-073): the registry's own half of the --
# --- gate's `parity` step (scripts/gate/parity.sh) -------------------------------------------
#
# A `FeatureEntry` setting `azure_only`/`local_only`/`k8s_only` is a PLAN DECISION (X12: "same
# images and code everywhere; differences only in configuration ... no 'am I on Azure' branches
# -- capability settings instead") -- never a silent code branch. `docs/DEPLOYMENT_TARGETS.md`
# is where that decision is written down and justified; the two must agree, or the gate fails.
# Deliberately NO grandfather list here (unlike `check_dod_compliance`'s 27 pre-existing
# entries): an undocumented exception is cheap to fix immediately (one doc row), not a backlog
# of historical entries to work through.

TARGET_ONLY_FLAGS: tuple[str, ...] = ("azure_only", "local_only", "k8s_only")


def target_only_flags(entry: FeatureEntry) -> tuple[str, ...]:
    """Which of the three target-only flags `entry` sets, by attribute name -- empty for an
    ordinary, every-target entry."""
    return tuple(flag for flag in TARGET_ONLY_FLAGS if getattr(entry, flag))


_EXCEPTION_ROW_RE = re.compile(r"^\|\s*`([a-z0-9][a-z0-9-]*)`\s*\|")
_EXCEPTIONS_HEADING = "## Justified exceptions"


def _justified_exceptions_section(deployment_targets_text: str) -> list[str]:
    """The line range between ``## Justified exceptions`` (exclusive) and the next ``## ``
    heading (exclusive) -- same scoping ``scripts/gate/parity.sh``'s own [2/3] check uses for
    the "Settings matrix" section (``awk '/^## Settings matrix$/{flag=1; next} /^## /{flag=0}
    flag'``). A doc with no such heading yields an empty section (DA-X12-intro-2)."""
    section: list[str] = []
    in_section = False
    for line in deployment_targets_text.splitlines():
        if line.strip() == _EXCEPTIONS_HEADING:
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if in_section:
            section.append(line)
    return section


def _documented_exception_ids(deployment_targets_text: str) -> set[str]:
    """Every feature id listed in docs/DEPLOYMENT_TARGETS.md's "Justified exceptions" table --
    the first backtick-quoted cell of any Markdown table row (``| `id` | ... |``) WITHIN that
    section only (DA-X12-intro-2: a lowercase backticked id in some OTHER table must never
    count as documented). Deliberately tolerant of the exact column layout within the section
    so the doc can grow without this parser needing a matching change."""
    return {
        match.group(1)
        for line in _justified_exceptions_section(deployment_targets_text)
        if (match := _EXCEPTION_ROW_RE.match(line.strip()))
    }


def check_target_exceptions_documented(
    entries: tuple[FeatureEntry, ...] = REGISTRY,
    deployment_targets_text: str | None = None,
) -> list[str]:
    """T15.10.2: every entry that sets `azure_only`/`local_only`/`k8s_only` must have a row
    (by its exact id) in docs/DEPLOYMENT_TARGETS.md's exceptions table. ``deployment_targets_
    text=None`` reads the real, committed doc off disk (the normal case, every caller outside
    this module's own tests); a test passes a throwaway string to exercise the check without
    touching the real file -- see ``test_parity_registry.py``, which proves this FAILS on an
    unlisted `local_only`/`k8s_only` flag (T15.10.2's own Done-when)."""
    if deployment_targets_text is None:
        deployment_targets_text = _deployment_targets_path().read_text(encoding="utf-8")
    documented = _documented_exception_ids(deployment_targets_text)
    problems: list[str] = []
    for entry in entries:
        flags = target_only_flags(entry)
        if flags and entry.id not in documented:
            problems.append(
                f"{entry.id}: sets {', '.join(flags)} but has no row in"
                " docs/DEPLOYMENT_TARGETS.md's 'Justified exceptions' table"
            )
    return problems


def _deployment_targets_path() -> Path:
    """``backend/src/rag_app/features.py`` -> repo root -> ``docs/DEPLOYMENT_TARGETS.md``."""
    return Path(__file__).resolve().parents[3] / "docs" / "DEPLOYMENT_TARGETS.md"


# --- T13.17.1 (Harness-B): the generated feature map -----------------------------------------
#
# `docs/FEATURE_MAP.md` is GENERATED from this module: `REGISTRY` (id/name/phase/status/probe/
# metrics -- the structural truth already enforced by `check_registry`/`check_dod_compliance`
# above) plus `FEATURE_DOCS` below (the product-facing facts the typed registry has no field
# for: which page a feature shows up on, what a user needs before they can see it, what they
# do, what they should observe, which files to read, and which `frontend/e2e/*.spec.ts` file(s)
# actually exercise it -- hand-curated against `docs/APP_FLOW.md` and the real spec files, not
# auto-detected, since "which spec covers which feature" is a judgment call no static scan can
# make reliably). `generate_feature_map()` renders both into one deterministic markdown string;
# `backend/tests/test_feature_map.py` (T13.17.2) fails the moment the committed file and this
# function's output diverge. `FEATURE_DOCS` is keyed by `REGISTRY` id on purpose (not a separate
# list) so a renamed/removed entry is caught by `test_every_registry_id_has_a_feature_doc`
# below rather than silently going stale.


FeatureMode = Literal["read-only", "mutating"]


@dataclass(frozen=True)
class FeatureDoc:
    page: str
    """The frontend route/page a user reaches this feature through, or a short note for a
    feature with no page of its own (backend-only infrastructure, an Azure-only property)."""
    prerequisites: str
    """Auth / MFA-step-up / role / seeded-data needed before the feature is reachable."""
    steps: str
    """What the user actually does, in the UI or via the API, to exercise the feature."""
    observable: str
    """What proves the feature worked -- the thing a human (or Playwright) checks."""
    key_files: tuple[str, ...]
    """The handful of source files worth reading first."""
    e2e: tuple[str, ...] = ()
    """`frontend/e2e/*.spec.ts` file names that cover this feature end-to-end. Empty means no
    e2e coverage today -- picked up by the coverage table below, not hidden."""
    mode: FeatureMode = "read-only"
    """DA-HB-2: whether running this feature's covering ``e2e`` spec(s) can change real
    remote state -- ``"mutating"`` for any spec that creates an account, sends a real e-mail,
    erases data, or runs the defence lab (checked against the actual spec file below, not
    guessed); ``"read-only"`` (the default) for everything else, including a spec that only
    logs in with an already-seeded account. ``scripts/dev/verify.sh`` refuses to run a
    ``"mutating"`` feature against a remote ``--base-url`` unless ``--allow-remote-writes``
    is passed -- irrelevant for the local bring-up path, which always uses the gate's own
    disposable stack regardless of this field."""


_GROUP_LABELS: dict[str, str] = {
    "stack": "Stack",
    "rag": "RAG",
    "quality": "Quality",
    "identity": "Identity",
    "abuse": "Abuse",
    "privacy": "Privacy",
    "browser": "Browser security",
    "azure": "Azure-only",
    "admin": "Admin",
}


def _group_for(entry_id: str) -> str:
    prefix = entry_id.split("-", 1)[0]
    return _GROUP_LABELS.get(prefix, prefix.title())


_ACCOUNT_SECURITY = "frontend/app/account/security/page.tsx"
_ADMIN_PAGE = "frontend/app/admin/page.tsx"

FEATURE_DOCS: dict[str, FeatureDoc] = {
    # --- Stack ---------------------------------------------------------------------------
    "stack-health-endpoint": FeatureDoc(
        page="N/A -- infrastructure (no user-facing page)",
        prerequisites="none",
        steps="GET /health",
        observable="200 with a liveness payload",
        key_files=("backend/src/rag_app/api/app.py",),
    ),
    "stack-coldstart-warmup": FeatureDoc(
        page="/login, /chat (background) + GET /wake (BFF-proxied)",
        prerequisites="none for /wake; an account for /login, /chat",
        steps="load /login or /chat after >=5 min idle (Azure scale-to-zero) or call GET /wake",
        observable="the 'Waking the server up...' banner clears once the backend responds;"
        " secrag_ollama_warmup_total increments",
        key_files=(
            "backend/src/rag_app/warmup.py",
            "frontend/lib/wakePing.ts",
            "frontend/lib/wakeUp.ts",
        ),
        e2e=("wakeup.spec.ts", "wakeup-slow.spec.ts", "wakeup-pipeline.spec.ts"),
    ),
    "stack-postgres": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="a live DATABASE_URL",
        steps="SELECT 1 through the probe",
        observable="probe status ok/degraded/down in the admin Overview panel",
        key_files=("backend/src/rag_app/db/session.py",),
    ),
    "stack-migrations": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="a live, migrated DATABASE_URL",
        steps="alembic upgrade head; probe reads alembic_version",
        observable="probe ok once alembic_version is populated",
        key_files=("backend/src/rag_app/db/models.py", "backend/alembic/"),
    ),
    "stack-embeddings": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="OLLAMA_HOST + EMBED_MODEL configured",
        steps="any chat question (first embed call)",
        observable="probe reports the configured embed model; a real call succeeds in chat",
        key_files=("backend/src/rag_app/embeddings.py",),
    ),
    "stack-reranker": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="RERANKER_MODEL/RERANKER_REVISION configured",
        steps="any security question (hybrid retrieval always reranks before generation)",
        observable="probe reports the configured model, '(loaded)' once warmed",
        key_files=("backend/src/rag_app/reranking.py",),
    ),
    "stack-llm-provider": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="LLM_PROVIDER + its own endpoint/model configured",
        steps="any chat question",
        observable="probe reports 'configured: ollama' or 'configured: azure_openai'",
        key_files=("backend/src/rag_app/llm.py",),
    ),
    "stack-prometheus": FeatureDoc(
        page="N/A -- infrastructure (admin Latency panel reads it)",
        prerequisites="none",
        steps="GET /metrics, or open the admin Latency panel",
        observable="Prometheus text exposition with the chat-stage histograms",
        key_files=("backend/src/rag_app/metrics.py",),
    ),
    # --- RAG -------------------------------------------------------------------------------
    "rag-hybrid-retrieval": FeatureDoc(
        page="/chat",
        prerequisites="auth; seeded corpus",
        steps="ask a security question",
        observable="citations reference real, relevant chunks (pgvector + BM25, RRF-fused)",
        key_files=("backend/src/rag_app/retrieval.py",),
        e2e=("auth.spec.ts",),
        # auth.spec.ts registers a brand-new account to reach /chat (DA-HB-2).
        mode="mutating",
    ),
    "rag-rerank": FeatureDoc(
        page="/chat",
        prerequisites="auth; seeded corpus",
        steps="ask a security question",
        observable="the top cited chunk is the cross-encoder's top pick, not just RRF's",
        key_files=("backend/src/rag_app/reranking.py",),
        e2e=("auth.spec.ts",),
        mode="mutating",
    ),
    "rag-generation-groundedness": FeatureDoc(
        page="/chat",
        prerequisites="auth; seeded corpus",
        steps="ask a security question",
        observable="an answer grounded in the retrieved chunks, or abstention when it is not",
        key_files=("backend/src/rag_app/generation.py",),
        e2e=("auth.spec.ts",),
        mode="mutating",
    ),
    "rag-abstention": FeatureDoc(
        page="/chat",
        prerequisites="auth; a question with no reliable source in the corpus",
        steps="ask something the corpus cannot answer",
        observable="the dignified 'No reliable source in the corpus' card, no fabricated content",
        key_files=("backend/src/rag_app/generation.py",),
    ),
    "rag-chitchat": FeatureDoc(
        page="/chat",
        prerequisites="auth",
        steps="send a greeting/small-talk message (e.g. 'hello', even misspelled)",
        observable="an instant, non-sourced reply with no retrieval/citations/abstention",
        key_files=("backend/src/rag_app/generation.py",),
    ),
    "rag-sse-token-usage": FeatureDoc(
        page="/chat",
        prerequisites="auth",
        steps="send any chat message",
        observable="conversation -> stage -> token... -> done SSE events; token usage per answer",
        key_files=("backend/src/rag_app/api/app.py", "frontend/lib/api.ts"),
        e2e=("auth.spec.ts",),
        mode="mutating",
    ),
    "rag-agentic-router": FeatureDoc(
        page="N/A -- retained-not-adopted, not wired into /chat",
        prerequisites="none (code kept, not routed)",
        steps="n/a",
        observable="module importable; not reachable through the product",
        key_files=("backend/src/rag_app/agentic.py",),
    ),
    "assistant-conversational-core": FeatureDoc(
        page="/chat",
        prerequisites="auth; a question not an exact greeting/thanks/farewell",
        steps="send a message that is NOT an exact greeting (e.g. a misspelled 'hol', a"
        " follow-up, an off-topic question)",
        observable="the message is classified (chitchat/security/followup/ambiguous/"
        "off_topic) by the LLM router instead of the old binary classifier -- a security"
        " question still retrieves+cites as before; a misclassified/invalid router reply"
        " degrades to the same grounded security path (never bypasses retrieval/citation)."
        " T14.2.5/T14.2.6 (block 14-C1): a follow-up in the SAME conversation (``/chat/"
        "stream``, the only chat entry point today -- it carries the conversation) now has"
        " the previous turn and a"
        " bounded structured summary available to the router, written back after every"
        " answered turn except an exact fast-path greeting/thanks/farewell (14-C1-fix: that"
        " case is already exempt from the daily cap and must not cost a second LLM call;"
        " best-effort otherwise: a dropped/unreachable update never breaks the turn)."
        " T14.2.7 (block 14-C2): retrieval now searches with the router's resolved, English"
        " standalone_query instead of the raw message -- a follow-up like 'where does it"
        " rank?' now retrieves the actual document, not just the right intent label; the"
        " streamed/returned answer still addresses the original message, in the user's own"
        " language. T14.3.1/T14.3.3/T14.3.4 (block 14-D1): an 'ambiguous' message gets the"
        " router's own clarifying question (no extra LLM call, asks instead of guessing); an"
        " 'off_topic' message gets a polite, LLM-phrased redirect; neither retrieves. Every"
        " abstention (no matching chunks, or an ungrounded answer) is now an LLM-phrased"
        " conversational reply, in the user's own language, instead of a fixed English"
        " sentence -- it may rephrase or point at a related topic retrieval actually found,"
        " but never invents a claim about the original question.",
        key_files=(
            "backend/src/rag_app/assistant/core.py",
            "backend/src/rag_app/assistant/router.py",
            "backend/src/rag_app/assistant/fast_path.py",
            "backend/src/rag_app/assistant/memory.py",
            "backend/src/rag_app/assistant/replies.py",
        ),
        e2e=("auth.spec.ts",),
        # auth.spec.ts registers a brand-new account to reach /chat (DA-HB-2).
        mode="mutating",
    ),
    "rag-answer-cache": FeatureDoc(
        page="N/A today -- no UI/route of its own; dormant (X13): wired into"
        " generation.answer_question/answer_question_stream, inert (never looks up, never"
        " stores) until FeatureEntry('rag-answer-cache').stage is flipped to 'launched'",
        prerequisites="none observable today -- see 'steps' below",
        steps="inert end-to-end while dormant; backend/tests/test_cache*.py and"
        " backend/tests/security/test_answer_cache*.py exercise rag_app.cache directly"
        " (build_cache_key, check_eligibility, AnswerCache.get/put,"
        " answer_cache_lookup/answer_cache_store, extract_provider_cache_usage);"
        " backend/tests/test_generation.py's cache-wiring tests monkeypatch the stage to"
        " 'launched' to prove the real pipeline hits/misses correctly",
        observable="unit/security tests pass; ANSWER_CACHE_OUTCOME_TOTAL/"
        "ANSWER_CACHE_BYPASS_TOTAL counters move under those tests, never under real chat"
        " traffic until the feature is launched",
        key_files=(
            "backend/src/rag_app/cache.py",
            "backend/src/rag_app/assistant/core.py",
            "backend/src/rag_app/generation.py",
        ),
    ),
    # --- Quality ---------------------------------------------------------------------------
    "quality-eval-vs-baseline": FeatureDoc(
        page="N/A -- CI/offline (admin Quality panel shows the last run's aggregate)",
        prerequisites="golden set + a live stack",
        steps="run the `eval` gate step, or load the admin Quality panel",
        observable="pass rate vs baseline/floors",
        key_files=("backend/src/rag_app/eval/benchmark.py",),
    ),
    "quality-judge-kappa": FeatureDoc(
        page="N/A -- CI/offline",
        prerequisites="golden set + a live stack",
        steps="run the `eval` gate step",
        observable="judge agreement (Cohen's kappa) against the human-labelled set",
        key_files=("backend/src/rag_app/eval/judge.py",),
    ),
    "quality-per-stage-latency": FeatureDoc(
        page="/admin -> Latency panel",
        prerequisites="auth + role=admin + MFA step-up",
        steps="open the admin dashboard's Latency panel",
        observable="per-stage p50/p95 waterfall from this replica's own histogram",
        key_files=("backend/src/rag_app/eval/latency.py", "backend/src/rag_app/metrics.py"),
        e2e=("admin-dashboard.spec.ts",),
        # admin-dashboard.spec.ts enrols real MFA and erases a real account elsewhere in the
        # same file -- DA-HB-2 marks the whole spec "mutating", not just the parts this entry
        # itself walks through, since verify.sh runs the whole covering spec file.
        mode="mutating",
    ),
    "quality-misspelling-probe": FeatureDoc(
        page="N/A -- CI/offline (`registry` gate step)",
        prerequisites="golden set + a live stack",
        steps="ask a question with a single-typo word",
        observable="the expected document is still retrieved despite the typo",
        key_files=("backend/src/rag_app/features.py",),
    ),
    # --- Identity ----------------------------------------------------------------------------
    "identity-registration-verification": FeatureDoc(
        page="/signup, /verify",
        prerequisites="none",
        steps="register with email + password; click the emailed verification link",
        observable="generic 202 on register; account usable after verification",
        key_files=("frontend/app/login/", "backend/src/rag_app/api/app.py"),
        e2e=("auth.spec.ts",),
        mode="mutating",
    ),
    "identity-login-sessions": FeatureDoc(
        page="/login",
        prerequisites="a verified account",
        steps="open the vault door (ABRIR), enter credentials, press ENTER",
        observable="redirect to /chat; __Host-secrag_session + __Host-secrag_csrf cookies set",
        key_files=("frontend/components/VaultDoor.tsx",),
        e2e=("auth.spec.ts", "wakeup.spec.ts"),
        # auth.spec.ts (one of the two covering specs) registers a real account -- DA-HB-2
        # marks the whole feature "mutating" since verify.sh runs every covering spec.
        mode="mutating",
    ),
    "identity-lockout": FeatureDoc(
        page="/login",
        prerequisites="several failed login attempts for the same account/IP",
        steps="fail login repeatedly",
        observable="exponential back-off; secrag_lockout_hits_total increments",
        key_files=("backend/src/rag_app/lockout.py",),
    ),
    "identity-mfa": FeatureDoc(
        page="/account/security",
        prerequisites="auth",
        steps="start enrolment, scan/enter the QR secret, submit the 6-digit code, then step up",
        observable="a real QR <svg>, 'Two-factor authentication is enabled.', then 'MFA verified.'",
        key_files=(_ACCOUNT_SECURITY, "frontend/components/QrCode.tsx"),
        e2e=("mfa.spec.ts", "admin-dashboard.spec.ts"),
        # mfa.spec.ts registers a real account and enrols real MFA; admin-dashboard.spec.ts
        # also enrols/erases for real (DA-HB-2 finding).
        mode="mutating",
    ),
    "identity-email-verification-reset": FeatureDoc(
        page="/verify, /forgot-password, /reset",
        prerequisites="none (reached by email, not a session)",
        steps="follow the emailed link, then submit the page's own form",
        observable="email delivered (Mailpit locally); generic response either way",
        key_files=("backend/src/rag_app/emailer.py",),
        e2e=("auth.spec.ts",),
        # auth.spec.ts sends a real verification e-mail (Mailpit locally, ACS SMTP on
        # Azure) as part of its "register, verify via Mailpit" test (DA-HB-2 finding).
        mode="mutating",
    ),
    "identity-password-policy-reset": FeatureDoc(
        page="/signup, /reset",
        prerequisites="none",
        steps="submit a password that violates the policy",
        observable="a clear validation error; policy enforced server-side too",
        key_files=("backend/src/rag_app/password_policy.py",),
    ),
    "identity-permission-map": FeatureDoc(
        page="/admin/* (enforced server-side)",
        prerequisites="auth; role=admin; MFA step-up",
        steps="call an /admin/* endpoint without the right role/step-up",
        observable="403/redirect to the denied placeholder, never admin content",
        key_files=("backend/src/rag_app/authz.py",),
        e2e=("admin.spec.ts",),
        # admin.spec.ts registers real accounts to prove the denied-placeholder path.
        mode="mutating",
    ),
    # --- Abuse -------------------------------------------------------------------------------
    "abuse-rate-limiting": FeatureDoc(
        page="N/A -- backend middleware",
        prerequisites="repeated requests over the configured bucket",
        steps="exceed the per-user/IP token bucket",
        observable="429; secrag_rate_limit_hits_total increments",
        key_files=("backend/src/rag_app/ratelimit.py",),
    ),
    "abuse-signup-risk": FeatureDoc(
        page="/signup (server-side decision)",
        prerequisites="a disposable-domain address or high signup velocity",
        steps="register from a disposable domain, or many times quickly",
        observable="403, no account created; secrag_signup_blocked_total increments",
        key_files=("backend/src/rag_app/risk.py",),
    ),
    "abuse-signed-client-ip": FeatureDoc(
        page="N/A -- BFF -> backend internal header",
        prerequisites="a request through the Next.js BFF",
        steps="any /api/* call",
        observable="rate limits key on the real caller, not the shared Azure address",
        key_files=("backend/src/rag_app/client_ip.py",),
    ),
    "abuse-email-abuse-limits": FeatureDoc(
        page="N/A -- backend limiter",
        prerequisites="repeated verification/reset emails to the same target",
        steps="trigger many verification/reset emails quickly",
        observable="further sends refused per-IP/recipient/globally",
        key_files=("backend/src/rag_app/email_abuse.py",),
    ),
    # --- Privacy -----------------------------------------------------------------------------
    "privacy-encrypted-conversations": FeatureDoc(
        page="/chat, /history",
        prerequisites="auth",
        steps="send a chat message",
        observable="message/title rows stored encrypted under the user's own wrapped key",
        key_files=("backend/src/rag_app/crypto.py",),
    ),
    "privacy-asynchronous-erasure": FeatureDoc(
        page="/account (self) or /admin (an admin erasing another account)",
        prerequisites="auth (self), or auth + role=admin + MFA step-up (admin erase)",
        steps="Delete my data -> confirm, or the admin Erasure panel's Erase-an-account form",
        observable="202 Accepted; crypto-shred immediately; remaining rows purged within 24h",
        key_files=("backend/src/rag_app/erasure.py",),
        e2e=("admin-dashboard.spec.ts",),
        # admin-dashboard.spec.ts actually erases a real account's data in this spec file
        # (DA-HB-2 finding) -- the clearest "mutating" case in the whole registry.
        mode="mutating",
    ),
    "privacy-deletion-replay": FeatureDoc(
        page="N/A -- restore-safety, no direct UI",
        prerequisites="a restored backup with pending tombstones",
        steps="restore a backup taken after an erasure",
        observable="tombstoned rows are deleted again on restore, never resurrected",
        key_files=("backend/src/rag_app/erasure.py",),
    ),
    # --- Browser security ---------------------------------------------------------------------
    "browser-security-headers": FeatureDoc(
        page="every page",
        prerequisites="none",
        steps="load any page",
        observable="CSP/nosniff/referrer-policy/no-store headers present, zero CSP violations",
        key_files=("backend/src/rag_app/api/app.py", "frontend/proxy.ts"),
        e2e=("security-headers.spec.ts",),
        # security-headers.spec.ts registers a real account as part of its logged-in walk.
        mode="mutating",
    ),
    "browser-csp-reports": FeatureDoc(
        page="N/A -- browser-sent, no user-facing page",
        prerequisites="a real CSP violation in the browser",
        steps="trigger a CSP violation (e.g. an injected inline script)",
        observable="POST /csp-report accepted; secrag_csp_reports_total increments",
        key_files=("backend/src/rag_app/api/app.py",),
        e2e=("security-headers.spec.ts",),
        mode="mutating",
    ),
    "browser-exposed-files": FeatureDoc(
        page="N/A -- infrastructure",
        prerequisites="none",
        steps="request .git/.env/a source map from the live app",
        observable="never served (backend mounts no StaticFiles app at all)",
        key_files=("backend/tests/security/test_exposed_files.py",),
    ),
    # --- Azure-only --------------------------------------------------------------------------
    "azure-internal-ingress": FeatureDoc(
        page="N/A -- Azure-only property, not observable locally",
        prerequisites="Azure Container Apps",
        steps="try to reach the backend's URL directly from outside the environment",
        observable="unreachable -- internal ingress only, the frontend/BFF is the only public URL",
        key_files=("docs/TRD.md",),
    ),
    # --- Admin -------------------------------------------------------------------------------
    "admin-api": FeatureDoc(
        page="/admin",
        prerequisites="auth; role=admin; MFA set on the session",
        steps="open /admin",
        observable="the denied placeholder for anyone else; the real dashboard for an admin",
        key_files=(_ADMIN_PAGE, "backend/src/rag_app/api/app.py"),
        e2e=("admin.spec.ts", "admin-dashboard.spec.ts"),
        # admin.spec.ts registers real accounts; admin-dashboard.spec.ts enrols/erases real
        # accounts (DA-HB-2 finding).
        mode="mutating",
    ),
    "admin-defence-lab": FeatureDoc(
        page="/admin -> Defence lab tab (local only, LAB_ENABLED)",
        prerequisites="auth; role=admin; MFA step-up; LAB_ENABLED=true; ENV != prod",
        steps="open the Defence lab tab, press Run probes",
        observable="pass/fail per THREAT_MODEL-catalogue probe id, with history",
        key_files=(_ADMIN_PAGE,),
        e2e=("admin-dashboard.spec.ts",),
        # admin-dashboard.spec.ts's lab section mocks the network route, but the SAME spec
        # file also enrols/erases real accounts elsewhere -- DA-HB-2 marks the whole feature
        # "mutating" since verify.sh runs the entire covering spec file, not just this
        # feature's own test block within it.
        mode="mutating",
    ),
    "auth-closed-signup": FeatureDoc(
        page="/admin -> Accounts section (15-G3; backend-only today, no page yet)",
        prerequisites="auth; role=admin; MFA step-up; CSRF",
        steps="POST /admin/users {email, department_id} (T21.1.4, block 21-B: department_id"
        " is mandatory); the new account's own set-password link"
        " (emailed, or shown once if SMTP is not configured) completes POST /auth/reset."
        " T15.9.4 (DEC-072 = D1): POST /admin/invites {ttl_hours} returns a one-time"
        " register link once; GET /admin/invites lists them (no token/hash); POST"
        " /admin/invites/{id}/revoke closes one early; POST /auth/register {invite} is the"
        " only way a visitor registers in AUTH_MODE=invite",
        observable="account created with no usable password, forced to set one before"
        " any other route works; POST /auth/register refuses with AUTH_MODE on (both"
        " modes) unless AUTH_ALLOW_OPEN_SIGNUP (dev/test only) or (invite mode only) a valid,"
        " unexpired, unredeemed, unrevoked invite token",
        key_files=(
            "backend/src/rag_app/api/admin.py",
            "backend/src/rag_app/api/auth.py",
            "backend/src/rag_app/invites.py",
            "backend/src/rag_app/config.py",
        ),
        # No e2e yet -- the admin "Accounts" UI and its spec are 15-G3's job (the task list
        # T15.9.5-6); covered today by backend/tests/security/test_auth_modes.py and
        # backend/tests/security/test_invites.py only.
        e2e=(),
        mode="mutating",
    ),
    # --- Watched-list completeness ---------------------------------------------------------
    "streaming-v2": FeatureDoc(
        page="N/A today -- no page of its own; dormant (X13), reachable only with"
        " create_app(preview_all=True)",
        prerequisites="auth; owns the conversation the task belongs to",
        steps="POST /stream/v2/chat to start a task, GET /stream/v2/{task_id} to follow its"
        " SSE events (Last-Event-ID replay), POST /stream/v2/{task_id}/stop to cancel",
        observable="unit/API tests pass (backend/tests/test_stream_v2_api.py); a plain 404"
        " on all three routes outside preview-all",
        key_files=(
            "backend/src/rag_app/api/features/stream_v2.py",
            "backend/src/rag_app/streaming/runner.py",
            "backend/src/rag_app/streaming/events.py",
        ),
    ),
    "models-catalog": FeatureDoc(
        page="N/A today -- no page of its own; dormant (X13), reachable only with"
        " create_app(preview_all=True)",
        prerequisites="auth; owns the conversation for the per-conversation routes",
        steps="GET /models for the offered list; GET/PATCH"
        " /conversations/{conversation_id}/model to read/set a conversation's model",
        observable="unit/API tests pass; a plain 404 on all three routes outside preview-all",
        key_files=(
            "backend/src/rag_app/api/models.py",
            "backend/src/rag_app/models_catalog/catalog.py",
        ),
    ),
    "docgen-bucket": FeatureDoc(
        page="N/A today -- no page of its own; dormant (X13), reachable only with"
        " create_app(preview_all=True)",
        prerequisites="auth; role=admin; MFA step-up; CSRF (for the write route)",
        steps="GET /admin/doc-bucket/{user_id} to read both channels' state; PUT"
        " /admin/doc-bucket/{user_id}/{channel} to set custom capacity/refill limits",
        observable="unit/API tests pass; a plain 404 on both routes outside preview-all",
        key_files=(
            "backend/src/rag_app/api/features/doc_bucket.py",
            "backend/src/rag_app/quota/doc_bucket.py",
        ),
    ),
    "jobs": FeatureDoc(
        page="N/A today -- no page of its own; dormant (X13), reachable only with"
        " create_app(preview_all=True)",
        prerequisites="auth; owns the job (every {job_id} route 404s for another user's job)",
        steps="POST /jobs to enqueue; GET /jobs/{job_id} to poll status; GET"
        " /jobs/{job_id}/events for SSE progress; POST /jobs/{job_id}/cancel to cancel",
        observable="unit/API tests pass; a plain 404 on all four routes outside preview-all",
        key_files=(
            "backend/src/rag_app/jobs/queue.py",
            "backend/src/rag_app/jobs/worker.py",
            "backend/src/rag_app/api/features/jobs.py",
        ),
    ),
    "data-export": FeatureDoc(
        page="N/A today -- no page of its own; dormant (X13), reachable only with"
        " create_app(preview_all=True)",
        prerequisites="auth; MFA step-up (request only)",
        steps="POST /account/export to request a ZIP, GET /account/export/status to poll,"
        " GET /account/export/download?token=... to download once",
        observable="unit/API tests pass; a plain 404 on all three routes outside preview-all",
        key_files=(
            "backend/src/rag_app/api/data_export.py",
            "backend/src/rag_app/privacy/export.py",
        ),
        mode="mutating",
    ),
    "inactive-accounts": FeatureDoc(
        page="N/A -- no page of its own yet",
        prerequisites="auth for the self-service route; role=admin + MFA step-up + CSRF for"
        " the admin routes",
        steps="GET /account/inactivity-notice (self); GET /admin/inactive/accounts and POST"
        " /admin/inactive/accounts/{user_id}/reactivate (admin)",
        observable="a warned account's notice is non-null; a reactivated account's notice"
        " clears",
        key_files=(
            "backend/src/rag_app/api/features/inactivity.py",
            "backend/src/rag_app/accounts/inactivity.py",
        ),
    ),
    "sso": FeatureDoc(
        page="frontend/app/login/sso/page.tsx -- a single link; dormant (X13), reachable only"
        " with create_app(preview_all=True)",
        prerequisites="none -- unauthenticated by design, same as a local login",
        steps="GET /auth/sso/login to start the OIDC round trip (redirects to the IdP), GET"
        " /auth/sso/callback?code=...&state=... to finish it and mint a session; the admin"
        " group->department mapping table is managed via GET/POST /admin/sso/group-map and"
        " DELETE /admin/sso/group-map/{id} (role=admin + MFA step-up + CSRF)",
        observable="a login with a mapped IdP group claim lands in that department; an"
        " admin-shaped claim grants nothing; a plain 404 on every route outside preview-all",
        key_files=(
            "backend/src/rag_app/api/sso.py",
            "backend/src/rag_app/sso/oidc.py",
            "backend/src/rag_app/sso/login.py",
            "backend/src/rag_app/sso/state.py",
        ),
        mode="mutating",
    ),
}


def _html_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _probe_description(entry: FeatureEntry) -> str:
    """A short, human-readable description of what proves this entry is alive, reusing the
    introspectable attributes `route_probe`/`module_probe` attach to their closures (never
    calling the probe -- `generate_feature_map` must stay instant and side-effect-free)."""
    probe = entry.health_probe
    if probe is not None:
        route = getattr(probe, "route", None)
        if route is not None:
            return f"`{route[0]} {route[1]}` registered"
        module_path = getattr(probe, "module_path", None)
        if module_path is not None:
            return f"`{module_path}` importable"
        return f"`{getattr(probe, '__name__', 'health probe')}` (custom)"
    if entry.quality_probes:
        return f"quality probe: {', '.join(entry.quality_probes)}"
    return "none"


def generate_feature_map(
    entries: tuple[FeatureEntry, ...] = REGISTRY,
    docs: dict[str, FeatureDoc] = FEATURE_DOCS,
) -> str:
    """Renders `docs/FEATURE_MAP.md`'s full content from `entries`/`docs`, deterministically
    (same input -> byte-identical output -- T13.17.2 relies on this for its staleness check).
    Never touches the filesystem or a live app/DB -- purely a string transform over the two
    tables above."""
    lines: list[str] = []
    lines.append("# Feature Map")
    lines.append("")
    lines.append(
        "> **GENERATED** by `python -m rag_app.features map` from `backend/src/rag_app/"
        "features.py`'s `REGISTRY`/`FEATURE_DOCS` + `docs/APP_FLOW.md`. Never hand-edit this"
        " file -- regenerate it instead; `backend/tests/test_feature_map.py` fails the build"
        " the moment this file drifts from the generator."
    )
    lines.append("")
    lines.append("## How to verify a feature")
    lines.append("")
    lines.append("1. Find the feature's row below (id, page, prerequisites, e2e spec(s)).")
    lines.append(
        "2. Run `scripts/dev/verify.sh <feature-id> [--base-url URL]` (T13.17.3): it looks up"
        " this same map, brings up what the feature needs locally (or targets `--base-url`),"
        " runs the covering e2e spec(s) with Playwright, and writes evidence (screenshots +"
        " log) to a folder it prints."
    )
    lines.append(
        "3. Exit code: `0` PASS, `1` FAIL, `2` BLOCKED (no covering spec for this id, or a"
        " missing prerequisite -- e.g. nothing reachable at `--base-url`)."
    )
    lines.append(
        "4. A feature with no e2e spec (see the coverage table below) can still be checked"
        " with its own health/quality probe: `python -m rag_app.devtools.registry_check`."
    )
    lines.append(
        "5. DA-HB-2: the **mode** column below says whether a feature's covering spec(s)"
        " create/change real remote state (`mutating` -- account creation, e-mail sending,"
        " erasure, a lab run) or only read it (`read-only`). Against a remote `--base-url`,"
        " `scripts/dev/verify.sh` refuses a `mutating` feature unless `--allow-remote-writes`"
        " is also passed; a `read-only` feature needs no flag."
    )
    lines.append(
        "6. `FeatureEntry.switchable` (default `False`, not shown as its own column -- no"
        " entry sets it `True` as of this commit) is the ONLY way a feature can ever be a"
        " rollout target at all; a security/privacy/stack/admin/quality control never opts"
        " in, by construction. See `docs/adr/adr_phase15_switches.md`'s"
        ' "Rollout enforcement" section.'
    )
    lines.append("")

    groups: dict[str, list[FeatureEntry]] = {}
    for entry in entries:
        groups.setdefault(_group_for(entry.id), []).append(entry)

    lines.append("## Features by group")
    lines.append("")
    for group in groups:
        lines.append(f"### {group}")
        lines.append("")
        lines.append(
            "| id | name | phase | status | stage | page | health/quality probe | e2e spec(s)"
            " | mode |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for entry in groups[group]:
            doc = docs[entry.id]
            e2e = ", ".join(f"`{spec}`" for spec in doc.e2e) if doc.e2e else "—"
            lines.append(
                f"| `{entry.id}` | {_html_escape(entry.name)} | {entry.phase} | {entry.status}"
                f" | {entry.stage} | {_html_escape(doc.page)} | {_probe_description(entry)}"
                f" | {e2e} | {doc.mode} |"
            )
        lines.append("")
        for entry in groups[group]:
            doc = docs[entry.id]
            lines.append(f"**`{entry.id}`** -- {entry.name}")
            lines.append("")
            # T15.10.6 (DEC-076): a dormant entry's launch_target, right under its header --
            # the one place a human skimming the map sees "this does not exist in prod yet,
            # and when it is expected to".
            if entry.stage == "dormant":
                lines.append(
                    f"- **Dormant** (X13) -- not mounted/run in the normal shape; only visible"
                    f" with `preview_all=True`. launch_target: `{entry.launch_target or 'unset'}`"
                )
            lines.append(f"- Prerequisites: {doc.prerequisites}")
            lines.append(f"- User steps: {doc.steps}")
            lines.append(f"- Observable result: {doc.observable}")
            lines.append(f"- Key source files: {', '.join(f'`{f}`' for f in doc.key_files)}")
            lines.append(
                f"- Remote-write mode: `{doc.mode}` ("
                + (
                    "running its covering e2e spec(s) against a remote --base-url"
                    " creates/changes real state -- needs --allow-remote-writes"
                    if doc.mode == "mutating"
                    else "safe to run against a remote --base-url with no extra flag"
                )
                + ")"
            )
            lines.append(f"- Docs: `{entry.docs}`")
            # The chat assistant's own "what can you do?" sentence for this feature, when it
            # has one -- see `FeatureEntry.user_capability`'s own docstring for which entries
            # get one and why.
            if entry.user_capability is not None:
                capability_en, capability_es = entry.user_capability
                lines.append(
                    f'- Chat capability sentence (EN/ES): "{capability_en}" / ' f'"{capability_es}"'
                )
            lines.append("")

    no_e2e = [entry for entry in entries if not docs[entry.id].e2e]
    lines.append("## Coverage: features with no e2e spec")
    lines.append("")
    lines.append(
        f"**{len(no_e2e)} of {len(entries)}** registry entries have no covering"
        " `frontend/e2e/*.spec.ts` file today (backend-only infrastructure, CI/offline"
        " quality checks, or an Azure-only property -- not necessarily a gap, but every one"
        " below falls back to its own health/quality probe instead of a Playwright run):"
    )
    lines.append("")
    for entry in no_e2e:
        lines.append(f"- `{entry.id}` -- {entry.name}")
    lines.append("")
    return "\n".join(lines) + "\n"


def _cli_map(write_path: str | None) -> int:
    rendered = generate_feature_map()
    if write_path:
        from pathlib import Path

        Path(write_path).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


def _cli_info(feature_id: str) -> int:
    import json

    entry = next((e for e in REGISTRY if e.id == feature_id), None)
    if entry is None:
        print(json.dumps({"found": False, "id": feature_id}))
        return 1
    doc = FEATURE_DOCS[entry.id]
    print(
        json.dumps(
            {
                "found": True,
                "id": entry.id,
                "name": entry.name,
                "group": _group_for(entry.id),
                "status": entry.status,
                "page": doc.page,
                "prerequisites": doc.prerequisites,
                "steps": doc.steps,
                "observable": doc.observable,
                "key_files": list(doc.key_files),
                "probe": _probe_description(entry),
                "e2e": list(doc.e2e),
                "mode": doc.mode,
            }
        )
    )
    return 0


def _main(argv: list[str] | None = None) -> int:
    """`python -m rag_app.features map [--write PATH]` / `... info <feature-id>` (T13.17.1,
    T13.17.3): the generator's own CLI entry -- `scripts/dev/verify.sh` shells out to the
    `info` form to resolve a feature's covering e2e spec(s) without a second, drifting copy
    of `FEATURE_DOCS`."""
    import argparse

    parser = argparse.ArgumentParser(prog="python -m rag_app.features")
    sub = parser.add_subparsers(dest="command", required=True)
    map_parser = sub.add_parser("map", help="render docs/FEATURE_MAP.md")
    map_parser.add_argument("--write", dest="write_path", default=None)
    info_parser = sub.add_parser("info", help="print one feature's map entry as JSON")
    info_parser.add_argument("feature_id")
    args = parser.parse_args(argv)
    if args.command == "map":
        return _cli_map(args.write_path)
    return _cli_info(args.feature_id)


if __name__ == "__main__":
    import sys

    sys.exit(_main())
