"""Azure OpenAI gpt-4.1-mini vs gpt-5-mini live side-by-side check (14.7-migration-live, part 2b,
fixed in part 2d per DA-14.7-migration-live-2a-1/2a-2/2a-3).

**Built and unit-tested entirely OFFLINE** (mocked ``httpx``, see ``test_azure_side_by_side.py``)
by the senior-engineer agent -- this module makes **zero** network calls on import or by being
built. Every real Azure OpenAI call only happens when the USER runs
``scripts/azure/openai_live_check.sh`` in their own terminal, with the key sourced into THAT
shell's environment only (never on this module's argv, never logged). See F43 in
``status/failures.md`` and the "Part 2a"/"Part 2b" sections of
``status/blocks/14.7-migration-live.md`` for why this module cannot be run by an agent: the
permission system denies any agent command that so much as references
``~/.config/secrag/azure-openai.env`` (even a read-only existence check), by design -- the user's
own secret boundary.

Three phases, run in this order, each phase's Azure calls gated by :class:`CostGuard` BEFORE any
call is made (never after):

(a) **smoke** -- :meth:`AzureOpenAIChat.chat` + :meth:`AzureOpenAIChat.chat_json` (strict
    ``json_schema``) against both deployments: the current ``gpt-4.1-mini``
    (``reasoning_model=False``) and the candidate ``gpt-5-mini`` (``reasoning_model=True``). On an
    HTTP 400 for the reasoning deployment, :func:`probe_api_versions` tries
    :data:`GA_API_VERSION_PROBE_ORDER` in order and reports the first version that does not 400 --
    status code + error TYPE only, never a response body (which could echo request content back).
(b) **token budget** -- measures ``usage.completion_tokens_details.reasoning_tokens`` vs the
    visible completion on a handful of representative router/answer/groundedness-shaped prompts
    drawn from ``eval/golden_set_v2.jsonl`` (see :func:`representative_prompts`'s own
    self-reported scope limit), and prints a recommended ``max_tokens`` bound compared to the
    current ``settings.effective_bound``-derived provisional bounds (part 2g, config.py --
    replaces the old flat 3072/512 fields).
(c) **side-by-side eval** -- unless ``--smoke-only``, runs Option B
    (``status/blocks/14.7-migration.md`` §4: fresh baseline + candidate re-run on the same golden
    set v2 Azure subset) against both deployments, reusing
    ``rag_app.eval.runner.evaluate_dialogues``/``metrics``/``judge``, one DIALOGUE at a time (see
    :func:`run_side_by_side`'s own docstring for why this is behaviourally identical to one call
    over the whole subset, and what it buys: a per-dialogue progress count and real per-dialogue
    cost figures).

**Part 2d fix (DA-14.7-migration-live-2a-1, HIGH): per-CALL cost reservation, not per-phase.**
Part 2b's phase (c) reserved one flat, FIXED estimate
(``TOKENS_IN_PER_QUESTION``/``TOKENS_OUT_PER_QUESTION`` -- the original plan's arithmetic, ~600
output tokens/question) per deployment, upfront, for the WHOLE 30-question run -- this understated
``gpt-5-mini``'s real worst case by several times over (part 2a; part 2g re-measured and replaced
the flat reasoning bounds this used with ``settings.effective_bound``, config.py). Every
phase now routes its Azure HTTP calls through :func:`make_guarded_post`, which:

1. Reserves the real worst case for THAT ONE call, read straight off the request body's
   ``max_completion_tokens``/``max_tokens`` field -- this is already exactly
   ``settings.effective_bound(settings.max_tokens, "answer")`` for an answer call,
   ``settings.effective_bound(GROUNDEDNESS_MAX_TOKENS, "groundedness")`` for a groundedness
   check, or the router's/chit-chat's/off-topic's/memory's/judge's own ``effective_bound``-
   wrapped fixed bound for a ``chat_json`` or short reply call (every call site in
   ``generation.py``/``assistant/*.py``/``eval/judge.py`` already passes its own real bound as
   ``max_tokens`` -- reading it off the wire, rather than re-deriving it here, means this guard
   is correct for ANY call site, including ones this block never had to enumerate by hand).
2. Makes the call ONLY if that reservation fits under ``--max-eur``'s remaining budget (never a
   whole phase/deployment upfront) -- :class:`CostCapExceeded` is raised BEFORE the HTTP call if
   it would not fit.
3. **Settles** the reservation down (or up) to the REAL ``usage.completion_tokens`` the response
   reports once the call succeeds (reasoning tokens counted as part of the output total, since
   Azure's own ``completion_tokens`` already includes them) -- :meth:`CostGuard.settle`. A failed
   call (network error or non-2xx) settles to ZERO (nothing is billed for a rejected request).
4. Retries up to :data:`MAX_RETRIES_ON_429` times on HTTP 429 (part 2g,
   :func:`_call_with_bounded_retries`, waiting Azure's own ``retry-after``/``retry-after-ms``
   when the response carries it): each failed attempt's reservation is settled to zero BEFORE a
   FRESH reservation is made for the retry, so no attempt is ever double-counted and each
   retry's own worst case is checked against the remaining cap again, not assumed to still fit.
   A per-deployment :class:`_DeploymentPacer` (part 2g) also PACES calls proactively -- before
   a call that would exceed this deployment's remaining per-minute token budget (Azure's own
   ``x-ratelimit-remaining-tokens``/``-requests`` headers when a response has reported them,
   :data:`DEFAULT_TOKENS_PER_MINUTE` otherwise), it sleeps instead of firing and hoping.
5. Reservation/settlement are protected by :class:`CostGuard`'s own lock, making them atomic --
   today every phase in this module makes its Azure calls strictly SEQUENTIALLY (no threads, no
   concurrency anywhere in this file), so the lock is pure insurance against a future caller that
   might not be, never a currently-exercised code path.

If a call's worst case would exceed the remaining budget, the guard stops BEFORE that call;
:func:`run_side_by_side` catches this at the per-DIALOGUE boundary (a dialogue's own in-memory
state is reset fresh by ``evaluate_dialogues`` for every new dialogue anyway, so replaying one at
a time is behaviourally identical to replaying the whole subset in one call) and reports exactly
how many of the subset's dialogues completed for EACH deployment, not just "blocked".

**Part 2d fix (DA-14.7-migration-live-2a-2, medium): every phase is exception-safe, and so is
``main()``.** Every raw HTTP call site in this module now sits inside a
``try/except (httpx.HTTPStatusError, httpx.HTTPError, ValueError)`` (the same three exception
types :func:`run_smoke` already caught -- ``ValueError`` covers
:func:`rag_app.llm.parse_azure_chat_response` on a malformed body, the other DA-14.7-migration-
live-2a-2 gap). Only ``status_code``/exception CLASS NAME are ever recorded or printed -- never
``str(exc)``, which for ``httpx.HTTPStatusError`` embeds the full request URL (the live endpoint).
``main()`` ALSO wraps its entire run in one more, outermost ``try/except Exception`` as a
last-resort safety net: if anything still escapes every phase's own handling, it is sanitized the
same way (exception class + HTTP status only) before being printed or written to the evidence
file, and the process exits non-zero -- never a raw Python traceback (which could otherwise embed
the endpoint via ``HTTPStatusError.__str__``) reaches the terminal or the evidence file.

**Part 2d fix (DA-14.7-migration-live-2a-3, medium): per-question ids + a flipped list.**
:func:`run_side_by_side` now keeps a ``per_turn`` list per deployment (``dialogue_id``,
``turn_index``, ``correct``, ``latency_s``, ``tokens_in``/``tokens_out``/``eur`` -- never
``reply_text``/prompt text) and a top-level ``flipped`` list: every ``(dialogue_id, turn_index)``
whose ``correct`` verdict differs between ``gpt-4.1-mini`` and ``gpt-5-mini``. Self-reported
boundary: real per-CALL token/EUR usage is not wired through ``DialogueTurnResult``/``runner.py``
(out of this block's declared ``touches``, unchanged from part 2b) -- the ``tokens_in``/
``tokens_out``/``eur`` figures on each ``per_turn`` row are the REAL per-DIALOGUE total the cost
guard measured (summed over however many calls that one dialogue actually made), divided EVENLY
across that dialogue's own turns. This is an honest approximation (a dialogue's turns can each
make a different number of LLM calls -- the exact fast path skips the router entirely), not a true
per-call attribution; it is still real measured usage, not the old flat plan estimate.

Cost guard (:class:`CostGuard`): estimates EUR from ``status/azure_prices.json``'s
``datazone_standard`` tier for BOTH models (DEC-061's migration target deployment is
DataZoneStandard-only; pricing both deployments on that tier keeps the side-by-side comparison
apples-to-apples with the SKU the candidate will actually run on) BEFORE each reservation, adds it
to the running total, and raises :class:`CostCapExceeded` -- **no call is made** -- rather than
ever letting the running total exceed ``--max-eur`` (default 0.30, this block's
``PARALLEL_PLAN.md`` budget line).

Output discipline (never violated anywhere in this module): the report this module builds and
prints/writes contains only ids, call types, status codes, exception CLASS NAMES (never
``str(exc)`` -- an exception's string form can embed the request URL), token counts and EUR
figures. It never contains an endpoint, an API key, or full prompt/response text.

**Part 2c fix (worktree prices-file bug, F22-class).** ``status/`` is a symlink into the
private planning folder only in the MAIN repo clone (``~/proyectos/rag_app``); a `git worktree`
such as ``~/proyectos/wt/14-A1`` has no such symlink -- its own ``status/`` holds only the
tracked ``status/blocks/`` directory, never ``azure_prices.json``. :func:`resolve_prices_path`
tries, in order, stopping at the first path that exists: the explicit ``--prices`` CLI flag, the
``SECRAG_AZURE_PRICES`` env var, ``REPO_ROOT/status/azure_prices.json`` (works from the main repo
clone), then ``~/proyectos/rag_app/status/azure_prices.json`` (the hard-coded main-repo fallback,
so a worktree run finds the real file without the user having to pass anything). If none exists
it raises :class:`FileNotFoundError` naming every path it tried, BEFORE ``get_settings()`` is even
called (so before any possible Azure call) -- never "no cost guard, proceed anyway". The
``--check-config`` flag resolves this path and the golden-set path and prints the
``gpt-4.1-mini``/``gpt-5-mini`` DataZone prices with zero env-file read and zero network call, so
the user can prove path resolution works from their own worktree before running anything live.

**Part 2f fix (DA-14.7-migration-live-2f-1, HIGH): preflight the DB/Ollama phase (c) needs,
BEFORE any Azure call.** The FIRST real user run (2026-11-28 13:01) finished the smoke and
token-budget phases, then lost 13/30 (``gpt-4.1-mini``) and 18/30 (``gpt-5-mini``) side-by-side
dialogues to ``OperationalError``: no container was running anywhere, so ``DATABASE_URL``
silently defaulted to :data:`rag_app.config.DEV_DATABASE_URL` (``localhost:5432``) and only the
no-retrieval dialogues (greetings/chat/off-topic) happened to pass. :func:`run_preflight`
(:func:`preflight_db` + :func:`preflight_ollama`) now runs BEFORE phase (a)'s first Azure call
whenever phase (c) is going to run (``--smoke-only`` skips it, matching that phase's own
lack of DB/Ollama needs): DB reachable, ``chunks`` non-empty, and its embedding dimension
matches :data:`rag_app.db.models.EMBEDDING_DIM`; Ollama reachable and its own embed dimension
matches too. Any failure stops the run before the FIRST Azure call -- zero EUR spent -- with
one clear, actionable message. ``--preflight-only`` runs just this (zero env-file read, zero
Azure call, zero cost guard), so ``scripts/azure/openai_live_check.sh --gate-db
--preflight-only`` can prove the gate DB stack works before any real/costed run.

**Part 2h fix (bug confirmed against the user's 4th real run, 2026-11-28 16:23): the
token-budget phase (and every candidate call phase (c)'s real pipeline makes) was NOT getting
part 2g's own reasoning headroom.** That run's ``token_budget`` measurements show bounds of
exactly ``router=200``/``groundedness=16``/``answer=1024`` -- the bare, non-reasoning BASE
constants, zero headroom -- and phase (c) lost 15/30 ``gpt-5-mini`` dialogues to
``AzureReasoningBudgetExhausted`` (groundedness 12, answer 2, judge 1). Root cause:
``Settings.effective_bound`` (config.py) only adds headroom when
``settings.azure_openai_reasoning_model`` is ``True`` on the GLOBAL ``Settings`` instance every
call site fetches via its OWN ``get_settings()`` -- this module only ever sets that flag on the
per-deployment :class:`AzureOpenAIChat` client it builds (the ``reasoning_model=`` constructor
kwarg), never on the environment ``get_settings()`` itself reads. In production, the deployment
switch sets ``AZURE_OPENAI_REASONING_MODEL=true`` as a real env var, so this is a BLIND SPOT of
this tool alone, not a production bug.

Fix: :func:`_settings_for_reasoning` (a ``Settings.model_copy`` with only
``azure_openai_reasoning_model`` overridden, every other field -- endpoint/api_key/deployment --
left exactly as the caller already had it) feeds this module's OWN ``effective_bound`` calls
(``measure_token_budget``, ``run_smoke``'s ``_smoke_bound``); :func:`_production_reasoning_env`
(an ``AZURE_OPENAI_REASONING_MODEL`` env-var context manager, restoring the exact previous value
on exit) wraps :func:`run_side_by_side`'s per-deployment ``evaluate_dialogues`` call so every
``get_settings()`` call the REAL pipeline makes along the way (``generation.py``,
``assistant/{router,fast_path,memory,replies}.py``, ``eval/judge.py`` -- router/answer/
groundedness/chitchat/offtopic/abstention/memory/judge, every call type) sees the SAME
``azure_openai_reasoning_model`` the deployment under test actually has, matching the
production post-switch configuration exactly, baseline and candidate alike. ``measure_token_budget``
now also reports an explicit ``effective_bounds_used`` dict (router/answer/groundedness) so a
run's own evidence file states the bounds it actually used, not just each measurement's own
``bound`` field.

**Part 2h also adds ``--candidate-only --baseline-from <results.json>``**: re-runs ONLY
``gpt-5-mini`` (smoke's baseline entry skipped, phase (c)'s baseline loop iteration skipped),
reusing a PREVIOUS run's ``gpt-4.1-mini`` ``side_by_side`` entry as-is
(:func:`load_baseline_results`, which refuses -- before any Azure call -- unless that entry
completed exactly as many dialogues as today's subset AND covers the identical set of dialogue
ids) so a user whose baseline already passed 30/30 never has to pay for it again while
iterating on the candidate-only bug above.

**Part 2i fix (F44, status/failures.md -- confirmed against the user's 5th real run,
2026-11-28 18:14): part 2h's own fix was itself incomplete.** ``Settings.effective_bound``
(config.py) gates on TWO conditions, ``self.llm_provider == "azure_openai" AND
self.azure_openai_reasoning_model`` -- part 2h's :func:`_production_reasoning_env` only ever
forced the SECOND one (``AZURE_OPENAI_REASONING_MODEL``) as a real env var. The user's own
shell leaves ``LLM_PROVIDER`` at ``Settings``' dev default (``"ollama"``), never
``"azure_openai"`` -- so the FIRST condition stayed ``False`` for every real call site's own
``get_settings()``, short-circuiting ``effective_bound`` back to the bare base regardless of
the reasoning flag. The 5th run's evidence
(``~/secrag-agent-logs/14.7-migration-live/evidence/live-20261128T181400Z/results.json``)
shows exactly that: ``effective_bounds_used`` reports ``router=200``/``answer=1024``/
``groundedness=16`` (bare bases, zero headroom), and 14 groundedness + 1 judge call lost to
``AzureReasoningBudgetExhausted``. Every offline test that exercised this path (part 2h's own,
and the part 2h-era ``test_run_side_by_side_makes_every_call_type_see_production_reasoning_
switch_per_deployment``) had ALSO forced ``LLM_PROVIDER=azure_openai`` in the TEST's own
``monkeypatch`` -- masking the exact gap production (and a real run) still had.

Fix: :func:`_settings_for_reasoning`/:func:`_production_reasoning_env` are replaced by
:func:`_settings_for_production`/:func:`_production_env`, which force the FULL production
post-switch configuration -- ``LLM_PROVIDER=azure_openai``, ``AZURE_OPENAI_DEPLOYMENT=<the
deployment under test>``, ``AZURE_OPENAI_API_VERSION=<that deployment's own API version>``,
``AZURE_OPENAI_REASONING_MODEL=<true/false>`` -- in BOTH this module's own local ``Settings``
copy (``_settings_for_production``, for ``measure_token_budget``/``run_smoke``'s own direct
``effective_bound`` calls) and the REAL process env (``_production_env``, restoring all FOUR
vars to their exact previous value, present or absent, on exit -- success or exception --
same discipline :func:`_patched_post` already has), for EVERY Azure phase and BOTH
deployments (the baseline, ``gpt-4.1-mini``, also runs under ``LLM_PROVIDER=azure_openai`` --
correct, since that is what production's own baseline deployment actually has today; its
``effective_bound`` is unaffected either way because ``azure_openai_reasoning_model=False``
for it). Confirmed this forcing cannot bypass the cost guard or change which client answers a
call: every real call site this module's own ``evaluate_dialogues`` chain reaches
(``generation.answer_from_chunks``, ``assistant.{router.route, fast_path.
generate_chitchat_reply}``, ``assistant.memory.summarize_turn``,
``eval.judge.{judge_correctness,judge_no_claims}`` -- guardrail-fix-1/T15.21.2 removed
``replies.generate_offtopic_reply``/``.generate_abstention_reply`` from this list: neither
makes an LLM call any more) takes its ``ChatClient``
as an EXPLICIT, required parameter -- never ``rag_app.llm.make_chat_client()`` (which is the
only place ``LLM_PROVIDER`` picks between ``OllamaChat``/``AzureOpenAIChat`` at all) -- so
every one of those calls keeps going through the SAME ``AzureOpenAIChat`` instance this
module built and patched behind :func:`make_guarded_post`, baseline and candidate alike,
regardless of what this fix forces ``LLM_PROVIDER`` to for the duration of the call.

**``--show-bounds``** (:func:`show_bounds_lines`): zero env-file read, zero network call --
for EACH deployment, inside the exact SAME :func:`_production_env` the real run uses, calls
the real, fresh ``get_settings().effective_bound(base, call_type)`` for every call type this
app's call sites actually use (router/answer/groundedness/rewrite/chitchat/offtopic/
abstention/memory/judge) and prints a table. Runs from the user's own real shell with no
special env (no ``AZURE_*``, no ``LLM_PROVIDER`` needed) -- this is the no-cost, real-
environment dry check F44's rule now requires BEFORE any paid re-run: if this table's
``gpt-5-mini`` column does not already show the headroom-inclusive numbers, nothing
downstream will either, and no EUR should be spent yet.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from rag_app.agentic import REWRITE_MAX_TOKENS
from rag_app.assistant.fast_path import CHITCHAT_REPLY_MAX_TOKENS
from rag_app.assistant.memory import MEMORY_SUMMARY_MAX_TOKENS
from rag_app.assistant.router import ROUTER_MAX_TOKENS, RouterOutput, build_router_messages
from rag_app.config import Settings, get_settings
from rag_app.eval.dataset import DEFAULT_GOLDEN_SET_V2, Dialogue, load_dialogues
from rag_app.eval.judge import JUDGE_MAX_TOKENS
from rag_app.eval.metrics import compute_dialogue_metrics
from rag_app.eval.runner import evaluate_dialogues
from rag_app.generation import GROUNDEDNESS_MAX_TOKENS
from rag_app.llm import (
    AzureOpenAIChat,
    AzureReasoningBudgetExhausted,
    Message,
    _strict_json_schema,
    parse_azure_chat_response,
)

# Part 2j: the SAME response_format shape `llm.AzureOpenAIChat.chat_json` sends for a
# `RouterOutput` reply -- used by both `measure_token_budget`'s router entry and
# `measure_router_only` so this phase's measurement exercises the REAL schema-constrained
# call production makes, never a schema-free one (the root cause this part fixes).
ROUTER_RESPONSE_FORMAT: dict[str, Any] = {
    "type": "json_schema",
    "json_schema": {
        "name": "RouterOutput",
        "schema": _strict_json_schema(RouterOutput),
        "strict": True,
    },
}

REPO_ROOT = Path(__file__).resolve().parents[4]

# Part 2c (F22-class worktree bug): the env var an explicit override can use instead of --prices.
SECRAG_AZURE_PRICES_ENV = "SECRAG_AZURE_PRICES"
# The main repo clone's status/ IS the symlink into the private planning folder where the real
# azure_prices.json lives; this is the last-resort fallback resolve_prices_path() tries when run
# from a worktree (which has no status symlink of its own -- see the module docstring).
MAIN_REPO_PRICES_PATH = Path.home() / "proyectos" / "rag_app" / "status" / "azure_prices.json"


def resolve_prices_path(explicit: Path | None = None) -> Path:
    """Resolve ``azure_prices.json`` in this fixed order, returning the first candidate that
    **exists** on disk:

    1. ``explicit`` (the ``--prices`` CLI flag), if given.
    2. ``$SECRAG_AZURE_PRICES`` (the env var), if set.
    3. ``REPO_ROOT/status/azure_prices.json`` -- works when run from the main repo clone, where
       ``status/`` is the symlink into the private planning folder.
    4. ``~/proyectos/rag_app/status/azure_prices.json`` -- the main repo clone's own path,
       hard-coded as a fallback so a run from a WORKTREE (whose ``status/`` has no such symlink,
       F22-class) still finds the real file without the user passing anything.

    **Fails CLOSED**: raises :class:`FileNotFoundError` naming every path tried, in order, if
    none of them exists -- this function is always called BEFORE any Azure network call, never
    after, and never falls back to "no cost guard, proceed anyway".
    """
    candidates: list[tuple[str, Path]] = []
    if explicit is not None:
        candidates.append(("--prices", explicit))
    env_value = os.environ.get(SECRAG_AZURE_PRICES_ENV)
    if env_value:
        candidates.append((f"${SECRAG_AZURE_PRICES_ENV}", Path(env_value)))
    candidates.append(
        ("REPO_ROOT/status/azure_prices.json", REPO_ROOT / "status" / "azure_prices.json")
    )
    candidates.append(("~/proyectos/rag_app/status/azure_prices.json", MAIN_REPO_PRICES_PATH))

    for _label, candidate_path in candidates:
        if candidate_path.is_file():
            return candidate_path

    tried = "; ".join(f"{label} ({path})" for label, path in candidates)
    raise FileNotFoundError(
        "no Azure OpenAI prices file found -- refusing to proceed without a cost guard "
        f"(tried, in order: {tried})"
    )


BASELINE_DEPLOYMENT = "gpt-4.1-mini"
CANDIDATE_DEPLOYMENT = "gpt-5-mini"
# DEC-061: the migration target deployment is DataZoneStandard-only; price BOTH deployments on
# this tier so the side-by-side cost comparison matches the SKU the candidate actually runs on
# (not gpt-4.1-mini's existing GlobalStandard production deployment's own, slightly cheaper price).
PRICE_TIER = "datazone_standard"

# Documented GA (non-preview) Azure OpenAI API versions, probe order (current pinned default
# first). Sourced from this agent's training-time knowledge of Microsoft Learn's API version
# lifecycle page (cutoff: January 2026) -- a newer GA version may exist by the time this runs
# live. The live check reports the FIRST version that does not 400, not a theory about which
# "should" work (DA-14.7-migration-1).
GA_API_VERSION_PROBE_ORDER: tuple[str, ...] = (
    "2024-10-21",
    "2024-06-01",
    "2024-02-01",
)

# The "Azure subset" golden_set_v2.jsonl's dialogues eval against (status/blocks/
# 14.7-migration.md §4). No subset is defined anywhere else in code today -- per this block's own
# instructions, documented here as the first AZURE_SUBSET_SIZE dialogues in file order,
# deterministically (azure_subset()).
AZURE_SUBSET_SIZE = 30

# Crude chars/4 estimate for the INPUT side of a per-call reservation only (never the final,
# settled EUR figure) -- the same heuristic `rag_app.llm._estimate_prompt_tokens` uses for its own
# context-overflow warning, duplicated here rather than imported because that name is private to
# `rag_app.llm` and this module's declared `touches` do not include `llm.py`. Deliberately crude:
# it only sizes the WORST-CASE reservation (which the output bound already dominates -- every
# model's output price per token is several times its input price), never what gets billed.
_CHARS_PER_TOKEN_ESTIMATE = 4


def _estimate_input_tokens(messages: list[Message]) -> float:
    return sum(len(m.get("content", "")) for m in messages) / _CHARS_PER_TOKEN_ESTIMATE


_DEPLOYMENT_URL_RE = re.compile(r"/openai/deployments/([^/]+)/chat/completions")


def _deployment_from_url(url: str) -> str | None:
    """Parse the Azure deployment name out of an Azure OpenAI Chat Completions URL.

    Returns ``None`` (DA-14.7-migration-live-2e-1, part 2e) -- never raises -- when ``url``
    is not an Azure OpenAI chat-completions call at all. ``_guarded`` (below) patches the
    GLOBAL ``httpx.post`` for the duration of phase (c)'s real pipeline run, which also
    calls Ollama's own ``/api/embed`` endpoint for retrieval (``OllamaEmbedder.embed``,
    always local/free regardless of ``LLM_PROVIDER`` -- embeddings and chat are independent
    settings) and any other non-Azure endpoint a future call site might add. This function
    used to raise a bare ``RuntimeError`` for exactly that case, which the FIRST real user
    run hit: the cost guard refused to "identify the deployment" for a plain Ollama
    embedding call, an unhandled ``RuntimeError`` propagated out of the whole script, and
    every phase's results (including the already-finished smoke/token-budget phases) were
    lost. ``None`` lets :func:`_guarded` recognise "not my concern" and pass the call
    straight through, unreserved -- this cost guard only ever tracks Azure OpenAI chat
    spend, never a local Ollama call's (zero) cost. Never returns or logs ``url`` itself
    (only the deployment NAME, never a secret) when it *does* match."""
    match = _DEPLOYMENT_URL_RE.search(url)
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# Cost guard
# ---------------------------------------------------------------------------


class CostCapExceeded(RuntimeError):
    """Raised by :meth:`CostGuard.reserve` BEFORE any call is made -- no partial charge, no
    call happens once this is raised."""


# --- Diagnostics (part 2e) --------------------------------------------------------------
#
# Every error recorded anywhere in this module goes through these two helpers, so the shape
# is uniform and the no-secrets discipline is enforced in exactly one place rather than
# re-implemented at every call site.

# Exception types THIS module (or rag_app.llm, on its behalf) raises itself, from fixed,
# hard-coded literal text that never interpolates a request/response body, an endpoint or a
# key -- the only exception types whose own ``str()`` is ever safe to surface (DA-14.7-
# migration-live-2a-2's rule, extended in part 2e: never ``str()`` of a THIRD-PARTY exception
# such as ``httpx.HTTPStatusError``, whose ``__str__`` embeds the live request URL).
_SAFE_MESSAGE_EXCEPTION_TYPES: tuple[type[BaseException], ...] = (
    CostCapExceeded,  # .__str__ is hand-built from phase/model/EUR floats only, see below
    AzureReasoningBudgetExhausted,  # fixed literal text, see rag_app.llm
)


# DEBT-069 (3): the Azure error `code` field is attacker/service-controlled text embedded in a
# response body -- cap it defensively before it is ever logged/printed/written to results.json,
# rather than trusting Azure to always send a short, enum-like string.
_AZURE_ERROR_CODE_MAX_LEN = 64
_AZURE_ERROR_CODE_RE = re.compile(r"[^A-Za-z0-9_.-]")


def _azure_error_code(response: httpx.Response | None) -> str | None:
    """Extract ONLY the Azure error ``code`` field (a short, enum-like string such as
    ``"unsupported_parameter"``/``"content_filter"``) from a non-2xx response body -- never
    the ``message`` field (which can echo request content back) and never the raw body.
    Returns ``None`` for any shape this does not recognise (never raises).

    DEBT-069 (3) fix (part 2g): the raw string is capped to
    :data:`_AZURE_ERROR_CODE_MAX_LEN` characters and any character outside
    ``[A-Za-z0-9_.-]`` is stripped -- Azure's own error codes are always short, enum-like
    identifiers, but the field is still attacker/service-controlled response text; this keeps
    a malformed or hostile value from ever reaching a log line or ``results.json`` unbounded or
    with control characters."""
    if response is None:
        return None
    try:
        data = response.json()
    except Exception:  # noqa: BLE001 - a malformed/non-JSON error body is simply "no code"
        return None
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if not isinstance(code, str):
        return None
    cleaned = _AZURE_ERROR_CODE_RE.sub("", code)[:_AZURE_ERROR_CODE_MAX_LEN]
    return cleaned or None


def _diagnostic_info(exc: BaseException) -> dict[str, Any]:
    """The ONLY facts ever recorded about a caught exception, anywhere in this module (part
    2e, used by every phase AND by ``main()``'s last-resort handler): exception class name,
    HTTP status code (if the exception carries an ``httpx.Response``), the Azure error
    ``code`` field (never ``message``), the ``call_type`` the failing call was tagged with
    (part 2g, B.3 -- ``rag_app.llm._tag_call_type``, ``None`` if the exception was never tagged,
    e.g. a cost-guard-raised :class:`CostCapExceeded`), and -- ONLY for the explicitly
    allow-listed exception types above, built by THIS module from safe constants -- that
    exception's own message text. Never ``str(exc)`` for anything else (a third-party
    exception's ``__str__`` can embed the live endpoint, e.g. ``httpx.HTTPStatusError``), and
    never a traceback."""
    response = getattr(exc, "response", None)
    status_code = getattr(response, "status_code", None) if response is not None else None
    info: dict[str, Any] = {
        "exception_class": type(exc).__name__,
        "status_code": status_code,
        "error_code": _azure_error_code(response),
        "call_type": exc.__dict__.get("call_type"),
    }
    if isinstance(exc, _SAFE_MESSAGE_EXCEPTION_TYPES):
        info["message"] = str(exc)
    return info


@dataclass
class CostGuard:
    """Tracks EUR spent (estimated, then settled to real usage) this run and refuses to let it
    exceed ``max_eur``.

    ``reserve()`` must be called before every SINGLE Azure OpenAI call (never once for a whole
    phase or deployment, DA-14.7-migration-live-2a-1) with that one call's real worst-case output
    bound; it estimates the EUR cost from ``prices`` (never from a live call), and either commits
    the estimate to ``spent_eur`` and returns the log entry, or raises :class:`CostCapExceeded`
    with the running total left untouched. ``settle()`` then trues up that same entry to the real
    usage the response reported once the call completes (or to zero if it failed). Both methods
    hold ``self._lock`` for their whole body: every phase in this module calls Azure strictly
    sequentially today, so this is defensive insurance for a concurrent caller that does not exist
    yet, not a currently-exercised code path.
    """

    prices: dict[str, Any]
    max_eur: float
    spent_eur: float = 0.0
    log: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @classmethod
    def from_file(cls, max_eur: float, path: Path) -> CostGuard:
        """``path`` must already be a RESOLVED, existing path (see :func:`resolve_prices_path`)
        -- this method itself still fails closed with a plain, unambiguous
        ``FileNotFoundError``/``JSONDecodeError`` if ``path`` turns out not to be readable, but
        callers should resolve the path first so the error message names every path tried, not
        just the one that was finally passed in."""
        return cls(prices=json.loads(path.read_text(encoding="utf-8")), max_eur=max_eur)

    def estimate(self, *, model: str, tokens_in: float, tokens_out: float) -> dict[str, Any]:
        """EUR estimate for ``tokens_in``/``tokens_out`` against ``model``'s
        :data:`PRICE_TIER` price row in ``status/azure_prices.json["openai"]["models"]``.
        Never makes a network call; never reads a live usage figure."""
        models = self.prices.get("openai", {}).get("models", {})
        if model not in models:
            raise CostCapExceeded(
                f"unknown openai model {model!r} in prices file; known: {sorted(models)}"
            )
        cfg = models[model].get(PRICE_TIER)
        if cfg is None:
            raise CostCapExceeded(f"no {PRICE_TIER!r} price row for model {model!r}")
        usd = (tokens_in / 1_000_000.0) * cfg["input_per_1m_usd"] + (
            tokens_out / 1_000_000.0
        ) * cfg["output_per_1m_usd"]
        eur = usd * self.prices["fx_usd_to_eur"]
        return {
            "model": model,
            "tier": PRICE_TIER,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "eur": round(eur, 6),
        }

    def reserve(
        self, phase: str, *, model: str, tokens_in: float, tokens_out: float
    ) -> dict[str, Any]:
        """Estimate BEFORE the call -- for exactly ONE call, never a whole phase/deployment.
        Raises :class:`CostCapExceeded` (no call made, ``spent_eur`` unchanged) if committing
        this estimate would push the running total over ``max_eur``; otherwise commits it and
        returns the log entry (also appended to ``self.log``) that :meth:`settle` later mutates
        in place."""
        with self._lock:
            estimate = self.estimate(model=model, tokens_in=tokens_in, tokens_out=tokens_out)
            projected = self.spent_eur + estimate["eur"]
            if projected > self.max_eur:
                raise CostCapExceeded(
                    f"{phase}: projected EUR {projected:.4f} would exceed --max-eur "
                    f"{self.max_eur:.4f} (already spent {self.spent_eur:.4f} + this "
                    f"reservation's estimate {estimate['eur']:.4f} for {model}); no call made"
                )
            self.spent_eur = projected
            entry = {"phase": phase, **estimate, "running_total_eur": round(self.spent_eur, 6)}
            self.log.append(entry)
            return entry

    def settle(
        self, entry: dict[str, Any], *, tokens_in: float, tokens_out: float
    ) -> dict[str, Any]:
        """True up ``entry`` (the exact dict :meth:`reserve` returned for ONE call) to the REAL
        ``tokens_in``/``tokens_out`` that call used -- reasoning tokens counted as part of
        ``tokens_out`` (Azure's own ``completion_tokens`` already includes them). Adjusts
        ``spent_eur`` by the DIFFERENCE between the real cost and the worst-case estimate already
        committed -- never raises :class:`CostCapExceeded` here: the call already happened and
        cannot be undone, so a response that genuinely used more than its own worst-case bound
        (should not happen -- the bound IS the ceiling Azure was told not to exceed) simply grows
        ``spent_eur`` past ``max_eur``, visible in the next ``reserve()``'s own check, rather than
        being silently hidden."""
        with self._lock:
            actual = self.estimate(model=entry["model"], tokens_in=tokens_in, tokens_out=tokens_out)
            self.spent_eur = round(self.spent_eur + actual["eur"] - entry["eur"], 6)
            entry["actual_tokens_in"] = tokens_in
            entry["actual_tokens_out"] = tokens_out
            entry["actual_eur"] = actual["eur"]
            entry["running_total_eur"] = self.spent_eur
            return entry


# ---------------------------------------------------------------------------
# Pacing + bounded retry (part 2g, B.2): the user's 3rd real run hit 19 HTTP 429s across both
# deployments (13/30 gpt-4.1-mini dialogues, 6/30 gpt-5-mini) -- a single fixed-backoff retry
# (the old ``_call_with_single_retry``) is not enough when the deployment's own capacity is
# simply too small for this run's call rate. Two independent mechanisms, both per deployment:
#
# 1. **Proactive pacing** (:class:`_DeploymentPacer`): BEFORE a call, if this deployment's
#    estimated remaining per-minute token budget would not cover this call's own worst-case
#    bound, sleep until the next minute window instead of firing and hoping. Budget defaults
#    to :data:`DEFAULT_TOKENS_PER_MINUTE` (10_000 -- Azure's own "10 capacity units ~= 10K
#    tokens/min" for this SKU) until a REAL response reports ``x-ratelimit-remaining-tokens``/
#    ``x-ratelimit-remaining-requests``, which then replaces the estimate with Azure's own
#    number for the rest of that window (closer to the truth than our own running count).
# 2. **Reactive 429 retry** (:func:`_call_with_bounded_retries`): up to
#    :data:`MAX_RETRIES_ON_429` retries (unchanged default backoff if neither header is
#    present), waiting the time Azure's own ``retry-after``/``retry-after-ms`` response header
#    indicates when present (:func:`_retry_after_seconds`) rather than a fixed guess. Each
#    attempt is its OWN reservation/settlement (``_attempt`` inside :func:`make_guarded_post`,
#    called fresh on every retry) -- never double-counted, same discipline the single-retry
#    version always had.
# ---------------------------------------------------------------------------

DEFAULT_TOKENS_PER_MINUTE = 10_000.0
_RATE_WINDOW_S = 60.0
MAX_RETRIES_ON_429 = 3
_DEFAULT_RETRY_BACKOFF_S = 2.0

_RATELIMIT_REMAINING_REQUESTS_HEADER = "x-ratelimit-remaining-requests"
_RATELIMIT_REMAINING_TOKENS_HEADER = "x-ratelimit-remaining-tokens"
_RETRY_AFTER_HEADER = "retry-after"
_RETRY_AFTER_MS_HEADER = "retry-after-ms"


def _header_float(response: httpx.Response, header: str) -> float | None:
    """Parse ``header`` as a float, or ``None`` if absent/unparseable. Never raises."""
    value = response.headers.get(header)
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _retry_after_seconds(response: httpx.Response, *, default: float) -> float:
    """``retry-after-ms`` (higher precision) wins over ``retry-after`` (whole seconds); falls
    back to ``default`` when the response carries neither (or neither parses as a number).
    Never raises, never negative."""
    ms = _header_float(response, _RETRY_AFTER_MS_HEADER)
    if ms is not None:
        return max(0.0, ms / 1000.0)
    seconds = _header_float(response, _RETRY_AFTER_HEADER)
    if seconds is not None:
        return max(0.0, seconds)
    return default


@dataclass
class _DeploymentPacer:
    """Per-deployment token-bucket pacing (one instance per deployment, kept for the whole
    life of one :func:`make_guarded_post` closure -- see its own docstring). Sleeps BEFORE a
    call that would exceed this window's remaining budget, never after; a call that fits is
    never delayed."""

    tokens_per_minute: float = DEFAULT_TOKENS_PER_MINUTE
    _window_start: float = field(default_factory=time.monotonic, repr=False)
    _tokens_used: float = field(default=0.0, repr=False)
    _last_remaining_tokens: float | None = field(default=None, repr=False)
    _last_remaining_requests: float | None = field(default=None, repr=False)

    def wait_before_call(self, worst_case_tokens: float, *, sleep: Callable[[float], None]) -> None:
        now = time.monotonic()
        elapsed = now - self._window_start
        if elapsed >= _RATE_WINDOW_S:
            self._reset_window(now)
            elapsed = 0.0
        # Azure's own last-reported remaining budget (if this window has seen a real response)
        # is more accurate than our own running estimate -- prefer it when available.
        tokens_budget_left = (
            self._last_remaining_tokens
            if self._last_remaining_tokens is not None
            else self.tokens_per_minute - self._tokens_used
        )
        out_of_requests = (
            self._last_remaining_requests is not None and self._last_remaining_requests <= 0
        )
        if worst_case_tokens > tokens_budget_left or out_of_requests:
            wait_s = _RATE_WINDOW_S - elapsed
            if wait_s > 0:
                sleep(wait_s)
            self._reset_window(time.monotonic())
        self._tokens_used += worst_case_tokens

    def observe_response(self, response: httpx.Response) -> None:
        """Read Azure's own rate-limit headers (when present) so the NEXT call in this same
        window paces off the real remaining budget instead of our own estimate. Never raises
        on a response with neither header (most fakes in tests, and any non-Azure SKU that
        does not emit them)."""
        remaining_tokens = _header_float(response, _RATELIMIT_REMAINING_TOKENS_HEADER)
        if remaining_tokens is not None:
            self._last_remaining_tokens = remaining_tokens
        remaining_requests = _header_float(response, _RATELIMIT_REMAINING_REQUESTS_HEADER)
        if remaining_requests is not None:
            self._last_remaining_requests = remaining_requests

    def _reset_window(self, now: float) -> None:
        self._window_start = now
        self._tokens_used = 0.0
        self._last_remaining_tokens = None
        self._last_remaining_requests = None


def _call_with_bounded_retries(
    fn: Callable[[], httpx.Response], *, max_retries: int = MAX_RETRIES_ON_429
) -> httpx.Response:
    """Up to ``max_retries`` retries, only on HTTP 429 (part 2g -- replaces the old
    ``_call_with_single_retry``'s single fixed retry). Waits the time Azure's own
    ``retry-after``/``retry-after-ms`` header indicates (:func:`_retry_after_seconds`) before
    each retry, falling back to a short growing backoff when neither header is present. A
    429 past ``max_retries`` (or any other error) propagates -- never a silent infinite loop."""
    attempt = 0
    while True:
        try:
            return fn()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 429 or attempt >= max_retries:
                raise
            wait_s = _retry_after_seconds(
                exc.response, default=_DEFAULT_RETRY_BACKOFF_S * (attempt + 1)
            )
            time.sleep(wait_s)
            attempt += 1


def make_guarded_post(
    cost_guard: CostGuard,
    phase: str,
    *,
    azure_endpoint: str,
    post: Callable[..., httpx.Response] | None = None,
) -> Callable[..., httpx.Response]:
    """Return a drop-in replacement for ``httpx.post`` that reserves (and later settles) its OWN
    PER-CALL worst case from ``cost_guard`` around every single request it makes (DA-14.7-
    migration-live-2a-1) -- never a flat estimate for a whole phase or deployment. Also paces
    and bounded-retries each deployment's calls (part 2g, B.2 -- see the module-level pacing
    section above these two helpers).

    ``post`` (default ``None``) is resolved to the real ``httpx.post`` ONCE, right here, at
    construction time -- deliberately NOT a dynamic per-call lookup like
    :func:`probe_api_versions`'s own ``post`` parameter: the returned function is meant to be
    installed as the NEW value of ``httpx.post`` (see :func:`_patched_post`), so a dynamic
    ``httpx.post`` lookup inside the closure would recurse into itself. Resolving eagerly here,
    before any patching happens, captures the real (or test-faked, if a test already
    monkeypatched ``httpx.post`` before calling this function) underlying caller correctly.

    The returned function never calls ``raise_for_status()`` itself for a NON-429 error: it
    returns the raw ``Response`` so callers that inspect ``status_code`` manually
    (:func:`probe_api_versions`) see exactly what they already expect; callers that call
    ``raise_for_status()`` themselves (:class:`AzureOpenAIChat`, :func:`_raw_reasoning_chat_call`)
    still get the same exception they always did. A 429 IS raised here (as
    ``httpx.HTTPStatusError``) so :func:`_call_with_bounded_retries` can retry it with the cost
    guard settled-then-re-reserved correctly (see the module docstring's point 4).

    Refuses (``RuntimeError``, before any reservation) a call whose body carries no
    ``max_completion_tokens``/``max_tokens`` -- there would be no worst case to reserve against,
    which would silently bypass the cost guard entirely.

    **Passes straight through, unreserved** (DA-14.7-migration-live-2e-1, part 2e) a call whose
    URL is not an Azure OpenAI chat-completions call (:func:`_deployment_from_url` returns
    ``None``) AND whose host differs from ``azure_endpoint``'s own host -- this guard only
    prices Azure OpenAI chat spend; a local Ollama embeddings call made through the SAME
    globally-patched ``httpx.post`` while phase (c)'s real pipeline runs (see
    :func:`_patched_post`) is not this guard's concern and must never be refused.

    **DEBT-069 (1) fix (part 2g):** a call whose URL is NOT a recognised chat-completions call
    (``_deployment_from_url`` returns ``None``) but whose HOST IS ``azure_endpoint``'s own host
    (e.g. a future ``/openai/responses``/``/openai/v1/...`` Azure OpenAI path shape this guard
    does not parse yet) is now REFUSED (``RuntimeError``, before any call) rather than passed
    through unpriced -- an unrecognised Azure-host call must never silently bypass the cost
    guard. Only a genuinely DIFFERENT host (the local Ollama case above) passes through.
    """
    real_post = post if post is not None else httpx.post
    azure_host = urlparse(azure_endpoint).hostname if azure_endpoint else None
    pacers: dict[str, _DeploymentPacer] = {}

    def _guarded(
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: dict[str, Any] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        body = json or {}
        deployment = _deployment_from_url(url)
        if deployment is None:
            url_host = urlparse(url).hostname
            if azure_host is not None and url_host == azure_host:
                # DEBT-069 (1): same host as the Azure endpoint, but not a shape this guard
                # knows how to price -- refuse rather than let it bypass the cost guard.
                raise RuntimeError(
                    f"{phase}: refusing an unpriceable call to the Azure endpoint host "
                    f"({url_host!r}) -- no cost guard would ever see it (DEBT-069 (1))"
                )
            # A genuinely different host (e.g. Ollama's own /api/embed during phase (c)'s real
            # retrieval) -- not this guard's concern; pass straight through.
            return real_post(url, headers=headers, json=json, timeout=timeout, **kwargs)
        max_out = body.get("max_completion_tokens", body.get("max_tokens"))
        if max_out is None:
            raise RuntimeError(
                f"{phase}: refusing an Azure call with no max_tokens/max_completion_tokens -- "
                "there is no worst case to reserve against (DA-14.7-migration-live-2a-1)"
            )
        tokens_in = _estimate_input_tokens(body.get("messages", []))
        pacer = pacers.setdefault(deployment, _DeploymentPacer())

        def _attempt() -> httpx.Response:
            # Reserve FIRST (cheap, synchronous, may raise CostCapExceeded immediately with no
            # sleep) -- pacing only ever delays a call the cost guard has already approved.
            reservation = cost_guard.reserve(
                phase, model=deployment, tokens_in=tokens_in, tokens_out=float(max_out)
            )
            pacer.wait_before_call(float(max_out), sleep=time.sleep)
            try:
                response = real_post(url, headers=headers, json=json, timeout=timeout, **kwargs)
            except httpx.HTTPError:
                cost_guard.settle(reservation, tokens_in=0.0, tokens_out=0.0)
                raise
            pacer.observe_response(response)
            if response.status_code == 429:
                cost_guard.settle(reservation, tokens_in=0.0, tokens_out=0.0)
                raise httpx.HTTPStatusError(
                    "429 Too Many Requests", request=response.request, response=response
                )
            if response.status_code >= 400:
                cost_guard.settle(reservation, tokens_in=0.0, tokens_out=0.0)
                return response
            try:
                usage = response.json().get("usage") or {}
                actual_in = float(usage.get("prompt_tokens", tokens_in))
                actual_out = float(usage.get("completion_tokens", max_out))
            except Exception:  # noqa: BLE001 - a malformed/missing usage body never blocks settle
                actual_in, actual_out = tokens_in, float(max_out)
            cost_guard.settle(reservation, tokens_in=actual_in, tokens_out=actual_out)
            return response

        response: httpx.Response = _call_with_bounded_retries(_attempt)
        return response

    return _guarded


@contextlib.contextmanager
def _patched_post(guarded: Callable[..., httpx.Response]) -> Any:
    """Temporarily replace the GLOBAL ``httpx.post`` with ``guarded`` so every call any code this
    process runs makes during the ``with`` block -- regardless of which function/module issued
    it -- goes through the per-call cost guard first. Restores the exact previous value on exit
    (success or exception), so nothing outside this block, no other test, and no later phase is
    ever affected. Only used around phase (a)/(c)'s calls, which go through
    :class:`AzureOpenAIChat` (no ``post=`` injection point of its own); phase (b) passes
    ``make_guarded_post``'s result as its own explicit ``post=`` argument instead."""
    original = httpx.post
    httpx.post = guarded
    try:
        yield
    finally:
        httpx.post = original


# Part 2i (F44): the FOUR env var names `Settings` reads (pydantic-settings' default
# case-insensitive env-name-from-field-name mapping) that together make `get_settings()` see
# the EXACT production post-switch configuration for one deployment -- the real deployment
# switch sets all four; this module mirrors them for the duration of a candidate/baseline
# call, never beyond. `AZURE_OPENAI_REASONING_MODEL` alone (part 2h) was not enough: F44 found
# `Settings.effective_bound` ALSO gates on `llm_provider == "azure_openai"`, which stayed at
# the user's own shell's dev default (`"ollama"`) the whole time.
_LLM_PROVIDER_ENV_VAR = "LLM_PROVIDER"
_DEPLOYMENT_ENV_VAR = "AZURE_OPENAI_DEPLOYMENT"
_API_VERSION_ENV_VAR = "AZURE_OPENAI_API_VERSION"
_REASONING_MODEL_ENV_VAR = "AZURE_OPENAI_REASONING_MODEL"
_PRODUCTION_ENV_VARS = (
    _LLM_PROVIDER_ENV_VAR,
    _DEPLOYMENT_ENV_VAR,
    _API_VERSION_ENV_VAR,
    _REASONING_MODEL_ENV_VAR,
)


def _settings_for_production(
    settings: Settings, *, deployment: str, api_version: str, reasoning: bool
) -> Settings:
    """Part 2i (F44): a copy of ``settings`` with ``llm_provider`` forced to ``"azure_openai"``,
    ``azure_openai_deployment``/``azure_openai_api_version`` forced to ``deployment``/
    ``api_version``, and ``azure_openai_reasoning_model`` forced to ``reasoning`` -- every OTHER
    field (endpoint/api_key/...) stays exactly what the caller's own ``settings`` already has.
    Used for this MODULE's own direct ``settings.effective_bound(...)`` calls
    (``measure_token_budget``, ``run_smoke``'s ``_smoke_bound``) so they compute the SAME bound
    the deployment under test would actually get in production, regardless of what this shell's
    own ``LLM_PROVIDER``/``AZURE_OPENAI_REASONING_MODEL`` happen to be set to right now (the F44
    bug: ``LLM_PROVIDER`` is ``"ollama"``, ``Settings``' own dev default, until the real
    production switch -- part 2h forced the SECOND condition alone and missed this one). Never
    re-reads the environment (a fresh ``get_settings()`` would lose any constructor-level
    override a caller/test made, e.g. a fake endpoint) -- a pure, local ``model_copy``."""
    return settings.model_copy(
        update={
            "llm_provider": "azure_openai",
            "azure_openai_deployment": deployment,
            "azure_openai_api_version": api_version,
            "azure_openai_reasoning_model": reasoning,
        }
    )


@contextlib.contextmanager
def _production_env(*, deployment: str, api_version: str, reasoning: bool) -> Any:
    """Part 2i (F44): temporarily set ALL FOUR :data:`_PRODUCTION_ENV_VARS` in the REAL process
    environment to the production post-switch values for ``deployment``, for the duration of
    the ``with`` block -- restores each one's exact previous value (present or absent)
    independently on exit, success or exception, same discipline as :func:`_patched_post`.

    Unlike :func:`_settings_for_production` (a local copy this module's own code reads), this
    is what makes the REAL pipeline (``evaluate_dialogues`` -> ``generation.py``/
    ``assistant/{router,fast_path,memory,replies}.py``/``eval/judge.py``) see the right values:
    every one of those modules calls its OWN fresh ``rag_app.config.get_settings()`` (never
    cached -- ``get_settings()`` is a plain ``Settings()`` constructor call, re-reading the
    environment every time, verified by
    ``test_get_settings_is_never_cached_so_an_env_override_is_never_leaked_between_deployments``)
    with no settings-injection point of its own, so these env vars are the only lever this
    module has to make every one of THEIR ``get_settings()`` calls agree with the
    ``AzureOpenAIChat`` client this module itself built for ``deployment``. Forcing
    ``LLM_PROVIDER=azure_openai`` for the BASELINE deployment too is correct, not an
    over-reach: production's own baseline deployment already runs under
    ``LLM_PROVIDER=azure_openai`` today (its ``effective_bound`` is unaffected either way,
    since ``azure_openai_reasoning_model=False`` for it) -- see the module docstring's "Part 2i"
    section for why this cannot change which client answers any call (every real call site this
    module's ``evaluate_dialogues`` chain reaches takes its ``ChatClient`` as an explicit,
    required parameter, never ``rag_app.llm.make_chat_client()``). Wrapping each deployment's
    own call (never left set across the baseline/candidate boundary) is what "restored
    afterwards for the baseline" means in this block's instructions."""
    originals = {name: os.environ.get(name) for name in _PRODUCTION_ENV_VARS}
    os.environ[_LLM_PROVIDER_ENV_VAR] = "azure_openai"
    os.environ[_DEPLOYMENT_ENV_VAR] = deployment
    os.environ[_API_VERSION_ENV_VAR] = api_version
    os.environ[_REASONING_MODEL_ENV_VAR] = "true" if reasoning else "false"
    try:
        yield
    finally:
        for name, original in originals.items():
            if original is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = original


# ---------------------------------------------------------------------------
# Phase (a): smoke + API-version probe
# ---------------------------------------------------------------------------


class _SmokeSchema(BaseModel):
    ok: bool


def _azure_url(endpoint: str, deployment: str, api_version: str) -> str:
    base = endpoint.rstrip("/")
    return f"{base}/openai/deployments/{deployment}/chat/completions?api-version={api_version}"


def _azure_headers(api_key: str) -> dict[str, str]:
    return {"api-key": api_key, "Content-Type": "application/json"}


def probe_api_versions(
    *,
    endpoint: str,
    api_key: str,
    deployment: str,
    candidates: tuple[str, ...] = GA_API_VERSION_PROBE_ORDER,
    post: Callable[..., httpx.Response] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Try each candidate API version (reasoning-model request shape: ``max_completion_tokens``,
    no ``temperature``) against ``deployment`` in order; return ``(first_working_version,
    attempts)``. ``attempts`` records only ``api_version``/``status_code``/``error_type`` per
    try -- never a response body. Raises ``RuntimeError`` (with the same sanitised attempts list)
    if every candidate fails.

    ``post`` defaults to ``None`` (resolved to ``httpx.post`` INSIDE the loop, not as a bound
    default-argument value) so a test's ``monkeypatch.setattr(module.httpx, "post", fake_post)``
    -- the same pattern every other test in this codebase uses -- takes effect here too; a bound
    default (``post: Callable = httpx.post``) would freeze the reference to whatever ``httpx.post``
    was at import time, before any monkeypatch exists. Callers running this through the cost
    guard (:func:`run_smoke`) pass the guarded post explicitly."""
    attempts: list[dict[str, Any]] = []
    body = {"messages": [{"role": "user", "content": "ping"}], "max_completion_tokens": 16}
    caller = post or httpx.post
    for version in candidates:
        url = _azure_url(endpoint, deployment, version)
        try:
            response = caller(url, headers=_azure_headers(api_key), json=body, timeout=30)
        except httpx.HTTPError as exc:
            attempts.append(
                {"api_version": version, "status_code": None, "error_type": type(exc).__name__}
            )
            continue
        if response.status_code < 400:
            attempts.append(
                {"api_version": version, "status_code": response.status_code, "error_type": None}
            )
            return version, attempts
        attempts.append(
            {
                "api_version": version,
                "status_code": response.status_code,
                "error_type": "HTTPStatusError",
            }
        )
    raise RuntimeError(f"no candidate API version succeeded for {deployment!r}: {attempts}")


# Non-reasoning smoke bounds (gpt-4.1-mini): tiny, unchanged since part 2b -- this deployment
# has no hidden reasoning tokens to absorb.
SMOKE_MAX_TOKENS = 16
SMOKE_JSON_MAX_TOKENS = 32
# Reasoning smoke bound floor (DA-14.7-migration-live-2e-2): the FIRST real user run showed
# SMOKE_JSON_MAX_TOKENS=32 was entirely consumed by gpt-5-mini's hidden reasoning tokens before
# any visible content was produced (empty content, finish_reason="length", two JSONDecodeErrors
# then a silent fallback) -- a reasoning deployment needs a much bigger bound even for a
# one-word smoke reply. Never smaller than this floor -- cheap at either model's price,
# generous enough to leave room for the hidden reasoning tokens a trivial prompt still spends.
SMOKE_MAX_TOKENS_REASONING_MIN = 1024


def _smoke_bound(settings: Settings, *, reasoning: bool, non_reasoning_bound: int) -> int:
    """Part 2g: never smaller than :data:`SMOKE_MAX_TOKENS_REASONING_MIN`, and never smaller
    than ``settings.effective_bound(non_reasoning_bound, "smoke")`` either (the SAME headroom
    helper every real call site now uses, config.py) -- replaces the removed
    ``azure_openai_reasoning_groundedness_max_tokens`` field this used to read directly."""
    if not reasoning:
        return non_reasoning_bound
    return max(
        SMOKE_MAX_TOKENS_REASONING_MIN, settings.effective_bound(non_reasoning_bound, "smoke")
    )


def run_smoke(
    settings: Settings, cost_guard: CostGuard, *, skip_baseline: bool = False
) -> dict[str, Any]:
    """Phase (a): one ``chat`` + one ``chat_json`` call against each deployment. Each call
    reserves (and settles) its OWN worst case from ``cost_guard`` -- via :func:`make_guarded_post`
    patched into the global ``httpx.post`` for the duration of this call -- instead of one flat
    estimate shared by both calls (DA-14.7-migration-live-2a-1).

    DA-14.7-migration-live-2e-2 fix: the reasoning deployment's ``chat``/``chat_json`` calls now
    use :func:`_smoke_bound` (>= 1024, never the tiny 16/32 non-reasoning bound) -- and a response
    whose hidden reasoning tokens STILL exhaust that bound (``AzureReasoningBudgetExhausted``,
    ``rag_app.llm``) is recorded as a distinct, explicit ``"reasoning_budget_exhausted"`` error
    type rather than surfacing as an opaque JSON-decode failure (or, for ``chat_json``, being
    silently swallowed by its own retry+fallback and wrongly reported as ``chat_json_ok=True``).

    Part 2h/2i fix: ``_smoke_bound`` is now fed :func:`_settings_for_production` (not the raw,
    env-sourced ``settings``) so its own ``effective_bound`` call sees the SAME ``llm_provider``/
    ``azure_openai_deployment``/``azure_openai_api_version``/``azure_openai_reasoning_model`` the
    deployment actually under test has, not whatever the user's own shell/.env happens to be set
    to right now (F44: part 2h forced only the last of those four). ``skip_baseline``
    (``--candidate-only``, part 2h) runs only :data:`CANDIDATE_DEPLOYMENT` -- the returned dict
    then has no :data:`BASELINE_DEPLOYMENT` key at all (never a placeholder/zeroed entry)."""
    results: dict[str, Any] = {}
    deployments = (
        ((CANDIDATE_DEPLOYMENT, True),)
        if skip_baseline
        else ((BASELINE_DEPLOYMENT, False), (CANDIDATE_DEPLOYMENT, True))
    )
    for deployment, reasoning in deployments:
        chat = AzureOpenAIChat(
            endpoint=settings.azure_openai_endpoint,
            api_key=settings.azure_openai_api_key,
            deployment=deployment,
            reasoning_model=reasoning,
        )
        effective_settings = _settings_for_production(
            settings, deployment=deployment, api_version=chat.api_version, reasoning=reasoning
        )
        entry: dict[str, Any] = {"deployment": deployment, "reasoning_model": reasoning}
        guarded_post = make_guarded_post(
            cost_guard, "smoke", azure_endpoint=settings.azure_openai_endpoint
        )
        chat_bound = _smoke_bound(
            effective_settings, reasoning=reasoning, non_reasoning_bound=SMOKE_MAX_TOKENS
        )
        json_bound = _smoke_bound(
            effective_settings, reasoning=reasoning, non_reasoning_bound=SMOKE_JSON_MAX_TOKENS
        )

        with _patched_post(guarded_post):
            try:
                # `chat` default param binds THIS iteration's value explicitly (flake8-bugbear
                # B023: a closure over a loop variable without this would read whatever `chat` is
                # by the time the function actually runs -- harmless here since the call happens
                # synchronously in the same iteration, but explicit is safer and silences the
                # otherwise-valid-in-general lint).
                def _call_chat(chat: AzureOpenAIChat = chat, bound: int = chat_bound) -> str:
                    return chat.chat(
                        [{"role": "user", "content": "Reply with the single word: ok"}],
                        max_tokens=bound,
                        call_type="smoke",
                    )

                _call_chat()
                entry["chat_ok"] = True
                entry["api_version"] = chat.api_version
            except httpx.HTTPStatusError as exc:
                entry["chat_ok"] = False
                info = _diagnostic_info(exc)
                entry["chat_status_code"] = info["status_code"]
                entry["chat_error_type"] = info["exception_class"]
                entry["chat_error_code"] = info["error_code"]
                if reasoning and exc.response.status_code == 400:
                    try:
                        version, attempts = probe_api_versions(
                            endpoint=chat.endpoint,
                            api_key=chat.api_key,
                            deployment=deployment,
                            post=guarded_post,
                        )
                        entry["api_version_probe"] = attempts
                        entry["api_version_recommended"] = version
                    except CostCapExceeded:
                        raise
                    except RuntimeError as probe_exc:
                        entry["api_version_probe_failed"] = str(probe_exc)
            except AzureReasoningBudgetExhausted:
                # Distinct from a generic ValueError (DA-14.7-migration-live-2e-2): the call
                # succeeded on the wire, but the reasoning deployment's hidden tokens consumed
                # the whole `chat_bound` before any visible content -- raise the bound further.
                entry["chat_ok"] = False
                entry["chat_error_type"] = "reasoning_budget_exhausted"
                entry["chat_bound_used"] = chat_bound
            except (httpx.HTTPError, ValueError) as exc:
                entry["chat_ok"] = False
                entry["chat_error_type"] = _diagnostic_info(exc)["exception_class"]

            try:
                # DEBT-069 (2) fix (part 2g): chat_json() now ABSORBS
                # AzureReasoningBudgetExhausted into its own validate/retry/fallback contract
                # (rag_app.llm) instead of raising it -- it can no longer be caught here. The
                # SAME sentinel-identity check memory.summarize_turn already uses
                # (`result is fallback`) tells a genuine "ok": true reply apart from a silent
                # fallback, so this smoke check still reports "reasoning budget exhausted"
                # distinctly rather than a false-positive `chat_json_ok=True`.
                smoke_fallback = _SmokeSchema(ok=False)

                def _call_chat_json(
                    chat: AzureOpenAIChat = chat,
                    bound: int = json_bound,
                    fallback: _SmokeSchema = smoke_fallback,
                ) -> _SmokeSchema:
                    return chat.chat_json(
                        [{"role": "user", "content": 'Reply with JSON {"ok": true}.'}],
                        _SmokeSchema,
                        fallback=fallback,
                        max_tokens=bound,
                        call_type="smoke",
                    )

                result = _call_chat_json()
                if result is smoke_fallback and reasoning:
                    # Only the reasoning deployment can hit this (DEBT-069 (2): the exception is
                    # gated on reasoning_model) -- the non-reasoning path's fallback is a
                    # genuine invalid-JSON case, left to the generic error path below.
                    entry["chat_json_ok"] = False
                    entry["chat_json_error_type"] = "reasoning_budget_exhausted"
                    entry["chat_json_bound_used"] = json_bound
                else:
                    entry["chat_json_ok"] = True
            except httpx.HTTPStatusError as exc:
                entry["chat_json_ok"] = False
                info = _diagnostic_info(exc)
                entry["chat_json_status_code"] = info["status_code"]
                entry["chat_json_error_type"] = info["exception_class"]
                entry["chat_json_error_code"] = info["error_code"]
            except (httpx.HTTPError, ValueError) as exc:
                entry["chat_json_ok"] = False
                entry["chat_json_error_type"] = _diagnostic_info(exc)["exception_class"]

        results[deployment] = entry
    return results


# ---------------------------------------------------------------------------
# Phase (b): reasoning vs visible token budget
# ---------------------------------------------------------------------------


def representative_prompts(
    dialogues: list[Dialogue], n: int = 3
) -> list[tuple[str, list[Message]]]:
    """Up to ``n`` ``(call_type, messages)`` pairs built from real golden-set v2 text: for each
    of up to ``n`` answerable "security" turns, a router-shaped prompt (the REAL
    ``assistant.router.build_router_messages`` shape, part 2j fix -- see below), an
    answer-shaped prompt (system + the question, no retrieved chunks) and a groundedness-shaped
    prompt (question + ground truth as the "claim" to check).

    **Part 2j fix (root cause of the "583-713 visible router tokens" DA-14.7-migration-live-
    2g-2/run-6 flagged):** the router entry used to send a BARE ``{"role": "user", "content":
    turn.message}`` -- no system prompt, no instruction to classify at all. A reasoning model
    given that shape has no reason to think it is anything other than an open-ended question,
    so it answered the underlying security question in PROSE -- never representative of the
    real ``assistant.router.route`` call, which always sends ``_ROUTER_SYSTEM`` (the
    classification instructions) as its own message. Caller (:func:`measure_token_budget`)
    additionally sends :data:`ROUTER_RESPONSE_FORMAT` for this call type, matching
    ``chat_json``'s own ``response_format`` -- this function only fixes the MESSAGES half of
    the gap; the schema-constraint half is the caller's.

    Self-reported scope limit: these are representative SHAPES, not the exact prompts
    ``generation.py``/``assistant.router`` build in production (which need real retrieved
    chunks/conversation memory from a live DB) -- good enough to see the reasoning/visible
    token RATIO on this app's own text, not a substitute for phase (c)'s full-pipeline eval."""
    turns = [
        turn
        for dialogue in dialogues
        for turn in dialogue.turns
        if turn.expected_intent == "security" and turn.answerable and turn.ground_truth
    ][:n]
    prompts: list[tuple[str, list[Message]]] = []
    for turn in turns:
        prompts.append(("router", build_router_messages(turn.message)))
        prompts.append(
            (
                "answer",
                [
                    {"role": "system", "content": "Answer using only the provided context."},
                    {"role": "user", "content": turn.message},
                ],
            )
        )
        prompts.append(
            (
                "groundedness",
                [
                    {
                        "role": "user",
                        "content": (
                            f"Question: {turn.message}\nClaim: {turn.ground_truth}\n"
                            "Is the claim supported by the question's topic? yes/no"
                        ),
                    }
                ],
            )
        )
    return prompts


def _raw_reasoning_chat_call(
    *,
    endpoint: str,
    api_key: str,
    deployment: str,
    api_version: str,
    messages: list[Message],
    max_tokens: int,
    post: Callable[..., httpx.Response] | None = None,
    response_format: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Direct HTTP call (bypassing ``AzureOpenAIChat.chat``, which discards ``usage``) so phase
    (b) can read ``usage.completion_tokens_details.reasoning_tokens``. Always sends the
    reasoning-model shape (``max_completion_tokens``, no ``temperature``) -- this phase only ever
    measures the candidate reasoning deployment. ``post`` resolves to ``httpx.post`` INSIDE the
    call (see :func:`probe_api_versions`'s docstring for why -- same monkeypatch-friendliness
    reason).

    ``response_format`` (part 2j, added -- was always ``None`` before, for EVERY call type):
    when given, forwarded verbatim in the request body, same shape ``llm.AzureOpenAIChat.
    chat_json`` sends (``{"type": "json_schema", "json_schema": {...}}``). This is the ROOT
    CAUSE fix for the inflated "583-713 visible router tokens" DA-14.7-migration-live-2g-2/
    run-6 flagged: the "router"-shaped prompt (:func:`representative_prompts`) is the ONE call
    type whose real production call (``assistant.router.route``) always goes through
    ``chat_json``'s schema-constrained path, never plain ``chat`` -- measuring it without the
    schema (as every prior part did) asked gpt-5-mini an open-ended security question with no
    instruction to classify at all, so it answered in prose instead."""
    caller = post or httpx.post
    body: dict[str, Any] = {
        "messages": messages,
        "stream": False,
        "max_completion_tokens": max_tokens,
    }
    if response_format is not None:
        body["response_format"] = response_format
    response = caller(
        _azure_url(endpoint, deployment, api_version),
        headers=_azure_headers(api_key),
        json=body,
        timeout=180,
    )
    response.raise_for_status()
    data: dict[str, Any] = response.json()
    try:
        # reasoning_model=True (DEBT-069 (2)/part 2g): this function always measures the
        # CANDIDATE reasoning deployment, never the baseline -- see the module docstring.
        parse_azure_chat_response(data, reasoning_model=True)
    except AzureReasoningBudgetExhausted:
        # Expected/measured outcome for THIS phase, not a failure: phase (b)'s whole purpose is
        # to detect exactly this (hidden reasoning tokens consuming the entire `max_tokens`
        # bound, leaving no visible content) -- `usage.completion_tokens_details.reasoning_tokens`
        # below is what this function actually reads, not the content itself.
        pass
    return data


def measure_token_budget(
    settings: Settings,
    cost_guard: CostGuard,
    dialogues: list[Dialogue],
    *,
    post: Callable[..., httpx.Response] | None = None,
) -> dict[str, Any]:
    """Phase (b): per representative prompt, how many of the completion tokens were hidden
    "reasoning tokens" vs the visible answer -- never stores the prompt/response text itself,
    only ids (``call_type``) and numeric counts.

    DA-14.7-migration-live-2a-2 fix: each raw call now sits inside its own
    ``try/except (httpx.HTTPStatusError, httpx.HTTPError, ValueError)``, exactly like
    :func:`run_smoke`'s calls -- previously this phase had NO such wrapping, so an HTTP error or
    a malformed-body ``ValueError`` propagated uncaught all the way to ``main()``'s entry point, a
    raw Python traceback whose ``HTTPStatusError.__str__`` embeds the live endpoint. A single
    failed prompt now records ``error_type``/``status_code`` and this phase continues measuring
    the REMAINING representative prompts.

    DA-14.7-migration-live-2a-1 fix: routed through the SAME :func:`make_guarded_post` every
    other phase uses -- each call's reservation is still the real per-call worst case (``bound``
    == ``settings.effective_bound(<call type's own real base>, call_type)``, part 2g -- the SAME
    helper/base every real call site uses, so this measurement is against the bound production
    will actually send, not a separate hand-picked number), now also SETTLED down to the real
    ``usage.completion_tokens`` the response reports.

    **Part 2h/2i fix (F44, the bug the user's 4th AND 5th real runs both caught):** this phase
    ALWAYS measures :data:`CANDIDATE_DEPLOYMENT` (the only deployment with hidden reasoning
    tokens to measure), yet it used to call ``settings.effective_bound`` on the raw,
    env-sourced ``settings`` -- which has ``llm_provider=="ollama"``/``azure_openai_reasoning_
    model=False`` until the real production switch, so every bound this phase measured/
    reserved was the bare non-reasoning base (``router=200``, ``answer=1024``,
    ``groundedness=16`` -- exactly what the 4th AND 5th real runs' own evidence files show;
    part 2h fixed only the SECOND of those two conditions). Every use below now goes through
    :func:`_settings_for_production` (``llm_provider`` forced to ``"azure_openai"``,
    ``reasoning`` forced ``True``), so this measurement -- and the ``bound`` it reserves --
    matches what production actually sends once the switch is flipped.
    """
    effective_settings = _settings_for_production(
        settings,
        deployment=CANDIDATE_DEPLOYMENT,
        api_version=settings.azure_openai_reasoning_api_version,
        reasoning=True,
    )
    measurements: list[dict[str, Any]] = []
    max_visible = 0
    guarded_post = make_guarded_post(
        cost_guard,
        "token-budget",
        azure_endpoint=effective_settings.azure_openai_endpoint,
        post=post,
    )
    # Part 2g: the REAL non-reasoning base each call type's own production call site uses
    # (``assistant.router.ROUTER_MAX_TOKENS``, ``generation.GROUNDEDNESS_MAX_TOKENS``,
    # ``Settings.max_tokens`` for "answer") -- ``settings.effective_bound`` then adds the SAME
    # measured headroom every real call site gets, so this measurement exercises the bound
    # production will actually send, never a number hand-picked just for this tool.
    base_tokens_by_call_type: dict[str, int] = {
        "router": ROUTER_MAX_TOKENS,
        "groundedness": GROUNDEDNESS_MAX_TOKENS,
    }
    for call_type, messages in representative_prompts(dialogues):
        base = base_tokens_by_call_type.get(call_type, effective_settings.max_tokens)
        bound = effective_settings.effective_bound(base, call_type)
        # Part 2j: "router" is the ONE call type here whose real production call
        # (`assistant.router.route`) always goes through `chat_json`'s schema-constrained
        # path -- send the SAME `response_format` so this measurement is not asking an
        # open-ended question (the root cause of the inflated run-6 figures).
        response_format = ROUTER_RESPONSE_FORMAT if call_type == "router" else None

        def _call_raw(
            messages: list[Message] = messages,
            bound: int = bound,
            response_format: dict[str, Any] | None = response_format,
        ) -> dict[str, Any]:
            return _raw_reasoning_chat_call(
                endpoint=effective_settings.azure_openai_endpoint,
                api_key=effective_settings.azure_openai_api_key,
                deployment=CANDIDATE_DEPLOYMENT,
                api_version=effective_settings.azure_openai_reasoning_api_version,
                messages=messages,
                max_tokens=bound,
                post=guarded_post,
                response_format=response_format,
            )

        try:
            data = _call_raw()
        except (httpx.HTTPStatusError, httpx.HTTPError, ValueError) as exc:
            info = _diagnostic_info(exc)
            measurements.append(
                {
                    "call_type": call_type,
                    "bound": bound,
                    "completion_tokens": None,
                    "reasoning_tokens": None,
                    "visible_tokens": None,
                    "error_type": info["exception_class"],
                    "status_code": info["status_code"],
                    "error_code": info["error_code"],
                }
            )
            continue
        usage = data.get("usage", {})
        completion_tokens = int(usage.get("completion_tokens", 0))
        reasoning_tokens = int(
            usage.get("completion_tokens_details", {}).get("reasoning_tokens", 0)
        )
        visible_tokens = max(completion_tokens - reasoning_tokens, 0)
        max_visible = max(max_visible, completion_tokens)
        measurements.append(
            {
                "call_type": call_type,
                "bound": bound,
                "completion_tokens": completion_tokens,
                "reasoning_tokens": reasoning_tokens,
                "visible_tokens": visible_tokens,
            }
        )
    # A generous safety margin over the worst observed total (reasoning + visible), rounded up
    # to the next 256 -- compared against the current "answer"/"groundedness" effective bounds
    # (part 2g: ``settings.effective_bound``, headroom-based, replacing the old flat 3072/512
    # provisional defaults it is still useful to print alongside the measured recommendation).
    recommended = ((int(max_visible * 1.5) // 256) + 1) * 256 if max_visible else None
    # Part 2h: an explicit, top-level record of the EFFECTIVE bound this phase actually used for
    # every call type it measures (not just buried inside each `measurements` row) -- this is
    # what the user's run evidence now states plainly, instead of requiring a re-derivation.
    effective_bounds_used = {
        "router": effective_settings.effective_bound(ROUTER_MAX_TOKENS, "router"),
        "answer": effective_settings.effective_bound(effective_settings.max_tokens, "answer"),
        "groundedness": effective_settings.effective_bound(GROUNDEDNESS_MAX_TOKENS, "groundedness"),
    }
    return {
        "measurements": measurements,
        "effective_bounds_used": effective_bounds_used,
        "provisional_max_tokens": effective_bounds_used["answer"],
        "provisional_groundedness_max_tokens": effective_bounds_used["groundedness"],
        "recommended_max_tokens": recommended,
    }


def router_only_prompts(dialogues: list[Dialogue]) -> list[tuple[str, list[Message]]]:
    """Part 2j (``--router-only``): the REAL ``assistant.router.build_router_messages`` shape
    for EVERY turn of ``dialogues`` (the 30-dialogue Azure subset, see :func:`azure_subset`),
    labelled ``"<dialogue.id>:<turn index>"``.

    Self-reported scope limit, SAME class as :func:`representative_prompts`'s own: each
    turn's ``summary``/``last_turn`` here is a crude, LOCAL approximation (the previous turn's
    raw message text, never the real ``assistant.memory.summarize_turn`` output a live
    conversation would carry) -- good enough to see the router's real schema-constrained
    token usage ACROSS the whole subset's text, not a substitute for phase (c)'s full-pipeline
    eval (which does carry the real memory)."""
    prompts: list[tuple[str, list[Message]]] = []
    for dialogue in dialogues:
        last_turn: str | None = None
        for index, turn in enumerate(dialogue.turns):
            prompts.append(
                (
                    f"{dialogue.id}:{index}",
                    build_router_messages(turn.message, last_turn=last_turn),
                )
            )
            last_turn = turn.message
    return prompts


def measure_router_only(
    settings: Settings,
    cost_guard: CostGuard,
    dialogues: list[Dialogue],
    subset: list[Dialogue],
    *,
    post: Callable[..., httpx.Response] | None = None,
) -> dict[str, Any]:
    """``--router-only`` (part 2j): measure ONLY the router call type for
    :data:`CANDIDATE_DEPLOYMENT`, using the REAL production router prompt + schema shape (see
    :data:`ROUTER_RESPONSE_FORMAT`/:func:`build_router_messages`) -- never
    :func:`representative_prompts`' pre-2j bare-message shape.

    Covers (a) ``dialogues``' up-to-3 ``representative_prompts`` router-shaped entries
    (``group="golden"``) and (b) EVERY turn of ``subset`` (the 30-dialogue Azure subset,
    ``group="subset"``, :func:`router_only_prompts`) -- in that order, stopping as soon as
    ``cost_guard`` would refuse the next reservation (:class:`CostCapExceeded` caught here,
    NOT re-raised: a deliberate, expected budget stop for a tool whose whole point is a cheap,
    capped measurement, never a run failure like :func:`run_side_by_side`'s own per-dialogue
    cost-guard stop)."""
    effective_settings = _settings_for_production(
        settings,
        deployment=CANDIDATE_DEPLOYMENT,
        api_version=settings.azure_openai_reasoning_api_version,
        reasoning=True,
    )
    guarded_post = make_guarded_post(
        cost_guard,
        "router-only",
        azure_endpoint=effective_settings.azure_openai_endpoint,
        post=post,
    )
    bound = effective_settings.effective_bound(ROUTER_MAX_TOKENS, "router")
    groups: list[tuple[str, list[tuple[str, list[Message]]]]] = [
        (
            "golden",
            [
                (label, msgs)
                for label, msgs in representative_prompts(dialogues)
                if label == "router"
            ],
        ),
        ("subset", router_only_prompts(subset)),
    ]
    measurements: list[dict[str, Any]] = []
    stopped_early = False
    for group, prompts in groups:
        if stopped_early:
            break
        for label, messages in prompts:
            try:
                data = _raw_reasoning_chat_call(
                    endpoint=effective_settings.azure_openai_endpoint,
                    api_key=effective_settings.azure_openai_api_key,
                    deployment=CANDIDATE_DEPLOYMENT,
                    api_version=effective_settings.azure_openai_reasoning_api_version,
                    messages=messages,
                    max_tokens=bound,
                    post=guarded_post,
                    response_format=ROUTER_RESPONSE_FORMAT,
                )
            except CostCapExceeded:
                stopped_early = True
                break
            except (httpx.HTTPStatusError, httpx.HTTPError, ValueError) as exc:
                info = _diagnostic_info(exc)
                measurements.append(
                    {
                        "group": group,
                        "label": label,
                        "bound": bound,
                        "completion_tokens": None,
                        "reasoning_tokens": None,
                        "visible_tokens": None,
                        "error_type": info["exception_class"],
                        "status_code": info["status_code"],
                        "error_code": info["error_code"],
                    }
                )
                continue
            usage = data.get("usage", {})
            completion_tokens = int(usage.get("completion_tokens", 0))
            reasoning_tokens = int(
                usage.get("completion_tokens_details", {}).get("reasoning_tokens", 0)
            )
            visible_tokens = max(completion_tokens - reasoning_tokens, 0)
            measurements.append(
                {
                    "group": group,
                    "label": label,
                    "bound": bound,
                    "completion_tokens": completion_tokens,
                    "reasoning_tokens": reasoning_tokens,
                    "visible_tokens": visible_tokens,
                }
            )
    return {
        "bound": bound,
        "measurements": measurements,
        "stopped_early": stopped_early,
        "n_golden": sum(1 for m in measurements if m["group"] == "golden"),
        "n_subset": sum(1 for m in measurements if m["group"] == "subset"),
    }


# ---------------------------------------------------------------------------
# Preflight (part 2f): phase (c) needs a Postgres with the seeded corpus AND a reachable
# Ollama for embeddings -- neither is an Azure call, so both are checked BEFORE phase (a)
# even starts whenever phase (c) is going to run (``--smoke-only`` never needs either).
# ---------------------------------------------------------------------------


@dataclass
class PreflightCheck:
    """One named preflight check: ``ok`` plus a short, actionable, no-secrets ``detail``
    (never a connection string, never a stack trace -- only counts/dimensions/exception
    class names, same discipline as :func:`_diagnostic_info`)."""

    name: str
    ok: bool
    detail: str


def preflight_db() -> PreflightCheck:
    """The FIRST real user run (2026-11-28 13:01) lost 13/30 and 18/30 dialogues to
    ``OperationalError``: no gate stack was running, so ``DATABASE_URL`` silently defaulted
    to :data:`rag_app.config.DEV_DATABASE_URL` (``localhost:5432``), nothing was listening,
    and only the no-retrieval dialogues (greetings/chat/off-topic) happened to pass. This
    check proves THREE things before any dialogue is replayed: the DB at the CURRENT
    ``DATABASE_URL`` is reachable, ``chunks`` is non-empty (a corpus is actually seeded,
    not just an empty schema), and the stored embedding dimension matches this app's own
    :data:`rag_app.db.models.EMBEDDING_DIM` (catches a corpus built with the wrong
    embedding model, not just "no corpus"). Never reads chunk/document text -- only a
    count and a vector length. Imports ``rag_app.db.session``/``rag_app.db.models`` lazily
    (same pattern :func:`_run` already uses for phase (c)) so this module's own "zero
    network calls on import" guarantee (module docstring) still holds."""
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError

    from rag_app.db.models import EMBEDDING_DIM
    from rag_app.db.session import make_session_factory

    try:
        session_factory = make_session_factory()
    except Exception as exc:  # noqa: BLE001 - a bad DATABASE_URL (e.g. unparsable) is still
        # "db not reachable", never a stack trace to the terminal/evidence file.
        return PreflightCheck(
            "db", False, f"could not build a DB session factory: {type(exc).__name__}"
        )
    try:
        with session_factory() as session:
            count = session.execute(text("SELECT count(*) FROM chunks")).scalar() or 0
            if not count:
                return PreflightCheck(
                    "db",
                    False,
                    "the chunks table is empty -- no corpus seeded at this DATABASE_URL",
                )
            dim = session.execute(
                text("SELECT vector_dims(embedding) FROM chunks LIMIT 1")
            ).scalar()
            if dim != EMBEDDING_DIM:
                return PreflightCheck(
                    "db",
                    False,
                    f"chunks.embedding dimension is {dim}, expected {EMBEDDING_DIM} "
                    "(corpus built with a different embedding model)",
                )
            return PreflightCheck("db", True, f"{count} chunks, embedding dim {dim}")
    except OperationalError as exc:
        return PreflightCheck("db", False, f"database not reachable: {type(exc).__name__}")
    except Exception as exc:  # noqa: BLE001 - any other DB-layer failure, same discipline.
        return PreflightCheck("db", False, type(exc).__name__)


def preflight_ollama() -> PreflightCheck:
    """Retrieval's embedding call (``OllamaEmbedder.embed``, always local, independent of
    ``LLM_PROVIDER`` -- the same call whose non-Azure URL part 2e's ``_deployment_from_url``
    fix stopped the cost guard from refusing) needs a reachable Ollama. One cheap probe
    embed, never a prompt/response that could carry user data."""
    from rag_app.db.models import EMBEDDING_DIM
    from rag_app.embeddings import OllamaEmbedder

    try:
        vector = OllamaEmbedder().embed_one("preflight probe")
    except httpx.HTTPError as exc:
        return PreflightCheck("ollama", False, f"not reachable: {type(exc).__name__}")
    except Exception as exc:  # noqa: BLE001 - a malformed response is still "not usable".
        return PreflightCheck("ollama", False, type(exc).__name__)
    if len(vector) != EMBEDDING_DIM:
        return PreflightCheck(
            "ollama", False, f"embed dimension {len(vector)} != expected {EMBEDDING_DIM}"
        )
    return PreflightCheck("ollama", True, f"reachable, embed dimension {len(vector)}")


def run_preflight() -> list[PreflightCheck]:
    """Both checks phase (c) needs, run BEFORE any Azure call (never after) whenever phase
    (c) is going to run. Always returns both results (never short-circuits on the first
    failure) so a run with both the DB down AND Ollama down reports both at once."""
    return [preflight_db(), preflight_ollama()]


def format_preflight(checks: list[PreflightCheck]) -> list[str]:
    lines = []
    for check in checks:
        status = "OK" if check.ok else "FAIL"
        lines.append(f"preflight {check.name}: {status} -- {check.detail}")
    return lines


# ---------------------------------------------------------------------------
# Phase (c): side-by-side 30-question eval (Option B)
# ---------------------------------------------------------------------------


def azure_subset(dialogues: list[Dialogue], size: int = AZURE_SUBSET_SIZE) -> list[Dialogue]:
    """The "Azure subset" ``status/blocks/14.7-migration.md`` §4 budgets the eval for. No subset
    is defined anywhere else in code today -- documented here, per this block's own
    instructions, as the first ``size`` dialogues in ``eval/golden_set_v2.jsonl``'s own file
    order, deterministically."""
    return dialogues[:size]


def load_baseline_results(path: Path, subset: list[Dialogue]) -> dict[str, Any]:
    """Part 2h (``--candidate-only``): load a PREVIOUS run's ``results.json`` and return its
    ``side_by_side[BASELINE_DEPLOYMENT]`` entry, to be reused as-is by :func:`run_side_by_side`
    instead of re-running ``gpt-4.1-mini``.

    **Fails CLOSED** (raises :class:`ValueError`, before any Azure call, before the cost guard
    even exists) unless the baseline entry:

    1. Exists at all (``side_by_side.<BASELINE_DEPLOYMENT>`` in the file).
    2. Completed EXACTLY ``len(subset)`` dialogues -- both ``dialogues_completed`` and
       ``dialogues_total`` -- never a partial/cost-capped baseline run.
    3. Covers the IDENTICAL set of dialogue ids ``subset`` has today -- a baseline from a
       different golden-set version/subset size would silently misalign with the candidate's
       own ids, corrupting :func:`_flipped_questions`'s comparison.

    Never reads or returns anything from the file beyond that one entry -- the same no-secrets
    shape (ids, token counts, EUR, exception classes only) :func:`run_side_by_side` itself ever
    produces, since the source file was written by this same tool."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"--baseline-from: could not read {path}: {type(exc).__name__}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"--baseline-from: {path} is not valid JSON: {exc}") from exc
    side_by_side = data.get("side_by_side", {}) if isinstance(data, dict) else {}
    baseline = side_by_side.get(BASELINE_DEPLOYMENT)
    if not isinstance(baseline, dict):
        raise ValueError(
            f"--baseline-from: {path} has no side_by_side.{BASELINE_DEPLOYMENT} entry -- "
            "refusing to reuse it"
        )
    expected_n = len(subset)
    completed = baseline.get("dialogues_completed")
    total = baseline.get("dialogues_total")
    if completed != expected_n or total != expected_n:
        raise ValueError(
            f"--baseline-from: {path}'s {BASELINE_DEPLOYMENT} entry has "
            f"dialogues_completed={completed}/dialogues_total={total}, expected "
            f"{expected_n}/{expected_n} -- refusing to reuse a partial or mismatched-size "
            "baseline"
        )
    per_turn = baseline.get("per_turn")
    if not isinstance(per_turn, list):
        raise ValueError(f"--baseline-from: {path}'s {BASELINE_DEPLOYMENT} entry has no per_turn")
    baseline_ids = {row.get("dialogue_id") for row in per_turn}
    current_ids = {dialogue.id for dialogue in subset}
    if baseline_ids != current_ids:
        raise ValueError(
            f"--baseline-from: {path}'s {BASELINE_DEPLOYMENT} dialogue ids do not match "
            "today's golden-set subset -- refusing to reuse a baseline from a different "
            "golden-set version/subset"
        )
    return baseline


def _flipped_questions(results: dict[str, Any]) -> list[dict[str, Any]]:
    """DA-14.7-migration-live-2a-3: every ``(dialogue_id, turn_index)`` whose judge verdict
    (``correct``) differs between :data:`BASELINE_DEPLOYMENT` and :data:`CANDIDATE_DEPLOYMENT` --
    never includes ``reply_text``/prompt text, only ids + the two verdicts."""
    baseline = {
        (row["dialogue_id"], row["turn_index"]): row["correct"]
        for row in results.get(BASELINE_DEPLOYMENT, {}).get("per_turn", [])
    }
    candidate = {
        (row["dialogue_id"], row["turn_index"]): row["correct"]
        for row in results.get(CANDIDATE_DEPLOYMENT, {}).get("per_turn", [])
    }
    flipped: list[dict[str, Any]] = []
    for key in sorted(set(baseline) & set(candidate)):
        if baseline[key] != candidate[key]:
            dialogue_id, turn_index = key
            flipped.append(
                {
                    "dialogue_id": dialogue_id,
                    "turn_index": turn_index,
                    f"{BASELINE_DEPLOYMENT}_correct": baseline[key],
                    f"{CANDIDATE_DEPLOYMENT}_correct": candidate[key],
                }
            )
    return flipped


def run_side_by_side(
    settings: Settings,
    cost_guard: CostGuard,
    session_factory: Callable[[], Any],
    subset: list[Dialogue],
    *,
    skip_baseline: bool = False,
    baseline_reuse: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Phase (c): Option B -- re-run BOTH deployments on the identical subset, reusing the real
    pipeline (``evaluate_dialogues``) so the comparison exercises router/memory/retrieval exactly
    like production, not a synthetic shortcut.

    DA-14.7-migration-live-2a-1 fix: no more flat per-deployment reservation. Every Azure HTTP
    call ``evaluate_dialogues`` makes (router, chit-chat/off-topic/abstention reply, memory
    summary, answer, groundedness, judge -- all through the SAME ``chat`` client under test) is
    routed through :func:`make_guarded_post`, patched into the global ``httpx.post`` for this
    deployment's run. ``subset`` is replayed ONE DIALOGUE AT A TIME (not the whole list in one
    ``evaluate_dialogues`` call): a dialogue's own in-memory conversation state is reset fresh by
    ``evaluate_dialogues`` for every new dialogue regardless (see its own docstring), so this is
    behaviourally IDENTICAL to one call over the whole subset -- it just gives this function a
    boundary at which to catch :class:`CostCapExceeded`, count how many dialogues completed, and
    read the REAL per-dialogue tokens/EUR the cost guard just measured off ``cost_guard.log``.

    If the guard stops partway through a deployment's run, this function attaches
    ``exc.partial_results`` (everything built so far, for BOTH deployments) to the SAME
    :class:`CostCapExceeded` and re-raises it, so ``main()``'s existing ``_fail`` handling can
    report exactly how many of ``subset``'s dialogues completed per deployment, not just
    "blocked".

    DA-14.7-migration-live-2a-3 fix: each deployment's entry gets a ``per_turn`` list
    (``dialogue_id``, ``turn_index``, ``correct``, ``latency_s``, ``tokens_in``/``tokens_out``/
    ``eur`` -- never ``reply_text``); the top-level ``flipped`` list (:func:`_flipped_questions`)
    is only computed once BOTH deployments finish without being stopped early.

    DA-14.7-migration-live-2e-3 fix: one dialogue failing for a reason OTHER than the cost cap
    (an Azure HTTP error, a malformed response, anything else unexpected) no longer aborts the
    whole deployment's run -- it is recorded in that deployment's ``failures`` list
    (``dialogue_id`` + :func:`_diagnostic_info`) and the loop continues to the NEXT dialogue,
    exactly like :func:`run_smoke`/:func:`measure_token_budget` already isolate failures per
    call. Only :class:`CostCapExceeded` (a deliberate budget stop, never a per-call bug) still
    breaks the loop early.

    **Part 2h/2i fix (F44, the bug the user's 4th AND 5th real runs both caught):** every Azure
    HTTP call ``evaluate_dialogues`` makes goes through ``generation.py``/``assistant/*.py``/
    ``eval/judge.py``, each of which calls its OWN ``get_settings()`` to decide its
    ``max_tokens`` bound via ``settings.effective_bound`` -- none of those modules receive this
    function's own ``settings``/``chat`` objects. Without :func:`_production_env` forcing ALL
    FOUR of ``LLM_PROVIDER``/``AZURE_OPENAI_DEPLOYMENT``/``AZURE_OPENAI_API_VERSION``/
    ``AZURE_OPENAI_REASONING_MODEL`` around the whole per-deployment call below (part 2h forced
    only the last one), every one of THOSE bounds silently stayed at the bare non-reasoning base
    for the candidate deployment too (exactly how 15/30, then 15/30 again, ``gpt-5-mini``
    dialogues were lost: groundedness 12, answer 2, judge 1 -- all
    ``AzureReasoningBudgetExhausted``, both times).

    **Part 2h also adds** ``skip_baseline``/``baseline_reuse`` (``--candidate-only``): when
    ``skip_baseline`` is ``True``, the baseline deployment's own loop iteration (and therefore
    every Azure call it would have made) is skipped entirely -- ``baseline_reuse`` (a PREVIOUS
    run's ``results[BASELINE_DEPLOYMENT]`` entry, validated by :func:`load_baseline_results`
    before this function is ever called) is reused verbatim as ``results[BASELINE_DEPLOYMENT]``
    instead, so ``flipped`` (:func:`_flipped_questions`) still compares the fresh candidate
    ``per_turn`` against a real (if older) baseline, never a synthetic one.
    """
    if skip_baseline and baseline_reuse is None:
        raise ValueError("run_side_by_side: skip_baseline=True requires baseline_reuse")
    results: dict[str, Any] = {}
    if skip_baseline:
        results[BASELINE_DEPLOYMENT] = baseline_reuse
    n = len(subset)
    deployments = (
        ((CANDIDATE_DEPLOYMENT, True),)
        if skip_baseline
        else ((BASELINE_DEPLOYMENT, False), (CANDIDATE_DEPLOYMENT, True))
    )
    for deployment, reasoning in deployments:
        chat = AzureOpenAIChat(
            endpoint=settings.azure_openai_endpoint,
            api_key=settings.azure_openai_api_key,
            deployment=deployment,
            reasoning_model=reasoning,
        )
        guarded_post = make_guarded_post(
            cost_guard,
            f"side-by-side:{deployment}",
            azure_endpoint=settings.azure_openai_endpoint,
        )
        turn_results: list[Any] = []
        per_turn: list[dict[str, Any]] = []
        failures: list[dict[str, Any]] = []
        dialogues_completed = 0
        stopped: CostCapExceeded | None = None
        start = time.perf_counter()
        with (
            session_factory() as session,
            _patched_post(guarded_post),
            _production_env(
                deployment=deployment, api_version=chat.api_version, reasoning=reasoning
            ),
        ):
            for dialogue in subset:
                log_start = len(cost_guard.log)
                try:
                    dialogue_turns = evaluate_dialogues(session, [dialogue], chat=chat)
                except CostCapExceeded as exc:
                    stopped = exc
                    break
                except Exception as exc:  # noqa: BLE001 - 2e-3: one dialogue's failure must
                    # never lose the rest of this deployment's run (or the OTHER deployment's,
                    # which still runs normally afterwards) -- record and move on.
                    failures.append({"dialogue_id": dialogue.id, **_diagnostic_info(exc)})
                    continue
                dialogue_calls = cost_guard.log[log_start:]
                dialogue_eur = sum(c.get("actual_eur", c["eur"]) for c in dialogue_calls)
                dialogue_tokens_in = sum(
                    c.get("actual_tokens_in", c["tokens_in"]) for c in dialogue_calls
                )
                dialogue_tokens_out = sum(
                    c.get("actual_tokens_out", c["tokens_out"]) for c in dialogue_calls
                )
                n_turns_in_dialogue = len(dialogue_turns) or 1
                for turn in dialogue_turns:
                    turn_results.append(turn)
                    per_turn.append(
                        {
                            "dialogue_id": turn.dialogue_id,
                            "turn_index": turn.turn_index,
                            "correct": turn.correct,
                            "latency_s": round(turn.latency_s, 3),
                            "tokens_in": round(dialogue_tokens_in / n_turns_in_dialogue, 1),
                            "tokens_out": round(dialogue_tokens_out / n_turns_in_dialogue, 1),
                            "eur": round(dialogue_eur / n_turns_in_dialogue, 6),
                        }
                    )
                dialogues_completed += 1
        elapsed_s = time.perf_counter() - start
        metrics = compute_dialogue_metrics(turn_results)
        results[deployment] = {
            "metrics": metrics.as_dict(),
            "n_turns": len(turn_results),
            "wall_time_s": round(elapsed_s, 1),
            "dialogues_completed": dialogues_completed,
            "dialogues_total": n,
            "per_turn": per_turn,
            "failures": failures,
        }
        if stopped is not None:
            stopped.partial_results = results  # type: ignore[attr-defined]
            raise stopped
    results["flipped"] = _flipped_questions(results)
    return results


# ---------------------------------------------------------------------------
# Report + CLI
# ---------------------------------------------------------------------------


def summarize(report: dict[str, Any]) -> str:
    """Short human summary (this is what the user pastes back) -- same no-secrets discipline as
    the full report: ids, status codes, error types, token usage, scores, EUR only."""
    lines = [
        f"Azure OpenAI side-by-side check -- total estimated EUR {report.get('total_eur', 0.0):.4f}"
    ]
    smoke = report.get("smoke")
    if smoke:
        lines.append("smoke:")
        for deployment, entry in smoke.items():
            chat_status = "ok" if entry.get("chat_ok") else f"FAIL ({entry.get('chat_error_type')})"
            json_status = (
                "ok" if entry.get("chat_json_ok") else f"FAIL ({entry.get('chat_json_error_type')})"
            )
            lines.append(f"  {deployment}: chat={chat_status} chat_json={json_status}")
            if entry.get("api_version_recommended"):
                lines.append(f"    -> recommended api-version: {entry['api_version_recommended']}")
    token_budget = report.get("token_budget")
    if token_budget:
        lines.append(
            "token budget: provisional max_tokens="
            f"{token_budget.get('provisional_max_tokens')} -> recommended "
            f"{token_budget.get('recommended_max_tokens')}"
        )
    side_by_side = report.get("side_by_side")
    if side_by_side:
        lines.append("side-by-side:")
        for deployment, entry in side_by_side.items():
            if deployment == "flipped":
                continue
            lines.append(
                f"  {deployment}: dialogues={entry.get('dialogues_completed')}/"
                f"{entry.get('dialogues_total')} n_turns={entry['n_turns']} "
                f"wall_time_s={entry['wall_time_s']} metrics={entry['metrics']}"
            )
            failures = entry.get("failures") or []
            if failures:
                lines.append(f"    failures: {len(failures)} dialogue(s) failed and were skipped")
        flipped = side_by_side.get("flipped")
        if flipped is not None:
            lines.append(f"  flipped questions (baseline vs candidate): {len(flipped)}")
    router_only = report.get("router_only")
    if router_only:
        lines.append(
            f"router-only: bound={router_only.get('bound')} "
            f"stopped_early={router_only.get('stopped_early')} "
            f"n_golden={router_only.get('n_golden')} n_subset={router_only.get('n_subset')}"
        )
        for group in ("golden", "subset"):
            entries = [m for m in router_only.get("measurements", []) if m.get("group") == group]
            completions = [
                m["completion_tokens"] for m in entries if m.get("completion_tokens") is not None
            ]
            if not completions:
                continue
            reasonings = [
                m["reasoning_tokens"] for m in entries if m.get("reasoning_tokens") is not None
            ]
            visibles = [m["visible_tokens"] for m in entries if m.get("visible_tokens") is not None]
            lines.append(
                f"  {group}: n={len(entries)} completion={min(completions)}-{max(completions)} "
                f"reasoning={min(reasonings)}-{max(reasonings)} "
                f"visible={min(visibles)}-{max(visibles)}"
            )
    for blocked_key in ("smoke_blocked", "token_budget_blocked", "side_by_side_blocked"):
        if report.get(blocked_key):
            lines.append(f"COST GUARD STOPPED {blocked_key}: {report[blocked_key]}")
    # DA-14.7-migration-live-2e-2/2e-3: a phase that failed for a reason OTHER than the cost cap
    # still gets a line here -- the OTHER phases' results above are never erased by this.
    for error_key in ("smoke_error", "token_budget_error", "side_by_side_error"):
        info = report.get(error_key)
        if info:
            lines.append(
                f"PHASE ERROR {error_key}: {info.get('exception_class')} "
                f"(status_code={info.get('status_code')}, error_code={info.get('error_code')})"
            )
    return "\n".join(lines)


def _write_report(report: dict[str, Any], output_dir: Path | None) -> None:
    if output_dir is None:
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (output_dir / "summary.md").write_text(summarize(report) + "\n", encoding="utf-8")


def check_config_lines(explicit_prices: Path | None = None) -> list[str]:
    """Part 2c: resolve the prices file + golden-set path and format the
    ``gpt-4.1-mini``/``gpt-5-mini`` :data:`PRICE_TIER` prices, exactly what ``--check-config``
    prints. **Zero network call, zero env-file read** (never calls :func:`get_settings`) -- only
    path resolution and a local JSON read, so this is safe to run from any worktree to PROVE the
    real ``azure_prices.json`` is found before anything that could cost money. Raises
    :class:`FileNotFoundError` (unchanged, naming every path tried) if resolution fails -- the
    caller is responsible for turning that into a clean non-zero exit, never a stack trace to the
    user."""
    prices_path = resolve_prices_path(explicit_prices)
    prices = json.loads(prices_path.read_text(encoding="utf-8"))
    lines = [f"prices file: {prices_path}"]
    for model in (BASELINE_DEPLOYMENT, CANDIDATE_DEPLOYMENT):
        row = prices.get("openai", {}).get("models", {}).get(model, {}).get(PRICE_TIER)
        if row is None:
            lines.append(f"{model} ({PRICE_TIER}): MISSING from prices file")
            continue
        lines.append(
            f"{model} ({PRICE_TIER}): input={row['input_per_1m_usd']} USD/1M tokens "
            f"output={row['output_per_1m_usd']} USD/1M tokens"
        )
    lines.append(f"golden set v2: {DEFAULT_GOLDEN_SET_V2} exists={DEFAULT_GOLDEN_SET_V2.is_file()}")
    return lines


# The 7 call types every real LLM call site in this app tags its own `effective_bound` call
# with (config.py part 2g) -- `call_type -> that call site's own real, fixed, non-reasoning
# base constant`. "answer" has no module-level constant of its own (its base is
# `Settings.max_tokens`, read fresh below instead). guardrail-fix-1 (T15.21.2, DEC-118)
# removed "offtopic"/"abstention" from this list -- `assistant.replies` makes no LLM call
# at all any more (fixed, deterministic templates), so there is no bound left to show.
_SHOW_BOUNDS_CALL_TYPES: tuple[str, ...] = (
    "router",
    "answer",
    "groundedness",
    "rewrite",
    "chitchat",
    "memory",
    "judge",
)


def show_bounds_lines() -> list[str]:
    """``--show-bounds`` (part 2i, F44): proves -- with ZERO env-file read, ZERO network call --
    that the SAME :func:`_production_env` this module's own real run (:func:`run_side_by_side`)
    wraps every deployment's dialogues in makes every real call site's OWN, independent
    ``get_settings().effective_bound()`` compute the production post-switch bound, for BOTH
    deployments, for every call type this app's call sites actually use
    (:data:`_SHOW_BOUNDS_CALL_TYPES`). Must run from the user's own real shell with no special
    env (no ``AZURE_*``, no ``LLM_PROVIDER`` needed) -- this is exactly the no-cost,
    real-environment dry check F44 says must run BEFORE any paid re-run: if this table's
    ``gpt-5-mini`` column does not already show the headroom-inclusive numbers, nothing
    downstream will either, and no EUR should be spent yet.

    Reads the base settings ONCE, before forcing anything, only for its own
    ``azure_openai_api_version``/``azure_openai_reasoning_api_version`` (never a secret -- both
    are plain, hard-coded API-version strings by default, see config.py) so each deployment's
    forced ``AZURE_OPENAI_API_VERSION`` matches what that deployment's own ``AzureOpenAIChat``
    would actually send -- and for ``settings.max_tokens`` (the "answer" call type's own base,
    which has no module-level constant)."""
    base_settings = get_settings()
    call_type_bases: dict[str, int] = {
        "router": ROUTER_MAX_TOKENS,
        "answer": base_settings.max_tokens,
        "groundedness": GROUNDEDNESS_MAX_TOKENS,
        "rewrite": REWRITE_MAX_TOKENS,
        "chitchat": CHITCHAT_REPLY_MAX_TOKENS,
        "memory": MEMORY_SUMMARY_MAX_TOKENS,
        "judge": JUDGE_MAX_TOKENS,
    }
    deployments = (
        (BASELINE_DEPLOYMENT, base_settings.azure_openai_api_version, False),
        (CANDIDATE_DEPLOYMENT, base_settings.azure_openai_reasoning_api_version, True),
    )
    bounds: dict[str, dict[str, int]] = {call_type: {} for call_type in _SHOW_BOUNDS_CALL_TYPES}
    for deployment, api_version, reasoning in deployments:
        with _production_env(deployment=deployment, api_version=api_version, reasoning=reasoning):
            # Fresh, INSIDE the context manager -- the exact real mechanism every real call
            # site's own get_settings() call uses, never this function's own `base_settings`.
            live_settings = get_settings()
            for call_type in _SHOW_BOUNDS_CALL_TYPES:
                bounds[call_type][deployment] = live_settings.effective_bound(
                    call_type_bases[call_type], call_type
                )
    name_width = max(len(call_type) for call_type in _SHOW_BOUNDS_CALL_TYPES) + 2
    col_width = max(len(BASELINE_DEPLOYMENT), len(CANDIDATE_DEPLOYMENT)) + 4
    lines = [
        "effective token bounds (get_settings().effective_bound, real env, no secrets):",
        f"  {'call_type':<{name_width}}{BASELINE_DEPLOYMENT:<{col_width}}"
        f"{CANDIDATE_DEPLOYMENT:<{col_width}}",
    ]
    for call_type in _SHOW_BOUNDS_CALL_TYPES:
        lines.append(
            f"  {call_type:<{name_width}}"
            f"{bounds[call_type][BASELINE_DEPLOYMENT]:<{col_width}}"
            f"{bounds[call_type][CANDIDATE_DEPLOYMENT]:<{col_width}}"
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Azure OpenAI gpt-4.1-mini vs gpt-5-mini live side-by-side check (part 2b)."
    )
    parser.add_argument(
        "--smoke-only",
        action="store_true",
        help="run only phase (a) + (b), skip the 30-question eval",
    )
    parser.add_argument(
        "--max-eur", type=float, default=0.30, help="hard cost cap for this run (EUR)"
    )
    parser.add_argument(
        "--output-dir", type=Path, default=None, help="where to write results.json/summary.md"
    )
    parser.add_argument(
        "--prices",
        type=Path,
        default=None,
        help=(
            "explicit path to azure_prices.json (overrides $SECRAG_AZURE_PRICES and the "
            "repo/main-repo fallback -- see resolve_prices_path())"
        ),
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help=(
            "resolve the prices/golden-set paths and print the gpt-4.1-mini/gpt-5-mini DataZone "
            "prices, then exit -- no env file read, no network call, no cost guard run. Use this "
            "FIRST from a new worktree to prove path resolution works."
        ),
    )
    parser.add_argument(
        "--preflight-only",
        action="store_true",
        help=(
            "run only the DB (reachable, chunks non-empty, embedding dimension matches) and "
            "Ollama (reachable, embedding dimension matches) checks phase (c) needs, then exit "
            "-- no env file read, no Azure call, no cost guard run (part 2f, DA-14.7-migration-"
            "live-2f-1). Use this to prove the gate DB stack works before a real run."
        ),
    )
    parser.add_argument(
        "--show-bounds",
        action="store_true",
        help=(
            "print the effective token bound (get_settings().effective_bound) every real call "
            "type would get for each deployment, then exit -- no env file read, no network "
            "call, no cost guard run (part 2i, F44). Run this from your own real shell, with no "
            "special env, BEFORE a paid re-run -- it is the no-cost proof the production "
            "post-switch reasoning headroom actually reaches every call type."
        ),
    )
    parser.add_argument(
        "--candidate-only",
        action="store_true",
        help=(
            "run only gpt-5-mini (smoke's baseline entry and phase (c)'s baseline loop are "
            "both skipped); requires --baseline-from (part 2h)."
        ),
    )
    parser.add_argument(
        "--baseline-from",
        type=Path,
        default=None,
        help=(
            "with --candidate-only: reuse a PREVIOUS run's results.json gpt-4.1-mini "
            "side_by_side entry instead of re-running it -- refused unless it completed "
            "exactly as many dialogues as today's subset, with the identical dialogue ids "
            "(part 2h, load_baseline_results())."
        ),
    )
    parser.add_argument(
        "--router-only",
        action="store_true",
        help=(
            "run ONLY the router call type for gpt-5-mini, on representative_prompts' "
            "golden-set router entries and every turn of the 30-dialogue Azure subset -- "
            "reports visible/reasoning/completion tokens vs bound and EUR, stops as soon as "
            "--max-eur would be exceeded (part 2j). No DB/Ollama preflight needed (the "
            "router call needs neither). Expected cost: well under the default --max-eur "
            "-- pass a small explicit --max-eur (e.g. 0.02) to keep this cheap."
        ),
    )
    args = parser.parse_args(argv)

    try:
        return _run(args)
    except Exception as exc:  # noqa: BLE001 - DA-14.7-migration-live-2a-2's last-resort safety
        # net: if anything still escapes every phase's own exception handling above, sanitize it
        # the same way (exception CLASS + HTTP status only -- never str(exc), never a traceback,
        # which could otherwise embed the live endpoint via httpx.HTTPStatusError.__str__) before
        # it reaches the terminal or the evidence file, and exit non-zero. Part 2e: with every
        # phase in ``_run`` now isolating its own exceptions (see that function's ``_checkpoint``),
        # this should only ever fire for a failure BEFORE any phase starts (e.g. ``get_settings``/
        # ``CostGuard.from_file`` itself) -- there is no partial report to lose at that point.
        info = _diagnostic_info(exc)
        print(
            f"ERROR: unhandled {info['exception_class']} (status_code={info['status_code']})",
            file=sys.stderr,
        )
        if args.output_dir is not None:
            try:
                args.output_dir.mkdir(parents=True, exist_ok=True)
                (args.output_dir / "summary.md").write_text(
                    f"UNHANDLED ERROR: {info['exception_class']} "
                    f"(status_code={info['status_code']})\n",
                    encoding="utf-8",
                )
                (args.output_dir / "results.json").write_text(
                    json.dumps({"unhandled_error": info}, indent=2), encoding="utf-8"
                )
            except OSError:
                pass
        return 1


def _run(args: argparse.Namespace) -> int:
    if args.check_config:
        try:
            for line in check_config_lines(args.prices):
                print(line)
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.show_bounds:
        # Part 2i (F44): zero env-file read, zero Azure call, zero cost guard -- same
        # discipline as --check-config/--preflight-only.
        for line in show_bounds_lines():
            print(line)
        return 0

    if args.preflight_only:
        # Part 2f: zero env-file read, zero Azure call, zero cost guard -- same discipline
        # as --check-config, proving the DB/Ollama side alone (e.g. right after bringing up
        # the gate stack via openai_live_check.sh's own --gate-db mode).
        checks = run_preflight()
        for line in format_preflight(checks):
            print(line)
        return 0 if all(check.ok for check in checks) else 1

    try:
        prices_path = resolve_prices_path(args.prices)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # Part 2h: --candidate-only/--baseline-from are only ever meaningful together -- checked
    # BEFORE anything else (zero EUR, zero env-file read either way).
    if args.candidate_only and not args.baseline_from:
        print("ERROR: --candidate-only requires --baseline-from <results.json>", file=sys.stderr)
        return 2
    if args.baseline_from and not args.candidate_only:
        print("ERROR: --baseline-from is only used together with --candidate-only", file=sys.stderr)
        return 2

    # Loaded early (part 2h) -- a pure local file read, no Azure call, no env-file read -- so
    # --candidate-only's baseline validation below can refuse BEFORE preflight/get_settings/any
    # cost guard even exist, exactly like resolve_prices_path()'s own fail-closed discipline.
    dialogues = load_dialogues()
    subset = azure_subset(dialogues)

    if args.router_only:
        # Part 2j: router needs neither the DB nor Ollama (it is one Azure call per prompt,
        # no retrieval, no conversation memory) -- skip phase (a)/(b)/(c) and the DB/Ollama
        # preflight below entirely, same early-exit discipline as --show-bounds/
        # --preflight-only, except this flag DOES spend real EUR (cost-guarded, part 2j).
        settings = get_settings()
        cost_guard = CostGuard.from_file(args.max_eur, path=prices_path)
        router_only_report: dict[str, Any] = {
            "generated_at_utc": _dt.datetime.now(_dt.UTC).isoformat(),
            "max_eur": args.max_eur,
            "router_only": measure_router_only(settings, cost_guard, dialogues, subset),
        }
        router_only_report["cost_log"] = cost_guard.log
        router_only_report["total_eur"] = round(cost_guard.spent_eur, 6)
        _write_report(router_only_report, args.output_dir)
        print(summarize(router_only_report))
        return 0

    baseline_reuse: dict[str, Any] | None = None
    if args.candidate_only:
        try:
            baseline_reuse = load_baseline_results(args.baseline_from, subset)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    # Part 2f (DA-14.7-migration-live-2f-1): the FIRST real user run lost 13/30 and 18/30
    # dialogues to OperationalError because no DB was running at all -- checked BEFORE
    # phase (a)'s first Azure call (never after), whenever phase (c) is going to run.
    # --smoke-only never reaches phase (c), so it never needs the DB/Ollama either.
    if not args.smoke_only:
        checks = run_preflight()
        if not all(check.ok for check in checks):
            for line in format_preflight(checks):
                print(line, file=sys.stderr)
            print(
                "ERROR: preflight failed -- refusing to make any Azure call (EUR 0 spent). "
                "Fix the above (bring up a DB with the seeded corpus, e.g. "
                "openai_live_check.sh's own --gate-db mode, and/or start Ollama), or pass "
                "--smoke-only to skip phase (c) entirely.",
                file=sys.stderr,
            )
            if args.output_dir is not None:
                args.output_dir.mkdir(parents=True, exist_ok=True)
                (args.output_dir / "summary.md").write_text(
                    "\n".join(format_preflight(checks)) + "\nPREFLIGHT FAILED\n",
                    encoding="utf-8",
                )
                (args.output_dir / "results.json").write_text(
                    json.dumps({"preflight_failed": [vars(check) for check in checks]}, indent=2),
                    encoding="utf-8",
                )
            return 2

    settings = get_settings()
    cost_guard = CostGuard.from_file(args.max_eur, path=prices_path)
    report: dict[str, Any] = {
        "generated_at_utc": _dt.datetime.now(_dt.UTC).isoformat(),
        "max_eur": args.max_eur,
    }

    def _checkpoint() -> None:
        """DA-14.7-migration-live-2e-2/2e-3: write whatever ``report`` holds AT EVERY phase
        boundary (success, cost-guard stop, or an isolated phase error alike). The FIRST real
        user run lost every phase's already-computed results to one unhandled exception in the
        LAST phase it reached -- this ensures a failure in phase N+1 never erases phase N's
        already-written evidence."""
        report["cost_log"] = cost_guard.log
        report["total_eur"] = round(cost_guard.spent_eur, 6)
        _write_report(report, args.output_dir)

    def _fail(key: str, exc: CostCapExceeded) -> int:
        report[key] = str(exc)
        partial = getattr(exc, "partial_results", None)
        if partial is not None:
            report["side_by_side"] = partial
        _checkpoint()
        print(summarize(report))
        return 2

    try:
        report["smoke"] = run_smoke(settings, cost_guard, skip_baseline=args.candidate_only)
    except CostCapExceeded as exc:
        return _fail("smoke_blocked", exc)
    except Exception as exc:  # noqa: BLE001 - 2e: phase isolation -- see this function's
        # ``_checkpoint`` and the module docstring. A failure in THIS phase must not stop the
        # REST of the run; it is recorded and phase (b) still runs.
        report["smoke_error"] = _diagnostic_info(exc)
    _checkpoint()

    try:
        report["token_budget"] = measure_token_budget(settings, cost_guard, dialogues)
    except CostCapExceeded as exc:
        return _fail("token_budget_blocked", exc)
    except Exception as exc:  # noqa: BLE001 - 2e: phase isolation, see above.
        report["token_budget_error"] = _diagnostic_info(exc)
    _checkpoint()

    if not args.smoke_only:
        from rag_app.db.session import make_session_factory

        session_factory = make_session_factory()
        try:
            report["side_by_side"] = run_side_by_side(
                settings,
                cost_guard,
                session_factory,
                subset,
                skip_baseline=args.candidate_only,
                baseline_reuse=baseline_reuse,
            )
        except CostCapExceeded as exc:
            return _fail("side_by_side_blocked", exc)
        except Exception as exc:  # noqa: BLE001 - 2e: phase isolation, see above.
            report["side_by_side_error"] = _diagnostic_info(exc)
        _checkpoint()

    print(summarize(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
