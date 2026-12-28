"""Typed application configuration.

All configuration is loaded from environment variables (or a local `.env` file).
Nothing sensitive is hardcoded; see `.env.example` for the full list of keys.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from types import UnionType
from typing import Annotated, Any, Literal, Union, get_args, get_origin

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from rag_app.settings.alerts import AlertsSettings
from rag_app.settings.auth_mode import AuthModeSettings

# DEBT-077 (block 15-H-alerts, option A landed in 15-invite): this file deliberately imports
# NOTHING ELSE from `rag_app` EXCEPT `rag_app.settings.*` (see `test_backend_image.py::
# test_config_module_does_not_import_other_rag_app_modules`, which allow-lists exactly that
# one package) -- the Dockerfile's narrow COPY stages `rag_app/__init__.py` + this file +
# the whole `rag_app/settings/` directory (tiny, dependency-free leaf modules) before the
# reranker-download layer, so `from rag_app.config import get_settings` keeps working with
# nothing ELSE under `rag_app/` present on disk yet. `Settings` below actually INHERITS
# `AlertsSettings`/`AuthModeSettings` now -- the original `15-H-alerts` block could only ship
# a same-shape, non-inherited "target contract" (`AlertsSettings`) plus a parity test, because
# this Dockerfile/allow-list extension had not landed yet; see `rag_app.settings`'s own
# docstring for the full history.

# Development-only features (the project plan §1 rule 2, "fail-closed flags"): fake LLM
# provider (Phase 16), defence lab (13), data explorer (19), code-fix (20). Each one is a
# boolean Settings field declared with `dev_only_flag(...)`; the registry is DERIVED from that
# field metadata (DA-C-5), so there is no separate list to forget. With ENV=prod (the
# default) the API refuses to start while any of them is on. As a backstop, a boolean field
# (plain `bool`, `bool | None`, `Optional[bool]` or `StrictBool`)
# whose NAME looks development-only (DEV_ONLY_NAME) counts as dev-only even when it was not
# declared that way, and a unit test fails on it. A development-only VALUE of a non-boolean
# field needs its own validator: LLM_PROVIDER=fake (T16.3.3) is refused in
# `validate_api_settings` (and again by `rag_app.llm.make_chat_client`).
DEV_ONLY_MARK = "dev_only"
DEV_ONLY_NAME = re.compile(
    r"(^|_)(fake|mock|stub|lab|labs|explorer|code_fix|codefix|dev|debug|demo|unsafe|insecure)(_|$)"
)


def dev_only_flag(description: str) -> Any:
    """A development-only boolean Settings field: off by default, refused with ENV=prod."""
    return Field(default=False, description=description, json_schema_extra={DEV_ONLY_MARK: True})


# Resolved once, eagerly, at import time -- not lazily behind `functools.lru_cache`, which
# only locks around the cache dict itself, not around a call to the wrapped function: two
# threads racing to build the very FIRST `Settings()` in a process could both miss the empty
# cache and each compute (and briefly see) a different `secrets.token_hex(16)` value before
# one wins the write, so the first streamed request in that window could still mismatch.
# Python guarantees a module only executes once (serialised by the import lock), so this
# line runs exactly once per process regardless of how many threads import/use `config.py`.
_DEFAULT_CANARY_TOKEN = secrets.token_hex(16)


def _default_canary_token() -> str:
    """The process-wide default for `Settings.canary_token` -- every `Settings()` built in
    this process (no `CANARY_TOKEN` env override) gets the SAME random value. See
    `Settings.canary_token`'s own comment for why an unmemoized-per-call default would make
    the canary check unable to ever catch a real leak."""
    return _DEFAULT_CANARY_TOKEN


class DevOnlyFlagInProdError(RuntimeError):
    """A development-only feature is enabled while ENV=prod."""


class SettingsValidationError(RuntimeError):
    """The API refuses to start: a required setting is missing or invalid (T11.2.2).

    The message names the settings and the rule, never a value."""


# Development default of DATABASE_URL (the local compose database). With ENV=prod the API
# refuses to start on it: production must say where its database is.
DEV_DATABASE_URL = "postgresql+psycopg://rag:rag@localhost:5432/rag"
# T15.2.5: renamed from JWT_SECRET_MIN_LENGTH -- JWT_SECRET itself is gone, but
# CSRF_SECRET/LOCKOUT_HMAC_SECRET still share this same minimum-length rule.
SECRET_MIN_LENGTH = 32
# DA-11bH-4 (block H fix, 11b): upper bound for EMBED_TIMEOUT_SECONDS. Budget: backend cold
# ~60s + embed wait + answer ~5s must stay under Azure ingress's ~240s hard cutoff, so any
# value that leaves less than ~10s of margin always loses the race to the ingress -- the
# request gets cut by Azure with a generic ingress-timeout error instead of the intended
# clear EMBED_TIMEOUT_SECONDS-driven one. 230s keeps that margin.
EMBED_TIMEOUT_MAX_SECONDS = 230


class JobSettings(BaseSettings):
    """The minimal settings of the Jobs (migrations, purge, backup — T11.2.2).

    A Job only needs to know where the database is. It never reads, needs or validates
    ``DATA_MASTER_KEY``, so the Jobs' Container Apps definitions do not carry that secret,
    and a Job starts without it. (``JWT_SECRET`` used to be named here too -- T15.2.5
    removed it from the application entirely, not only from the Jobs' scope.)
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Environment (T11.0.10) ---
    # "prod" unless ENV says otherwise: a missing or forgotten ENV can never switch on a
    # development-only feature. The local .env sets ENV=dev; Azure never sets it.
    env: Literal["dev", "prod"] = "prod"

    # --- Database (PostgreSQL + pgvector) ---
    database_url: str = DEV_DATABASE_URL

    @field_validator("database_url")
    @classmethod
    def _use_psycopg3_driver(cls, v: str) -> str:
        """Force the psycopg (v3) driver on a bare Postgres URL.

        A cloud connection string like ``postgresql://user:pass@host/db`` carries no
        ``+driver``, so SQLAlchemy would default to psycopg2 — which we don't ship (the
        project is psycopg v3 only). Rewriting the scheme here fixes both the app engine
        and the Alembic migration engine, so the container can run its own migrations.
        Any explicit driver (e.g. ``+psycopg``, ``+asyncpg``) is left untouched.
        """
        for scheme in ("postgresql://", "postgres://"):
            if v.startswith(scheme):
                return "postgresql+psycopg://" + v[len(scheme) :]
        return v


class Settings(JobSettings, AuthModeSettings, AlertsSettings):
    """Application (API) settings, populated from the environment / `.env`.

    Constructing them never fails on a missing secret; the API validates them in its
    lifespan (``validate_api_settings``) and refuses to start. Jobs use ``JobSettings``.
    ``auth_mode``/alert_* fields come from the ``rag_app.settings`` mixins above (DEBT-077).
    """

    # --- Ollama / models (only 3 models across the whole system) ---
    ollama_host: str = "http://localhost:11434"
    llm_model: str = "qwen2.5:7b-instruct-q4_K_M"
    embed_model: str = "bge-m3"
    # T11.6b.6 (block H, 11b): how long `OllamaEmbedder.embed()` waits for a response —
    # the SAME setting for both `/chat` and `/chat/stream` (retrieval calls one shared
    # embedder either way; see rag_app.retrieval). 170s (was a hard-coded 120s in
    # embeddings.py): the 2026-10-06 cold-start smoke failed at 183s because the Ollama
    # image pull (130s for the pre-block-H fat image) took longer than the old 120s embed
    # wait, so the backend answered HTTP 500 before Ollama ever finished waking up.
    # Budget: backend cold ~60s + embed wait <=170s + answer ~5s ~= 235s, under Azure
    # ingress's ~240s hard cutoff -- waiting any longer is useless (the ingress cuts the
    # request first). Once the slim Ollama image's own cold-start is measured on Azure,
    # this may be lowered towards ~100-120s (so a genuinely stuck warm Ollama fails
    # faster) -- a deliberate follow-up, not done here. Must stay <= EMBED_TIMEOUT_MAX_SECONDS
    # (DA-11bH-4): above it the Azure ~240s ingress cutoff always wins the race first.
    embed_timeout_seconds: int = 170
    # T13.13.3 (DEBT-061, demo mode) / T13.J4-fix (DEC-049, DA-13-J3J4-4): how long Ollama
    # keeps `bge-m3` resident after an `/api/embed` call (`OllamaEmbedder.embed()` sends this
    # on EVERY call, not only the warm-up one -- one code path, never a demo-only branch).
    # "5m" matches Ollama's OWN server-side default -- the 13-J4 block's original "3h,
    # always, everywhere" choice pinned `bge-m3` resident for up to 3h on the user's own dev
    # PC (native Ollama) after any local dev/test run that touches the embedder, which the DA
    # review flagged as silently tying up VRAM/RAM on a machine also used for gaming (user's
    # own standing rule). DEC-049 (user, 2026-11-23): keep the default at Ollama's own 5
    # minutes everywhere, including the dev PC, and scope the longer 3h window to an actual
    # Azure demo only -- `demo-mode.sh on` (removed from `next` by DEC-098/AZ-freeze-fix,
    # now only on branch `azure`) sets `EMBED_KEEP_ALIVE=3h` as a Container App env var on
    # the BACKEND, in the SAME `az containerapp update` call it already makes to wake it (no
    # extra revision); `off` removes the var, restoring this default. The `EMBED_KEEP_ALIVE`
    # env var mechanism itself is unaffected by the removal -- only the script that used to
    # set it is gone from `next`.
    embed_keep_alive: str = "5m"
    # T11.5.1/T11.5.3 (11b block F): adopted winner. v2-m3 fp32 (any top_k/max_length)
    # could not clear the 1.5s/2-thread floor -- see the ADR (decision 8) for the full
    # matrix. bge-reranker-base, dynamically int8-quantized, is the ONLY family with a
    # passing cell; eval on the winning cell matched or BEAT the v2-m3 baseline on every
    # metric (recall 1.0, faithfulness 1.0, correctness 1.0 vs 0.9, correct_abstention 1.0).
    reranker_model: str = "BAAI/bge-reranker-base"
    # Hugging Face commit of reranker_model (a full 40-hex commit hash, never a branch/tag):
    # the loader reads exactly this snapshot — from the local cache first, offline — so a
    # changed or compromised Hub repo cannot change the code/config that runs (DA-B-7). MIT
    # licence (checked via the HF Hub API, 2026-10-05) -- any use allowed.
    reranker_revision: str = "2cfc18c9415c912f9d8155881c133215df768a70"
    # Token cap fed to the cross-encoder (T11.5.1, 11b block F): a Settings field (rather
    # than only the module constant in reranking.py) so the experiment matrix can override
    # it per run without touching code, and so a future winner can be adopted by changing
    # one value here. 256 is the winning cell's value (reranking.RERANKER_MAX_LENGTH, the
    # module constant, stays 512 -- the sentence_transformers/non-quantized DEFAULT).
    reranker_max_length: int = 256
    # Dynamic int8 quantization of the reranker's Linear layers (T11.5.1, 11b block F).
    # sentence_transformers.CrossEncoder's OWN dynamic-quantization integration is broken
    # (reassigning a quantized module back onto the wrapper corrupts its forward-kwargs
    # introspection, reproduced in block F -- see the ADR); when true, reranking.py loads a
    # raw transformers model/tokenizer instead of the sentence_transformers wrapper for this
    # ONE path. True is the adopted winner: fp32 bge-reranker-base alone still missed the
    # floor (p95 1595.8ms at top_k=10/max_length=256); only int8 clears it (p95 1024.5ms).
    reranker_quantize: bool = True
    # Keep the model resident in VRAM between requests (avoids a cold ~5 GB reload
    # per idle window). Ollama accepts a duration ("30m") or -1 to keep forever.
    ollama_keep_alive: str = "30m"
    # DEC-064 (block eval-determinism): a fixed seed sent as Ollama's own ``options.seed``
    # on every call -- pins the server's internal RNG (tie-breaking among near-equal
    # logits) so the SAME prompt/options produces the SAME output run to run. Always on,
    # never only for the eval: every caller in this codebase already runs at
    # ``temperature=0`` (greedy decoding, see ``ChatClient``'s own default), so a fixed
    # seed changes nothing about WHAT gets generated for production traffic -- it only
    # removes a source of non-determinism the gate's own golden-set replay was hitting
    # (see the ADR's "eval-determinism" section). ``None`` disables it (omits the key
    # entirely, Ollama's own pre-14-D1 behaviour) for anyone who needs to rule it out.
    ollama_seed: int | None = 42

    # --- LLM provider selection ---
    # "ollama" (local/free, the dev default) or "azure_openai" (hosted, cloud path).
    # "fake" (T16.3.3/DEC-170, rag_app.llm_fake) is test-only: refused unless ENV=dev.
    # The Azure_* keys are only read when llm_provider == "azure_openai"; see ADR phase 10.
    llm_provider: str = "ollama"
    azure_openai_endpoint: str = ""
    azure_openai_api_key: str = ""
    azure_openai_deployment: str = ""
    azure_openai_api_version: str = "2024-10-21"
    # DEBT-036 (model migration): the current deployment (gpt-4.1-mini, non-reasoning chat
    # family) sends "max_tokens" and a custom "temperature" to the Chat Completions API. A
    # reasoning-tier target model (o-series, gpt-5 family) rejects both: it needs
    # "max_completion_tokens" instead of "max_tokens", and errors if "temperature" is sent
    # at all (no custom sampling temperature on reasoning models) -- so the field is a
    # per-deployment switch, not a per-call one. Off by default: flipping it is exactly the
    # "behind config" step 14.7-migration's code change prepares, with no behaviour change
    # for today's gpt-4.1-mini deployment until the orchestrator sets it alongside a new
    # AZURE_OPENAI_DEPLOYMENT. See docs/adr/adr_phase14_assistant.md's 14.7-migration section.
    azure_openai_reasoning_model: bool = False
    # DA-14.7-migration-1 (API-version compatibility): `azure_openai_api_version` above is
    # pinned for the NON-reasoning (today's gpt-4.1-mini) path; a reasoning-family deployment
    # may need a different API version to accept the reasoning-model request shape -- Azure
    # OpenAI's GA API versions do not uniformly support every model family's newest request
    # parameters. Read ONLY when `azure_openai_reasoning_model` is True (`llm.py`'s
    # `AzureOpenAIChat.__init__`); defaulting it to the SAME value as `azure_openai_api_version`
    # keeps today's zero-behaviour-change guarantee until an operator sets it explicitly.
    # **Not live-verified in this block** (14.7-migration-live, part 2a, 2026-11-27): every
    # command that referenced the Azure OpenAI key file was denied by the permission system
    # (3 attempts, all with no secret read -- an existence check, a source-and-print-only-
    # whether-set, and the same with sandboxing disabled), so the live smoke call
    # DA-14.7-migration-1 asked for could not run. See the ADR's "Known limitations" and this
    # block's status file for the blocker; confirm/override this value before the first real
    # gpt-5-mini call.
    azure_openai_reasoning_api_version: str = "2024-10-21"
    # DA-14.7-migration-2 / 14.7-migration-live part 2g (reasoning-token headroom): reasoning-
    # family models spend hidden "reasoning tokens" from the SAME budget as
    # `max_completion_tokens` as the visible completion -- a bound sized for the non-reasoning
    # gpt-4.1-mini path (every call site's own small, fixed constant: `max_tokens` below,
    # `generation.GROUNDEDNESS_MAX_TOKENS`, `assistant.router.ROUTER_MAX_TOKENS`, ...) can
    # silently truncate or empty the visible reply on the reasoning path (exactly what the
    # user's 3rd real run hit: 16/30 `gpt-5-mini` dialogues failed with
    # `AzureReasoningBudgetExhausted`, `finish_reason=length`, empty content).
    #
    # **Live-measured** (2026-11-28 13:24 run, `scripts/azure/openai_live_check.sh`'s own
    # phase (b), `~/secrag-agent-logs/14.7-migration-live/evidence/live-20261128T132401Z/
    # results.json["token_budget"]`): per-call `reasoning_tokens` ranged ~64-512 (router up to
    # 512, answer up to 448, groundedness up to 192); the worst single-call TOTAL
    # (`reasoning_tokens` + visible) reached 1208 of the then-provisional 3072 bound (router).
    # One FLAT headroom, added on top of every call type's own small non-reasoning base,
    # replaces that one bound (and the groundedness-only second bound) -- `call_type`-specific
    # tuning is a documented self-reported limitation (ADR "Decision -- part 2g"), not solved
    # here.
    #
    # Arithmetic: headroom = 1024 ~= 2x the worst single-call `reasoning_tokens` observed (512)
    # -- generous margin for the per-call variance the measurement showed, without re-tuning
    # per call type. Cross-check: answer's own base (`max_tokens`, 1024) + this headroom (1024)
    # = 2048, which independently matches `measure_token_budget`'s own `recommended_max_tokens`
    # (a different, 1.5x-worst-observed-total formula) computed from the SAME run's data --
    # two independent derivations landing on the same number. For groundedness: base
    # (`generation.GROUNDEDNESS_MAX_TOKENS`, 16) + 1024 = 1040, comfortably above the worst
    # groundedness total observed (261) in that run. Self-reported boundary: router's own base
    # is tiny (`ROUTER_MAX_TOKENS`, 200), so its reasoning bound (1224) sits close to the
    # worst router TOTAL this one run already observed (1208) -- a future run with a larger
    # router reasoning spend could still exhaust it; `eval.azure_side_by_side`'s per-failure
    # `call_type` (part 2g) is the intended signal to raise this constant (or add a
    # per-call-type override via `effective_bound`'s own `call_type` parameter) if that
    # happens in practice.
    azure_openai_reasoning_headroom_tokens: int = 1024

    # Part 2j (14.7-migration-live, DEC-067 = A): the flat 1024 above is still the DEFAULT for
    # every call type not listed here. This map is the per-call-type override `effective_bound`'s
    # own `call_type` parameter was always built to accept (part 2g's docstring named it "the
    # extension point", never read until now).
    #
    # Root cause this map corrects (ADR "Decision -- part 2j", confirmed by reading the code, no
    # live call needed): the "583-713 visible router tokens" DA-14.7-migration-live-2g-2/run-6
    # flagged were an artifact of `eval.azure_side_by_side`'s OWN measurement-tool bug --
    # `representative_prompts`'s router-shaped entry sent a BARE user message with no system
    # prompt and no `response_format` json_schema constraint, so gpt-5-mini treated a security
    # question as an open-ended chat and wrote a full prose ANSWER to it, not a `RouterOutput`
    # classification. The real production router call (`assistant.router.route` ->
    # `llm.chat_json`) always sends the full `_ROUTER_SYSTEM` prompt plus Azure's
    # `strict: true` json_schema (`RouterOutput`: two enums, two short strings,
    # `additionalProperties: false`) -- structurally forbidding both the extra prose and any
    # field outside the schema. That measurement bug is fixed in the same part (phase (b)'s
    # router entry now uses the real prompt + schema shape).
    #
    # Arithmetic for "router" (1024, raised from part 2j's original 512 -- part 2k, from a REAL
    # `openai_live_check.sh --router-only` run, evidence
    # `~/secrag-agent-logs/14.7-migration-live/evidence/live-20261128T221541Z/results.json`):
    # part 2j's 512-headroom estimate assumed a router reasoning spend comparable to
    # groundedness's own worst case (up to 192 tokens) -- the real run disproved that for
    # AMBIGUOUS messages specifically: `ambiguous-is-it-safe:0` exhausted the FULL 712-token
    # bound (reasoning 712, visible 0 -- no classification emitted at all) and
    # `ambiguous-fix-it:0` used 702, both far past the 512 headroom (most OTHER messages still
    # reason only ~128, confirming non-ambiguous router calls stay cheap). Raised to 1024 --
    # the SAME flat default every other, already-safely-measured call type already uses, no
    # longer a distinct override -- bound 1224, comfortably clear of the worst observed total
    # (712) with margin for a harder ambiguous case still to be seen. **Confirmed live** (this
    # run), unlike part 2j's own estimate; `openai_live_check.sh --router-only --show-bounds`
    # remains the standing check before a future paid run if router reasoning spend ever grows
    # again.
    azure_openai_reasoning_headroom_by_call_type: dict[str, int] = Field(
        default_factory=lambda: {"router": 1024}
    )

    def effective_bound(self, base: int, call_type: str = "") -> int:
        """THE one helper (14.7-migration-live part 2g) every LLM call site uses to get its
        token bound: `base` (that call site's own small, fixed, non-reasoning constant)
        unchanged on the non-reasoning path (today's gpt-4.1-mini/Ollama -- byte-identical
        behaviour to before this helper existed), `base + <this call type's headroom>` on the
        reasoning path (gpt-5-mini family) because hidden reasoning tokens share the same
        completion-token budget as the visible reply (see that field's own docstring for the
        measured arithmetic).

        `call_type` (part 2j: now actually READ, not just accepted): looked up in
        `azure_openai_reasoning_headroom_by_call_type` first; any call type not listed there
        (today: everything except "router") falls back to the flat
        `azure_openai_reasoning_headroom_tokens` default, unchanged from part 2g. Replaces the
        old `effective_max_tokens`/`effective_groundedness_max_tokens` pair (DA-14.7-
        migration-2), which only ever had room for exactly two call sites."""
        if self.llm_provider == "azure_openai" and self.azure_openai_reasoning_model:
            headroom = self.azure_openai_reasoning_headroom_by_call_type.get(
                call_type, self.azure_openai_reasoning_headroom_tokens
            )
            return base + headroom
        return base

    # --- Token cost estimation (T14.5.4) ---
    # Plain Settings, NEVER the private status/azure_prices.json file (that file must never
    # be read by the running app -- the project plan 14.5/ADR). Local Ollama is always free (no
    # Settings field could ever make it otherwise -- rag_app.cost.estimate_cost hard-codes
    # 0.0 for any provider other than "azure_openai", never reads these two fields for it).
    # The defaults below are a deliberately approximate, documented stand-in for Azure
    # OpenAI's real published per-1k-token price (which varies by model/region/time) -- an
    # operator sets the real figures via env vars for an accurate estimate; a wrong default
    # only ever skews the chat footer/admin dashboard's own ESTIMATE, never a real Azure bill.
    azure_openai_cost_per_1k_input_tokens: float = 0.00015
    azure_openai_cost_per_1k_output_tokens: float = 0.0006
    cost_currency: str = "EUR"

    # --- Answer cache (T15.7.3, block cache-A, DEC-068 = options 4+7) ---
    # Plain runtime toggle, NOT a `dev_only_flag`: the cache is permission-safe by
    # construction (keyed AFTER the asker's own permission-filtered retrieval, T15.7.1/
    # T15.7.5) so it is never refused under ENV=prod the way `lab_enabled` is -- it is only
    # off in Azure until 15-P's own smoke proves the behaviour there too (T15.7.3's own
    # wording). Default True so local dev/the gate exercise it without extra setup; the
    # Azure Container App env sets it to false until that smoke runs (runbook note, folded
    # into the promotion's pre-merge list by the orchestrator). Wired into
    # `generation.answer_question`/`answer_question_stream` by block 15-D (still dormant
    # end-to-end behind feature stage `rag-answer-cache`, X13 -- this flag alone never flips
    # it live). M-3 (cache-A-fix, 2026-12-05 audit): the two fields below must be strictly
    # positive while this is `True` -- `_answer_cache_values_when_enabled` below enforces it
    # at `Settings()` construction (API/CLI/Job start-up), so a `0` typo meant to "disable"
    # the cache fails FAST and CLEARLY instead of surfacing later, mid-reindex/mid-purge, as
    # a `ValueError` from `AnswerCache.__init__` AFTER real data was already written.
    answer_cache_enabled: bool = True
    answer_cache_max_entries: int = 512
    answer_cache_ttl_seconds: float = 3600.0

    # --- Ingestion / chunking ---
    chunk_size: int = 1200
    chunk_overlap: int = 150

    # --- Retrieval / agent limits ---
    # T11.5.1/T11.5.3 (11b block F): 10 is the winning cell's candidate-pool size -- the
    # cross-encoder's input batch size, and the dominant lever on its own CPU cost; eval
    # confirmed recall still 1.0 at this smaller pool against the real corpus (see the ADR).
    top_k: int = 10
    rerank_top_n: int = 4
    max_agent_steps: int = 6

    # DEC-151 block 3 (retrieval-dilution, `retrieval.py`/`reranking.py` ADR section):
    # multiplies a framework/language-specific cheat sheet chunk's rerank score
    # (``reranking.is_framework_document``) -- 1.0 disables it (every pre-existing caller/
    # test). The measured matrix (docs/adr/adr_phase17_corpus.md) swept 0.5/0.3/0.2/0.1/0.05
    # against the real (inactive) v2 corpus: 0.5/0.3 were not enough to drop
    # ``cs-fastapi-security`` out of the final top_n for the ``abstain-es-nginx`` target;
    # 0.2 is the first value that does, with 0 v1 regressions (no v1 golden item names a
    # framework doc) -- a bare cross-encoder "win" still survives a 0.2 cut whenever no
    # competing topic chunk reached the candidate pool at all, so a genuinely
    # framework-specific question is unaffected.
    retrieval_framework_score_penalty: float = 0.2

    # --- Reranker concurrency cap (T11.5.1b, DA-11bE-3) ---
    # CPU cross-encoder inference does not parallelize: block E measured +35% p95 at 2
    # concurrent /chat requests and +218% at 4, on the same shared instance, no throughput
    # gain. Azure's secrag-backend/secrag-ollama run with --cpu 2 and
    # --scale-rule-http-concurrency 10 with ONE replica until KEDA autoscaling (16.3) — so
    # today, up to 10 concurrent chat requests can reach the same process. Bounding how many
    # may call CrossEncoder.predict() at once keeps the rest waiting (never failing) instead
    # of all contending for the same 2 vCPUs simultaneously. 2 matches the container's vCPU
    # count; raise only once 16.3 scales replicas instead of trusting a bigger local bound.
    rerank_concurrency: int = 2
    # Output bound of the answer generation call (DA-31b-3; the worst-case cost per answer in
    # ADR 11 "Costs" uses it). The groundedness check has its own bound (generation.py).
    max_tokens: int = 1024

    # --- Ollama context window per call type (T11.3.4) ---
    # Explicit so a request is never silently truncated by Ollama's small built-in default
    # (2048): worst case today is rerank_top_n (4) chunks of up to chunk_size + chunk_overlap
    # (~1350 chars each) plus the system prompt, the question and the output budget
    # (max_tokens=1024 for the answer, GROUNDEDNESS_MAX_TOKENS=48 for groundedness) comes
    # close to or over 2048 tokens already. Measured on the development machine (RTX 4060,
    # qwen2.5:7b-instruct-q4_K_M + bge-m3 both resident): num_ctx 2048/4096/8192 cost
    # ~4.53/4.64/4.87 GiB VRAM for qwen alone (bge-m3 adds ~0.74 GiB) — comfortably under the
    # 8 GiB card even at 8192 (~1.8 GiB headroom); see ADR 11 decision 8 for the full table.
    # **Both values below MUST stay equal.** Ollama reloads the whole model (~6.3 s measured)
    # whenever a request's `num_ctx` differs from the currently loaded one — including a
    # request that omits `num_ctx` entirely (it then means Ollama's own default, 2048, which
    # already differs from either value here). Since one answer always calls generate then
    # groundedness back to back, a mismatch would reload qwen *twice* per answer (once for
    # groundedness, once more for the next answer's generate) — a measured ~12.6 s regression
    # that the quality/functional tests cannot see (they do not pin down wall-clock time).
    # `test_num_ctx_answer_and_groundedness_must_match` (test_llm_bounds.py) guards this.
    # Azure OpenAI's context window is fixed by the deployment, not by this setting — these
    # two are read only on the Ollama path (`LLM_PROVIDER=ollama`; see llm.py). DA-11bB-1
    # (block C, 11b): the agentic query rewrite (`agentic.reformulate`) and the eval
    # correctness judge (`eval.judge.judge_correctness`) are NOT a future risk — the `eval`
    # gate step (`eval.benchmark`/`eval.runner`) already reuses ONE `OllamaChat` across
    # generate -> groundedness -> judge (and the router's rewrite, when exercised) on every
    # golden-set item, i.e. the SAME process/keep-alive window as generate/groundedness,
    # today. Both now pin `num_ctx_answer` too (`test_router_and_judge_calls_now_pin_num_ctx_
    # to_match_answer_groundedness`, test_llm_bounds.py) so qwen is never reloaded mid-run. A
    # future conversation-summary call must do the same the moment it can share a process/
    # keep-alive window with any of these — never assume "CLI/eval only" means "safe to omit".
    num_ctx_answer: int = 8192
    num_ctx_groundedness: int = 8192

    # --- Agentic router ---
    # Best rerank (cross-encoder) score below this is considered "thin" -> reformulate+retry.
    thin_threshold: float = 0.5
    max_query_rewrites: int = 1

    # --- Rate limiting (token bucket) ---
    rate_limit_capacity: int = 60
    rate_limit_refill_per_second: float = 1.0
    rate_limit_chat_cost: float = 5.0  # cost-aware: an LLM answer costs more than 1 token
    # DEC-050 (T13.J4-fix, DA-13-J3J4-5): GET /wake's OWN much tighter bucket -- 1 request
    # per 60s per key -- never the generic bucket above (60/1-per-second, generous enough
    # for a single actor to sustain forever). See rag_app.api.deps.get_wake_rate_limiter.
    wake_rate_limit_capacity: int = 1
    wake_rate_limit_refill_per_second: float = 1.0 / 60.0

    # --- Global daily answer cap (R6-1, rag_app.usage_cap) ---
    # Answers per UTC day for ALL users together, counted in `usage_daily` before any LLM
    # call. 0 = off (ENV=dev only; ENV=prod requires a positive cap). Azure runs 150
    # (D-2026-10-01-1) = this default, so a lost env var (gotcha 7) can never raise it.
    daily_answer_cap: int = 150

    # --- Auth / security ---
    # Master key (urlsafe base64, 32 bytes) that wraps per-user data keys. Set in .env.
    data_master_key: str = ""
    # ASVS V11.2.2 (block asvs-crypto, crypto agility): comma-separated, OLD master keys
    # that may still DECRYPT (never encrypt -- `rag_app.crypto`'s `MultiFernet` always
    # encrypts with `data_master_key` above). Empty = no rotation in flight (today's
    # single-key behaviour, unchanged). Populated only during the window between running
    # `rag_app.keyrewrap` and the operator's own deliberate decision to drop an old key --
    # see docs/security/KEY_MANAGEMENT.md.
    data_master_key_previous: str = ""
    # T12.4.4: the DEFAULT depends on ENV (see `_default_require_email_verification_with_prod`
    # below) -- off in dev, on in prod, unless explicitly set either way (model_fields_set,
    # same pattern as `_database_url_problem`'s "explicitly set" check). An explicit
    # REQUIRE_EMAIL_VERIFICATION=false in ENV=prod is still honoured (e.g. a demo account
    # runbook step) -- this only fills in a sane default, never overrides one.
    require_email_verification: bool = False  # gate login on a verified email when true
    # Lockout (0007 "part 2", T12.4.2): HMAC key for `rag_app.lockout`'s per-account key —
    # never the email itself, and never shared with CSRF_SECRET (domain separation between
    # unrelated secrets). Always required (not only with ENV=prod): the lockout counter must
    # work the same way in dev and prod, so a developer who forgets to set it finds out
    # immediately (validate_api_settings), not only once ENV=prod.
    lockout_hmac_secret: str = ""
    # DEBT-048 (T15.3.8): a secrag_purger-scoped connection string for the API process' ONE
    # purger-adjacent code path, `rag_app.purger.run_one_in_background` (admin purge-now/
    # retry) -- deliberately a SEPARATE, OPTIONAL setting from `database_url`, never a
    # fallback to it. Before this, that path's own `make_engine()` call (no argument) read
    # the SAME `database_url` the rest of the API uses (the DB OWNER credential locally,
    # same widening DA-13-B-4/DEC-034 already documented) to run the purger's own batch-
    # delete SQL -- functionally harmless (the owner is a superset of secrag_purger's
    # grants) but not least-privilege. Unset = the feature fails closed (logs a warning,
    # runs nothing inline; the hourly Job still finishes the tombstone within the 24 h
    # promise either way) rather than falling back to the wider credential.
    purger_database_url: str | None = None
    # CSRF (T12.1.4, P12-D2, DEC-010 = A): HMAC key for the double-submit token bound to the
    # session id. Same fail-fast treatment as LOCKOUT_HMAC_SECRET (validate_api_settings) --
    # always required, at least SECRET_MIN_LENGTH characters, never a real secret in
    # .env.example.
    csrf_secret: str = ""
    # Signed client IP (T12.1.6, T5/V7): HMAC key(s) the BFF signs `X-SecRAG-Client-IP` with,
    # comma-separated, CURRENT key first (rotation keeps the previous one verifiable for a
    # while). Empty = the feature is not adopted yet (12a-C/D): the backend silently falls
    # back to the connection address with no security event (nothing to be suspicious about
    # when nothing has ever been configured to sign). Once set, a missing/forged/stale
    # signature DOES fall back + emit a security event (rag_app.client_ip). Required with
    # ENV=prod once the BFF is the only path (T12.1.7+) -- checked here regardless, so a typo
    # cannot silently disable the check in production.
    client_ip_hmac_keys: str = ""

    # --- Email verification (SMTP) ---
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "no-reply@example.com"

    # --- Frontend ---
    # T12.5.3: no longer a CORS allow-list entry (CORS was removed entirely) -- only the
    # expected `Origin` header value for `require_origin`/`require_csrf` (`rag_app.csrf`).
    frontend_origin: str = "http://localhost:3000"

    # --- Email verification/reset links (DEBT-035 / DA-12aD-2; renamed T12.4.5) ---
    # Base URL used ONLY to build the links emailer.py puts in verification/reset e-mails —
    # `{base}/verify?token=...`, `{base}/reset?token=...`. T12.4.5 points these at the
    # FRONTEND's own `/verify`/`/reset` pages (a GET renders the page; a button there POSTs
    # the token, so a mail scanner pre-fetching the GET link can never consume it) instead of
    # the backend directly -- the previous field (`email_link_base_url`, default
    # "http://localhost:8000", the backend's own port) predates those pages. Renamed to
    # `public_app_url`/`PUBLIC_APP_URL` to say so plainly; no other code read the old name
    # (grepped). Default now the frontend's dev port.
    public_app_url: str = Field(default="http://localhost:3000")

    # --- Metrics (T11.3.2, TF4) ---
    # Prometheus histograms + the in-flight gauge are served on this SEPARATE internal
    # port — never the API port (`/metrics` would expose route/volume/error shape to the
    # browser). Only Prometheus (compose network / Azure, never published to a host port
    # or the internet) reads it.
    metrics_port: int = 9100
    # DA-11bA-2 (block D, 11b): default "0.0.0.0" because compose's `prometheus` service is a
    # SEPARATE container on the same compose network and needs a non-loopback bind to reach
    # this port at all. Azure does not run a scraper today (R6-1: no managed Prometheus) —
    # nothing reads this port there yet — so "127.0.0.1" is the SAFER choice once a sidecar
    # actually needs it (same-pod only); set `METRICS_BIND_ADDR=127.0.0.1` as a backend app
    # setting on Azure if/when that is confirmed (recommendation only — not applied here;
    # Container Apps ingress is configured once at `az containerapp create` time and only
    # ever targets port 8000, so this setting cannot make the metrics port internet-reachable
    # either way — see the runbook / ADR phase 11 decision 8).
    metrics_bind_addr: str = "0.0.0.0"  # noqa: S104 - see the comment above

    # --- Admin dashboard metrics backend (T13.1.3, T13.4.3, R6-4) ---
    # Empty by default: Azure runs no managed Prometheus at all (R6-4) -- the admin API's
    # `MetricsBackend` factory (`rag_app.metrics_backend.get_metrics_backend`) falls back to
    # reading THIS process's own in-process registry whenever this is unset (T13.4.3), rather
    # than a remote PromQL query. Locally, docker-compose.yml's `prometheus` service sets this
    # to `http://prometheus:9090` (same compose network as the backend container).
    prometheus_url: str = ""

    # --- Admin dashboard live updates (T13.4.1/T13.4.2, TF14) ---
    # Decided SERVER-SIDE, never a frontend build-time variable (TF14): the backend reads
    # this ordinary runtime setting (same mechanism as every other Settings field) and hands
    # it to the frontend as plain response data (`AdminFeaturesResponse.live_mode`) on every
    # `/admin/features` call -- the CSR dashboard reads THAT field to decide whether to open
    # an SSE stream or poll, never its own build-time env var. "sse": a long-lived
    # `GET /admin/stream` connection, local only. "polling" (DEFAULT, DA-13-C-4): Container
    # Apps' internal ingress + scale-to-zero make a long-lived connection unreliable
    # (TF16-style), so the dashboard instead re-fetches the REST routes on a low-frequency
    # timer + a manual "Refresh now" button -- the SAME "Azure-safe value IS the default"
    # shape as `prometheus_url`'s own empty default, so Azure needs NO explicit setting to
    # stay safe. `docker-compose.yml`'s backend service and `scripts/gate.sh`'s e2e/
    # security-headers/zap-baseline native backends explicitly set `ADMIN_LIVE_MODE=sse`
    # (local only, where a long-lived connection is reliable); Azure is never set at all.
    admin_live_mode: Literal["sse", "polling"] = "polling"

    # --- Defence lab (T13.3.1, local only — DEC-028) ---
    # Off by default (``dev_only_flag``, same backstop as every other development-only
    # feature in this file): with ``ENV=prod`` the start-up guard (``check_dev_only_flags``)
    # refuses to serve at all while this is on, and ``rag_app.api.app.create_app`` only
    # includes ``rag_app.api.lab``'s router when it is set, so a production/Azure deployment
    # never even registers the ``/admin/lab/*`` routes (a 404, not merely a 403) regardless
    # of ``ENV``. The field name itself already matches ``DEV_ONLY_NAME`` (starts with
    # ``lab_``), so the generic name-based backstop would catch a missing ``dev_only_flag``
    # too -- declared explicitly anyway, the project's own convention.
    lab_enabled: bool = dev_only_flag(
        "Defence lab (13-D): exposes /admin/lab/* probe-run routes. Off by default; refused"
        " with ENV=prod."
    )

    # --- Access modes (T15.9.1, DEC-072 = E1 + D1) ---------------------------------------
    # `auth_mode` itself is inherited from `rag_app.settings.auth_mode.AuthModeSettings`
    # (DEBT-077 option A; see that module for the full design, defaults and the T15.10.3/
    # DEC-078 demo->invite rename + its dedicated refusal message). These two stay declared
    # directly here -- unrelated to the per-feature-module split, no new settings file needed
    # for them:

    # Dev/test-only escape hatch (changes-since-plan item (d), 15-G1): with this ON,
    # POST /auth/register ignores AUTH_MODE entirely and behaves exactly as it did before
    # this feature existed -- the pre-existing backend test suite, scripts/gate.sh's native
    # e2e backend and docker-compose.yml's local dev stack all keep registering real
    # accounts through the public endpoint while 15-G2/15-G3 build the real invite link /
    # admin "Accounts" UI those call sites will eventually use instead.
    # `dev_only_flag()` makes this structurally impossible as a production bypass: with
    # ENV=prod, `check_dev_only_flags` (the API lifespan) refuses to start at all while it
    # is on, exactly like `lab_enabled` above.
    auth_allow_open_signup: bool = dev_only_flag(
        "Dev/test only (T15.9.1): POST /auth/register ignores AUTH_MODE and behaves as open"
        " signup. Off by default; refused with ENV=prod."
    )

    # Global cap on NEW accounts created per UTC day, across both modes (T15.9.1) --
    # admin-created today (T15.9.2); invite redemptions join once 15-G2 ships. Counted only
    # on a SUCCESSFUL creation (rag_app.signup_cap, the same reserve/release shape as
    # DAILY_ANSWER_CAP/rag_app.usage_cap above). 0 = off (ENV=dev only); ENV=prod requires a
    # positive cap -- see validate_api_settings.
    new_account_daily_cap: int = 20

    # --- T15.4.x (block 15-D): LLM security controls (OWASP LLM Top 10 2025) ---
    # T15.4.2: a random, high-entropy, per-process marker -- generated here, never a
    # human-chosen secret (a chosen value would defeat `rag_app.guardrails.contains_canary`'s
    # "cannot appear by coincidence" property). Settable via env only for a test/diagnostic
    # that needs a KNOWN value; the default is what every real process gets.
    #
    # `get_settings()` builds a brand-new `Settings()` on every call (no cache), so without
    # memoizing the DEFAULT itself, two calls in the same process (the prompt-building call
    # and the whole-answer leak check, or `guard_reply`'s own call) would each generate their
    # own random token -- the one embedded in the prompt would never match the one the checks
    # look for, so a real leak would never be caught. `_default_canary_token` always returns
    # the SAME `_DEFAULT_CANARY_TOKEN`, resolved once and eagerly at import time, so every
    # `Settings()` in the process shares the same value; an explicit `CANARY_TOKEN` env var
    # (test/diagnostic use) still overrides it per Settings(), same as before.
    canary_token: str = Field(default_factory=lambda: _default_canary_token())

    # T15.4.6: per-user, per-day LLM token budget (Postgres `daily_token_budget`, 0010) --
    # distinct from `daily_answer_cap` (a GLOBAL answer-count cap, rag_app.usage_cap) and from
    # `adversarial_eval_max_eur` below (a per-eval-run EUR cap): this one is per ACCOUNT,
    # counted in real tokens, shared with Phase 17's future background workers (same table,
    # same day key). Default 200_000 -- generous headroom (roughly 100 worst-case 2048-token
    # answers/day, see `effective_bound`'s own per-call-type bounds) so an ordinary user never
    # notices it, same "positive by default, same pattern as DAILY_ANSWER_CAP/
    # NEW_ACCOUNT_DAILY_CAP" shape; 0 = unlimited (ENV=dev convenience override only) -- ENV=prod
    # requires a positive value, see validate_api_settings.
    daily_token_budget_per_user: int = 200_000

    # T15.4.8 (DEBT-070): the DEFAULT `--max-eur` cap `rag_app.eval.gate`/`eval.runner` fall
    # back to for an Azure-provider eval run when the caller does not pass one explicitly --
    # reuses the same CostGuard shape `eval.azure_side_by_side.py` already proved. Local
    # Ollama runs never spend anything (rag_app.cost.estimate_cost), so this cap is only ever
    # consulted when `llm_provider == "azure_openai"`.
    adversarial_eval_max_eur: float = 0.20

    # --- Security alerts (T15.11.2, block 15-H-alerts) ---
    # The three alert_* fields are inherited from `rag_app.settings.alerts.AlertsSettings`
    # (DEBT-077 option A, 15-invite) -- no longer duplicated here.

    # --- Inactive accounts (T15.19.2, block inactive-accounts; DEC-092 C2+C3) ---
    # Configurable per install. ``rag_app.accounts.inactivity.run_inactivity_cycle`` (run by
    # the hourly purger, SAME Job/compose loop as the alerts/lockout/invite sweeps above)
    # measures every live account's inactivity against ``last_login_at`` (falling back to
    # ``created_at`` for an account that has never logged in): a regular user is warned,
    # then deactivated (the existing ``accounts:suspend_user:<id>`` switch), then
    # crypto-erased (the existing erasure path); an admin is warned then deactivated but
    # **never** auto-erased, and never deactivated while it is the only live, active admin
    # left (P13-D8, same guard shape as ``rag_app.api.admin.admin_erase_user``'s DEC-033).
    inactive_user_warn_days: int = Field(default=90, ge=1)
    inactive_user_deactivate_days: int = Field(default=120, ge=1)
    inactive_user_erase_days: int = Field(default=180, ge=1)
    inactive_admin_warn_days: int = Field(default=30, ge=1)
    inactive_admin_deactivate_days: int = Field(default=45, ge=1)

    @model_validator(mode="after")
    def _inactive_accounts_thresholds_ordered(self) -> Settings:
        """Same "fail loudly at construction time" discipline as
        ``_answer_cache_values_when_enabled`` below -- a misconfigured install (e.g. the
        erase threshold set lower than the deactivate one) must never silently run a cycle
        that skips a stage; every entrypoint that builds a ``Settings()`` refuses first."""
        if not (
            self.inactive_user_warn_days
            < self.inactive_user_deactivate_days
            < self.inactive_user_erase_days
        ):
            raise ValueError(
                "INACTIVE_USER_WARN_DAYS < INACTIVE_USER_DEACTIVATE_DAYS <"
                " INACTIVE_USER_ERASE_DAYS must all hold (got"
                f" {self.inactive_user_warn_days!r} < {self.inactive_user_deactivate_days!r} <"
                f" {self.inactive_user_erase_days!r})"
            )
        if not (self.inactive_admin_warn_days < self.inactive_admin_deactivate_days):
            raise ValueError(
                "INACTIVE_ADMIN_WARN_DAYS < INACTIVE_ADMIN_DEACTIVATE_DAYS must hold (got"
                f" {self.inactive_admin_warn_days!r} < {self.inactive_admin_deactivate_days!r})"
            )
        return self

    @model_validator(mode="after")
    def _default_require_email_verification_with_prod(self) -> Settings:
        """T12.4.4: ``require_email_verification`` defaults to ``True`` with ``ENV=prod`` and
        stays ``False`` with ``ENV=dev`` -- but only fills in the default; an explicit value
        (env var, ``.env``, constructor kwarg -- anything ``model_fields_set`` records) is
        always honoured, in either direction. Same "explicitly set" pattern as
        ``_database_url_problem``'s check on ``database_url``."""
        if self.env == "prod" and "require_email_verification" not in self.model_fields_set:
            self.require_email_verification = True
        return self

    @model_validator(mode="after")
    def _answer_cache_values_when_enabled(self) -> Settings:
        """M-3 (cache-A-fix, 2026-12-05 audit): ``ANSWER_CACHE_MAX_ENTRIES``/
        ``ANSWER_CACHE_TTL_SECONDS`` set to ``0`` -- an intuitive but WRONG way to try to
        "turn the cache off" -- used to pass straight through to the `Settings` object
        and only blow up the first time something called `rag_app.cache.get_answer_cache()`
        (`AnswerCache.__init__` itself already refuses ``0``/negative values): for the
        indexing CLI/the purger, that is their own UNCONDITIONAL `invalidate_all()` call,
        i.e. AFTER `index_chunks`/a purge batch already wrote its real data -- the indexing
        script would then exit non-zero even though the corpus WAS indexed, and the purger
        would raise right after marking a deletion request done. Refusing here instead, at
        construction time, turns it into an immediate, correctly-timed start-up error for
        every entrypoint (API, the indexing CLI, Jobs) that builds a `Settings()`. The
        correct way to disable the cache is `ANSWER_CACHE_ENABLED=false` -- the two numeric
        fields are then never read by anything, so any value is accepted."""
        if self.answer_cache_enabled and (
            self.answer_cache_max_entries < 1 or self.answer_cache_ttl_seconds <= 0
        ):
            raise ValueError(
                "ANSWER_CACHE_MAX_ENTRIES must be >= 1 and ANSWER_CACHE_TTL_SECONDS must be"
                " > 0 while ANSWER_CACHE_ENABLED is true (got max_entries="
                f"{self.answer_cache_max_entries!r}, ttl_seconds="
                f"{self.answer_cache_ttl_seconds!r}) -- set ANSWER_CACHE_ENABLED=false"
                " instead of 0 to disable the answer cache."
            )
        return self


def get_settings() -> Settings:
    """Return the application settings loaded from the environment."""
    return Settings()


def get_job_settings() -> JobSettings:
    """Return the Jobs' minimal settings (no secrets besides the database URL)."""
    return JobSettings()


def _database_url_problem(settings: JobSettings) -> str | None:
    from sqlalchemy.engine import make_url

    raw = settings.database_url.strip()
    if not raw:
        return "DATABASE_URL is empty"
    try:
        url = make_url(raw)
    except Exception:  # noqa: BLE001 - the message could echo the URL (password)
        return "DATABASE_URL is not a database URL"
    if not url.drivername.startswith("postgresql"):
        return "DATABASE_URL must be a PostgreSQL URL"
    if not url.database:
        return "DATABASE_URL names no database"
    if settings.env == "prod" and "database_url" not in settings.model_fields_set:
        return "DATABASE_URL is not set (ENV=prod refuses the local development default)"
    return None


def validate_api_settings(settings: Settings) -> None:
    """Fail-fast validation of the API's settings (T11.2.2), called from the API lifespan
    only — never at import time and never by a Job.

    Checks ``DATABASE_URL`` (a PostgreSQL URL; explicitly set when ``ENV=prod``),
    ``CSRF_SECRET`` (at least ``SECRET_MIN_LENGTH`` characters, T12.1.4),
    ``LOCKOUT_HMAC_SECRET`` (same length rule, T12.4.2),
    ``DATA_MASTER_KEY`` (a valid Fernet key), ``DATA_MASTER_KEY_PREVIOUS`` (every
    comma-separated entry, if any, must also be a valid Fernet key -- block asvs-crypto)
    and ``ENV`` (``dev``/``prod``),
    ``DAILY_ANSWER_CAP`` (never negative; positive with ``ENV=prod``),
    ``EMBED_TIMEOUT_SECONDS`` (always positive, and at most ``EMBED_TIMEOUT_MAX_SECONDS`` --
    DA-11bH-4), ``CLIENT_IP_HMAC_KEYS`` (at least one key set with ``ENV=prod`` --
    T12.1.6), ``AUTH_MODE`` (explicitly set with ``ENV=prod`` -- T15.9.1) and
    ``NEW_ACCOUNT_DAILY_CAP`` (never negative; positive with ``ENV=prod`` -- T15.9.1), and
    ``LLM_PROVIDER`` (never the test-only ``fake`` with ``ENV=prod`` -- T16.3.3).
    ``JWT_SECRET`` is no longer checked here at all (T15.2.5 — the setting itself
    is gone). Every problem is reported at once, by setting name only.
    """
    from cryptography.fernet import Fernet

    problems: list[str] = []
    if settings.env not in ("dev", "prod"):  # also enforced by the Literal type
        problems.append("ENV must be 'dev' or 'prod'")
    db_problem = _database_url_problem(settings)
    if db_problem:
        problems.append(db_problem)
    if len(settings.csrf_secret) < SECRET_MIN_LENGTH:
        problems.append(f"CSRF_SECRET must be at least {SECRET_MIN_LENGTH} characters")
    if len(settings.lockout_hmac_secret) < SECRET_MIN_LENGTH:
        problems.append(f"LOCKOUT_HMAC_SECRET must be at least {SECRET_MIN_LENGTH} characters")
    if settings.env == "prod" and not any(
        k.strip() for k in settings.client_ip_hmac_keys.split(",")
    ):
        problems.append("CLIENT_IP_HMAC_KEYS must be set with ENV=prod (signed client IP, T12.1.6)")
    try:
        Fernet(settings.data_master_key.encode())
    except Exception:  # noqa: BLE001 - never echo the key
        problems.append(
            "DATA_MASTER_KEY is not a valid Fernet key (32 url-safe base64-encoded bytes)"
        )
    for _previous_key in (
        k.strip() for k in settings.data_master_key_previous.split(",") if k.strip()
    ):
        try:
            Fernet(_previous_key.encode())
        except Exception:  # noqa: BLE001 - never echo the key
            problems.append(
                "DATA_MASTER_KEY_PREVIOUS contains an entry that is not a valid Fernet key"
            )
            break
    if settings.daily_answer_cap < 0:
        problems.append("DAILY_ANSWER_CAP must be 0 (off, ENV=dev only) or a positive number")
    elif settings.env == "prod" and settings.daily_answer_cap == 0:
        problems.append("DAILY_ANSWER_CAP must be positive with ENV=prod (0 = off is dev only)")
    if settings.embed_timeout_seconds <= 0:
        problems.append("EMBED_TIMEOUT_SECONDS must be positive")
    elif settings.embed_timeout_seconds > EMBED_TIMEOUT_MAX_SECONDS:
        problems.append(
            f"EMBED_TIMEOUT_SECONDS must be at most {EMBED_TIMEOUT_MAX_SECONDS} "
            "(above it, the Azure ingress's ~240s cutoff always fires first)"
        )
    # T15.9.1: AUTH_MODE has no production default -- the dev-friendly "enterprise" default
    # only fills in a value; ENV=prod must set it EXPLICITLY (same `model_fields_set` check
    # as `_database_url_problem`/`_default_require_email_verification_with_prod`). An
    # unknown value is already rejected by pydantic's own Literal type, in every
    # environment, before this function ever runs.
    if settings.env == "prod" and "auth_mode" not in settings.model_fields_set:
        problems.append("AUTH_MODE must be set explicitly with ENV=prod ('enterprise' or 'invite')")
    if settings.new_account_daily_cap < 0:
        problems.append("NEW_ACCOUNT_DAILY_CAP must be 0 (off, ENV=dev only) or a positive number")
    elif settings.env == "prod" and settings.new_account_daily_cap == 0:
        problems.append(
            "NEW_ACCOUNT_DAILY_CAP must be positive with ENV=prod (0 = off is dev only)"
        )
    if settings.daily_token_budget_per_user < 0:
        problems.append(
            "DAILY_TOKEN_BUDGET_PER_USER must be 0 (off, ENV=dev only) or a positive number"
        )
    elif settings.env == "prod" and settings.daily_token_budget_per_user == 0:
        problems.append(
            "DAILY_TOKEN_BUDGET_PER_USER must be positive with ENV=prod (0 = off is dev only)"
        )
    # T16.3.3/DEC-170: the deterministic fake chat provider is test-only (gate e2e).
    if settings.env == "prod" and settings.llm_provider == "fake":
        problems.append("LLM_PROVIDER=fake is test-only and is refused with ENV=prod")
    if problems:
        raise SettingsValidationError(
            "refusing to start — invalid settings: " + "; ".join(problems)
        )


def _is_marked_dev_only(extra: object) -> bool:
    return isinstance(extra, dict) and extra.get(DEV_ONLY_MARK) is True


def _is_boolish(annotation: object) -> bool:
    """``bool`` and its wrappers: ``bool | None``, ``Optional[bool]``, ``StrictBool`` /
    ``Annotated[bool, …]`` (DA-C2-4) — any of them can switch a feature on."""
    if annotation is bool:
        return True
    origin = get_origin(annotation)
    if origin is Annotated:
        return _is_boolish(get_args(annotation)[0])
    if origin in (Union, UnionType):
        return any(_is_boolish(a) for a in get_args(annotation) if a is not type(None))
    return False


def dev_only_flags(settings_cls: type[BaseSettings] = Settings) -> list[str]:
    """The development-only fields of ``settings_cls``: every field declared with
    ``dev_only_flag`` plus every boolean field whose name matches ``DEV_ONLY_NAME``."""
    names = []
    for name, field in settings_cls.model_fields.items():
        marked = _is_marked_dev_only(field.json_schema_extra)
        looks_dev_only = _is_boolish(field.annotation) and DEV_ONLY_NAME.search(name) is not None
        if marked or looks_dev_only:
            names.append(name)
    return sorted(names)


def enabled_dev_only_flags(settings: Settings, flags: Iterable[str] | None = None) -> list[str]:
    """Names of the development-only flags that are switched on in ``settings``."""
    names = dev_only_flags(type(settings)) if flags is None else flags
    return [name for name in names if bool(getattr(settings, name, False))]


def check_dev_only_flags(settings: Settings, flags: Iterable[str] | None = None) -> None:
    """Start-up guard: refuse any development-only flag while ``ENV=prod``.

    Called from the API lifespan, so a misconfigured production container crashes at start
    instead of serving a development-only feature.
    """
    if settings.env != "prod":
        return
    enabled = enabled_dev_only_flags(settings, flags)
    if enabled:
        raise DevOnlyFlagInProdError(
            "ENV=prod but development-only flags are enabled: "
            + ", ".join(sorted(enabled))
            + " — disable them, or set ENV=dev on a local machine"
        )
