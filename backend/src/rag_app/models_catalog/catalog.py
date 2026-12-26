"""The model catalogue (T15.16.1, block 15-model-be): one reviewed, git-tracked file
(``catalogue.yaml``, loaded once and cached) lists every model the product COULD offer for a
conversation's per-turn model choice.

A model is actually OFFERED (:func:`available_models`) only when ALL THREE hold:

1. ``enabled: true`` -- a human opted it in (same "changed only by a reviewed commit"
   discipline as ``rag_app.stage``'s own ``stage`` field);
2. ``eval_passed: true`` WITH non-empty evidence -- :func:`validate_catalogue_eval_claims`
   (called from ``eval.gate``'s own deterministic checks, so a bare/undocumented claim fails
   the REAL gate, not merely a unit test) refuses a claim that carries no ``exam_date``/
   ``report``; an entry that has never been evaluated (``eval_passed: false``, the default)
   is never offered, full stop -- this is T15.16.1's own done-when;
3. it is not currently retired -- ``rag_app.switches.store.is_model_retired`` (the
   ``models:retire:<id>`` switch built by 15-switches-be; this module is its first REAL
   caller -- see that switch's own id builder for the history).

Provider/engine details (``engine_model_name``) are internal only -- never serialised to an
API response (``rag_app.api.models``'s ``ModelSummary`` carries ``id``/``label`` only); the
actual engine (Ollama today, vLLM later -- 16b-vllm) stays invisible to a caller, the same
"engine never shown" rule 16b-vllm's own plan note states, enforced here by construction:
:func:`build_chat_client` is the ONLY function that ever reads ``engine_model_name``, and it
returns a plain ``ChatClient`` -- never the name itself.

Dormant (X13): this is a plain-Python module -- nothing here for ``rag_app.stage.is_mounted``
to gate (that only governs routes/lifespan tasks/job steps, see that module's own docstring).
``rag_app.api.models``'s router is what ships ``stage="dormant"``; this module's own
availability logic runs the same in every shape, and its tests do not need ``preview_all``.

Each entry also carries ``performance``: a list of min-specs/expected-performance
rows per (engine, quantisation), each tagged ``measured`` or ``approximate`` -- see
:class:`PerformanceRow` and :func:`validate_catalogue_performance_claims`. An entry can be
retired automatically after a failed per-model exam (``rag_app.models_catalog.exam_gate``) --
never by editing this file, which stays a reviewed, human-changed-only artefact; only the
``models:retire:<id>`` switch moves on its own.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# PyYAML: dev + prod, but only transitively today (via uvicorn[standard], see
# requirements.lock.txt) -- declaring it directly is a follow-up outside this block's files.
# Same untyped-import precedent as rag_app.devtools.scenario_catalogue (pyproject.toml's
# existing mypy override for the "yaml" module already covers this file too).
import yaml
from sqlalchemy.orm import Session

from rag_app.llm import ChatClient, make_chat_client
from rag_app.switches.store import is_model_retired

CATALOGUE_PATH = Path(__file__).resolve().parent / "catalogue.yaml"

_REQUIRED_EVIDENCE_KEYS: tuple[str, ...] = ("exam_date", "report")


class CatalogueError(ValueError):
    """A malformed ``catalogue.yaml`` -- fails loudly (never silently offers nothing, and
    never silently offers everything)."""


@dataclass(frozen=True)
class ModelLimits:
    """Declared per-model limits (T15.16.1's "per-model limits"). Metadata only in this
    block -- nothing in the live generation pipeline reads these yet (that wiring, and the
    frontend picker, are later blocks; DEC-123 scopes this block to "backend + API only,
    dormant-safe"). A future caller passes these straight into ``ChatClient.chat``'s own
    ``max_tokens``/``num_ctx`` parameters."""

    max_tokens: int | None = None
    num_ctx: int | None = None


@dataclass(frozen=True)
class PerformanceRow:
    """One min-specs/expected-performance figure for a (model, engine, quantisation)
    combination. Metadata only, same status as :class:`ModelLimits` -- nothing in
    the live pipeline reads this yet. ``evidence["kind"]`` is either ``"measured"`` (needs
    ``gpu``, ``engine``, ``quant``, ``date``, ``report``) or ``"approximate"`` (needs
    ``source``) -- checked by :func:`validate_catalogue_performance_claims`, the same
    discipline :func:`validate_catalogue_eval_claims` already applies to ``eval_passed``.
    Numeric fields are ``None`` when not yet estimated at all."""

    engine: str
    quantisation: str
    min_vram_gb: float | None = None
    min_ram_gb: float | None = None
    context_tokens: int | None = None
    ttft_ms: float | None = None
    tokens_per_second: float | None = None
    evidence: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ModelEntry:
    id: str
    label: str
    engine_model_name: str  # internal only -- never put in an API response
    enabled: bool
    eval_passed: bool
    evidence: dict[str, str] = field(default_factory=dict)
    limits: ModelLimits = field(default_factory=ModelLimits)
    performance: tuple[PerformanceRow, ...] = field(default_factory=tuple)


def _parse_limits(raw: dict[str, Any] | None) -> ModelLimits:
    raw = raw or {}
    return ModelLimits(max_tokens=raw.get("max_tokens"), num_ctx=raw.get("num_ctx"))


# Placeholder spellings that YAML/str() turn a missing value into -- never real evidence.
_EMPTY_SPELLINGS = frozenset({"", "none", "null", "~"})


def _require_text(raw: dict[str, Any], key: str) -> str:
    """A non-empty YAML string -- never ``str(value)``, which would turn ``null`` into the
    non-empty text ``"None"`` and so fail OPEN (DA-15-model-be-1)."""
    if key not in raw:
        raise CatalogueError(f"catalogue entry missing required field {key!r}")
    value = raw[key]
    if not isinstance(value, str) or value.strip().lower() in _EMPTY_SPELLINGS:
        raise CatalogueError(f"catalogue entry field {key!r} must be a non-empty string")
    return value


def _require_flag(raw: dict[str, Any], key: str) -> bool:
    """A real YAML boolean only -- ``bool("false")`` is ``True``, so a quoted flag would
    silently OFFER a model (DA-15-model-be-1). Absent means ``False`` (never offered)."""
    value = raw.get(key, False)
    if not isinstance(value, bool):
        raise CatalogueError(
            f"catalogue entry {raw.get('id')!r}: {key!r} must be a YAML boolean, got {value!r}"
        )
    return value


def _parse_evidence(raw: dict[str, Any]) -> dict[str, str]:
    evidence = raw.get("evidence") or {}
    if not isinstance(evidence, dict):
        raise CatalogueError(f"catalogue entry {raw.get('id')!r}: 'evidence' must be a mapping")
    return {str(key): _require_text(evidence, key) for key in evidence}


def _parse_performance_row(raw: Any) -> PerformanceRow:
    if not isinstance(raw, dict):
        raise CatalogueError("catalogue performance row must be a mapping")
    evidence = raw.get("evidence") or {}
    if not isinstance(evidence, dict):
        raise CatalogueError("catalogue performance row: 'evidence' must be a mapping")
    return PerformanceRow(
        engine=_require_text(raw, "engine"),
        quantisation=_require_text(raw, "quantisation"),
        min_vram_gb=raw.get("min_vram_gb"),
        min_ram_gb=raw.get("min_ram_gb"),
        context_tokens=raw.get("context_tokens"),
        ttft_ms=raw.get("ttft_ms"),
        tokens_per_second=raw.get("tokens_per_second"),
        evidence={str(key): str(value) for key, value in evidence.items()},
    )


def _parse_performance(raw: Any) -> tuple[PerformanceRow, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise CatalogueError("catalogue entry 'performance' must be a list")
    return tuple(_parse_performance_row(row) for row in raw)


def _parse_entry(raw: dict[str, Any]) -> ModelEntry:
    if not isinstance(raw, dict):
        raise CatalogueError("catalogue entry must be a mapping")
    return ModelEntry(
        id=_require_text(raw, "id"),
        label=_require_text(raw, "label"),
        engine_model_name=_require_text(raw, "engine_model_name"),
        enabled=_require_flag(raw, "enabled"),
        eval_passed=_require_flag(raw, "eval_passed"),
        evidence=_parse_evidence(raw),
        limits=_parse_limits(raw.get("limits")),
        performance=_parse_performance(raw.get("performance")),
    )


def validate_catalogue_eval_claims(entries: tuple[ModelEntry, ...]) -> list[str]:
    """Every ``eval_passed: true`` entry must carry non-empty evidence (``exam_date``,
    ``report``) -- a bare boolean flip is never enough to offer a model (T15.16.1's own
    done-when: "an un-evaluated model is never offered"). Called from ``eval.gate``'s
    deterministic checks, so a malformed claim fails the real gate (``--full``/CI), not only
    a unit test here."""
    failures: list[str] = []
    for entry in entries:
        if not entry.eval_passed:
            continue
        missing = [key for key in _REQUIRED_EVIDENCE_KEYS if not entry.evidence.get(key)]
        if missing:
            failures.append(
                f"models_catalog: {entry.id!r} claims eval_passed=true with no evidence {missing}"
            )
    return failures


_MEASURED_PERFORMANCE_KEYS: tuple[str, ...] = ("gpu", "engine", "quant", "date", "report")
_APPROXIMATE_PERFORMANCE_KEYS: tuple[str, ...] = ("source",)


def validate_catalogue_performance_claims(entries: tuple[ModelEntry, ...]) -> list[str]:
    """Every min-specs/performance figure is either ``"measured"`` (needs ``gpu``,
    ``engine``, ``quant``, ``date``, ``report``) or ``"approximate"`` (needs ``source``) --
    never a bare number with no evidence of where it came from. Same discipline, and same
    real-gate caller, as :func:`validate_catalogue_eval_claims`."""
    failures: list[str] = []
    for entry in entries:
        for row in entry.performance:
            kind = row.evidence.get("kind")
            if kind == "measured":
                required = _MEASURED_PERFORMANCE_KEYS
            elif kind == "approximate":
                required = _APPROXIMATE_PERFORMANCE_KEYS
            else:
                failures.append(
                    f"models_catalog: {entry.id!r} performance row "
                    f"({row.engine}/{row.quantisation}) has evidence.kind {kind!r} -- must "
                    "be 'measured' or 'approximate'"
                )
                continue
            missing = [key for key in required if not row.evidence.get(key)]
            if missing:
                failures.append(
                    f"models_catalog: {entry.id!r} performance row "
                    f"({row.engine}/{row.quantisation}) claims {kind} with no evidence {missing}"
                )
    return failures


@functools.lru_cache(maxsize=8)
def _load_cached(path_str: str) -> tuple[ModelEntry, ...]:
    raw_text = Path(path_str).read_text(encoding="utf-8")
    raw = yaml.safe_load(raw_text) or {}
    raw_models = raw.get("models")
    if not isinstance(raw_models, list):
        raise CatalogueError(f"{path_str}: 'models' must be a list")
    entries = tuple(_parse_entry(m) for m in raw_models)
    ids = [entry.id for entry in entries]
    if len(ids) != len(set(ids)):
        raise CatalogueError(f"{path_str}: duplicate model id")
    return entries


def load_catalogue(path: Path | None = None) -> tuple[ModelEntry, ...]:
    """Loaded once per distinct ``path`` and cached (a reviewed, rarely-changing file read on
    every request would otherwise be wasteful). :func:`reset_catalogue_cache_for_tests`
    clears the cache for a test that writes a fresh fixture file to the SAME path. ``None``
    means :data:`CATALOGUE_PATH`, read at call time (not bound as a default) so a test can
    point every caller -- the API included -- at a temporary catalogue."""
    return _load_cached(str(path if path is not None else CATALOGUE_PATH))


def reset_catalogue_cache_for_tests() -> None:
    _load_cached.cache_clear()


def available_models(session: Session, path: Path | None = None) -> list[ModelEntry]:
    """Enabled + eval_passed + not retired -- the ONE function every caller (the picker API,
    a future generation-pipeline wiring) must go through; never hand-roll this filter
    elsewhere (same "one place decides" discipline as ``rag_app.switches.store.is_engaged``'s
    own docstring)."""
    return [
        entry
        for entry in load_catalogue(path)
        if entry.enabled and entry.eval_passed and not is_model_retired(session, entry.id)
    ]


def get_available_model(
    session: Session, model_id: str, path: Path | None = None
) -> ModelEntry | None:
    """``None`` for anything not currently offered -- a disabled, un-evaluated, retired or
    unknown id are all indistinguishable to a caller (no existence leak: the picker API 404s
    the same way for all four, never a 403)."""
    for entry in available_models(session, path):
        if entry.id == model_id:
            return entry
    return None


def build_chat_client(entry: ModelEntry) -> ChatClient:
    """Builds a chat client for ``entry``'s underlying engine/model. The PROVIDER still comes
    from ``LLM_PROVIDER`` (``rag_app.llm.make_chat_client``'s own dispatch, unchanged); only
    the model/deployment name is overridden -- so a caller never needs to know, or branch on,
    which engine is actually running."""
    return make_chat_client(model_override=entry.engine_model_name)
