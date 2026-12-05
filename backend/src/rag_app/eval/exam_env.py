"""Exam-environment manifest (T15.17.2, DEC-090 D2): ``eval/exam_env.toml`` names the one
model build, Ollama engine/parallelism and sampling temperature the blocking exam exists
FIXED for -- ``exam-env`` (``scripts/gate.sh``, runs right before ``eval``/``latency``) calls
this module so a changed model digest, or a manifest value edited away from its only
sane setting, fails the gate BEFORE a single exam question is asked.

Manifest schema (see ``eval/exam_env.toml`` for the full commentary on each field)::

    [model]
    name = "..."      # the Ollama model tag (rag_app.config.Settings.llm_model)
    digest = "sha256:..."   # the digest `exam-env` expects the live server to report

    [ollama]
    engine = "ollama" # "ollama" today; a "vllm" profile is added by 16b-vllm (thermometer
                       # only -- the blocking exam stays on Ollama, see the manifest's own
                       # comment)
    num_parallel = 1  # DEC-089 A -- must be 1
    host = "..."       # REGISTERED only, never enforced (informational)

    [sampling]
    temperature = 0.0  # DEC-090 D3 -- must be 0.0 (a sanity check on the file itself; every
                        # real call already hard-codes temperature=0.0 in code)

``tools/ops/resume.sh`` (private, orchestrator-owned) reads ``[ollama].engine`` and
``[ollama].num_parallel`` when (re)starting Ollama (DEC-090 D2) -- those are the only two
keys it needs from this file.
"""

from __future__ import annotations

import argparse
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from rag_app.devtools.ollama_digest import fetch_tags, model_digest

REPO_ROOT = Path(__file__).resolve().parents[4]
EXAM_ENV_PATH = REPO_ROOT / "eval" / "exam_env.toml"

_SUPPORTED_ENGINES = frozenset({"ollama"})


class ExamEnvError(ValueError):
    """A structurally or semantically invalid ``eval/exam_env.toml`` -- the caller turns
    this into a clean gate FAIL (never a crash, never a silently-ignored file), same
    discipline as ``rag_app.eval.gate.QuarantineError``."""


@dataclass(frozen=True)
class ExamEnv:
    model_name: str
    model_digest: str
    engine: str
    num_parallel: int
    temperature: float
    host: str


def _require(raw: dict[str, Any], section: str, key: str) -> Any:
    try:
        return raw[section][key]
    except KeyError as exc:
        raise ExamEnvError(f"exam-env: manifest missing [{section}].{key}") from exc


def load_exam_env(path: Path = EXAM_ENV_PATH) -> ExamEnv:
    """Load + sanity-check ``eval/exam_env.toml``. Raises :class:`ExamEnvError` on a missing
    file, invalid TOML, a missing/malformed field, an unsupported engine, or a FIXED field
    whose value is not the one sane setting it is pinned to (``num_parallel != 1``,
    ``temperature != 0.0``) -- the live model-digest check is a SEPARATE step
    (:func:`check_exam_env`), since it needs a reachable Ollama and this function never does
    network I/O."""
    if not path.exists():
        raise ExamEnvError(f"exam-env: manifest not found at {path}")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ExamEnvError(f"exam-env: {path} is not valid TOML: {exc}") from exc

    model_name = _require(raw, "model", "name")
    digest = _require(raw, "model", "digest")
    engine = _require(raw, "ollama", "engine")
    num_parallel = _require(raw, "ollama", "num_parallel")
    host = raw.get("ollama", {}).get("host", "")
    temperature = _require(raw, "sampling", "temperature")

    if not isinstance(model_name, str) or not model_name:
        raise ExamEnvError("exam-env: model.name must be a non-empty string")
    if not isinstance(digest, str) or not digest:
        raise ExamEnvError("exam-env: model.digest must be a non-empty string")
    if not isinstance(engine, str) or engine not in _SUPPORTED_ENGINES:
        raise ExamEnvError(
            f"exam-env: ollama.engine {engine!r} is not supported "
            f"(supported today: {sorted(_SUPPORTED_ENGINES)})"
        )
    if not isinstance(num_parallel, int) or isinstance(num_parallel, bool) or num_parallel != 1:
        raise ExamEnvError(
            f"exam-env: ollama.num_parallel must be the integer 1 (got {num_parallel!r}) -- "
            "DEC-089 A"
        )
    if (
        not isinstance(temperature, int | float)
        or isinstance(temperature, bool)
        or float(temperature) != 0.0
    ):
        raise ExamEnvError(
            f"exam-env: sampling.temperature must be 0.0 (got {temperature!r}) -- DEC-090 D3"
        )
    return ExamEnv(
        model_name=model_name,
        model_digest=digest,
        engine=engine,
        num_parallel=num_parallel,
        temperature=float(temperature),
        host=str(host),
    )


def check_exam_env(exam_env: ExamEnv, host: str) -> list[str]:
    """Live checks against the running Ollama at ``host``: the ONE model the whole system
    uses (answer/judge/router, ``rag_app.config.Settings.llm_model``) must report the EXACT
    digest the manifest names. A changed model (upgrade, re-pull, a different quantisation)
    changes every answer without any code change at all, so a mismatch fails the gate before
    a question is asked -- same spirit as the embedding model's own gate-seed staleness check
    (``rag_app.devtools.ollama_digest``'s module docstring, DA-B-9), now applied to the
    answer-side model too. Returns an empty list on success; never raises on a reachability
    problem (the caller decides SKIP vs FAIL for that, same convention as
    ``rag_app.eval.gate._stack_available``)."""
    try:
        tags = fetch_tags(host)
    except (httpx.HTTPError, ValueError) as exc:
        return [f"exam-env: {host} unreachable: {exc}"]
    live_digest = model_digest(tags, exam_env.model_name)
    if live_digest is None:
        return [f"exam-env: {exam_env.model_name} not served by {host}"]
    if live_digest != exam_env.model_digest:
        return [
            f"exam-env: model digest mismatch for {exam_env.model_name}: "
            f"manifest={exam_env.model_digest} live={live_digest} -- if this change is "
            "intentional, refresh eval/exam_env.toml via "
            "`python -m rag_app.devtools.ollama_digest --model <name>`"
        ]
    return []


def _ollama_reachable(host: str) -> bool:
    try:
        httpx.get(f"{host.rstrip('/')}/api/tags", timeout=5).raise_for_status()
    except Exception:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the exam-environment manifest.")
    parser.add_argument("--manifest", type=Path, default=EXAM_ENV_PATH)
    parser.add_argument("--host", default=None, help="override; default ollama_host setting")
    parser.add_argument(
        "--require-stack",
        action="store_true",
        help="fail (instead of skipping) when Ollama is unreachable (gate --full)",
    )
    args = parser.parse_args(argv)

    try:
        exam_env = load_exam_env(args.manifest)
    except ExamEnvError as exc:
        print(f"exam-env: FAIL — {exc}")
        return 1

    if args.host:
        host = args.host
    else:
        from rag_app.config import get_settings

        host = get_settings().ollama_host

    if not _ollama_reachable(host):
        if args.require_stack:
            print(f"exam-env: FAIL — Ollama not reachable at {host}")
            return 1
        print("exam-env: SKIP (Ollama not reachable)")
        return 0

    failures = check_exam_env(exam_env, host)
    if failures:
        print("exam-env: FAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(
        f"exam-env: PASS ({exam_env.model_name} digest {exam_env.model_digest}, "
        f"engine={exam_env.engine}, num_parallel={exam_env.num_parallel}, "
        f"temperature={exam_env.temperature})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
