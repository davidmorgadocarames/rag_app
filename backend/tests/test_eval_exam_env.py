"""T15.17.2 (block exam-v2-gate, DEC-090 D2): the exam-environment manifest
(``eval/exam_env.toml``) loader, live digest check, and the ``exam-env`` CLI entry point
``scripts/gate.sh``'s new step calls. No live Ollama: ``fetch_tags``/network reachability are
monkeypatched. Every test here fails on pre-exam-v2-gate code: this module did not exist.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from rag_app.eval import exam_env

_VALID_TOML = """
[model]
name = "qwen2.5:7b-instruct-q4_K_M"
digest = "abc123"

[ollama]
engine = "ollama"
num_parallel = 1
host = "http://localhost:11434"

[sampling]
temperature = 0.0
"""


def _write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "exam_env.toml"
    path.write_text(content, encoding="utf-8")
    return path


# --- load_exam_env: structural/sanity validation ---------------------------------------------


def test_a_valid_manifest_loads(tmp_path: Path) -> None:
    manifest = exam_env.load_exam_env(_write(tmp_path, _VALID_TOML))
    assert manifest.model_name == "qwen2.5:7b-instruct-q4_K_M"
    assert manifest.model_digest == "abc123"
    assert manifest.engine == "ollama"
    assert manifest.num_parallel == 1
    assert manifest.temperature == 0.0


def test_the_real_committed_manifest_loads() -> None:
    """The actual ``eval/exam_env.toml`` shipped with this block -- proves the real file is
    well-formed, not just a synthetic fixture."""
    manifest = exam_env.load_exam_env()
    assert manifest.model_name
    assert manifest.model_digest
    assert manifest.engine == "ollama"
    assert manifest.num_parallel == 1
    assert manifest.temperature == 0.0


def test_a_missing_file_raises() -> None:
    with pytest.raises(exam_env.ExamEnvError, match="not found"):
        exam_env.load_exam_env(Path("/does/not/exist/exam_env.toml"))


def test_invalid_toml_raises(tmp_path: Path) -> None:
    with pytest.raises(exam_env.ExamEnvError, match="not valid TOML"):
        exam_env.load_exam_env(_write(tmp_path, "not = [valid"))


@pytest.mark.parametrize("missing_section", ["model", "ollama", "sampling"])
def test_a_missing_section_raises(tmp_path: Path, missing_section: str) -> None:
    # Drop the WHOLE section by stopping at the next "[" header.
    filtered: list[str] = []
    skipping = False
    for line in _VALID_TOML.splitlines():
        if line.startswith(f"[{missing_section}]"):
            skipping = True
            continue
        if skipping and line.startswith("["):
            skipping = False
        if not skipping:
            filtered.append(line)
    with pytest.raises(exam_env.ExamEnvError, match="missing"):
        exam_env.load_exam_env(_write(tmp_path, "\n".join(filtered)))


def test_an_unsupported_engine_raises(tmp_path: Path) -> None:
    bad = _VALID_TOML.replace('engine = "ollama"', 'engine = "vllm"')
    with pytest.raises(exam_env.ExamEnvError, match="not supported"):
        exam_env.load_exam_env(_write(tmp_path, bad))


def test_num_parallel_other_than_one_raises(tmp_path: Path) -> None:
    bad = _VALID_TOML.replace("num_parallel = 1", "num_parallel = 4")
    with pytest.raises(exam_env.ExamEnvError, match="num_parallel"):
        exam_env.load_exam_env(_write(tmp_path, bad))


def test_temperature_other_than_zero_raises(tmp_path: Path) -> None:
    bad = _VALID_TOML.replace("temperature = 0.0", "temperature = 0.3")
    with pytest.raises(exam_env.ExamEnvError, match="temperature"):
        exam_env.load_exam_env(_write(tmp_path, bad))


# --- check_exam_env: live digest check (fetch_tags monkeypatched, no network) ---------------


def _manifest(**overrides: Any) -> exam_env.ExamEnv:
    base: dict[str, Any] = {
        "model_name": "qwen2.5:7b-instruct-q4_K_M",
        "model_digest": "abc123",
        "engine": "ollama",
        "num_parallel": 1,
        "temperature": 0.0,
        "host": "http://localhost:11434",
    }
    base.update(overrides)
    return exam_env.ExamEnv(**base)


def test_matching_digest_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        exam_env,
        "fetch_tags",
        lambda _host: {"models": [{"name": "qwen2.5:7b-instruct-q4_K_M", "digest": "abc123"}]},
    )
    assert exam_env.check_exam_env(_manifest(), "http://x") == []


def test_a_changed_digest_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """A changed model digest fails `exam-env` -- T15.17.2's own Done-when."""
    monkeypatch.setattr(
        exam_env,
        "fetch_tags",
        lambda _host: {"models": [{"name": "qwen2.5:7b-instruct-q4_K_M", "digest": "deadbeef"}]},
    )
    failures = exam_env.check_exam_env(_manifest(), "http://x")
    assert len(failures) == 1
    assert "model digest mismatch" in failures[0]
    assert "abc123" in failures[0]
    assert "deadbeef" in failures[0]


def test_model_not_served_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exam_env, "fetch_tags", lambda _host: {"models": []})
    failures = exam_env.check_exam_env(_manifest(), "http://x")
    assert len(failures) == 1
    assert "not served" in failures[0]


def test_unreachable_host_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def _boom(_host: str) -> dict[str, Any]:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(exam_env, "fetch_tags", _boom)
    failures = exam_env.check_exam_env(_manifest(), "http://x")
    assert len(failures) == 1
    assert "unreachable" in failures[0]


# --- main(): CLI wiring -----------------------------------------------------------------------


def test_main_fails_before_any_network_call_on_a_malformed_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _must_not_be_called(_host: str) -> bool:
        raise AssertionError("must not check reachability before the manifest is validated")

    monkeypatch.setattr(exam_env, "_ollama_reachable", _must_not_be_called)
    bad = _write(tmp_path, "not = [valid")
    rc = exam_env.main(["--manifest", str(bad), "--require-stack"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in out


def test_main_skips_when_ollama_unreachable_and_require_stack_not_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(exam_env, "_ollama_reachable", lambda _host: False)
    good = _write(tmp_path, _VALID_TOML)
    rc = exam_env.main(["--manifest", str(good), "--host", "http://x"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SKIP" in out


def test_main_fails_when_ollama_unreachable_and_require_stack_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(exam_env, "_ollama_reachable", lambda _host: False)
    good = _write(tmp_path, _VALID_TOML)
    rc = exam_env.main(["--manifest", str(good), "--host", "http://x", "--require-stack"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in out
    assert "not reachable" in out


def test_main_passes_and_prints_the_digest_on_a_full_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(exam_env, "_ollama_reachable", lambda _host: True)
    monkeypatch.setattr(
        exam_env,
        "fetch_tags",
        lambda _host: {"models": [{"name": "qwen2.5:7b-instruct-q4_K_M", "digest": "abc123"}]},
    )
    good = _write(tmp_path, _VALID_TOML)
    rc = exam_env.main(["--manifest", str(good), "--host", "http://x", "--require-stack"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "PASS" in out
    assert "abc123" in out


def test_main_fails_on_a_digest_mismatch_even_with_a_reachable_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(exam_env, "_ollama_reachable", lambda _host: True)
    monkeypatch.setattr(
        exam_env,
        "fetch_tags",
        lambda _host: {"models": [{"name": "qwen2.5:7b-instruct-q4_K_M", "digest": "deadbeef"}]},
    )
    good = _write(tmp_path, _VALID_TOML)
    rc = exam_env.main(["--manifest", str(good), "--host", "http://x", "--require-stack"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in out
    assert "model digest mismatch" in out
