"""Tests for the code-fix sandbox's own Semgrep rule pack + self-contained ESLint config (block
20-C1b). Drives ``sandbox_service.run_analysis`` (block 20-C1's real analysis path, no mocks of
the tool invocation itself) against every item in the golden set
(``backend/eval/code_golden_set.json``), pointed at this block's real rule-pack/config files via
``monkeypatch`` on the two module-level ``Path`` constants the service already reads at call time
(mirrors how the k8s/compose image wires ``SANDBOX_SEMGREP_RULES_DIR``/``SANDBOX_ESLINT_CONFIG``).

Needs real ``semgrep``/``eslint`` binaries on ``PATH`` (skips cleanly otherwise -- neither ships
in the shared backend dev environment, only in the sandbox image itself; block 20-C1b's own report
documents how the rule pack was verified locally). Before this block, every assertion here would
fail: ``SEMGREP_RULES_DIR`` shipped empty (zero Semgrep findings for every category Bandit doesn't
cover) and ``ESLINT_CONFIG_PATH`` pointed at a file that did not exist (ESLint would exit
non-zero, raising ``ToolCrashedError``).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from rag_app.codefix import sandbox_service as sbx

GOLDEN_SET_PATH = Path(__file__).resolve().parents[1] / "eval" / "code_golden_set.json"
REPO_ROOT = Path(__file__).resolve().parents[2]
_SANDBOX_IMAGE_DIR = REPO_ROOT / "deploy" / "k8s" / "sandbox" / "image"
SEMGREP_RULES_DIR = _SANDBOX_IMAGE_DIR / "semgrep-rules"
ESLINT_CONFIG_PATH = _SANDBOX_IMAGE_DIR / "eslint-security.config.js"

# Items with no realistic static rule: xss-js-05's vulnerability is a Vue template embedded in a
# JS *comment* (not parseable code); bac-js-05's vulnerability is a missing server-side check
# represented only as a comment. Named here, not silently absent -- see the block's coverage
# report.
NO_RULE_ITEMS = {"xss-js-05", "bac-js-05"}

# Each custom rule id (both Semgrep's own and the ESLint local plugin's) was named after its
# golden-set category, so a simple substring check identifies "our" findings without needing to
# know the exact rule id (Semgrep's check_id is prefixed with the rules-dir path, which differs
# between this local test run and the packaged image).
CATEGORY_KEYWORD = {
    "sql_injection": "sql-injection",
    "os_command_injection": "os-command-injection",
    "path_traversal": "path-traversal",
    "insecure_deserialization": "insecure-deserialization",
    "weak_crypto": "weak-crypto",
    "hardcoded_secrets": "hardcoded-secret",
    "xss": "xss",
    "broken_access_control": "broken-access-control",
}

SEMGREP_MISSING = shutil.which("semgrep") is None
ESLINT_MISSING = shutil.which("eslint") is None


def _load_golden_set() -> list[dict]:
    with GOLDEN_SET_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)["items"]


def _our_findings(findings: list[sbx.Finding], keyword: str) -> set[str]:
    return {f"{f.tool}:{f.rule_id}" for f in findings if keyword in f.rule_id}


@pytest.fixture
def wired_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sbx, "SEMGREP_RULES_DIR", SEMGREP_RULES_DIR)
    monkeypatch.setattr(sbx, "ESLINT_CONFIG_PATH", ESLINT_CONFIG_PATH)
    # `_apply_resource_limits`'s own RLIMIT_NPROC headroom (block 20-C1, DA-20-C1 medium finding)
    # is sized for the sandbox pod's dedicated, near-empty UID -- on a shared dev machine this
    # test's UID already owns far more threads than `_count_processes_for_current_uid` (a
    # best-effort, process-only estimate) can see, so semgrep/node fail to even start (EAGAIN).
    # Resource-limit *enforcement* itself is covered on its own in test_sandbox_service.py; this
    # module only verifies rule *content*, so it disables the limits rather than loosen them
    # (there is no headroom value that is both safe in general and large enough for every dev
    # machine's unrelated thread count).
    monkeypatch.setattr(sbx, "_apply_resource_limits", lambda: None)


@pytest.mark.skipif(SEMGREP_MISSING, reason="semgrep not installed on PATH")
@pytest.mark.parametrize(
    "item", [i for i in _load_golden_set() if i["id"] not in NO_RULE_ITEMS], ids=lambda i: i["id"]
)
def test_rule_fires_on_vulnerable_and_not_on_fix(
    item: dict, wired_sandbox: None, tmp_path: Path
) -> None:
    if item["language"] == "javascript" and ESLINT_MISSING:
        pytest.skip("eslint not installed on PATH")
    keyword = CATEGORY_KEYWORD[item["category"]]

    vuln = sbx.run_analysis(item["language"], item["vulnerable_snippet"], workdir=tmp_path)
    vuln_hits = _our_findings(vuln.findings, keyword)
    assert vuln_hits, (
        f"{item['id']}: no rule tagged {keyword!r} fired on the vulnerable snippet "
        f"(got {[f.rule_id for f in vuln.findings]})"
    )

    fix = sbx.run_analysis(item["language"], item["reference_fix"], workdir=tmp_path)
    fix_hits = _our_findings(fix.findings, keyword)
    # Semgrep and ESLint are independent, parallel defenses (defense in depth): one tool may
    # still fire on a fix it cannot distinguish without dataflow (e.g. a guard that appears
    # earlier in the function but leaves the risky call's own shape unchanged -- ESLint's local
    # rules are intra-call only, no sequence awareness; Semgrep's `pattern-not-inside` covers
    # those cases instead -- see each rule's own docstring/comments). The target signal counts as
    # removed as long as AT LEAST ONE of the findings present on the vulnerable snippet is absent
    # from the fix, mirroring how 20-C2's real before/after matching tracks each (tool, rule_id)
    # pair independently rather than collapsing every tool into one verdict.
    removed = vuln_hits - fix_hits
    assert removed, f"{item['id']}: every one of {vuln_hits} still fires on the reference fix"


@pytest.mark.skipif(SEMGREP_MISSING, reason="semgrep not installed on PATH")
def test_semgrep_rules_dir_is_no_longer_an_empty_placeholder() -> None:
    """Direct regression for the gap this block fills (status/blocks/20-C1.md Deviation 2):
    at least one real ``.yaml`` rule file per golden-set category ships under
    ``semgrep-rules/``."""
    yaml_files = sorted(p.name for p in SEMGREP_RULES_DIR.glob("*.yaml"))
    assert len(yaml_files) >= 8, f"expected >= 8 category rule files, found {yaml_files}"


def test_eslint_config_file_exists_and_is_not_the_old_placeholder_path() -> None:
    assert ESLINT_CONFIG_PATH.is_file(), f"{ESLINT_CONFIG_PATH} is missing"
    assert ESLINT_CONFIG_PATH.stat().st_size > 0


def test_eslint_tool_spec_no_longer_passes_the_eslint9_incompatible_flag() -> None:
    """Regression for the `--no-eslintrc` bug this block found and fixed in
    ``sandbox_service.py``: ESLint 9's flat-config CLI has no such flag and exits non-zero
    (``ToolCrashedError``) for every JavaScript snippet if it is ever passed again."""
    command = sbx._eslint_spec().build_command(Path("/tmp/example.js"))
    assert "--no-eslintrc" not in command
