"""DA-16-C-1 (16-C-fix): the `manifests` gate step (kustomize build + kubeconform +
kube-linter, scripts/k8s/smoke-16-1.sh) must actually run in CI's `cheap-checks` job, not
only in a developer's local `--fast`/pre-push run. Before this fix, `cheap-checks`' own
`gate.sh --only ...` line never named `manifests` and the job never installed
kustomize/kubeconform/kube-linter at all -- a push that skipped the pre-push hook shipped a
kube-linter/manifest regression with zero server-side signal.

These tests parse `.github/workflows/ci.yml` directly, same pattern as
`test_ci_pins_the_same_shellcheck_as_the_local_installer` in `test_gate_script.py`.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _cheap_checks_steps() -> list[dict]:
    ci = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))
    return ci["jobs"]["cheap-checks"]["steps"]


def _gate_only_step(steps: list[dict]) -> dict:
    return next(s for s in steps if "gate.sh --only" in s.get("run", ""))


def test_manifests_is_in_cheap_checks_gate_only_list() -> None:
    """DA-16-C-1 blocker: `manifests` must be in BOTH the step's own `name:` (so a human
    reading the Actions UI sees it ran) and the `run:` line actually passed to `gate.sh`."""
    steps = _cheap_checks_steps()
    gate_step = _gate_only_step(steps)
    assert "manifests" in gate_step.get("name", ""), (
        "cheap-checks' gate.sh step name does not mention 'manifests' -- "
        "DA-16-C-1 regression: the manifests step would silently stop running in CI"
    )
    run = gate_step["run"]
    assert "--only" in run
    only_list = run.split("--only", 1)[1].strip().split()[0].split(",")
    assert (
        "manifests" in only_list
    ), f"'manifests' missing from cheap-checks' gate.sh --only list: {only_list}"


def test_cheap_checks_installs_the_manifests_toolchain_before_the_gate_step() -> None:
    """kustomize/kubeconform/kube-linter must be installed (via the SAME installer
    `scripts/k8s/install-tools.sh` used locally -- one source of truth for pins/checksums,
    never a second hand-copied pin table) before `gate.sh --only ...,manifests` runs, or the
    `manifests` step would FAIL-closed on a missing tool (scripts/gate.sh step_manifests)."""
    steps = _cheap_checks_steps()
    install_step = next(s for s in steps if "install-tools.sh" in s.get("run", ""))
    run = install_step["run"]
    assert "install-tools.sh" in run and "scripts/k8s/install-tools.sh" in run
    for tool in ("kustomize", "kubeconform", "kubelinter"):
        assert tool in run, f"{tool} not passed to install-tools.sh in cheap-checks"
    assert "GITHUB_PATH" in run, "installed tools must be put on PATH for later steps"

    gate_step = _gate_only_step(steps)
    assert steps.index(install_step) < steps.index(
        gate_step
    ), "the toolchain install step must run BEFORE the gate.sh --only step"


def test_cheap_checks_runs_the_vendored_crd_schema_tests_after_the_toolchain_install() -> None:
    """The vendored CRD schema strict-mode tests (backend/tests/test_gate_script.py, `-k
    vendored_crd_schema`) exercise the real kubeconform binary and skip when it is absent --
    the `Backend` CI job's pytest run never installs the k8s toolchain, so they would skip
    there. `cheap-checks` already installs kustomize/kubeconform/kube-linter, so they must
    actually run for real in this job instead of only ever being skipped everywhere."""
    steps = _cheap_checks_steps()
    install_step = next(s for s in steps if "install-tools.sh" in s.get("run", ""))
    pytest_step = next(s for s in steps if "vendored_crd_schema" in s.get("run", ""))
    assert "pytest" in pytest_step["run"]
    assert "backend/tests/test_gate_script.py" in pytest_step["run"]
    assert steps.index(install_step) < steps.index(pytest_step), (
        "the toolchain install step must run BEFORE the vendored-CRD-schema pytest step, or "
        "kubeconform would not be on PATH yet and every one of those tests would skip"
    )


def test_vendored_crd_schema_pytest_step_fails_closed_on_an_all_skipped_run() -> None:
    """A plain `pytest -k vendored_crd_schema` run exits 0 both for "all passed" AND for
    "0 failed, N skipped" (e.g. if kubeconform silently goes missing from PATH in this job by
    some future mistake) -- a CI step that only checks the exit code would stay green while
    testing nothing. The step must capture the pytest summary and fail closed on either an
    all-skipped run or a 0-tests-collected run (pytest exit 5, caught by `set -o pipefail`
    through the `tee`), never relying on pytest's own exit code alone."""
    steps = _cheap_checks_steps()
    pytest_step = next(s for s in steps if "vendored_crd_schema" in s.get("run", ""))
    run = pytest_step["run"]
    assert (
        "set -o pipefail" in run
    ), "no pipefail -- a pytest exit 5 (no tests collected) would be masked by tee"
    assert re.search(r"skipped", run), "no check for an all-skipped run in the step"
    assert re.search(r"passed", run), "no check that at least one test actually passed"
    assert "exit 1" in run, "the guard must actually fail the step, not just echo a warning"


def test_cheap_checks_runs_the_kustomize_rendered_overlay_deadline_tests() -> None:
    """The `*_in_every_overlay_*` tests in test_k8s_manifests.py SKIP in the plain "Backend"
    pytest job (no kustomize on PATH there) and no other CI job calls pytest at all -- so
    without a dedicated step here they never run with a server-side signal, only on a
    developer's own machine. The step must select exactly those tests and fail closed if any
    of them is skipped (pytest itself exits 0 on an all-skipped run)."""
    steps = _cheap_checks_steps()
    pytest_step = next(
        s for s in steps if "test_k8s_manifests.py" in s.get("run", "") and "-k" in s.get("run", "")
    )
    run = pytest_step["run"]
    assert (
        "in_every_overlay" in run
    ), "the step must select the overlay-rendered tests, not the whole file"
    assert (
        "skipped" in run
    ), "the step must guard against a silent all-skipped run (pytest exits 0 otherwise)"
    assert "passed" in run, "the step must guard against 0 tests being selected"

    install_step = next(s for s in steps if "install-tools.sh" in s.get("run", ""))
    assert steps.index(install_step) < steps.index(
        pytest_step
    ), "kustomize must be installed before this pytest step runs, or every overlay test skips"


def test_k8s_manifests_kind_job_is_unaffected_by_the_cheap_checks_fix() -> None:
    """DA-16-C-1's fix only touches `cheap-checks` -- the separate, free-runner
    `k8s-manifests-kind` job (real kind cluster + Kyverno Audit) must still exist, unchanged,
    and remain outside the 5 required status checks."""
    ci = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))
    jobs = ci["jobs"]
    assert "k8s-manifests-kind" in jobs
    kind_job = jobs["k8s-manifests-kind"]
    assert kind_job["name"] == "k8s manifests (kind cluster, Kyverno Audit, stub images)"
    assert kind_job["runs-on"] == "ubuntu-latest"
    # The kind job never calls scripts/k8s/install-tools.sh (it pins kind/kubectl/kustomize
    # inline, by design -- a kind cluster binary is not one of install-tools.sh's own tools);
    # this fix must not have bled cheap-checks' new step into it.
    kind_run_text = "\n".join(s.get("run", "") for s in kind_job["steps"])
    assert "install-tools.sh" not in kind_run_text
