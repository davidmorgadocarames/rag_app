"""Guard against a Job/CronJob -- anywhere in the manifest tree, not just under
``deploy/k8s/base/jobs/**`` -- with no bound on how long its pod may run.

A Job whose pod can never start (e.g. ``ImagePullBackOff`` on the X1 placeholder image used on
a local/dev cluster, or a genuinely stuck pod on a real cluster) never reaches a terminal
``Complete``/``Failed`` condition on its own, so ``ttlSecondsAfterFinished`` never fires and
nothing else ever removes it. Confirmed live: a stale ``migrate`` Job sat ``ImagePullBackOff``
for 95 minutes and fail-closed two unrelated ``deploy-local.sh`` runs on the shared cluster; the
``purge`` CronJob (``concurrencyPolicy: Forbid``) hit the same defect and silently missed every
hourly run for 14 days because the controller still saw an "Active" run that would never finish.
The same gap was then found (DA-k8s-stale-jobs-1) in three more manifests outside
``deploy/k8s/base/jobs/**`` -- ``deploy/k8s/base/backup/objlock-init-job.yaml``,
``deploy/k8s/base/backup/objlock-drill-cronjob.yaml`` (also ``Forbid``, same live-risk class as
``purge``) and ``deploy/k8s/base/services/lakehouse-s3-init-job.yaml``.

``activeDeadlineSeconds`` is the k8s-native fix: a hard cap on the pod's own running time, after
which the Job is failed (not left running forever).

Two layers of coverage:

- The ``*_jobs_dir_*`` tests below read ``deploy/k8s/base/jobs/**`` directly (pure YAML parsing,
  no cluster/kustomize binary needed, runs everywhere including the CI job that has no
  ``kustomize`` on PATH).
- The ``*_in_every_overlay_*`` tests render BOTH real overlays (``local``, ``aks``) with the
  real ``kustomize`` binary (same ``--load-restrictor LoadRestrictionsNone`` flag
  ``scripts/k8s/smoke-16-1.sh`` uses) and check EVERY Job/CronJob kustomize actually assembles
  from the whole ``deploy/k8s/base/**`` tree -- so a future Job/CronJob added anywhere in the
  base (``backup/``, ``services/``, or a new directory) with no deadline fails here even if it
  is never added to ``deploy/k8s/base/jobs/``. Skipped where ``kustomize`` is not on PATH (it
  is not installed in CI's plain "Backend" pytest job; the separate ``manifests`` gate step and
  the ``k8s-manifests-kind`` CI job already require and use it for other checks)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
JOBS_DIR = REPO_ROOT / "deploy" / "k8s" / "base" / "jobs"
OVERLAYS_DIR = REPO_ROOT / "deploy" / "k8s" / "overlays"

# Forbid CronJobs anywhere in the manifest tree, and their own schedule interval in seconds --
# shared by the jobs-dir-only tests and the overlay-rendered tests below.
FORBID_CRONJOB_SCHEDULE_INTERVAL_S = {
    "purge": 3600,  # "0 * * * *" -- hourly
    "audit-retention": 24 * 3600,  # "0 2 * * *" -- daily
    "backup-objlock-drill": 7 * 24 * 3600,  # "0 4 * * 0" -- weekly
}

needs_kustomize = pytest.mark.skipif(
    shutil.which("kustomize") is None, reason="needs the kustomize binary on PATH"
)


def _load_all(path: Path) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]


def _job_and_cronjob_docs() -> list[tuple[Path, dict]]:
    docs: list[tuple[Path, dict]] = []
    for path in sorted(JOBS_DIR.glob("*.yaml")):
        for doc in _load_all(path):
            if doc.get("kind") in ("Job", "CronJob"):
                docs.append((path, doc))
    return docs


def test_jobs_directory_actually_has_job_and_cronjob_manifests_to_check() -> None:
    """Guards against the glob above silently matching nothing (every test below would then
    pass vacuously)."""
    docs = _job_and_cronjob_docs()
    kinds = {doc["kind"] for _, doc in docs}
    assert kinds == {"Job", "CronJob"}, kinds
    assert len(docs) == 4, [path.name for path, _ in docs]


def test_every_job_sets_an_active_deadline_seconds() -> None:
    for path, doc in _job_and_cronjob_docs():
        if doc["kind"] != "Job":
            continue
        deadline = doc["spec"].get("activeDeadlineSeconds")
        assert isinstance(deadline, int) and deadline > 0, (
            f"{path.name}: Job {doc['metadata']['name']!r} has no (positive) "
            "activeDeadlineSeconds -- a pod that can never start would run forever and block "
            "every later deploy-local.sh run on the shared cluster"
        )


def test_every_cronjob_sets_an_active_deadline_seconds_on_its_job_template() -> None:
    for path, doc in _job_and_cronjob_docs():
        if doc["kind"] != "CronJob":
            continue
        job_spec = doc["spec"]["jobTemplate"]["spec"]
        deadline = job_spec.get("activeDeadlineSeconds")
        assert isinstance(deadline, int) and deadline > 0, (
            f"{path.name}: CronJob {doc['metadata']['name']!r} has no (positive) "
            "jobTemplate.spec.activeDeadlineSeconds -- with concurrencyPolicy: Forbid, a pod "
            "stuck Active forever freezes the whole schedule (confirmed live: 14 days of "
            "missed hourly purge runs)"
        )


def test_forbid_cronjobs_bound_the_active_deadline_below_their_own_schedule_interval() -> None:
    """A CronJob deadline that is >= its own schedule interval would let a genuinely stuck run
    survive right up to (or past) the next scheduled slot -- the deadline must leave a real
    buffer before the next run is due."""
    jobs_dir_names = {"purge", "audit-retention"}  # the two Forbid CronJobs under JOBS_DIR
    checked = set()
    for path, doc in _job_and_cronjob_docs():
        if doc["kind"] != "CronJob":
            continue
        name = doc["metadata"]["name"]
        if name not in jobs_dir_names:
            continue
        checked.add(name)
        deadline = doc["spec"]["jobTemplate"]["spec"]["activeDeadlineSeconds"]
        interval = FORBID_CRONJOB_SCHEDULE_INTERVAL_S[name]
        assert deadline < interval, (
            f"{path.name}: {name}'s activeDeadlineSeconds ({deadline}) must stay below its own "
            f"schedule interval ({interval}s) so a stuck run is always failed before the next "
            "scheduled slot is due"
        )
    assert checked == jobs_dir_names, checked


def test_forbid_cronjobs_also_set_a_starting_deadline_seconds() -> None:
    """Belt-and-braces alongside activeDeadlineSeconds: if the controller itself falls behind, a
    very late start should skip the slot rather than eat into the next one's budget."""
    for path, doc in _job_and_cronjob_docs():
        if doc["kind"] != "CronJob":
            continue
        starting_deadline = doc["spec"].get("startingDeadlineSeconds")
        assert isinstance(starting_deadline, int) and starting_deadline > 0, (
            f"{path.name}: CronJob {doc['metadata']['name']!r} has no (positive) "
            "startingDeadlineSeconds"
        )


# ---------------------------------------------------------------------------
# Overlay-rendered coverage (DA-k8s-stale-jobs-1): every Job/CronJob kustomize actually
# assembles for a real overlay build, from the WHOLE deploy/k8s/base/** tree -- not just
# JOBS_DIR. Catches a future Job/CronJob added anywhere in the base with no deadline, even if
# it is never placed under deploy/k8s/base/jobs/.
# ---------------------------------------------------------------------------


def _render_overlay_job_and_cronjob_docs(overlay: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / f"{overlay}.yaml"
        subprocess.run(
            [
                "kustomize",
                "build",
                "--load-restrictor",
                "LoadRestrictionsNone",
                str(OVERLAYS_DIR / overlay),
            ],
            stdout=out.open("w", encoding="utf-8"),
            check=True,
            timeout=60,
        )
        docs = [
            doc
            for doc in yaml.safe_load_all(out.read_text(encoding="utf-8"))
            if doc and doc.get("kind") in ("Job", "CronJob")
        ]
    return docs


@needs_kustomize
@pytest.mark.parametrize("overlay", ["local", "aks"])
def test_overlay_actually_has_job_and_cronjob_manifests_to_check(overlay: str) -> None:
    """Guards against the render below silently producing nothing (every test below would then
    pass vacuously) -- also pins the expected count so a new Job/CronJob added anywhere in the
    base is noticed here even before the deadline checks run."""
    docs = _render_overlay_job_and_cronjob_docs(overlay)
    kinds = {doc["kind"] for doc in docs}
    assert kinds == {"Job", "CronJob"}, kinds
    assert len(docs) == 7, [doc["metadata"]["name"] for doc in docs]


@needs_kustomize
@pytest.mark.parametrize("overlay", ["local", "aks"])
def test_every_job_in_every_overlay_sets_an_active_deadline_seconds(overlay: str) -> None:
    for doc in _render_overlay_job_and_cronjob_docs(overlay):
        if doc["kind"] != "Job":
            continue
        deadline = doc["spec"].get("activeDeadlineSeconds")
        assert isinstance(deadline, int) and deadline > 0, (
            f"{overlay} overlay: Job {doc['metadata']['name']!r} has no (positive) "
            "activeDeadlineSeconds -- a pod that can never start would run forever"
        )


@needs_kustomize
@pytest.mark.parametrize("overlay", ["local", "aks"])
def test_every_cronjob_in_every_overlay_sets_an_active_deadline_seconds(overlay: str) -> None:
    for doc in _render_overlay_job_and_cronjob_docs(overlay):
        if doc["kind"] != "CronJob":
            continue
        job_spec = doc["spec"]["jobTemplate"]["spec"]
        deadline = job_spec.get("activeDeadlineSeconds")
        assert isinstance(deadline, int) and deadline > 0, (
            f"{overlay} overlay: CronJob {doc['metadata']['name']!r} has no (positive) "
            "jobTemplate.spec.activeDeadlineSeconds -- with concurrencyPolicy: Forbid, a pod "
            "stuck Active forever freezes the whole schedule"
        )


@needs_kustomize
@pytest.mark.parametrize("overlay", ["local", "aks"])
def test_forbid_cronjobs_in_every_overlay_bound_the_deadline_and_set_starting_deadline(
    overlay: str,
) -> None:
    checked = set()
    for doc in _render_overlay_job_and_cronjob_docs(overlay):
        if doc["kind"] != "CronJob" or doc["spec"].get("concurrencyPolicy") != "Forbid":
            continue
        name = doc["metadata"]["name"]
        assert name in FORBID_CRONJOB_SCHEDULE_INTERVAL_S, (
            f"{overlay} overlay: Forbid CronJob {name!r} has no known schedule interval in "
            "FORBID_CRONJOB_SCHEDULE_INTERVAL_S -- add it so this test can check its margin"
        )
        checked.add(name)
        deadline = doc["spec"]["jobTemplate"]["spec"]["activeDeadlineSeconds"]
        interval = FORBID_CRONJOB_SCHEDULE_INTERVAL_S[name]
        assert deadline < interval, (
            f"{overlay} overlay: {name}'s activeDeadlineSeconds ({deadline}) must stay below "
            f"its own schedule interval ({interval}s)"
        )
        starting_deadline = doc["spec"].get("startingDeadlineSeconds")
        assert isinstance(starting_deadline, int) and starting_deadline > 0, (
            f"{overlay} overlay: Forbid CronJob {name!r} has no (positive) "
            "startingDeadlineSeconds"
        )
    assert checked == set(FORBID_CRONJOB_SCHEDULE_INTERVAL_S), checked
