"""Guard against a Job/CronJob under ``deploy/k8s/base/jobs/**`` with no bound on how long its
pod may run.

A Job whose pod can never start (e.g. ``ImagePullBackOff`` on the X1 placeholder image used on
a local/dev cluster, or a genuinely stuck pod on a real cluster) never reaches a terminal
``Complete``/``Failed`` condition on its own, so ``ttlSecondsAfterFinished`` never fires and
nothing else ever removes it. Confirmed live: a stale ``migrate`` Job sat ``ImagePullBackOff``
for 95 minutes and fail-closed two unrelated ``deploy-local.sh`` runs on the shared cluster; the
``purge`` CronJob (``concurrencyPolicy: Forbid``) hit the same defect and silently missed every
hourly run for 14 days because the controller still saw an "Active" run that would never finish.

``activeDeadlineSeconds`` is the k8s-native fix: a hard cap on the pod's own running time, after
which the Job is failed (not left running forever). This test fails on the pre-fix manifests
(none of the four Job/CronJob files under ``deploy/k8s/base/jobs/`` set it) and also fails on
any FUTURE Job/CronJob added under that directory without one -- pure YAML parsing, no cluster
or kustomize binary needed, wired into the ``pytest`` gate step like the other manifest-shape
tests in this file's neighbourhood (``test_k8s_rollout_resources.py``,
``test_k8s_pdb_foundation.py``)."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
JOBS_DIR = REPO_ROOT / "deploy" / "k8s" / "base" / "jobs"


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
    schedule_interval_s = {
        "purge": 3600,  # "0 * * * *" -- hourly
        "audit-retention": 24 * 3600,  # "0 2 * * *" -- daily
    }
    checked = set()
    for path, doc in _job_and_cronjob_docs():
        if doc["kind"] != "CronJob":
            continue
        name = doc["metadata"]["name"]
        if name not in schedule_interval_s:
            continue
        checked.add(name)
        deadline = doc["spec"]["jobTemplate"]["spec"]["activeDeadlineSeconds"]
        assert deadline < schedule_interval_s[name], (
            f"{path.name}: {name}'s activeDeadlineSeconds ({deadline}) must stay below its own "
            f"schedule interval ({schedule_interval_s[name]}s) so a stuck run is always failed "
            "before the next scheduled slot is due"
        )
    assert checked == set(schedule_interval_s), checked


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
