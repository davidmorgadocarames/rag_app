"""CNPG replica self-heal: a replica pg_rewind can never resync on its own (seen live after
repeated failover drills under load, requiring a manual recovery) must be detected on its own
specific signature -- the postgres container restarting repeatedly AND its logs showing
pg_rewind's own "could not find common ancestor" failure, never just "a restart happened" -- and
re-cloned (its pod + PVC deleted so CNPG rebuilds it from the primary) exactly once, rather than
fail-closing every later ``--k8s`` run until someone repairs it by hand.

Both call sites get the same detection/heal behaviour: ``scripts/k8s/deploy-local.sh``'s own
``CNPG_HEALTHY`` wait (``stage_cnpg`` -> ``check_cnpg_healthy_with_heal``, exercised here via the
test-only ``--check-cnpg-healthy`` re-entrant flag) and ``scripts/gate.sh``'s pre-drill wait
(``k8s_wait_cnpg_healthy_before_drill``, exercised via the existing ``--k8s-wait-cnpg-healthy``
flag). Both are tested here against a logging/stubbed ``kubectl`` on PATH -- no real cluster.

These tests fail on the pre-fix code: neither script has a heal path at all, so a diverged
replica makes every one of these checks simply time out and fail-closed, with no re-clone
attempt and no record of a heal call ever having happened.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_LOCAL = REPO_ROOT / "scripts" / "k8s" / "deploy-local.sh"
GATE = REPO_ROOT / "scripts" / "gate.sh"

EXIT_CNPG_NOT_HEALTHY = 4
PG_REWIND_LOG_LINE = "FATAL: could not find common ancestor of the source and target data dirs"
STARTING_UP_LOG_LINE = "starting up, no error yet"


def _count_lines_containing(text: str, needle: str) -> int:
    return sum(1 for line in text.splitlines() if needle in line)


# ---------------------------------------------------------------------------------------------
# scripts/k8s/deploy-local.sh -- check_cnpg_healthy_with_heal(), via --check-cnpg-healthy
# ---------------------------------------------------------------------------------------------


def _deploy_local_stub(
    bin_dir: Path,
    *,
    primary: str = "secrag-pg-2",
    bad_pod: str | None = "secrag-pg-1",
    bad_pod_restarts: int = 6,
    heal_fixes_it: bool = True,
    primary_lookup_fails: bool = False,
    delete_fails: bool = False,
    pvc_delete_fails: bool = False,
    signature_on_log_attempt: int = 1,
) -> Path:
    """A kubectl stub for deploy-local.sh's CNPG_HEALTHY check. The first `wait` call always
    fails (not-yet-healthy); from the 2nd `wait` call onward it succeeds iff heal_fixes_it.
    `signature_on_log_attempt` > 1 simulates a replica caught transiently Running: the current
    (and `--previous`) logs are empty on earlier attempts, matching only from that attempt on --
    counts current-log reads for `bad_pod` only. Logs every `delete pod`/`delete pvc` call (one
    line each) to bin_dir/calls.log so a test can assert exactly which pod was touched, and how
    many times."""
    calls_log = bin_dir / "calls.log"
    calls_log.write_text("", encoding="utf-8")
    wait_counter = bin_dir / "wait-calls.count"
    wait_counter.write_text("0", encoding="utf-8")
    log_counter = bin_dir / "log-calls.count"
    log_counter.write_text("0", encoding="utf-8")
    primary_cmd = "exit 9" if primary_lookup_fails else f'echo "{primary}"'
    pod_delete_cmd = "exit 7" if delete_fails else f'echo "$*" >> "{calls_log}"; exit 0'
    pvc_delete_cmd = (
        "exit 7" if (delete_fails or pvc_delete_fails) else f'echo "$*" >> "{calls_log}"; exit 0'
    )
    bad_pod_cases = ""
    if bad_pod:
        bad_pod_cases = f"""
  *"get pod {bad_pod} -o jsonpath="*"restartCount"*) echo {bad_pod_restarts} ;;
  *"logs {bad_pod} -c postgres --previous --tail=200"*) echo "" ;;
  *"logs {bad_pod} -c postgres --tail=200"*)
    n=$(( $(cat "{log_counter}") + 1 ))
    echo "$n" > "{log_counter}"
    if [ "$n" -ge {signature_on_log_attempt} ]; then
      echo "{PG_REWIND_LOG_LINE}"
    else
      echo "{STARTING_UP_LOG_LINE}"
    fi
    ;;"""
    stub = bin_dir / "kubectl"
    stub.write_text(
        f"""#!/usr/bin/env bash
case "$*" in
  *"wait -n secrag --for=condition=Ready cluster/secrag-pg"*)
    n=$(( $(cat "{wait_counter}") + 1 ))
    echo "$n" > "{wait_counter}"
    if [ "$n" -ge 2 ]; then {"exit 0" if heal_fixes_it else "exit 1"}; else exit 1; fi
    ;;
  *"get cluster secrag-pg -o jsonpath={{.status.currentPrimary}}"*) {primary_cmd} ;;
  *"get pods -l cnpg.io/cluster=secrag-pg -o jsonpath={{.items[*].metadata.name}}"*)
    echo "secrag-pg-1 secrag-pg-2" ;;{bad_pod_cases}
  *"get pod "*"restartCount"*) echo 0 ;;
  *"logs "*) echo "" ;;
  *"delete pod "*) {pod_delete_cmd} ;;
  *"delete pvc "*) {pvc_delete_cmd} ;;
  *) exit 0 ;;
esac
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return calls_log


def _run_deploy_local(
    bin_dir: Path, home: Path, **extra_env: str
) -> subprocess.CompletedProcess[str]:
    import os

    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "CNPG_HEAL_DETECT_POLL": "0",
        **extra_env,
    }
    return subprocess.run(
        ["bash", str(DEPLOY_LOCAL), "--check-cnpg-healthy"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_deploy_local_healthy_cluster_is_a_true_noop(tmp_path: Path) -> None:
    """A healthy cluster must never even look at pods/logs, let alone delete anything."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(bin_dir, heal_fixes_it=True)
    # Force the very first `wait` to succeed too, by writing the counter at 1 already.
    (bin_dir / "wait-calls.count").write_text("1", encoding="utf-8")
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls_log.read_text(encoding="utf-8") == ""


def test_deploy_local_heals_the_diverged_replica_and_succeeds(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(bin_dir, bad_pod="secrag-pg-1", heal_fixes_it=True)
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "re-cloning it" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert "delete pod secrag-pg-1" in logged
    assert "delete pvc secrag-pg-1" in logged
    assert "secrag-pg-2" not in logged  # the primary is never touched


def test_deploy_local_never_selects_the_primary_even_if_it_is_restarting(tmp_path: Path) -> None:
    """The pod with the unrecoverable signature happens to BE the current primary -- it must
    never be healed, and the check must fail closed with the ordinary timeout message."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(
        bin_dir, primary="secrag-pg-1", bad_pod="secrag-pg-1", heal_fixes_it=True
    )
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == EXIT_CNPG_NOT_HEALTHY, proc.stdout + proc.stderr
    assert "re-cloning it" not in proc.stdout
    assert calls_log.read_text(encoding="utf-8") == ""


def test_deploy_local_heal_is_bounded_to_one_attempt(tmp_path: Path) -> None:
    """If re-cloning does not actually fix the cluster within the same CNPG_TIMEOUT retry, the
    check fails closed instead of looping -- exactly one delete-pod/delete-pvc pair, never
    more."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(bin_dir, bad_pod="secrag-pg-1", heal_fixes_it=False)
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == EXIT_CNPG_NOT_HEALTHY, proc.stdout + proc.stderr
    assert "even after re-cloning" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert _count_lines_containing(logged, "delete pod secrag-pg-1") == 1
    assert _count_lines_containing(logged, "delete pvc secrag-pg-1") == 1


def test_deploy_local_kubectl_failure_during_detection_fails_closed(tmp_path: Path) -> None:
    """A kubectl read that cannot be trusted (here: the currentPrimary lookup itself fails)
    must never be treated as 'no diverged replica found, but heal it anyway' -- it must fail
    closed with no delete call at all."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(
        bin_dir, bad_pod="secrag-pg-1", primary_lookup_fails=True, heal_fixes_it=True
    )
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == EXIT_CNPG_NOT_HEALTHY, proc.stdout + proc.stderr
    assert calls_log.read_text(encoding="utf-8") == ""


def test_deploy_local_heal_delete_failure_fails_closed(tmp_path: Path) -> None:
    """A real kubectl delete failure while re-cloning must stop the check (fail closed), never
    be swallowed and reported as success."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    _deploy_local_stub(bin_dir, bad_pod="secrag-pg-1", delete_fails=True)
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == EXIT_CNPG_NOT_HEALTHY, proc.stdout + proc.stderr
    assert "could not re-clone replica" in proc.stdout


def test_deploy_local_detects_a_transiently_running_replica_on_a_later_attempt(
    tmp_path: Path,
) -> None:
    """The replica's restart count already crosses the threshold, but its current (and
    `--previous`) logs are still empty on the first read -- caught transiently Running right
    after a restart, before its next attempt has failed again. The bounded retry must still
    find it (and heal it) rather than giving up after a single, momentarily-empty read."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(
        bin_dir, bad_pod="secrag-pg-1", heal_fixes_it=True, signature_on_log_attempt=2
    )
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "re-cloning it" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert "delete pod secrag-pg-1" in logged
    assert "delete pvc secrag-pg-1" in logged


def test_deploy_local_partial_delete_failure_fails_closed_with_a_clear_message(
    tmp_path: Path,
) -> None:
    """The pod delete succeeds but the PVC delete fails -- must fail closed with a message
    naming the pod and stating the PVC is still there (never silently treated the same as a
    full success, and never a generic message that hides which half failed)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _deploy_local_stub(bin_dir, bad_pod="secrag-pg-1", pvc_delete_fails=True)
    proc = _run_deploy_local(bin_dir, home)
    assert proc.returncode == EXIT_CNPG_NOT_HEALTHY, proc.stdout + proc.stderr
    assert "secrag-pg-1 was deleted but its PVC could not be deleted" in proc.stdout
    assert "PVC secrag-pg-1 still exists" in proc.stdout
    # the pod delete did happen and was logged; the PVC delete did not reach the calls log
    assert "delete pod secrag-pg-1" in calls_log.read_text(encoding="utf-8")
    assert "delete pvc secrag-pg-1" not in calls_log.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# scripts/gate.sh -- k8s_wait_cnpg_healthy_before_drill(), via --k8s-wait-cnpg-healthy
# (same shape as the pre-existing pre-drill-healthy tests in test_gate_script.py, extended here
# with the replica list/restart-count/logs/delete cases the heal behaviour adds).
# ---------------------------------------------------------------------------------------------


def _gate_chaos_stub(
    bin_dir: Path,
    *,
    primary: str = "secrag-pg-2",
    bad_pod: str | None = "secrag-pg-1",
    bad_pod_restarts: int = 6,
    healthy_after_heal: bool = True,
    pvc_delete_fails: bool = False,
    signature_on_log_attempt: int = 1,
) -> Path:
    """A kubectl stub for gate.sh's pre-drill wait. Before any heal call, `status.phase` always
    reports "Cluster in Not Ready" (the realistic case for every one of these tests: the
    cluster never spontaneously recovers on its own). Once a delete pod/delete pvc call has
    been logged, `status.phase` reports "Cluster in healthy state" iff healthy_after_heal.
    `signature_on_log_attempt` > 1 simulates a replica caught transiently Running (see
    `_deploy_local_stub`'s docstring)."""
    calls_log = bin_dir / "calls.log"
    calls_log.write_text("", encoding="utf-8")
    log_counter = bin_dir / "log-calls.count"
    log_counter.write_text("0", encoding="utf-8")
    primary_cmd = f'echo "{primary}"'
    pvc_delete_cmd = "exit 7" if pvc_delete_fails else f'echo "$*" >> "{calls_log}"; exit 0'
    bad_pod_cases = ""
    if bad_pod:
        bad_pod_cases = f"""
  *"get pod {bad_pod} -o jsonpath="*"restartCount"*) echo {bad_pod_restarts} ;;
  *"logs {bad_pod} -c postgres --previous --tail=200"*) echo "" ;;
  *"logs {bad_pod} -c postgres --tail=200"*)
    n=$(( $(cat "{log_counter}") + 1 ))
    echo "$n" > "{log_counter}"
    if [ "$n" -ge {signature_on_log_attempt} ]; then
      echo "{PG_REWIND_LOG_LINE}"
    else
      echo "{STARTING_UP_LOG_LINE}"
    fi
    ;;"""
    phase_after_heal = "Cluster in healthy state" if healthy_after_heal else "Cluster in Not Ready"
    healthy_check = (
        f'if [ -s "{calls_log}" ]; then echo "{phase_after_heal}"; '
        'else echo "Cluster in Not Ready"; fi'
    )
    ready_after_heal = "true" if healthy_after_heal else "false"
    ready_check = f'if [ -s "{calls_log}" ] && {ready_after_heal}; then echo 2; else echo 0; fi'
    stub = bin_dir / "kubectl"
    stub.write_text(
        f"""#!/usr/bin/env bash
case "$*" in
  *"status.phase"*) {healthy_check} ;;
  *"status.readyInstances"*) {ready_check} ;;
  *"status.instances"*) echo 2 ;;
  *"get cluster secrag-pg -o jsonpath={{.status.currentPrimary}}"*) {primary_cmd} ;;
  *"get pods -l cnpg.io/cluster=secrag-pg -o jsonpath={{.items[*].metadata.name}}"*)
    echo "secrag-pg-1 secrag-pg-2" ;;{bad_pod_cases}
  *"get pod "*"restartCount"*) echo 0 ;;
  *"logs "*) echo "" ;;
  *"delete pod "*) echo "$*" >> "{calls_log}"; exit 0 ;;
  *"delete pvc "*) {pvc_delete_cmd} ;;
  *) exit 0 ;;
esac
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return calls_log


def _run_gate_wait(bin_dir: Path, home: Path, **extra_env: str) -> subprocess.CompletedProcess[str]:
    import os

    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "K8S_CHAOS_HEALTHY_WAIT_TIMEOUT": "5",
        "K8S_CHAOS_HEALTHY_WAIT_POLL": "1",
        "K8S_CHAOS_HEAL_DETECT_POLL": "0",
        **extra_env,
    }
    return subprocess.run(
        ["bash", str(GATE), "--k8s-wait-cnpg-healthy"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_gate_healthy_cluster_is_a_true_noop(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    _gate_chaos_stub(bin_dir, healthy_after_heal=True)
    calls_log = bin_dir / "calls.log"
    calls_log.write_text("x", encoding="utf-8")  # pre-mark "healthy" (see healthy_check above)
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "re-cloning it" not in proc.stdout
    # the stub's own pre-mark is the only line present; no real delete call was added
    assert calls_log.read_text(encoding="utf-8").strip() == "x"


def test_gate_heals_the_diverged_replica_and_succeeds(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(bin_dir, bad_pod="secrag-pg-1", healthy_after_heal=True)
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "re-cloning it" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert "delete pod secrag-pg-1" in logged
    assert "delete pvc secrag-pg-1" in logged
    assert "secrag-pg-2" not in logged


def test_gate_never_selects_the_primary_even_if_it_is_restarting(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(
        bin_dir, primary="secrag-pg-1", bad_pod="secrag-pg-1", healthy_after_heal=True
    )
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "was not healthy before the failover drill" in proc.stdout
    assert "re-cloning it" not in proc.stdout
    assert calls_log.read_text(encoding="utf-8") == ""


def test_gate_heal_is_bounded_to_one_attempt(tmp_path: Path) -> None:
    """The cluster never becomes healthy even after the heal call -- the poll loop must keep
    running until K8S_CHAOS_HEALTHY_WAIT_TIMEOUT, but it must never attempt a second heal."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(bin_dir, bad_pod="secrag-pg-1", healthy_after_heal=False)
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "re-cloning it" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert _count_lines_containing(logged, "delete pod secrag-pg-1") == 1
    assert _count_lines_containing(logged, "delete pvc secrag-pg-1") == 1


def test_gate_kubectl_failure_during_detection_fails_closed(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(bin_dir, bad_pod="secrag-pg-1", healthy_after_heal=False)
    # Override the currentPrimary lookup to fail, after the base stub is written.
    stub = bin_dir / "kubectl"
    text = stub.read_text(encoding="utf-8").replace(
        '*"get cluster secrag-pg -o jsonpath={.status.currentPrimary}"*) echo "secrag-pg-2" ;;',
        '*"get cluster secrag-pg -o jsonpath={.status.currentPrimary}"*) exit 9 ;;',
    )
    stub.write_text(text, encoding="utf-8")
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "re-cloning it" not in proc.stdout
    assert calls_log.read_text(encoding="utf-8") == ""


def test_gate_detects_a_transiently_running_replica_on_a_later_attempt(tmp_path: Path) -> None:
    """Same case as deploy-local.sh's equivalent test: the first log read is empty (the pod
    looks transiently Running right after a restart); the bounded retry still finds the
    signature on a later attempt and heals it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(
        bin_dir, bad_pod="secrag-pg-1", healthy_after_heal=True, signature_on_log_attempt=2
    )
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "re-cloning it" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert "delete pod secrag-pg-1" in logged
    assert "delete pvc secrag-pg-1" in logged


def test_gate_partial_delete_failure_fails_closed_with_a_clear_message(tmp_path: Path) -> None:
    """Same case as deploy-local.sh's equivalent test: the pod delete succeeds but the PVC
    delete fails -- fails closed with a message naming the pod and stating the PVC is still
    there."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    calls_log = _gate_chaos_stub(bin_dir, bad_pod="secrag-pg-1", pvc_delete_fails=True)
    proc = _run_gate_wait(bin_dir, home)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "secrag-pg-1 was deleted but its PVC could not be deleted" in proc.stdout
    assert "PVC secrag-pg-1 still exists" in proc.stdout
    logged = calls_log.read_text(encoding="utf-8")
    assert "delete pod secrag-pg-1" in logged
    assert "delete pvc secrag-pg-1" not in logged
