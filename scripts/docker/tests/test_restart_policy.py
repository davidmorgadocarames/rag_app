"""scripts/docker/tests/test_restart_policy.py — every long-running service in
compose.prod.yml must have a crash/reboot recovery policy. Docker's own default is "no" (a
crashed or OOM-killed container, or one that was simply running when the host rebooted, stays
down forever with no automatic recovery) -- the opposite of what a "production mode" stack
should do. Fails loud if a future service is added to the file without a `restart:` line, or
if an existing one loses it.

Pure stdlib + PyYAML (already present on this host, no install needed) -- runnable directly:
`python3 scripts/docker/tests/test_restart_policy.py`. Also pytest-collectable.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPO_ROOT / "compose.prod.yml"

# One-shot jobs that must run to completion and never restart on their own
# (db-roles applies grants once, migrate runs alembic once per boot/upgrade).
ONE_SHOT_SERVICES = {"db-roles", "migrate"}


def load_services() -> dict:
    doc = yaml.safe_load(COMPOSE_FILE.read_text())
    return doc["services"]


def test_compose_file_exists() -> None:
    assert COMPOSE_FILE.is_file(), f"expected compose file missing: {COMPOSE_FILE}"


def test_one_shot_services_never_auto_restart() -> None:
    services = load_services()
    offenders = {
        name: services[name].get("restart")
        for name in ONE_SHOT_SERVICES
        if services[name].get("restart") != "no"
    }
    assert not offenders, f'one-shot service(s) without restart: "no": {offenders}'


def test_every_long_running_service_has_a_restart_policy() -> None:
    services = load_services()
    long_running = set(services) - ONE_SHOT_SERVICES
    assert long_running, "no long-running services found -- compose.prod.yml parsed empty?"
    offenders = {
        name: svc.get("restart")
        for name, svc in services.items()
        if name in long_running and not svc.get("restart")
    }
    assert not offenders, (
        "long-running service(s) with no restart policy (a crash/OOM/host reboot leaves them "
        f"down forever): {sorted(offenders)}"
    )


if __name__ == "__main__":
    test_compose_file_exists()
    test_one_shot_services_never_auto_restart()
    test_every_long_running_service_has_a_restart_policy()
    print("test_restart_policy: all checks passed")
