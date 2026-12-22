"""scripts/attack/tests/test_network_isolation.py — DA-22-A-1: every attack-lab network must
be `internal: true` (the real mechanism that blocks egress — a comment alone does not stop a
plain bridge network routing through the host's NAT gateway to the internet). Fails loud if a
future edit to either compose file ever drops that flag or adds a new attack-lab network
without it.

Pure stdlib + PyYAML (already present on this host, no install needed tonight) — runnable
directly: `python3 scripts/attack/tests/test_network_isolation.py`. Also pytest-collectable
for the real gate run once the venv is warmed.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILES = [
    REPO_ROOT / "security-lab" / "compose.attack.yml",
    REPO_ROOT / "security-lab" / "compose.juiceshop.yml",
]


def non_internal_networks(compose_path: Path) -> list[str]:
    """Return the names of every network this compose file declares WITHOUT `internal: true`."""
    doc = yaml.safe_load(compose_path.read_text())
    networks = doc.get("networks") or {}
    return [name for name, cfg in networks.items() if not (cfg or {}).get("internal")]


def test_every_compose_file_exists() -> None:
    for path in COMPOSE_FILES:
        assert path.is_file(), f"expected compose file missing: {path}"


def test_every_attack_network_is_internal() -> None:
    offenders = {path.name: non_internal_networks(path) for path in COMPOSE_FILES}
    offenders = {name: nets for name, nets in offenders.items() if nets}
    assert not offenders, (
        "attack-lab network(s) without `internal: true` (DA-22-A-1 — this is the mechanism "
        f"that blocks egress, not optional): {offenders}"
    )


def test_at_least_one_network_is_declared_per_file() -> None:
    # Guards against the check above passing vacuously if a file ever drops its `networks:`
    # block entirely instead of fixing it.
    for path in COMPOSE_FILES:
        doc = yaml.safe_load(path.read_text())
        assert doc.get("networks"), f"{path.name} declares no networks at all"


if __name__ == "__main__":
    test_every_compose_file_exists()
    test_every_attack_network_is_internal()
    test_at_least_one_network_is_declared_per_file()
    print("test_network_isolation: all checks passed")
