"""scripts/attack/tests/test_prod_mode_target.py — T22 ("Docker prod mode" target, X12):
`security-lab/compose.prod-mode.override.yml` layered on the repo-root `docker-compose.yml`
must produce a target that actually looks like prod (`ENV=prod`, no open signup, no port
collision with the dev stack) and stays reachable from the tool network alongside
`compose.attack.yml`'s existing dev target. `docker compose config` is a pure, local YAML
merge/validation (no pull, no build, no container started, no daemon write) -- safe to run
here; skipped if the host's `docker compose` cannot run it at all (e.g. no Docker on a bare CI
runner, or a compose version too old for the `!reset`/`!override` merge tags this file uses).
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SECURITY_LAB = REPO_ROOT / "security-lab"
BASE_COMPOSE = REPO_ROOT / "docker-compose.yml"
OVERRIDE = SECURITY_LAB / "compose.prod-mode.override.yml"
DEV_COMPOSE = SECURITY_LAB / "compose.attack.yml"


def _render_prod_mode_config() -> dict:
    # Throwaway values generated here only, for THIS merge check -- never written to disk,
    # never real credentials (the root compose file's `:?` required vars would otherwise make
    # `config` itself fail before the merge is even checked).
    env = {
        **os.environ,
        "CSRF_SECRET": "render-check-" + os.urandom(8).hex(),
        "LOCKOUT_HMAC_SECRET": "render-check-" + os.urandom(8).hex(),
        "CLIENT_IP_HMAC_KEYS": "render-check-" + os.urandom(8).hex(),
        "DATA_MASTER_KEY": "render-check-" + os.urandom(8).hex(),
        "SECRAG_APP_PASSWORD": "render-check-" + os.urandom(8).hex(),
        "ATTACK_PROD_DB_PASSWORD": "render-check-" + os.urandom(8).hex(),
    }
    try:
        result = subprocess.run(
            [
                "docker",
                "compose",
                "-p",
                "secrag-attack-prod-test",
                "-f",
                str(BASE_COMPOSE),
                "-f",
                str(OVERRIDE),
                "config",
                "--format",
                "json",
            ],
            cwd=SECURITY_LAB,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        pytest.skip("docker not available on this host")
    if result.returncode != 0:
        pytest.skip(f"docker compose config could not render this override: {result.stderr[:500]}")
    return json.loads(result.stdout)


def test_both_compose_files_exist() -> None:
    assert BASE_COMPOSE.is_file()
    assert OVERRIDE.is_file()
    assert DEV_COMPOSE.is_file()


def test_prod_mode_target_env_defaults_to_prod_so_docs_routes_are_absent() -> None:
    """`docs_url`/`openapi_url` are gated on `settings.env == "dev"`
    (backend/src/rag_app/api/app.py) — this target must never set ENV=dev."""
    doc = _render_prod_mode_config()
    backend_env = doc["services"]["backend"].get("environment", {})
    assert backend_env.get("ENV") != "dev"


def test_prod_mode_target_never_enables_open_signup() -> None:
    """`auth_allow_open_signup` is a dev_only_flag (backend/src/rag_app/config.py): true with
    ENV=prod makes the backend refuse to start outright -- the root compose file's own
    default (`${AUTH_ALLOW_OPEN_SIGNUP:-true}`) must be overridden here, not inherited."""
    doc = _render_prod_mode_config()
    backend_env = doc["services"]["backend"].get("environment", {})
    assert backend_env.get("AUTH_ALLOW_OPEN_SIGNUP") in ("false", False, None)


def test_prod_mode_target_backend_and_frontend_join_the_tool_network() -> None:
    doc = _render_prod_mode_config()
    for service in ("backend", "frontend"):
        networks = doc["services"][service].get("networks") or {}
        assert "secrag_attack_net" in networks, f"{service} not on secrag_attack_net: {networks}"


def test_prod_mode_target_never_publishes_the_dev_stacks_own_ports() -> None:
    """Ports are merge-BY-KEY in the Compose Specification -- a naive override would UNION
    with the base entry instead of replacing it, publishing the dev stack's own
    127.0.0.1:8000/3000/5432 a second time (a bind conflict the moment the dev stack is
    already up). This is exactly the bug `!override`/`!reset` in the override file fix."""
    doc = _render_prod_mode_config()
    backend_ports = {p["published"] for p in (doc["services"]["backend"].get("ports") or [])}
    frontend_ports = {p["published"] for p in (doc["services"]["frontend"].get("ports") or [])}
    db_ports = doc["services"]["db"].get("ports") or []
    assert "8000" not in backend_ports, backend_ports
    assert "3000" not in frontend_ports, frontend_ports
    assert db_ports == []


def _service_volume_sources(service: dict) -> list[str]:
    sources = []
    for v in service.get("volumes") or []:
        sources.append(v.get("source", "") if isinstance(v, dict) else str(v))
    return sources


def test_prod_mode_target_never_mounts_the_dev_stacks_external_volume() -> None:
    """blocker fix: the root compose file's `db` mounts the single, `external: true` named
    volume `pgdata` (`rag_ia_pgdata` by default) with the real dev password -- that is the
    developer's actual data, shared by every worktree. No service in this target may mount it
    (or any other named/external volume at all -- this target's data must be fully ephemeral)."""
    doc = _render_prod_mode_config()
    for name, service in doc["services"].items():
        for source in _service_volume_sources(service):
            assert (
                "pgdata" not in source and "rag_ia_pgdata" not in source
            ), f"{name} mounts {source!r} -- must never reference the dev stack's volume"
    top_level_volumes = doc.get("volumes") or {}
    for vol_name, vol_cfg in top_level_volumes.items():
        assert not (vol_cfg or {}).get("external"), f"{vol_name} is external: {vol_cfg}"


def test_dev_target_never_mounts_the_dev_stacks_external_volume() -> None:
    """Same check, statically, on compose.attack.yml (the dev-flavoured target) -- it never
    declared a `db` volume at all ("no named volume on purpose"), confirmed here so a future
    edit can't silently add one back."""
    import yaml

    dev_doc = yaml.safe_load(DEV_COMPOSE.read_text())
    for name, service in dev_doc.get("services", {}).items():
        for v in service.get("volumes") or []:
            source = v if isinstance(v, str) else v.get("source", "")
            assert "pgdata" not in str(source) and "rag_ia_pgdata" not in str(
                source
            ), f"{name} mounts {source!r}"


def test_dev_target_declares_the_shared_tool_network_internal() -> None:
    """compose.attack.yml is what actually creates secrag_attack_net (external: true in the
    override) -- it must stay `internal: true` (no egress), same as test_network_isolation.py
    already proves for both compose files."""
    import yaml

    dev_doc = yaml.safe_load(DEV_COMPOSE.read_text())
    net = dev_doc["networks"]["secrag_attack_net"]
    assert net.get("internal") is True
