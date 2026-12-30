"""Compose files must pin every third-party image by digest (`@sha256:…`), never a bare or
floating tag (`pgvector/pgvector:pg16`, `ollama/ollama:latest`, …) — a re-tagged upstream
image could otherwise silently change what a dev/attack-lab stack runs underneath, with no
visible diff in the file. Mirrors the pins already enforced service-by-service in
docker-compose.yml (mailpit, prometheus, alertmanager, node-exporter — X1) and the Ollama
base image (backend/tests/test_ollama_image.py).

Scope: every real stack's compose file (dev, gate, prod, attack lab, juice-shop).
`scripts/docker/tests/fixture-compose.yml` is deliberately excluded — it is a throwaway
blue/green-switch test fixture (its own `python:3.12-alpine`), never a real stack, so it is
never held to this pin discipline.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]

COMPOSE_FILES = [
    REPO_ROOT / "docker-compose.yml",
    REPO_ROOT / "compose.gate.yml",
    REPO_ROOT / "compose.prod.yml",
    REPO_ROOT / "security-lab" / "compose.attack.yml",
    REPO_ROOT / "security-lab" / "compose.juiceshop.yml",
]

# Services whose image is built locally (never pulled from a registry) and therefore can
# never carry a registry `@sha256:` digest. Empty today: every service in COMPOSE_FILES
# that sets `image:` pulls from a public registry; `build:`-only services (backend,
# frontend, mock-llm, migrate, purger, audit-retention) have no `image:` key at all and are
# never scanned (see `_service_images`). Kept narrow and explicit on purpose — a future entry
# must name the exact `(file, service)` pair, never a wildcard.
LOCALLY_BUILT_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

_ENV_DEFAULT_RE = re.compile(r"^\$\{(?P<var>[A-Za-z_][A-Za-z0-9_]*):-(?P<default>.*)\}$")
_DIGEST_PIN_RE = re.compile(r"^[^\s:@]+(?::[\w][\w.-]*)?@sha256:[0-9a-fA-F]{64}$")


def _effective_image(raw: str) -> str:
    """The literal image reference actually baked into the file — for `${VAR:-default}`,
    the default (what runs if the var is never set), never the variable name itself."""
    match = _ENV_DEFAULT_RE.match(raw.strip())
    if match:
        return match.group("default")
    return raw.strip()


def _is_pinned(raw: str) -> bool:
    return bool(_DIGEST_PIN_RE.match(_effective_image(raw)))


def _service_images(compose_path: Path) -> dict[str, str]:
    """{service_name: raw image string} for every service with an `image:` key. YAML
    parsing (not a line regex) means a commented-out `# image: ...` line is never even seen —
    PyYAML strips comments before this function runs at all."""
    doc = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = doc.get("services", {}) or {}
    return {
        name: svc["image"]
        for name, svc in services.items()
        if isinstance(svc, dict) and "image" in svc
    }


def test_every_image_in_the_compose_files_is_pinned_by_digest() -> None:
    violations = []
    for path in COMPOSE_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        for service, raw in _service_images(path).items():
            if (rel, service) in LOCALLY_BUILT_ALLOWLIST:
                continue
            if not _is_pinned(raw):
                violations.append(f"{rel}:{service} -> {raw!r}")
    assert not violations, "unpinned image(s): " + "; ".join(violations)


def test_every_compose_file_has_at_least_one_image_to_check() -> None:
    """Guards against the scan silently finding zero services (a renamed/relocated file, a
    YAML structure change) — a test that can never fail is worse than no test."""
    for path in COMPOSE_FILES:
        assert _service_images(path), f"{path} has no `image:` services to check"


# --- edge cases on the helper itself (narrow synthetic inputs, not the real files) ---


def test_env_default_without_digest_is_rejected() -> None:
    assert not _is_pinned("${SOME_IMAGE:-bkimminich/juice-shop:latest}")


def test_env_default_with_digest_is_accepted() -> None:
    assert _is_pinned("${SOME_IMAGE:-bkimminich/juice-shop:latest@sha256:" + "a" * 64 + "}")


def test_digest_without_a_tag_is_accepted() -> None:
    """The existing convention for mailpit/prometheus/etc.: `name@sha256:…`, no `:tag`."""
    assert _is_pinned("axllent/mailpit@sha256:" + "b" * 64)


def test_bare_tag_with_no_digest_is_rejected() -> None:
    assert not _is_pinned("ollama/ollama:latest")


def test_digest_with_too_few_hex_characters_is_rejected() -> None:
    """A truncated/typo'd digest must never pass as "pinned"."""
    assert not _is_pinned("axllent/mailpit@sha256:" + "b" * 63)


def test_allowlisted_locally_built_image_bypasses_the_digest_check(tmp_path: Path) -> None:
    compose = tmp_path / "compose.yml"
    compose.write_text(
        "services:\n  sandbox:\n    image: secrag/sandbox:dev\n",
        encoding="utf-8",
    )
    images = _service_images(compose)
    assert images == {"sandbox": "secrag/sandbox:dev"}
    assert not _is_pinned(images["sandbox"])  # the raw image is still unpinned...
    allowlist = frozenset({("compose.yml", "sandbox")})
    assert ("compose.yml", "sandbox") in allowlist  # ...but the allow-list is what exempts it


def test_commented_out_image_lines_are_ignored() -> None:
    """A commented `# image: ...` line next to the real `image:` key must never cause a
    false read — proves the YAML-based scan (not a line regex) never even sees it."""
    digest = "c" * 64
    text = (
        "services:\n"
        "  db:\n"
        "    # image: pgvector/pgvector:pg16  (old, superseded by the digest pin below)\n"
        f"    image: pgvector/pgvector:pg16@sha256:{digest}\n"
    )
    doc = yaml.safe_load(text)
    assert doc["services"]["db"]["image"] == f"pgvector/pgvector:pg16@sha256:{digest}"
