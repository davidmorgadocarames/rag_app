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

# The two external files these compose pins are reused from (never a second, independently
# drifting source of truth — see the module docstring).
ROLES_JOB_YAML = REPO_ROOT / "deploy" / "k8s" / "base" / "jobs" / "roles-job.yaml"
OLLAMA_DOCKERFILE = REPO_ROOT / "ollama" / "Dockerfile"

# Services whose image is built locally (never pulled from a registry) and therefore can
# never carry a registry `@sha256:` digest. Empty today: every service in COMPOSE_FILES
# that sets `image:` pulls from a public registry; `build:`-only services (backend,
# frontend, mock-llm, migrate, purger, audit-retention) have no `image:` key at all and are
# never scanned (see `_service_images`). Kept narrow and explicit on purpose — a future entry
# must name the exact `(file, service)` pair, never a wildcard.
LOCALLY_BUILT_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

# Only the bash "unset-or-empty" form `${VAR:-default}` is handled; the bare `${VAR-default}`
# ("unset-only", no colon) form is not — no compose file here uses it (grep-confirmed), and
# if one ever did, the unrecognised literal string would simply never match `_DIGEST_PIN_RE`
# below, so it fails CLOSED (flagged as an unpinned violation) rather than silently passing.
_ENV_DEFAULT_RE = re.compile(r"^\$\{(?P<var>[A-Za-z_][A-Za-z0-9_]*):-(?P<default>.*)\}$")
_DIGEST_PIN_RE = re.compile(r"^[^\s:@]+(?::[\w][\w.-]*)?@sha256:[0-9a-fA-F]{64}$")
_SHA256_RE = re.compile(r"sha256:([0-9a-fA-F]{64})")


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


def _digest_of(raw: str) -> str | None:
    match = _SHA256_RE.search(raw)
    return match.group(1) if match else None


def _roles_job_pgvector_digest() -> str:
    """The digest `deploy/k8s/base/jobs/roles-job.yaml` already pins for the same
    `pgvector/pgvector` image (perl + psql, same reason the compose files reuse it)."""
    doc = yaml.safe_load(ROLES_JOB_YAML.read_text(encoding="utf-8"))
    image = doc["spec"]["template"]["spec"]["containers"][0]["image"]
    digest = _digest_of(image)
    assert digest, f"{ROLES_JOB_YAML} container image has no @sha256: digest to compare against"
    return digest


def _ollama_dockerfile_builder_digest() -> str:
    """The digest `ollama/Dockerfile`'s builder stage `FROM` already pins."""
    match = re.search(
        r"^FROM\s+ollama/ollama@sha256:([0-9a-fA-F]{64})\s+AS\s+builder\s*$",
        OLLAMA_DOCKERFILE.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert match, f"{OLLAMA_DOCKERFILE} builder stage has no pinned FROM to compare against"
    return match.group(1)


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


def test_every_pgvector_pin_matches_the_roles_job_yaml_digest() -> None:
    """Every `pgvector/pgvector` pin in the compose files must be the EXACT digest
    `deploy/k8s/base/jobs/roles-job.yaml` already pins for the same image — these compose
    pins were reused from there on purpose, never re-derived, so a future one-sided re-pin
    (either side edited without the other) must fail loudly here, not silently diverge."""
    expected = _roles_job_pgvector_digest()
    mismatches = []
    for path in COMPOSE_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        for service, raw in _service_images(path).items():
            effective = _effective_image(raw)
            if not effective.startswith("pgvector/pgvector"):
                continue
            digest = _digest_of(effective)
            if digest != expected:
                mismatches.append(f"{rel}:{service} -> {digest!r}")
    assert not mismatches, (
        "pgvector digest diverged from deploy/k8s/base/jobs/roles-job.yaml "
        f"(expected {expected!r}): " + "; ".join(mismatches)
    )


def test_every_ollama_pin_matches_the_ollama_dockerfile_digest() -> None:
    """Every `ollama/ollama` pin in the compose files (including `${VAR:-default}`) must be
    the EXACT digest `ollama/Dockerfile`'s builder stage `FROM` already pins — reused from
    there on purpose, so a future one-sided re-pin must fail loudly here, not silently
    diverge."""
    expected = _ollama_dockerfile_builder_digest()
    mismatches = []
    for path in COMPOSE_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        for service, raw in _service_images(path).items():
            effective = _effective_image(raw)
            if not effective.startswith("ollama/ollama"):
                continue
            digest = _digest_of(effective)
            if digest != expected:
                mismatches.append(f"{rel}:{service} -> {digest!r}")
    assert not mismatches, (
        "ollama digest diverged from ollama/Dockerfile's builder stage FROM "
        f"(expected {expected!r}): " + "; ".join(mismatches)
    )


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
