"""``scripts/k8s/seal-db-app-roles.sh`` (review H1+M3+M8, human-only seal step, F43): the script
builds the 4 new least-privilege DB credential keys and merges them into the EXISTING
``app-secrets`` SealedSecret document, refuses to overwrite a key that already exists unless
``--rotate``, and never prints a plaintext credential, connection string or key name.

Runs the REAL script with ``kubectl``/``kubeseal`` replaced by logging stubs on PATH -- no real
cluster, no real sealing, no `db` marker, runs under ``--fast`` and CI. ``openssl``/``python3``
are left real (local, offline, no secret material leaves the stubbed test sandbox). The script
did not exist before this change -- every test below fails with "No such file or directory" on
the pre-fix tree."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "k8s" / "seal-db-app-roles.sh"
NEW_KEYS = (
    "SECRAG_APP_PASSWORD",
    "SECRAG_APP_DATABASE_URL",
    "SECRAG_RETENTION_PASSWORD",
    "SECRAG_RETENTION_DATABASE_URL",
)

FIXTURE_APP_SECRETS = """\
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: app-secrets
  namespace: secrag
spec:
  encryptedData:
    CSRF_SECRET: {existing_value}
  template:
    metadata:
      name: app-secrets
      namespace: secrag
---
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: secrag-db-credentials
  namespace: secrag
spec:
  encryptedData:
    database-url: {existing_value}
  template:
    metadata:
      name: secrag-db-credentials
      namespace: secrag
"""


def _fixture_target(tmp_path: Path, *, existing_keys: tuple[str, ...] = ()) -> Path:
    # Built at runtime from os.urandom, never a literal ciphertext-shaped string in this
    # tracked test file (F107/F109) -- and only ever written to pytest's own tmp_path, never
    # committed.
    existing_value = "Zg" + os.urandom(24).hex()
    text = FIXTURE_APP_SECRETS.format(existing_value=existing_value)
    for key in existing_keys:
        text = text.replace(
            "  encryptedData:\n    CSRF_SECRET:",
            f"  encryptedData:\n    {key}: {existing_value}\n    CSRF_SECRET:",
            1,
        )
    path = tmp_path / "sealed-secrets.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _make_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _stub_path(tmp_path: Path, *, namespace_exit: int = 0) -> tuple[Path, Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "invocations.log"
    log_file.write_text("", encoding="utf-8")
    stdin_capture = tmp_path / "kubeseal_stdin.yaml"

    _make_stub(
        bin_dir,
        "kubectl",
        f"""echo "kubectl $*" >> "{log_file}"
case "$*" in
  "get namespace "*) exit {namespace_exit} ;;
  *"get svc -l app.kubernetes.io/name=sealed-secrets"*) echo "sealed-secrets"; exit 0 ;;
  *) exit 0 ;;
esac
""",
    )
    _make_stub(
        bin_dir,
        "kubeseal",
        f"""echo "kubeseal $*" >> "{log_file}"
cat > "{stdin_capture}"
exit 0
""",
    )
    return bin_dir, log_file, stdin_capture


def _run(
    target: Path, bin_dir: Path, tmp_path: Path, *, args: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "TMPDIR": str(tmp_path),
        "SEAL_DB_APP_ROLES_TARGET_OVERRIDE": str(target),
    }
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
        stdin=subprocess.DEVNULL,
        cwd=target.parent,
    )


def test_script_is_executable() -> None:
    assert SCRIPT.exists(), "scripts/k8s/seal-db-app-roles.sh does not exist"
    assert SCRIPT.stat().st_mode & stat.S_IXUSR


def test_dies_if_the_namespace_is_not_reachable(tmp_path: Path) -> None:
    bin_dir, _log_file, _stdin = _stub_path(tmp_path, namespace_exit=1)
    _fixture_target(tmp_path)
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path)
    assert result.returncode != 0
    assert "not reachable" in result.stderr


def test_an_unknown_argument_is_rejected(tmp_path: Path) -> None:
    bin_dir, _log_file, _stdin = _stub_path(tmp_path)
    _fixture_target(tmp_path)
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path, args=("--bogus",))
    assert result.returncode == 2


@pytest.mark.parametrize("existing_key", NEW_KEYS)
def test_refuses_to_overwrite_an_existing_key_without_rotate(
    tmp_path: Path, existing_key: str
) -> None:
    bin_dir, log_file, stdin_capture = _stub_path(tmp_path)
    _fixture_target(tmp_path, existing_keys=(existing_key,))
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path)
    assert result.returncode != 0
    assert existing_key in result.stderr
    assert "--rotate" in result.stderr
    # Never even reached kubeseal.
    assert not stdin_capture.exists()
    assert "kubeseal" not in log_file.read_text(encoding="utf-8")


def test_rotate_allows_sealing_over_an_existing_key(tmp_path: Path) -> None:
    bin_dir, _log_file, stdin_capture = _stub_path(tmp_path)
    _fixture_target(tmp_path, existing_keys=("SECRAG_APP_PASSWORD",))
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path, args=("--rotate",))
    assert result.returncode == 0, result.stderr
    assert stdin_capture.exists()


def test_builds_exactly_the_four_keys_with_the_expected_url_shape(tmp_path: Path) -> None:
    bin_dir, _log_file, stdin_capture = _stub_path(tmp_path)
    _fixture_target(tmp_path)
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path)
    assert result.returncode == 0, result.stderr
    secret_yaml = stdin_capture.read_text(encoding="utf-8")

    assert "name: app-secrets" in secret_yaml
    assert "namespace: secrag" in secret_yaml
    for key in NEW_KEYS:
        assert f"{key}:" in secret_yaml

    app_password = re.search(r'SECRAG_APP_PASSWORD: "([0-9a-f]{64})"', secret_yaml)
    retention_password = re.search(r'SECRAG_RETENTION_PASSWORD: "([0-9a-f]{64})"', secret_yaml)
    assert app_password and retention_password
    assert app_password.group(1) != retention_password.group(1)

    app_url = re.search(r'SECRAG_APP_DATABASE_URL: "([^"]+)"', secret_yaml).group(1)
    retention_url = re.search(r'SECRAG_RETENTION_DATABASE_URL: "([^"]+)"', secret_yaml).group(1)
    assert app_url == (
        f"postgresql+psycopg://secrag_app:{app_password.group(1)}"
        "@secrag-pg-rw.secrag.svc.cluster.local:5432/rag"
    )
    assert retention_url == (
        f"postgresql+psycopg://secrag_retention:{retention_password.group(1)}"
        "@secrag-pg-rw.secrag.svc.cluster.local:5432/rag"
    )


def test_prints_only_sealed_n_keys_never_a_plaintext_value(tmp_path: Path) -> None:
    bin_dir, _log_file, stdin_capture = _stub_path(tmp_path)
    _fixture_target(tmp_path)
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "sealed 4 keys"

    secret_yaml = stdin_capture.read_text(encoding="utf-8")
    app_password = re.search(r'SECRAG_APP_PASSWORD: "([0-9a-f]{64})"', secret_yaml).group(1)
    retention_password = re.search(
        r'SECRAG_RETENTION_PASSWORD: "([0-9a-f]{64})"', secret_yaml
    ).group(1)
    combined = result.stdout + result.stderr
    assert app_password not in combined
    assert retention_password not in combined


def test_cleans_up_its_temp_dir(tmp_path: Path) -> None:
    bin_dir, _log_file, _stdin = _stub_path(tmp_path)
    _fixture_target(tmp_path)
    before = set((tmp_path).glob("seal-db-app-roles.*"))
    result = _run(tmp_path / "sealed-secrets.yaml", bin_dir, tmp_path)
    assert result.returncode == 0, result.stderr
    after = set((tmp_path).glob("seal-db-app-roles.*"))
    assert after == before
