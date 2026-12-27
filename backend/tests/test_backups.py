"""Backups (T11.2.10, T11.2.13) and the 14-day retention constant (X9).

- X9: one constant (``rag_app.retention.BACKUP_RETENTION_DAYS``) — the shell scripts read it
  from that file, and the docs state the same number.
- ``scripts/db/backup.sh`` file mode with a FAKE ``pg_dump`` and a THROWAWAY age key: only
  ciphertext is written, only the ``secrag_backup`` role and public keys are accepted, files
  older than the retention (by the time in their name) are removed, nothing else is.
- Blob mode with a FAKE Azure SDK (``tests/fakes/azure``): upload of ciphertext only, never an
  overwrite, the oldest-blob check (the real Blob check is row 42).
- ``scripts/db/backup-pull.sh`` with a FAKE ``az``: latest dump + tombstone export, prune.
- ``scripts/db/restore.sh`` refusals that need no database; the tombstone export format.
- DB (harness): export → restored DB without the tombstone → union + replay re-erases.
The end-to-end drill (real pg_dump/pg_restore/age) is the gate step ``backup-drill``.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import shutil
import subprocess
import sys
import types
import uuid
from pathlib import Path

import pytest
from sqlalchemy import Engine

from rag_app import backup_blob, tombstones
from rag_app.purger import _write_purge_metric
from rag_app.retention import BACKUP_RETENTION_DAYS

REPO = Path(__file__).resolve().parents[2]
DB_SCRIPTS = REPO / "scripts" / "db"
FAKES = Path(__file__).resolve().parent / "fakes"
AGE = shutil.which("age") and shutil.which("age-keygen")
needs_age = pytest.mark.skipif(not AGE, reason="needs age + age-keygen")
needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _stamp(days_ago: float) -> str:
    moment = dt.datetime.now(dt.UTC) - dt.timedelta(days=days_ago)
    return f"{moment:%Y%m%dT%H%M%SZ}"


# --- X9: one constant -----------------------------------------------------------------------


def test_the_retention_promise_is_14_days() -> None:
    assert BACKUP_RETENTION_DAYS == 14


@needs_bash
def test_the_scripts_read_the_constant_from_retention_py() -> None:
    proc = subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup.sh"), "--retention-days"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == str(BACKUP_RETENTION_DAYS)
    # No script hard-codes the number: they all read it through backup_lib.sh.
    for path in DB_SCRIPTS.glob("*.sh"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(rf"\b{BACKUP_RETENTION_DAYS}\b", text), path.name


@pytest.mark.parametrize(
    "doc",
    [
        "README.md",
        "docs/adr/adr_phase06_gdpr_erasure.md",
        "docs/adr/adr_phase09_deployment.md",
        "docs/adr/adr_phase11_stability.md",
        # "deploy/azure/jobs/backup.yaml" removed from next (DEC-098, AZ-freeze-fix,
        # 2026-12-10) -- it lives only on the read-only `azure` branch now, unchanged.
    ],
)
def test_the_docs_state_the_same_retention(doc: str) -> None:
    text = (REPO / doc).read_text(encoding="utf-8")
    n = BACKUP_RETENTION_DAYS
    assert f"{n} days" in text or f"{n}-day" in text, doc
    assert "7-day rotation" not in text and "at most **7 days**" not in text, doc


# --- helpers ----------------------------------------------------------------------------------


@pytest.fixture()
def keys(tmp_path: Path) -> tuple[Path, str]:
    """A THROWAWAY age keypair (private key 0600 in a temp dir; never printed)."""
    if not AGE:
        pytest.skip("needs age")
    directory = tmp_path / "kr-test-keys"
    directory.mkdir(mode=0o700)
    key = directory / "backup.key"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    recipient = subprocess.run(
        ["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True
    ).stdout.strip()
    return key, recipient


def _fake_bin(tmp_path: Path) -> Path:
    """A fake pg_dump that records the libpq role/database it was given; with
    FAKE_PG_DUMP_FAIL set it writes a truncated dump and fails (DA-F-2)."""
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir(exist_ok=True)
    pg_dump = bin_dir / "pg_dump"
    pg_dump.write_text(
        '#!/usr/bin/env bash\nprintf "PGDMP fake dump of %s as %s\\n" "$PGDATABASE" "$PGUSER"\n'
        'if [ -n "${FAKE_PG_DUMP_FAIL:-}" ]; then echo "pg_dump: error: connection lost" >&2;'
        " exit 3; fi\n"
    )
    pg_dump.chmod(0o755)
    return bin_dir


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "BACKUP_", "AZURE_"))}
    base["PATH"] = f"{_fake_bin(tmp_path)}:{base['PATH']}"
    base["HOME"] = str(tmp_path / "home")
    base["SECRAG_PYTHON"] = sys.executable
    return {**base, **extra}


def _backup(tmp_path: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup.sh"), *args],
        env=_env(tmp_path, **env),
        capture_output=True,
        text=True,
        timeout=60,
    )


BACKUP_URL = "postgresql+psycopg://secrag_backup:pw@127.0.0.1:1/secrag"


# --- backup.sh file mode --------------------------------------------------------------------


@needs_age
def test_file_mode_writes_ciphertext_and_prunes_by_name(
    tmp_path: Path, keys: tuple[Path, str]
) -> None:
    key, recipient = keys
    out_dir = tmp_path / "backups"
    out_dir.mkdir()
    old = out_dir / f"secrag-{_stamp(BACKUP_RETENTION_DAYS + 0.5)}.dump.age"
    recent = out_dir / f"secrag-{_stamp(BACKUP_RETENTION_DAYS - 0.5)}.dump.age"
    other = out_dir / "notes.txt"
    for path in (old, recent, other):
        path.write_text("age-encryption.org/v1\nplanted\n")
    os.utime(recent, (0, 0))  # an ancient mtime does not matter: the NAME carries the age

    proc = _backup(
        tmp_path, "--file", "--dir", str(out_dir), DATABASE_URL=BACKUP_URL,
        BACKUP_AGE_RECIPIENT=recipient,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    assert f"removed {old.name} (older than {BACKUP_RETENTION_DAYS} days)" in proc.stdout
    assert not old.exists() and recent.exists() and other.exists()
    new = [p for p in out_dir.glob("secrag-*.dump.age") if p != recent]
    assert len(new) == 1
    assert oct(new[0].stat().st_mode & 0o777) == "0o600"
    assert oct(out_dir.stat().st_mode & 0o777) == "0o700"
    data = new[0].read_bytes()
    assert data.startswith(b"age-encryption.org/v1\n") and b"PGDMP" not in data
    plain = subprocess.run(
        ["age", "-d", "-i", str(key), str(new[0])], check=True, capture_output=True
    ).stdout
    assert plain == b"PGDMP fake dump of secrag as secrag_backup\n"
    assert not list(out_dir.glob(".*partial"))


@needs_age
def test_file_mode_refusals(tmp_path: Path, keys: tuple[Path, str]) -> None:
    key, recipient = keys
    out_dir = tmp_path / "backups"
    owner = _backup(
        tmp_path, "--file", "--dir", str(out_dir),
        DATABASE_URL="postgresql://rag:rag@127.0.0.1:5432/rag", BACKUP_AGE_RECIPIENT=recipient,
    )  # fmt: skip
    assert owner.returncode != 0 and "read-only role secrag_backup" in owner.stderr

    secret_line = next(
        line for line in key.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-")
    )
    private = _backup(
        tmp_path, "--file", "--dir", str(out_dir), DATABASE_URL=BACKUP_URL,
        BACKUP_AGE_RECIPIENT=secret_line,
    )  # fmt: skip
    assert private.returncode != 0 and "never give this script a private key" in private.stderr
    assert secret_line not in private.stdout + private.stderr

    in_repo = _backup(
        tmp_path, "--file", "--dir", str(REPO / "backups-test"), DATABASE_URL=BACKUP_URL,
        BACKUP_AGE_RECIPIENT=recipient,
    )  # fmt: skip
    assert in_repo.returncode != 0 and "inside a git work tree" in in_repo.stderr
    assert not (REPO / "backups-test").exists()

    none = _backup(
        tmp_path, "--file", "--dir", str(out_dir), "--recipient-file", str(tmp_path / "missing"),
        DATABASE_URL=BACKUP_URL,
    )  # fmt: skip
    assert none.returncode != 0 and "no age recipient" in none.stderr
    assert not out_dir.exists() or not list(out_dir.iterdir())


# --- scripts/backup/local/lakehouse_backup.sh (lakehouse backup inclusion) -----------------
# The lakehouse S3 store's data is mirrored, tarred and age-encrypted into the same 14-day
# local backup routine -- a NEW mechanism (not scripts/db/backup.sh, which is Postgres-only).
# --source-dir is a test/offline seam: skips the real S3 mirror-bucket call entirely (no agent
# ever has the user's sealed lakehouse identity), so these tests prove the tar+age+prune
# mechanism without any network/S3 access.

LAKEHOUSE_BACKUP_SH = REPO / "scripts" / "backup" / "local" / "lakehouse_backup.sh"


def _lakehouse_backup(tmp_path: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(LAKEHOUSE_BACKUP_SH), *args],
        env=_env(tmp_path, **env),
        capture_output=True,
        text=True,
        timeout=30,
    )


@needs_age
@needs_bash
def test_lakehouse_backup_writes_ciphertext_and_prunes_by_name(
    tmp_path: Path, keys: tuple[Path, str]
) -> None:
    key, recipient = keys
    source = tmp_path / "staged-lakehouse"
    source.mkdir()
    (source / "_delta_log").mkdir()
    (source / "_delta_log" / "00000000000000000000.json").write_text('{"commitInfo":{}}\n')
    (source / "part-00000.parquet").write_bytes(b"not-a-real-parquet-file")

    out_dir = tmp_path / "backups"
    out_dir.mkdir()
    old = out_dir / f"secrag-lakehouse-{_stamp(BACKUP_RETENTION_DAYS + 0.5)}.tar.age"
    recent = out_dir / f"secrag-lakehouse-{_stamp(BACKUP_RETENTION_DAYS - 0.5)}.tar.age"
    other = out_dir / "notes.txt"
    for path in (old, recent, other):
        path.write_text("age-encryption.org/v1\nplanted\n")
    os.utime(recent, (0, 0))

    proc = _lakehouse_backup(
        tmp_path, "--dir", str(out_dir), "--source-dir", str(source),
        BACKUP_AGE_RECIPIENT=recipient,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    assert f"removed {old.name} (older than {BACKUP_RETENTION_DAYS} days)" in proc.stdout
    assert not old.exists() and recent.exists() and other.exists()
    new = [p for p in out_dir.glob("secrag-lakehouse-*.tar.age") if p != recent]
    assert len(new) == 1
    assert oct(new[0].stat().st_mode & 0o777) == "0o600"
    data = new[0].read_bytes()
    assert data.startswith(b"age-encryption.org/v1\n")
    plain = subprocess.run(
        ["age", "-d", "-i", str(key), str(new[0])], check=True, capture_output=True
    ).stdout
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    subprocess.run(["tar", "-C", str(extracted), "-xf", "-"], input=plain, check=True)
    assert (extracted / "part-00000.parquet").read_bytes() == b"not-a-real-parquet-file"
    assert (extracted / "_delta_log" / "00000000000000000000.json").exists()


@needs_age
@needs_bash
def test_lakehouse_backup_refuses_a_private_key(tmp_path: Path, keys: tuple[Path, str]) -> None:
    key, _recipient = keys
    source = tmp_path / "staged-lakehouse"
    source.mkdir()
    (source / "placeholder.txt").write_text("x")
    secret_line = next(
        line for line in key.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-")
    )
    proc = _lakehouse_backup(
        tmp_path, "--dir", str(tmp_path / "backups"), "--source-dir", str(source),
        BACKUP_AGE_RECIPIENT=secret_line,
    )  # fmt: skip
    assert proc.returncode != 0 and "never give this script a private key" in proc.stderr
    assert secret_line not in proc.stdout + proc.stderr


@needs_bash
def test_lakehouse_backup_requires_s3_env_without_source_dir(tmp_path: Path) -> None:
    proc = _lakehouse_backup(
        tmp_path, "--dir", str(tmp_path / "backups"),
        BACKUP_AGE_RECIPIENT="age1" + "q" * 58,
    )  # fmt: skip
    assert proc.returncode != 0 and "LAKEHOUSE_ENDPOINT" in proc.stderr


# --- Blob mode (fake Azure SDK) -------------------------------------------------------------


class _MemoryContainer:
    def __init__(self) -> None:
        self.blobs: dict[str, tuple[bytes, dt.datetime]] = {}

    def upload_blob(self, name: str, data, overwrite: bool = False) -> None:
        if name in self.blobs and not overwrite:
            raise RuntimeError("exists")
        self.blobs[name] = (b"".join(data), dt.datetime.now(dt.UTC))

    def get_blob_client(self, blob: str):
        return types.SimpleNamespace(
            get_blob_properties=lambda: types.SimpleNamespace(size=len(self.blobs[blob][0]))
        )

    def list_blobs(self, name_starts_with: str | None = None):
        for name, (_data, created) in list(self.blobs.items()):
            if name.startswith(name_starts_with or ""):
                yield types.SimpleNamespace(name=name, creation_time=created)

    def delete_blob(self, blob: str) -> None:
        del self.blobs[blob]


def test_blob_upload_accepts_only_ciphertext_and_never_overwrites() -> None:
    client = _MemoryContainer()
    name = f"backups/secrag-{_stamp(0)}.dump.age"
    body = b"age-encryption.org/v1\n" + b"x" * 100
    assert backup_blob.upload(client, name, io.BytesIO(body)) == len(body)
    assert client.blobs[name][0] == body
    with pytest.raises(backup_blob.BackupError, match="not age-encrypted"):
        backup_blob.upload(client, f"backups/secrag-{_stamp(1)}.dump.age", io.BytesIO(b"PGDMP"))
    with pytest.raises(backup_blob.BackupError, match="blob name"):
        backup_blob.upload(client, "backups/other.bin", io.BytesIO(body))
    with pytest.raises(RuntimeError):
        backup_blob.upload(client, name, io.BytesIO(body))  # never overwrites


def test_the_oldest_blob_check_enforces_the_retention() -> None:
    client = _MemoryContainer()
    with pytest.raises(backup_blob.BackupError, match="no backup blob"):
        backup_blob.check(client)
    now = dt.datetime.now(dt.UTC)
    client.blobs[f"backups/secrag-{_stamp(1)}.dump.age"] = (b"", now - dt.timedelta(days=1))
    client.blobs["tombstones/tombstones-20200101T000000Z.jsonl"] = (b"", now - dt.timedelta(999))
    count, oldest, newest = backup_blob.check(client, now)
    assert (count, round(oldest), round(newest)) == (1, 1, 1)
    client.blobs[f"backups/secrag-{_stamp(15)}.dump.age"] = (
        b"",
        now - dt.timedelta(days=BACKUP_RETENTION_DAYS, hours=1),
    )
    with pytest.raises(backup_blob.BackupError, match="over the 14-day retention promise"):
        backup_blob.check(client, now)


@needs_age
def test_blob_mode_end_to_end_with_the_fake_sdk(tmp_path: Path, keys: tuple[Path, str]) -> None:
    key, recipient = keys
    root = tmp_path / "blob"
    env = {
        "DATABASE_URL": BACKUP_URL,
        "BACKUP_AGE_RECIPIENT": recipient,
        "BACKUP_STORAGE_ACCOUNT": "secragbackups",
        "AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
        "FAKE_BLOB_ROOT": str(root),
        "PYTHONPATH": f"{FAKES}:{REPO / 'backend' / 'src'}",
    }
    proc = _backup(tmp_path, "--blob", **env)
    assert proc.returncode == 0, proc.stderr
    blobs = list((root / "secrag-backups" / "backups").glob("secrag-*.dump.age"))
    assert len(blobs) == 1
    assert "backup_blob: 1 backup blob(s); oldest 0.0 days" in proc.stdout
    connection = (root / "_connection").read_text()
    assert connection.startswith("https://secragbackups.blob.core.windows.net ManagedIdentity")
    plain = subprocess.run(
        ["age", "-d", "-i", str(key), str(blobs[0])], check=True, capture_output=True
    ).stdout
    assert plain.startswith(b"PGDMP")
    same_second = _backup(tmp_path, "--blob", **env)  # same name → never overwritten
    if same_second.returncode != 0:
        assert "ResourceExistsError" in same_second.stderr
    for blob in (root / "secrag-backups" / "backups").glob("*"):
        blob.unlink()
    # an old blob the lifecycle rule failed to delete → the Job fails (X9)
    stale = blobs[0].with_name(f"secrag-{_stamp(20)}.dump.age")
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_bytes(b"age-encryption.org/v1\n")
    old = (dt.datetime.now() - dt.timedelta(days=20)).timestamp()
    os.utime(stale, (old, old))
    again = _backup(tmp_path, "--blob", **env)
    assert again.returncode != 0 and "over the 14-day retention promise" in again.stderr
    no_identity = _backup(tmp_path, "--blob", **{**env, "AZURE_CLIENT_ID": ""})
    assert no_identity.returncode != 0 and "AZURE_CLIENT_ID" in no_identity.stderr


# --- DA-F-2: a failed pg_dump never leaves a backup behind -----------------------------------


@needs_age
def test_a_failing_pg_dump_keeps_no_file(tmp_path: Path, keys: tuple[Path, str]) -> None:
    _key, recipient = keys
    out_dir = tmp_path / "backups"
    proc = _backup(
        tmp_path, "--file", "--dir", str(out_dir), DATABASE_URL=BACKUP_URL,
        BACKUP_AGE_RECIPIENT=recipient, FAKE_PG_DUMP_FAIL="1",
    )  # fmt: skip
    assert proc.returncode != 0
    assert "pg_dump (rc 3) or age (rc 0) failed — no backup kept or uploaded" in proc.stderr
    assert list(out_dir.iterdir()) == []  # neither a dump nor a .partial


@needs_age
def test_a_failing_pg_dump_uploads_no_blob(tmp_path: Path, keys: tuple[Path, str]) -> None:
    _key, recipient = keys
    root, scratch = tmp_path / "blob", tmp_path / "tmp"
    scratch.mkdir()
    env = {
        "DATABASE_URL": BACKUP_URL,
        "BACKUP_AGE_RECIPIENT": recipient,
        "BACKUP_STORAGE_ACCOUNT": "secragbackups",
        "AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
        "FAKE_BLOB_ROOT": str(root),
        "PYTHONPATH": f"{FAKES}:{REPO / 'backend' / 'src'}",
        "TMPDIR": str(scratch),
    }
    failed = _backup(tmp_path, "--blob", **env, FAKE_PG_DUMP_FAIL="1")
    assert failed.returncode != 0
    assert "pg_dump (rc 3) or age (rc 0) failed" in failed.stderr
    assert not root.exists() or not [p for p in root.rglob("*") if p.is_file()]
    assert list(scratch.iterdir()) == []  # the temporary ciphertext is gone too
    ok = _backup(tmp_path, "--blob", **env)  # the same set-up without the fault uploads
    assert ok.returncode == 0, ok.stderr
    assert len(list((root / "secrag-backups" / "backups").glob("secrag-*.dump.age"))) == 1
    assert list(scratch.iterdir()) == []


# --- DA-F-3: retention flags names it cannot judge and sweeps stale partial files ------------


@needs_bash
def test_retention_flags_bad_dates_and_sweeps_stale_partials(tmp_path: Path) -> None:
    folder = tmp_path / "dumps"
    folder.mkdir()
    old = f"secrag-{_stamp(BACKUP_RETENTION_DAYS + 1)}.dump.age"
    fresh = f"secrag-{_stamp(1)}.dump.age"
    invalid = "secrag-20261399T000000Z.dump.age"  # month 13
    feb31 = "secrag-20260231T120000Z.dump.age"  # not a real day
    future = f"secrag-{_stamp(-3)}.dump.age"
    stale_partial = f".secrag-{_stamp(2)}.dump.age.partial"
    new_partial = f".secrag-{_stamp(0)}.dump.age.partial"
    foreign_partial = ".notes.txt.partial"
    other = "secrag-backup-notes.txt"
    names = [old, fresh, invalid, feb31, future, stale_partial, new_partial, foreign_partial]
    for name in [*names, other]:
        (folder / name).write_text("age-encryption.org/v1\n")
    two_days = (dt.datetime.now() - dt.timedelta(days=2)).timestamp()
    for name in (stale_partial, foreign_partial):
        os.utime(folder / name, (two_days, two_days))
    lib = DB_SCRIPTS / "backup_lib.sh"
    proc = subprocess.run(
        ["bash", "-c", f'. "{lib}"; prune_by_name "$1" "$DUMP_NAME_RE" "$2"', "prune",
         str(folder), str(BACKUP_RETENTION_DAYS)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 1, proc.stderr
    left = {p.name for p in folder.iterdir()}
    assert left == {fresh, invalid, feb31, future, new_partial, foreign_partial, other}
    assert f"removed {old} (older than" in proc.stdout
    assert f"removed {stale_partial} (stale partial file)" in proc.stdout
    for name in (invalid, feb31):
        assert f"WARNING: {name} has an invalid date" in proc.stderr
    assert f"WARNING: {future} is dated in the future" in proc.stderr
    for name in (invalid, feb31, future):
        (folder / name).unlink()
    clean = subprocess.run(
        ["bash", "-c", f'. "{lib}"; prune_by_name "$1" "$DUMP_NAME_RE" "$2"', "prune",
         str(folder), str(BACKUP_RETENTION_DAYS)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert clean.returncode == 0 and clean.stderr == ""


@needs_age
def test_file_mode_fails_loudly_on_a_dump_name_it_cannot_judge(
    tmp_path: Path, keys: tuple[Path, str]
) -> None:
    _key, recipient = keys
    out_dir = tmp_path / "backups"
    out_dir.mkdir()
    (out_dir / "secrag-20261399T000000Z.dump.age").write_text("age-encryption.org/v1\n")
    proc = _backup(
        tmp_path, "--file", "--dir", str(out_dir), DATABASE_URL=BACKUP_URL,
        BACKUP_AGE_RECIPIENT=recipient,
    )  # fmt: skip
    assert proc.returncode != 0
    assert "the new backup was written, but retention found dump names" in proc.stderr
    assert len(list(out_dir.glob("secrag-*.dump.age"))) == 2  # new dump kept, bad one kept


# --- DA-F-5: apply_roles.sh never puts a URL password on psql's command line -----------------


@needs_bash
def test_apply_roles_moves_the_url_password_to_the_environment(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "psql.log"
    psql = bin_dir / "psql"
    psql.write_text(
        '#!/usr/bin/env bash\n{ printf "argv:%s\\n" "$*"; printf "pw:%s\\n" "$PGPASSWORD"; }'
        f' >>"{log}"\ncat >/dev/null\n'
    )
    psql.chmod(0o755)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("PG") and k not in {"SECRAG_PURGER_PASSWORD", "SECRAG_BACKUP_PASSWORD"}
    }
    env |= {
        "PATH": f"{bin_dir}:{env['PATH']}",
        "DATABASE_URL": "postgresql+psycopg://owner:s3cr%40t-pw@127.0.0.1:1/db",
    }
    proc = subprocess.run(
        ["bash", str(DB_SCRIPTS / "apply_roles.sh")],
        env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    lines = log.read_text().splitlines()
    argv = [line for line in lines if line.startswith("argv:")]
    assert argv and all("s3cr" not in line for line in argv)
    assert all("postgresql://owner@127.0.0.1:1/db" in line for line in argv)
    assert {line for line in lines if line.startswith("pw:")} == {"pw:s3cr@t-pw"}
    drill = (DB_SCRIPTS / "backup_drill.sh").read_text(encoding="utf-8")
    assert not re.search(r'apply_roles\.sh" "\$\(url_for', drill)


# --- backup-pull.sh (fake az) ---------------------------------------------------------------

FAKE_AZ = r"""#!/usr/bin/env bash
echo "$*" >>"$FAKE_AZ_ROOT/calls.log"
sub="$3"; shift 3
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) prefix="$2"; shift ;;
    --name) name="$2"; shift ;;
    --file) file="$2"; shift ;;
    --container-name) container="$2"; shift ;;
    --account-name | --auth-mode | --query | -o) shift ;;
  esac
  shift
done
root="$FAKE_AZ_ROOT/$container"
case "$sub" in
  list) (cd "$root" && find . -type f | sed 's|^\./||' | grep "^$prefix" | sort) ;;
  download) cp "$root/$name" "$file" ;;
esac
"""


@needs_bash
def test_backup_pull_copies_the_latest_dump_and_tombstones_and_prunes(tmp_path: Path) -> None:
    az_root = tmp_path / "az"
    container = az_root / "secrag-backups"
    (container / "backups").mkdir(parents=True)
    (container / "tombstones").mkdir()
    older, latest = _stamp(3), _stamp(1)
    for stamp in (older, latest):
        (container / "backups" / f"secrag-{stamp}.dump.age").write_bytes(
            b"age-encryption.org/v1\n" + stamp.encode()
        )
    (container / "tombstones" / f"tombstones-{latest}.jsonl").write_text("")
    bin_dir = _fake_bin(tmp_path)
    (bin_dir / "az").write_text(FAKE_AZ)
    (bin_dir / "az").chmod(0o755)
    local = tmp_path / "pulled"
    local.mkdir(mode=0o700)
    expired = local / f"secrag-{_stamp(BACKUP_RETENTION_DAYS + 1)}.dump.age"
    expired.write_bytes(b"age-encryption.org/v1\n")
    env = _env(tmp_path, FAKE_AZ_ROOT=str(az_root), BACKUP_STORAGE_ACCOUNT="secragbackups")

    def pull() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(DB_SCRIPTS / "backup-pull.sh"), "--dir", str(local)],
            env=env, capture_output=True, text=True, timeout=60,
        )  # fmt: skip

    proc = pull()
    assert proc.returncode == 0, proc.stderr
    assert (local / f"secrag-{latest}.dump.age").exists()
    assert not (local / f"secrag-{older}.dump.age").exists()  # only the latest
    assert (local / "tombstones" / f"tombstones-{latest}.jsonl").exists()
    assert not expired.exists() and f"removed {expired.name}" in proc.stdout
    calls = (az_root / "calls.log").read_text().splitlines()
    assert calls and all("--auth-mode login" in call for call in calls)
    assert "already here" in pull().stdout

    (container / "backups" / f"secrag-{_stamp(0)}.dump.age").write_bytes(b"PGDMP plaintext")
    bad = pull()
    assert bad.returncode != 0 and "not an age-encrypted file" in bad.stderr
    assert not (local / f"secrag-{_stamp(0)}.dump.age").exists()
    no_account = subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup-pull.sh"), "--dir", str(local)],
        env={**env, "BACKUP_STORAGE_ACCOUNT": ""}, capture_output=True, text=True,
    )  # fmt: skip
    assert no_account.returncode != 0 and "BACKUP_STORAGE_ACCOUNT" in no_account.stderr


@needs_bash
def test_backup_pull_never_takes_a_stray_future_or_invalid_name_for_the_latest(
    tmp_path: Path,
) -> None:
    """DA-G1-3: "latest" is the newest VALID name — a stray future-dated or invalid-dated
    dump/export is reported and not downloaded, the real newest one is, and the run exits 1
    (the rule of prune_by_name keep-newest, DA-F2-1)."""
    az_root = tmp_path / "az"
    container = az_root / "secrag-backups"
    (container / "backups").mkdir(parents=True)
    (container / "tombstones").mkdir()
    older, latest = _stamp(3), _stamp(1)
    for stamp in (older, latest, "20990101T000000Z", "20261331T000000Z"):
        (container / "backups" / f"secrag-{stamp}.dump.age").write_bytes(
            b"age-encryption.org/v1\n" + stamp.encode()
        )
    for stamp in (older, latest, "20990101T000000Z"):
        (container / "tombstones" / f"tombstones-{stamp}.jsonl").write_text("")
    bin_dir = _fake_bin(tmp_path)
    (bin_dir / "az").write_text(FAKE_AZ)
    (bin_dir / "az").chmod(0o755)
    local = tmp_path / "pulled"
    local.mkdir(mode=0o700)
    env = _env(tmp_path, FAKE_AZ_ROOT=str(az_root), BACKUP_STORAGE_ACCOUNT="secragbackups")
    proc = subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup-pull.sh"), "--dir", str(local)],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode != 0 and "cannot judge" in proc.stderr
    assert sorted(p.name for p in local.glob("secrag-*")) == [f"secrag-{latest}.dump.age"]
    assert sorted(p.name for p in (local / "tombstones").iterdir()) == [
        f"tombstones-{latest}.jsonl"
    ]
    assert "backups/secrag-20990101T000000Z.dump.age is dated in the future" in proc.stderr
    assert "backups/secrag-20261331T000000Z.dump.age has an invalid date" in proc.stderr
    assert "tombstones/tombstones-20990101T000000Z.jsonl is dated in the future" in proc.stderr

    for stray in (
        "backups/secrag-20990101T000000Z.dump.age",
        "backups/secrag-20261331T000000Z.dump.age",
        "tombstones/tombstones-20990101T000000Z.jsonl",
    ):
        (container / stray).unlink()
    clean = subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup-pull.sh"), "--dir", str(local)],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert clean.returncode == 0, clean.stderr


@needs_bash
def test_backup_pull_stops_when_the_list_call_fails(tmp_path: Path) -> None:
    bin_dir = _fake_bin(tmp_path)
    (bin_dir / "az").write_text("#!/usr/bin/env bash\necho 'az: auth failed' >&2\nexit 3\n")
    (bin_dir / "az").chmod(0o755)
    local = tmp_path / "pulled"
    env = _env(tmp_path, BACKUP_STORAGE_ACCOUNT="secragbackups")
    proc = subprocess.run(
        ["bash", str(DB_SCRIPTS / "backup-pull.sh"), "--dir", str(local)],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode != 0 and "cannot list backups/" in proc.stderr


# --- restore.sh refusals (no database needed) -----------------------------------------------


@needs_age
def test_restore_refuses_an_unsafe_identity_or_bad_exports(
    tmp_path: Path, keys: tuple[Path, str]
) -> None:
    key, _recipient = keys
    dump = tmp_path / f"secrag-{_stamp(0)}.dump.age"
    dump.write_bytes(b"age-encryption.org/v1\n")
    exports = tmp_path / "tombstones"
    exports.mkdir()
    env = _env(tmp_path, RESTORE_DATABASE_URL="postgresql://owner:pw@127.0.0.1:1/empty")

    def restore(identity: Path, tomb: Path = exports) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(DB_SCRIPTS / "restore.sh"), "--dump", str(dump), "--identity",
             str(identity), "--tombstones-dir", str(tomb)],
            env=env, capture_output=True, text=True, timeout=60,
        )  # fmt: skip

    key.chmod(0o644)
    wide = restore(key)
    assert wide.returncode != 0 and "mode 600 or 400" in wide.stderr
    key.chmod(0o600)
    link = tmp_path / "link.key"
    link.symlink_to(key)
    assert "no symlink" in restore(link).stderr
    (exports / f"tombstones-{_stamp(0)}.jsonl").write_text('{"user_id": "not-a-uuid"}\n')
    bad = restore(key)
    assert bad.returncode != 0 and "REFUSED" in bad.stderr
    missing = restore(key, tmp_path / "nope")
    assert missing.returncode != 0 and "does not exist" in missing.stderr
    for proc in (wide, bad, missing):
        assert "AGE-SECRET-KEY" not in proc.stdout + proc.stderr


@needs_age
@needs_bash
def test_a_reader_that_stops_early_is_not_a_decryption_failure(
    tmp_path: Path, keys: tuple[Path, str]
) -> None:
    """F-2026-10-01-R: `pg_restore -l` stops after the TOC, so on a file larger than the pipe
    buffer age dies of SIGPIPE (141); under pipefail the bare pipeline called that a wrong key.
    age_decrypt_to (backup_lib.sh) tells the cases apart."""
    key, recipient = keys
    big = tmp_path / "big.age"
    big.write_bytes(
        subprocess.run(
            ["age", "-r", recipient], input=os.urandom(3 * 1024 * 1024),
            capture_output=True, check=True,
        ).stdout
    )  # fmt: skip
    wrong = tmp_path / "wrong.key"
    subprocess.run(["age-keygen", "-o", str(wrong)], check=True, capture_output=True)

    def run(script: str, identity: Path) -> str:
        return subprocess.run(
            ["bash", "-c", f'set -euo pipefail; . "$1"; {script}', "_",
             str(DB_SCRIPTS / "backup_lib.sh"), str(identity), str(big)],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout.strip()  # fmt: skip

    # The old pattern really fails on a file this size: age is cut off by SIGPIPE.
    old = 'age -d -i "$2" "$3" | head -c 5 >/dev/null || echo "${PIPESTATUS[*]}"'
    assert run(old, key) == "141 0"
    probe = 'rc=0; age_decrypt_to "$2" "$3" {} >/dev/null 2>&1 || rc=$?; '
    probe += 'echo "$rc $AGE_DECRYPT_RC $AGE_READER_RC"'
    assert run(probe.format("head -c 5"), key) == "0 141 0"  # an early stop is fine
    assert run(probe.format("cat"), key) == "0 0 0"  # read to the end
    assert run(probe.format("head -c 5"), wrong) == "10 1 0"  # wrong key
    assert run(probe.format("false"), key).startswith("11 ")  # the reader failed


# --- tombstone export format ----------------------------------------------------------------


def test_the_export_format_is_strict(tmp_path: Path) -> None:
    uid = uuid.uuid4()
    good = {"user_id": str(uid), "requested_at": "2026-09-30T10:00:00+00:00"}
    (tmp_path / "tombstones-20260930T100000Z.jsonl").write_text(json.dumps(good) + "\n\n")
    (tmp_path / "tombstones-20260929T100000Z.jsonl").write_text(
        json.dumps({**good, "requested_at": "2026-09-29T10:00:00+00:00"}) + "\n"
    )
    (tmp_path / "unrelated.jsonl").write_text("garbage\n")
    found, files = tombstones.read_exports(tmp_path)
    assert files == 2 and found == {uid: dt.datetime(2026, 9, 29, 10, tzinfo=dt.UTC)}
    for bad in (
        {"user_id": str(uid)},
        {**good, "email": "x@example.test"},
        {**good, "requested_at": "2026-09-30T10:00:00"},
        {**good, "user_id": "42"},
    ):
        (tmp_path / "tombstones-20260101T000000Z.jsonl").write_text(json.dumps(bad) + "\n")
        with pytest.raises(tombstones.TombstoneExportError):
            tombstones.read_exports(tmp_path)
    with pytest.raises(tombstones.TombstoneExportError, match="does not exist"):
        tombstones.read_exports(tmp_path / "missing")


def test_gitignore_keeps_backups_and_tombstone_exports_out_of_git() -> None:
    ignored = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert ".tombstones/" in ignored and "*.dump.age" in ignored


# --- DB: export → restore without it → union + replay --------------------------------------


@pytest.mark.db
def test_the_union_re_erases_an_account_the_restored_database_still_has(
    tmp_path: Path, db_engine: Engine
) -> None:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from rag_app.db.models import DeletionRequest, User, UserKey
    from rag_app.devtools import backup_drill
    from rag_app.purger import Purger

    # T15.3.7/15-C2: this test drives rag_app.purger.Purger DIRECTLY (test setup/teardown,
    # not the real admin-triggered/Job-triggered path, which already uses its OWN dedicated
    # PURGER_DATABASE_URL/secrag_purger role) -- it needs the harness OWNER connection
    # (db_engine), never `make_engine()`'s ambient DATABASE_URL, which is secrag_app
    # (restricted: no access at all to purger_runs, Purger's own bookkeeping table).
    engine = db_engine
    try:
        with Session(engine) as session:
            ids = backup_drill.seed(session)
            keep, erase = uuid.UUID(ids["keep"]), uuid.UUID(ids["erase"])
            # the export as the purger will have written it after the erasure …
            session.add(DeletionRequest(user_id=erase, status="done"))
            session.commit()
            export = tombstones.export_tombstones(session, tmp_path / "exports")
            assert oct(export.stat().st_mode & 0o777) == "0o600"
            # … while the "restored" database predates the erasure (no tombstone, user alive)
            session.query(DeletionRequest).filter(DeletionRequest.user_id == erase).delete()
            session.commit()
            assert session.get(User, erase) is not None
            counts = tombstones.restore_union(session, tmp_path / "exports")
            assert counts["added"] == 1 and counts["reerased"] >= 1
            # replay (11.2b): key gone and PII scrubbed at once, rows queued for the purger
            session.expire_all()
            erased = session.get(User, erase)
            assert erased is not None and erased.deleted_at is not None and erased.email is None
            assert session.get(UserKey, erase) is None
            status = select(DeletionRequest.status).where(DeletionRequest.user_id == erase)
            assert session.scalar(status) == "pending"
            request_id = session.scalar(
                select(DeletionRequest.id).where(DeletionRequest.user_id == erase)
            )
            assert Purger(engine, sleep=lambda _s: None).run(only=request_id).done == 1
            session.expire_all()
            assert session.get(User, erase) is None and session.get(User, keep) is not None
            assert session.scalar(status) == "done"
            again = tombstones.restore_union(session, tmp_path / "exports")
            assert again["added"] == 0  # idempotent: nothing to re-apply for this account
            assert session.get(User, erase) is None
            assert session.scalar(select(func.count()).select_from(User).where(User.id == keep))
    finally:
        engine.dispose()


# --- DA-F-8 / DA-F2-1: tombstone export retention (30 days, newest kept, no guessing) --------


def test_the_tombstone_export_retention_outlives_the_backups() -> None:
    from rag_app.retention import TOMBSTONE_EXPORT_DONE_DAYS, TOMBSTONE_EXPORT_RETENTION_DAYS

    assert TOMBSTONE_EXPORT_RETENTION_DAYS == 30
    assert TOMBSTONE_EXPORT_RETENTION_DAYS > BACKUP_RETENTION_DAYS
    assert TOMBSTONE_EXPORT_DONE_DAYS == BACKUP_RETENTION_DAYS + 1


def _tomb(days_ago: float) -> str:
    return f"tombstones-{_stamp(days_ago)}.jsonl"


@needs_bash
def test_keep_newest_prunes_nothing_while_a_name_cannot_be_judged(tmp_path: Path) -> None:
    """DA-F2-1 reproduction: exports 20/25/30 days old + a 2099 name, 14-day retention. The
    old pruner took the 2099 name as "the newest" and deleted all three real exports."""
    folder = tmp_path / "tombstones"
    folder.mkdir()
    real = [_tomb(20), _tomb(25), _tomb(30)]
    stray = "tombstones-20990101T000000Z.jsonl"
    for name in [*real, stray]:
        (folder / name).write_text("")
    lib = DB_SCRIPTS / "backup_lib.sh"

    def prune() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-c", f'. "{lib}"; prune_by_name "$1" "$TOMBSTONE_NAME_RE" "$2" keep-newest',
             "prune", str(folder), str(BACKUP_RETENTION_DAYS)],
            capture_output=True, text=True, timeout=60,
        )  # fmt: skip

    proc = prune()
    assert proc.returncode == 1
    assert {p.name for p in folder.iterdir()} == {*real, stray}  # nothing deleted
    assert f"WARNING: {stray} is dated in the future" in proc.stderr
    assert "nothing pruned" in proc.stderr
    (folder / stray).unlink()  # the operator removes the stray name by hand
    again = prune()
    assert again.returncode == 0, again.stderr
    assert {p.name for p in folder.iterdir()} == {real[0]}  # newest valid kept, even if old


def _tomb_at(now: dt.datetime, days_ago: float) -> str:
    """Like ``_tomb``, but every name is derived from one already-known ``now`` instead of a
    fresh ``dt.datetime.now(dt.UTC)`` call (DEBT-025: the wall clock is read exactly once, by
    the caller, and injected here — never read twice inside the same test)."""
    return f"tombstones-{now - dt.timedelta(days=days_ago):%Y%m%dT%H%M%SZ}.jsonl"


def test_exports_to_prune_keeps_the_newest_and_refuses_to_guess() -> None:
    """DEBT-025: the previous version built every name with the module-level ``_tomb()``
    helper, which calls ``dt.datetime.now(dt.UTC)`` afresh on every single invocation —
    including inside the assertions (``sorted([_tomb(40), _tomb(35)])`` calls it twice more).
    A real second ticking over between any two of those calls made two names meant to be
    "the same 40-days-ago stamp" differ by one second, flaking the assertion (see the
    reproduction below). Here every name comes from one ``now`` read once by the test and
    threaded through explicitly — the gate's own clock is the only one that matters."""
    now = dt.datetime.now(dt.UTC)

    def tomb(days_ago: float) -> str:
        return _tomb_at(now, days_ago)

    names = [tomb(40), tomb(35), tomb(10), tomb(1), "notes.txt"]
    remove, problems = tombstones.exports_to_prune(names, now)
    assert remove == sorted([tomb(40), tomb(35)]) and problems == []
    only_old = [tomb(40), tomb(35)]
    assert tombstones.exports_to_prune(only_old, now)[0] == [tomb(40)]  # newest always kept
    for stray in ("tombstones-20990101T000000Z.jsonl", "tombstones-20261399T000000Z.jsonl"):
        remove, problems = tombstones.exports_to_prune([*names, stray], now)
        assert remove == [] and len(problems) == 1 and stray in problems[0]


def test_a_wall_clock_read_twice_for_the_same_days_ago_can_disagree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reproduces the DEBT-025 race directly: two calls to the OLD per-call stamp helper for
    the exact same ``days_ago``, with a real second ticking over between them, must NOT be
    assumed equal — which is exactly what the previous ``test_exports_to_prune_keeps_the_newest
    …`` assertions did (build the expected list with a second, independent round of
    ``_tomb()`` calls). This is why the fixed test above reads the clock only once."""
    ticks = iter(
        [
            dt.datetime(2026, 3, 1, 12, 0, 0, 999000, tzinfo=dt.UTC),
            dt.datetime(2026, 3, 1, 12, 0, 1, 1000, tzinfo=dt.UTC),  # one second later
        ]
    )

    class _TickingDatetime(dt.datetime):
        @classmethod
        def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:  # type: ignore[override]
            return next(ticks)

    monkeypatch.setattr(dt, "datetime", _TickingDatetime)

    def old_style_tomb(days_ago: float) -> str:
        moment = dt.datetime.now(dt.UTC) - dt.timedelta(days=days_ago)
        return f"tombstones-{moment:%Y%m%dT%H%M%SZ}.jsonl"

    first_call = old_style_tomb(40)
    second_call = old_style_tomb(40)  # same days_ago, a fresh (later) wall-clock read
    assert first_call != second_call  # the exact flake DEBT-025 reports


def test_local_export_prune(tmp_path: Path) -> None:
    for name in (_tomb(31), _tomb(29), "other.txt"):
        (tmp_path / name).write_text("")
    removed, problems = tombstones.prune_local_exports(tmp_path)
    assert removed == [_tomb(31)] and problems == []
    assert {p.name for p in tmp_path.iterdir()} == {_tomb(29), "other.txt"}


def test_blob_tombstone_exports_upload_and_prune(tmp_path: Path) -> None:
    client = _MemoryContainer()
    now = dt.datetime.now(dt.UTC)
    for days in (40, 35, 10):
        client.blobs[f"tombstones/{_tomb(days)}"] = (b"", now)
    client.blobs[f"backups/secrag-{_stamp(40)}.dump.age"] = (b"", now)  # not ours to touch
    export = tmp_path / _tomb(0)
    export.write_text("")
    assert backup_blob.upload_tombstone_export(client, export) == f"tombstones/{export.name}"
    with pytest.raises(RuntimeError):
        backup_blob.upload_tombstone_export(client, export)  # never overwrites
    with pytest.raises(backup_blob.BackupError):
        backup_blob.upload_tombstone_export(client, tmp_path / "evil.jsonl")
    deleted, problems = backup_blob.prune_tombstone_exports(client, now)
    assert deleted == sorted([f"tombstones/{_tomb(40)}", f"tombstones/{_tomb(35)}"])
    assert problems == []
    assert set(client.blobs) == {
        f"tombstones/{_tomb(10)}",
        f"tombstones/{export.name}",
        f"backups/secrag-{_stamp(40)}.dump.age",
    }
    client.blobs["tombstones/tombstones-20990101T000000Z.jsonl"] = (b"", now)
    client.blobs[f"tombstones/{_tomb(45)}"] = (b"", now)
    deleted, problems = backup_blob.prune_tombstone_exports(client, now)
    assert deleted == [] and problems and f"tombstones/{_tomb(45)}" in client.blobs


# --- DEC-145 = A (2026-12-16, block gaps-ops): the Docker-mode backup/drill metric ---------
# scripts/backup/local/metrics.sh's secrag_backup_write_metric(), sourced and called directly
# below, plus push.sh/drill.sh's own EXIT trap wiring against stubbed dependencies (never the
# real scripts/db/backup.sh, backup_drill.sh or s3_objlock.py -- no DB, no S3 endpoint). Fails
# on the pre-fix scripts, which write no metric at all.

LOCAL_SCRIPTS = REPO / "scripts" / "backup" / "local"


def _metric_values(prom_file: Path, job: str) -> tuple[str, str]:
    # The label is `backup_job`, never the reserved `job`/`instance`
    # target labels -- see metrics.sh's own header for why (Prometheus renames a scraped
    # `job` to `exported_job`, so a rule selecting `{job="push"}` never matched).
    text = prom_file.read_text(encoding="utf-8")
    assert "{job=" not in text, "metrics.sh must never write the reserved job label"
    (success,) = re.findall(
        rf'secrag_backup_last_success_timestamp_seconds\{{backup_job="{job}"\}} (\S+)', text
    )
    (failure,) = re.findall(
        rf'secrag_backup_last_failure_timestamp_seconds\{{backup_job="{job}"\}} (\S+)', text
    )
    return success, failure


@needs_bash
def test_metrics_sh_writes_the_metric_file_on_success_and_on_failure(tmp_path: Path) -> None:
    metrics_dir = tmp_path / "textfile-collector"
    script = (
        f'set -euo pipefail\nrepo_root="{tmp_path}"\n'
        f'source "{LOCAL_SCRIPTS / "metrics.sh"}"\n'
        f'secrag_backup_write_metric drill success\n'
    )
    subprocess.run(
        ["bash", "-c", script],
        env={**os.environ, "BACKUP_METRICS_DIR": str(metrics_dir)},
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    prom_file = metrics_dir / "secrag_backup_drill.prom"
    assert prom_file.is_file()
    success, failure = _metric_values(prom_file, "drill")
    assert success != "0" and int(success) > 0
    assert failure == "0"

    script = (
        f'set -euo pipefail\nrepo_root="{tmp_path}"\n'
        f'source "{LOCAL_SCRIPTS / "metrics.sh"}"\n'
        f'secrag_backup_write_metric drill failure\n'
    )
    subprocess.run(
        ["bash", "-c", script],
        env={**os.environ, "BACKUP_METRICS_DIR": str(metrics_dir)},
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    success_2, failure_2 = _metric_values(prom_file, "drill")
    assert success_2 == success  # a failure write never erases the prior success
    assert failure_2 != "0" and int(failure_2) >= int(success)


@needs_bash
def test_metrics_sh_write_is_atomic_no_stray_temp_files(tmp_path: Path) -> None:
    metrics_dir = tmp_path / "textfile-collector"
    script = (
        f'set -euo pipefail\nrepo_root="{tmp_path}"\n'
        f'source "{LOCAL_SCRIPTS / "metrics.sh"}"\n'
        f'secrag_backup_write_metric push success\n'
    )
    subprocess.run(
        ["bash", "-c", script],
        env={**os.environ, "BACKUP_METRICS_DIR": str(metrics_dir)},
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert [p.name for p in metrics_dir.iterdir()] == ["secrag_backup_push.prom"]


@needs_bash
def test_metrics_sh_warns_loudly_when_the_metrics_dir_cannot_be_created(tmp_path: Path) -> None:
    """Fix round: a non-writable/non-creatable textfile-collector directory (e.g. created
    root-owned by the Docker daemon on a first `docker compose up`) must never fail
    silently -- push.sh/drill.sh source this file, so a loud stderr WARNING here is what makes
    the misconfiguration visible in their own log output. Fails on the pre-fix script, which
    only ever did `mkdir -p "$dir" 2>/dev/null || return 0` with no message at all."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("this is a file, not a directory", encoding="utf-8")
    metrics_dir = blocker / "textfile-collector"  # mkdir -p under a FILE always fails
    script = (
        f'set -euo pipefail\nrepo_root="{tmp_path}"\n'
        f'source "{LOCAL_SCRIPTS / "metrics.sh"}"\n'
        f'secrag_backup_write_metric push success\n'
    )
    proc = subprocess.run(
        ["bash", "-c", script],
        env={**os.environ, "BACKUP_METRICS_DIR": str(metrics_dir)},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0  # best-effort: never fails the caller
    assert "WARNING" in proc.stderr
    assert str(metrics_dir) in proc.stderr
    assert not metrics_dir.exists()


@needs_bash
def test_metrics_sh_warns_loudly_when_the_metrics_dir_is_not_writable(tmp_path: Path) -> None:
    """Same contract, the other real-world cause: the directory EXISTS (so `mkdir -p`
    succeeds, it is idempotent) but is not writable by the user running push.sh/drill.sh --
    exactly what a root-owned, auto-created textfile-collector directory looks like to a
    non-root purger/push.sh process."""
    metrics_dir = tmp_path / "textfile-collector"
    metrics_dir.mkdir()
    metrics_dir.chmod(0o555)  # read + execute, no write -- mktemp inside it must fail
    try:
        script = (
            f'set -euo pipefail\nrepo_root="{tmp_path}"\n'
            f'source "{LOCAL_SCRIPTS / "metrics.sh"}"\n'
            f'secrag_backup_write_metric drill failure\n'
        )
        proc = subprocess.run(
            ["bash", "-c", script],
            env={**os.environ, "BACKUP_METRICS_DIR": str(metrics_dir)},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0
        assert "WARNING" in proc.stderr
        assert str(metrics_dir) in proc.stderr
        assert list(metrics_dir.iterdir()) == []  # nothing written, nothing left behind
    finally:
        metrics_dir.chmod(0o755)  # tmp_path cleanup needs write back


# DEC-150 (backup-jobs-in-net): push.sh/drill.sh/init_bucket.sh now reach s3_objlock.py
# through `docker compose -f <repo>/deploy/backup/compose.backup.yml run --rm ... objlock-job
# <cmd> <args...>` instead of a bare `python3` call. DA-backup-jobs-in-net-1 fix round: those
# three scripts now `export` the credential, then pass a BARE `-e NAME` (no `=value`) -- the
# real `docker compose run` forwards the value from the CALLING process's own environment,
# never argv (closes the `ps`-visibility finding). This fake `docker` (put on PATH ahead of the
# real one by `_backup_env`) intercepts ONLY that one invocation shape and runs the throwaway
# s3_objlock.py stub directly -- a bare `-e NAME` needs no translation at all here, since this
# fake script is itself a child process of push.sh/drill.sh/init_bucket.sh and already inherits
# whatever they exported (the `*=*` case below only exists to also tolerate the OLD
# `-e NAME=value` shape, in case anything still uses it) -- so this test never needs a real
# Docker daemon or a real compose.backup.yml file.
# DA-backup-jobs-in-net-2 (low): this stub never validates that the `-f <file>` path actually
# exists, and discards `-v HOST:CONTAINER:MODE` entirely (mounts nothing) -- it is only a
# metrics-writing/exit-code harness for push.sh/drill.sh, never a proof that the real compose
# shape or the real file upload work; that live proof is
# test_compose_dev.py::test_objlock_job_push_and_drill_work_end_to_end_via_compose_run.
_FAKE_DOCKER_SCRIPT = """#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = compose ] || { echo "fake docker: unsupported command: $*" >&2; exit 90; }
shift
compose_file=""
cmd_args=()
in_service=0
while [ $# -gt 0 ]; do
  case "$1" in
    -f) shift; compose_file="$1" ;;
    run|--rm|-T) ;;
    -e) shift; case "$1" in *=*) export "$1" ;; esac ;;
    -v) shift ;;
    objlock-job) in_service=1 ;;
    *) [ "$in_service" = 1 ] && cmd_args+=("$1") ;;
  esac
  shift
done
repo_root="${compose_file%/deploy/backup/compose.backup.yml}"
exec python3 "$repo_root/scripts/backup/local/s3_objlock.py" "${cmd_args[@]}"
"""


def _make_backup_tree(tmp_path: Path, *, backup_rc: int, objlock_rc: int) -> Path:
    """A throwaway copy of push.sh/drill.sh/metrics.sh at the SAME relative layout they
    expect (repo_root/scripts/backup/local/*.sh), with scripts/db/backup.sh,
    scripts/db/backup_drill.sh and s3_objlock.py replaced by tiny stubs -- never the real DB/
    age/S3 tooling -- plus a fake `docker` (see _FAKE_DOCKER_SCRIPT) standing in for the real
    Docker daemon push.sh/drill.sh now shell out to for the Object Lock step (DEC-150)."""
    root = tmp_path / "repo"
    local_dir = root / "scripts" / "backup" / "local"
    db_dir = root / "scripts" / "db"
    fakebin = root / "fakebin"
    local_dir.mkdir(parents=True)
    db_dir.mkdir(parents=True)
    fakebin.mkdir(parents=True)
    (fakebin / "docker").write_text(_FAKE_DOCKER_SCRIPT, encoding="utf-8")
    (fakebin / "docker").chmod(0o755)
    for name in ("push.sh", "drill.sh", "metrics.sh"):
        shutil.copy(LOCAL_SCRIPTS / name, local_dir / name)
        (local_dir / name).chmod(0o755)
    backup_sh = db_dir / "backup.sh"
    backup_sh.write_text(
        "#!/usr/bin/env bash\n"
        f"[ {backup_rc} -eq 0 ] || exit {backup_rc}\n"
        'dir="$3"\nmkdir -p "$dir"\ntouch "$dir/fakedump.age"\n'
        'echo "backup: wrote $dir/fakedump.age (fake)"\n',
        encoding="utf-8",
    )
    backup_sh.chmod(0o755)
    (db_dir / "backup_drill.sh").write_text(
        f"#!/usr/bin/env bash\nexit {backup_rc}\n", encoding="utf-8"
    )
    (db_dir / "backup_drill.sh").chmod(0o755)
    objlock_py = local_dir / "s3_objlock.py"
    if objlock_rc == 0:
        objlock_py.write_text(
            "#!/usr/bin/env python3\nimport sys\nprint('fake-version-id')\nsys.exit(0)\n",
            encoding="utf-8",
        )
    else:
        objlock_py.write_text(
            f"#!/usr/bin/env python3\nimport sys\nsys.exit({objlock_rc})\n", encoding="utf-8"
        )
    objlock_py.chmod(0o755)
    return root


def _backup_env(root: Path) -> dict[str, str]:
    return {
        **os.environ,
        # DEC-150: the fake `docker` (root/fakebin/docker) must come first on PATH so
        # push.sh/drill.sh's `docker compose run ...` call hits it, never a real Docker daemon.
        "PATH": f"{root / 'fakebin'}{os.pathsep}{os.environ.get('PATH', '')}",
        "BACKUP_OBJLOCK_ENDPOINT": "http://backup-store:8333",
        "BACKUP_OBJLOCK_BUCKET": "test-bucket",
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": "test-key-id",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": "test-secret-value",
        "BACKUP_DIR": str(root / "dumps"),
    }


@needs_bash
def test_push_sh_writes_a_success_metric_when_everything_succeeds(tmp_path: Path) -> None:
    root = _make_backup_tree(tmp_path, backup_rc=0, objlock_rc=0)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "push.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_push.prom"
    assert prom.is_file()
    success, failure = _metric_values(prom, "push")
    assert success != "0" and failure == "0"


@needs_bash
def test_push_sh_writes_a_failure_metric_when_the_db_dump_fails(tmp_path: Path) -> None:
    root = _make_backup_tree(tmp_path, backup_rc=1, objlock_rc=0)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "push.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_push.prom"
    assert prom.is_file()
    success, failure = _metric_values(prom, "push")
    assert success == "0" and failure != "0"


@needs_bash
def test_push_sh_writes_a_failure_metric_when_the_objlock_upload_fails(tmp_path: Path) -> None:
    root = _make_backup_tree(tmp_path, backup_rc=0, objlock_rc=1)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "push.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_push.prom"
    assert prom.is_file()
    _success, failure = _metric_values(prom, "push")
    assert failure != "0"


@needs_bash
def test_drill_sh_writes_a_success_metric_when_everything_passes(tmp_path: Path) -> None:
    root = _make_backup_tree(tmp_path, backup_rc=0, objlock_rc=0)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "drill.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_drill.prom"
    assert prom.is_file()
    success, failure = _metric_values(prom, "drill")
    assert success != "0" and failure == "0"


@needs_bash
def test_drill_sh_writes_a_failure_metric_when_the_restore_drill_fails(tmp_path: Path) -> None:
    root = _make_backup_tree(tmp_path, backup_rc=1, objlock_rc=0)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "drill.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_drill.prom"
    assert prom.is_file()
    success, failure = _metric_values(prom, "drill")
    assert success == "0" and failure != "0"


@needs_bash
def test_drill_sh_also_runs_the_real_backup_check(tmp_path: Path) -> None:
    """drill.sh must run a THIRD step (check-latest-backup) besides
    the DB drill and the disposable Object Lock proof -- fails on the pre-fix script, which
    only ever ran two objlock-job steps."""
    root = _make_backup_tree(tmp_path, backup_rc=0, objlock_rc=0)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "drill.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "3/3 real backup check" in proc.stdout
    assert "check-latest-backup" in proc.stdout or "check-latest-backup" in proc.stderr


@needs_bash
def test_push_sh_dies_when_objlock_job_prints_no_version_id(tmp_path: Path) -> None:
    """`docker compose run` can exit 0 with empty stdout -- the
    pre-fix script logged "uploaded as version " and treated it as a success."""
    root = _make_backup_tree(tmp_path, backup_rc=0, objlock_rc=0)
    # Override the generic objlock-job stub (which always prints 'fake-version-id') with one
    # that exits 0 but prints nothing -- exactly the scenario this row guards against.
    objlock_py = root / "scripts" / "backup" / "local" / "s3_objlock.py"
    objlock_py.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
    objlock_py.chmod(0o755)
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "backup" / "local" / "push.sh")],
        env=_backup_env(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    assert "no version id" in proc.stderr
    prom = root / "deploy" / "prometheus" / "textfile-collector" / "secrag_backup_push.prom"
    assert prom.is_file()
    _success, failure = _metric_values(prom, "push")
    assert failure != "0"


# --- The Docker-mode purge-loop textfile metric -----------------------------------------
# ``rag_app.purger._write_purge_metric`` is a pure file-writer, same shape as metrics.sh's
# ``secrag_backup_write_metric`` above, labelled ``backup_job="purge"`` (never the reserved
# ``job``). Fails on pre-fix code (the function and the BACKUP_METRICS_DIR wiring did not
# exist, so the Docker purger loop had no alertable signal at all, only log lines).


def test_write_purge_metric_is_a_noop_without_backup_metrics_dir(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("BACKUP_METRICS_DIR", raising=False)
    _write_purge_metric("success")  # must not raise, must not create anything
    assert list(tmp_path.iterdir()) == []


def test_write_purge_metric_writes_backup_job_purge_and_preserves_the_other_field(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("BACKUP_METRICS_DIR", str(tmp_path))
    _write_purge_metric("success")
    prom = tmp_path / "secrag_backup_purge.prom"
    assert prom.is_file()
    text_1 = prom.read_text(encoding="utf-8")
    assert '{job="' not in text_1  # never the reserved label (H1)
    assert 'secrag_backup_last_success_timestamp_seconds{backup_job="purge"}' in text_1
    success_1 = next(
        line for line in text_1.splitlines() if line.startswith("secrag_backup_last_success")
    ).rsplit(" ", 1)[1]
    assert success_1 != "0" and int(success_1) > 0

    _write_purge_metric("failure")
    text_2 = prom.read_text(encoding="utf-8")
    success_2 = next(
        line for line in text_2.splitlines() if line.startswith("secrag_backup_last_success")
    ).rsplit(" ", 1)[1]
    failure_2 = next(
        line for line in text_2.splitlines() if line.startswith("secrag_backup_last_failure")
    ).rsplit(" ", 1)[1]
    assert success_2 == success_1  # a failure write never erases the prior success
    assert failure_2 != "0"

    # Atomic: no stray temp file left behind.
    assert [p.name for p in tmp_path.iterdir()] == ["secrag_backup_purge.prom"]


def test_write_purge_metric_survives_a_malformed_existing_file(
    monkeypatch, tmp_path, capsys
) -> None:
    """Fix round: a line that starts with the expected metric name but has no trailing
    " <value>" (e.g. truncated by a crash mid-write on the pre-atomic version of this
    function, or hand-edited) used to raise IndexError from ``.rsplit(" ", 1)[1]``, escaping
    the one ``except SQLAlchemyError`` in the purger's own run loop and crashing the whole
    process (`restart: unless-stopped` -> crash loop). It must instead be treated as "no prior
    value" and the write must still succeed."""
    monkeypatch.setenv("BACKUP_METRICS_DIR", str(tmp_path))
    prom = tmp_path / "secrag_backup_purge.prom"
    prom.write_text(
        'secrag_backup_last_success_timestamp_seconds{backup_job="purge"}\n'
        'secrag_backup_last_failure_timestamp_seconds{backup_job="purge"} 123\n',
        encoding="utf-8",
    )
    _write_purge_metric("success")  # must not raise
    text = prom.read_text(encoding="utf-8")
    success = next(
        line for line in text.splitlines() if line.startswith("secrag_backup_last_success")
    ).rsplit(" ", 1)[1]
    assert success != "0" and int(success) > 0
    assert "could not parse" in capsys.readouterr().err


def test_write_purge_metric_survives_invalid_utf8_in_existing_file(
    monkeypatch, tmp_path, capsys
) -> None:
    """Same contract, the other real-world corruption: the existing file is not even valid
    UTF-8 (e.g. a half-written disk-full byte sequence) -- ``UnicodeDecodeError`` must be
    caught too, not just ``IndexError``."""
    monkeypatch.setenv("BACKUP_METRICS_DIR", str(tmp_path))
    prom = tmp_path / "secrag_backup_purge.prom"
    prom.write_bytes(b"secrag_backup_last_success_timestamp_seconds\xff\xfe garbage\n")
    _write_purge_metric("failure")  # must not raise
    text = prom.read_text(encoding="utf-8")
    failure = next(
        line for line in text.splitlines() if line.startswith("secrag_backup_last_failure")
    ).rsplit(" ", 1)[1]
    assert failure != "0" and int(failure) > 0
    assert "could not parse" in capsys.readouterr().err


def test_write_purge_metric_warns_loudly_when_the_directory_is_not_writable(
    monkeypatch, tmp_path, capsys
) -> None:
    """Fix round: the OSError the final `except` already catches used to be swallowed with a
    bare ``return`` -- the purge metric would then silently never appear, with no signal in the
    logs at all that the write had failed."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("this is a file, not a directory", encoding="utf-8")
    monkeypatch.setenv("BACKUP_METRICS_DIR", str(blocker / "metrics"))
    _write_purge_metric("success")  # must not raise
    err = capsys.readouterr().err
    assert "WARNING" in err
    assert str(blocker / "metrics") in err
