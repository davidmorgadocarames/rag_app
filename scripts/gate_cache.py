#!/usr/bin/env python3
"""Step-result cache for scripts/gate.sh's heavy steps.

A merge train checks out one commit and runs the full step list every time, even when a
step's own inputs did not change at all between the last `next` commit where it PASSED and
the commit under test now. This module lets a caller (gate.sh, wired in a later change) ask
"did anything this step cares about change?" and, if the answer is no, reuse the previous
PASS instead of re-running the step.

Design:
  * Every heavy step declares its own "fingerprint": a list of glob patterns for the files
    that can change its outcome (see STEP_FINGERPRINTS below, with the reasoning for each
    step next to it). A step not in that table is UNDECLARED -- the caller must always run
    it; there is no silent default.
  * ALWAYS_INVALIDATE lists files that affect every step regardless of its own fingerprint
    (this script, the gate script itself, dependency lockfiles, database migrations) plus a
    caller-supplied `tool_versions` string (the external tool versions the step's own
    commands resolve to -- e.g. a container image digest -- which this script cannot read
    from the repository itself).
  * `key()` hashes the sorted (path, git blob sha) pairs of every tracked file matching the
    step's fingerprint plus ALWAYS_INVALIDATE, together with `tool_versions`. It reads
    `git ls-files -s` (the blob each tracked path resolves to), never a file's mtime, so the
    key is identical across two different checkouts of the exact same content and different
    across a rename even when the renamed file's content is unchanged.
  * A small JSON store under the cache directory (default ~/.cache/secrag/gate-cache/) keeps
    the last result recorded for every (step, key) pair. Only a stored PASS is ever returned
    by `lookup()` -- a FAIL is recorded (for `explain`/audit) but never reused, so a step that
    is already broken is never hidden behind a stale cache entry.
  * Missing or corrupt store -> treated as empty (a clean miss), never a crash: a cache is an
    optimisation, not a dependency the gate can fail on.

CLI (one process per call, no long-running daemon):
  gate_cache.py key     <step> --repo PATH --base-sha SHA [--tool-versions STR] [--cache-dir DIR]
  gate_cache.py lookup  <step> <key> [--cache-dir DIR] [--no-cache]
  gate_cache.py record  <step> <key> <PASS|FAIL> --sha SHA --duration SECONDS [--cache-dir DIR]
  gate_cache.py explain <step> [--repo PATH --base-sha SHA --tool-versions STR] [--cache-dir DIR]
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCHEMA_VERSION = 1

# Every step's fingerprint is unioned with this set before hashing (see module docstring).
# `backend/migrations/**` covers schema changes: several heavy steps (eval, backup-drill,
# security-headers, zap-baseline) boot the gate DB stack and migrate it, so a new migration
# can change their outcome even if nothing else in their own fingerprint did.
ALWAYS_INVALIDATE: list[str] = [
    "scripts/gate.sh",
    "scripts/gate_cache.py",
    "backend/requirements.lock.txt",
    "backend/requirements-dev.lock.txt",
    "backend/requirements-torch.lock.txt",
    "frontend/package-lock.json",
    "backend/migrations/**",
    # alembic.ini sets script_location/version_table/etc. and is read by every `alembic
    # upgrade head` call the gate (and docker-compose.yml's `migrate` service) makes -- a
    # pure config change here is as invalidating as a migration file itself.
    "backend/alembic.ini",
]

# Added on top of ALWAYS_INVALIDATE for every step that boots the gate's own throwaway
# compose stack (STEP_TABLE's `db`/`seed` category in gate.sh): the stack's own definition
# can change a step's outcome (a different Postgres image, a removed service) without any
# application file changing. stack_up() also applies db/roles.sql through
# scripts/db/apply_roles.sh (which itself shells out to scripts/db/scram_verifier.pl) and
# checks the stack's isolation via gate_compose.py before migrating -- directory globs (not
# single files) so a new file added under db/ or scripts/db/ is covered without another audit.
_GATE_STACK_FILES: list[str] = [
    "compose.gate.yml",
    "db/**",
    "scripts/db/**",
    "backend/src/rag_app/devtools/gate_compose.py",
]

# Added for the two --k8s steps that are not `deferred_to` stubs yet (k8s-chaos,
# k8s-backup-objlock): any step driving a real k3d cluster depends on the manifests that
# define what is actually deployed there.
_K8S_BASE_FILES: list[str] = ["deploy/k8s/base/**", "deploy/k8s/overlays/**"]

# --- restart-check's .env-value digest ----------------------------------------------------
#
# docker-compose.yml's `db-roles`/`migrate`/`backend` services are the ones restart-check's
# own stack (scripts/restart_check.sh: `up backend`, which pulls in db-roles/migrate/mailpit
# as dependencies) actually builds and boots. Their `environment:` blocks interpolate several
# `${VAR}`/`${VAR:-default}`/`${VAR:?msg}` entries from an optional root .env or the process
# environment (compose prefers the shell env over .env) -- a value change there can change
# this step's outcome (e.g. AUTH_MODE, AUTH_ALLOW_OPEN_SIGNUP, DAILY_ANSWER_CAP) without any
# TRACKED file changing.
_RESTART_CHECK_ENV_SERVICES: tuple[str, ...] = ("db-roles", "migrate", "backend")

# Credential-shaped names, by this repo's own naming convention (.env.example: CSRF_SECRET,
# CLIENT_IP_HMAC_KEYS, DATA_MASTER_KEY, SECRAG_*_PASSWORD, ...) -- excluded below so a secret
# VALUE is never read, not even to hash it. A suffix check (not a hand list of names)
# generalises to any further credential added under the same convention.
_SECRET_ENV_NAME_SUFFIXES: tuple[str, ...] = (
    "_SECRET",
    "_SECRETS",
    "_KEY",
    "_KEYS",
    "_PASSWORD",
    "_PASSWORDS",
    "_TOKEN",
    "_TOKENS",
)

_ENV_VALUE_SENTINEL = "<unset>"  # no .env file, or the name is absent from it/the process env

_SERVICE_HEADER_RE = re.compile(r"^  (\S+):\s*$")
_ENVIRONMENT_KEY_RE = re.compile(r"^    environment:\s*$")
_COMPOSE_VAR_TOKEN_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:][-?][^}]*)?\}")


def _is_secret_env_name(name: str) -> bool:
    return name.endswith(_SECRET_ENV_NAME_SUFFIXES)


def _compose_env_var_names(compose_text: str, service: str) -> list[str]:
    """Variable names interpolated (`${VAR}`, `${VAR:-default}`, `${VAR:?msg}`) inside
    `service`'s own `environment:` block of a docker-compose.yml's raw YAML text.

    A line-based scan keyed on this repo's own fixed indentation (2-space service name,
    4-space `environment:` key, >=6-space entries) rather than a YAML parser -- avoids a new
    dependency for one narrow extraction. Returns [] if `service` or its `environment:` key
    is not present.
    """
    in_service = False
    in_env = False
    names: list[str] = []
    for line in compose_text.splitlines():
        header = _SERVICE_HEADER_RE.match(line)
        if header:
            in_service = header.group(1) == service
            in_env = False
            continue
        if not in_service:
            continue
        if _ENVIRONMENT_KEY_RE.match(line):
            in_env = True
            continue
        if not in_env:
            continue
        if not line.strip():
            continue
        if not line.startswith("      "):  # dedent out of the environment: block
            in_env = False
            continue
        names.extend(_COMPOSE_VAR_TOKEN_RE.findall(line))
    return names


def _restart_check_env_var_names(repo: Path) -> list[str]:
    """Sorted, de-duplicated, non-secret variable names docker-compose.yml's restart-check
    services actually interpolate (derived from the file itself every call -- never a
    hand-maintained list, so it cannot drift from docker-compose.yml)."""
    try:
        compose_text = (repo / "docker-compose.yml").read_text(encoding="utf-8")
    except OSError:
        return []
    names: set[str] = set()
    for service in _RESTART_CHECK_ENV_SERVICES:
        names.update(_compose_env_var_names(compose_text, service))
    return sorted(n for n in names if not _is_secret_env_name(n))


def _env_file_values(env_path: Path, names: frozenset[str]) -> dict[str, str]:
    """The last `NAME=value` assignment for each of `names` found in `env_path` (POSIX .env
    syntax, no shell expansion) -- a narrow, per-name extraction: only lines whose key is
    already in `names` are kept, never a bulk load of the file's other keys/values. Same
    shape as scripts/gate.sh's own `resolve_ollama_host()`
    (`sed -n 's/^OLLAMA_HOST=//p' "$MAIN_ROOT/.env"`), generalised to a caller-chosen name
    set. Missing file -> {}."""
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    result: dict[str, str] = {}
    for line in lines:
        name, sep, value = line.partition("=")
        if sep and name in names:
            result[name] = value
    return result


def _restart_check_env_digest(repo: Path) -> str:
    """sha256 over `name=value` for every name `_restart_check_env_var_names` returns, each
    resolved from the process environment first (compose prefers it over .env), then the
    optional root `.env`, then `_ENV_VALUE_SENTINEL`. Only this digest is ever exposed
    (`key()`/`explain` below) -- the raw values themselves are never printed, stored or
    logged anywhere."""
    names = _restart_check_env_var_names(repo)
    from_env_file = _env_file_values(repo / ".env", frozenset(names))
    h = hashlib.sha256()
    for name in names:
        if name in os.environ:
            value = os.environ[name]
        else:
            value = from_env_file.get(name, _ENV_VALUE_SENTINEL)
        h.update(f"{name}={value}\n".encode())
    return h.hexdigest()


# name -> fingerprint glob list. fnmatch (not pathlib.Path.match / shell glob) does the
# matching below, so `*` already crosses `/` -- `dir/**` and `dir/*` are equivalent here;
# `/**` is used in this table purely for human readability ("everything under dir").
STEP_FINGERPRINTS: dict[str, list[str]] = {
    # step_eval() runs `rag_app.eval.gate --require-stack`: the RAG exam. The plan's own
    # finding is that it only matters when a train touches prompts, retrieval, the model, the
    # corpus or the exam itself -- that is exactly what this fingerprint lists, read off
    # eval/gate.py's own file constants and every eval/*.py module's `rag_app.*` imports:
    #   - the exam/gate/judge/runner/dataset/preflight/exam-env code and its fixed inputs
    #     (golden sets, floors/baseline, thresholds, quarantine list, judge labels/validation,
    #     exam environment manifest);
    #   - prompts: answer generation, the agentic path, the assistant pipeline (router,
    #     fast-path, memory, core), abstention and the guardrail checks the adversarial subset
    #     exercises;
    #   - retrieval: hybrid search, reranking, embeddings, the active corpus version lookup,
    #     ingestion (chunking) and the corpus data itself;
    #   - the model: the chat client, the model catalogue and the settings that route to it;
    #   - the exam-environment Ollama digest check the preflight step calls.
    "eval": [
        "backend/src/rag_app/eval/**",
        "eval/*.jsonl",
        "eval/*.json",
        "eval/exam_env.toml",
        "backend/src/rag_app/generation.py",
        "backend/src/rag_app/agentic.py",
        "backend/src/rag_app/assistant/**",
        "backend/src/rag_app/abstention.py",
        "backend/src/rag_app/guardrails.py",
        "backend/src/rag_app/retrieval.py",
        "backend/src/rag_app/reranking.py",
        "backend/src/rag_app/embeddings.py",
        "backend/src/rag_app/indexing.py",
        "backend/src/rag_app/corpus/**",
        "backend/src/rag_app/ingestion/**",
        "backend/src/rag_app/llm.py",
        "backend/src/rag_app/models_catalog/**",
        "backend/src/rag_app/config.py",
        "backend/src/rag_app/devtools/ollama_digest.py",
    ],
    # step_zap-baseline() boots the REAL backend via `uvicorn rag_app.api.app:create_app
    # --factory` (e2e_start_backend, shared with security-headers below) and then crawls the
    # whole UI and whatever backend HTTP surface the UI reaches -- create_app imports
    # essentially all of backend/src/rag_app/**, so the fingerprint is the whole backend
    # source tree, the same "boots the real app end to end" reasoning restart-check's own
    # comment already gives, plus this project's own rag_app.devtools.zap_report judging the
    # alerts against scripts/zap/zap-rules.tsv's accepted-alert list.
    "zap-baseline": [
        "frontend/**",
        "backend/src/**",
        "scripts/zap/zap-rules.tsv",
    ],
    # step_security-headers() boots the same native stack (same create_app import surface as
    # zap-baseline above), seeds its own admin (e2e_seed_admin) and walks /admin with
    # frontend/e2e/security-headers.spec.ts, checking the response headers the frontend and
    # the backend set.
    "security-headers": [
        "frontend/**",
        "backend/src/**",
    ],
    # step_restart-check() runs scripts/restart_check.sh, which builds and boots the REAL
    # backend image (docker-compose.yml + scripts/restart_check.compose.yml) and then
    # exercises migrations, the master-key fingerprint check, the demo-account admin CLI,
    # login/session, one chat turn and account erasure end-to-end against it -- a holistic
    # check of the whole backend package, not one module, so its fingerprint is the backend
    # source tree itself (its own lockfiles/migrations are already in ALWAYS_INVALIDATE).
    # docker-compose.yml's `db-roles` service applies db/roles.sql via
    # scripts/db/apply_roles.sh (+ scripts/db/scram_verifier.pl) before `migrate` ever runs,
    # and `migrate` builds backend/Dockerfile.jobs (its own COPY'd requirements-jobs.txt, plus
    # the scripts/db/** build context it copies backup.sh/backup_lib.sh from) -- restart-check
    # uses its own compose files directly rather than the gate's compose.gate.yml, so these
    # are listed here rather than relying on _GATE_STACK_FILES.
    #
    # An optional root .env (or the process environment, which compose prefers over .env) can
    # override several of docker-compose.yml's `${VAR:-default}`/`${VAR:?}` entries this
    # step's own services read (e.g. AUTH_MODE, DAILY_ANSWER_CAP, AUTH_ALLOW_OPEN_SIGNUP) --
    # key() only ever hashes TRACKED content, so a host-local .env/env change would not bust
    # this key by itself. key() additionally folds in a digest of those values (see
    # `_restart_check_env_digest` below): the variable NAMES are parsed out of
    # docker-compose.yml's own `db-roles`/`migrate`/`backend` services (never a hardcoded
    # list, so it tracks that file automatically), credential-shaped names are excluded (never
    # read a secret value, even to hash it), and only a sha256 digest of the rest is hashed in
    # -- never the raw values, which stay out of the key string, `explain`'s output and any
    # log line.
    "restart-check": [
        "backend/Dockerfile",
        "backend/Dockerfile.jobs",
        "backend/requirements-jobs.txt",
        "backend/src/**",
        "db/**",
        "scripts/db/**",
        "docker-compose.yml",
        "scripts/restart_check.compose.yml",
        "scripts/restart_check.sh",
    ],
    # step_backup-drill() runs scripts/db/backup_drill.sh (encrypt/restore round-trip) plus
    # this project's own object-lock proof (scripts/backup/local/s3_objlock.py, called six
    # times, gate.sh) against a throwaway SeaweedFS container, including running
    # test_s3_objlock.py directly.
    "backup-drill": [
        "scripts/db/backup_drill.sh",
        "scripts/db/backup_lib.sh",
        "scripts/db/backup.sh",
        "scripts/db/restore.sh",
        "scripts/backup/local/s3_objlock.py",
        "scripts/backup/local/test_s3_objlock.py",
        "backend/src/rag_app/crypto.py",
        "backend/src/rag_app/backup_blob.py",
        "backend/src/rag_app/keyrewrap.py",
        "backend/src/rag_app/keyrewrap_guard.py",
    ],
    # --k8s steps. k8s-chaos and k8s-backup-objlock are the two that actually run something
    # against a live cluster today; the other four (k8s-autoscale, k8s-policies,
    # k8s-restart-check, k8s-eval) are `deferred_to` stubs that return without doing real
    # work -- they still get a declared fingerprint (the shared k8s base/overlay manifests
    # added by _IS_K8S_STEP below) so "every heavy step has a declared fingerprint" holds for
    # the whole --k8s table, and caching them is safe on the day they stop being stubs.
    # scripts/k8s/deploy-local.sh itself calls two further scripts as part of the same apply
    # this step runs: scripts/backup/local/s3_objlock.py (`init-bucket`) and
    # scripts/k8s/roles-admin-repair.sh -- gate_cache.py never follows a shell script's own
    # call graph automatically, so a file a declared script calls must be listed here too.
    "k8s-chaos": [
        "scripts/k8s/deploy-local.sh",
        "scripts/backup/local/s3_objlock.py",
        "scripts/k8s/roles-admin-repair.sh",
    ],
    "k8s-backup-objlock": [
        "deploy/k8s/base/backup/**",
        "deploy/k8s/base/services/seaweedfs.yaml",
        "scripts/k8s/seal-seaweedfs-identities.sh",
        "scripts/backup/local/s3_objlock.py",
    ],
    "k8s-autoscale": [],
    "k8s-policies": [],
    "k8s-restart-check": [],
    "k8s-eval": [],
    # step_sandbox-image() builds deploy/k8s/sandbox/image/Dockerfile (own throwaway image,
    # never the gate stack) and smoke-tests it against 4 fixed fixtures -- every input that can
    # change its outcome is a tracked file, so this step is a safe cache candidate with no
    # external `tool_versions` needed (unlike restart-check's live DB): the Dockerfile pins
    # both base images by digest and every pip/npm package it installs by exact version, so
    # nothing it builds can drift without a tracked-file change.
    #   - "deploy/k8s/sandbox/image/**": the Dockerfile itself, smoke_test.sh (the test and the
    #     step wrap the identical script -- a change to the test's own assertions must also
    #     bust the cache), the Semgrep rule pack and the ESLint flat config all baked into the
    #     image.
    #   - "deploy/k8s/sandbox/deployment.yaml": smoke_test.sh reads the REAL runtime shape
    #     (uid/gid, tmpfs mounts, port) from this manifest at call time -- a shape change here
    #     changes what the smoke test boots with even if the image itself is unchanged.
    #   - "backend/src/rag_app/codefix/**" + "backend/src/rag_app/__init__.py": the only two
    #     backend source paths the Dockerfile's `COPY` lines bake into the image (see the
    #     Dockerfile's own comment on why it copies only these, never the rest of
    #     backend/src -- torch/sentence-transformers would otherwise come along via
    #     rag_app.config at import time).
    #   - "backend/eval/code_golden_set.json": smoke_test.sh's SQLi/XSS/clean fixtures are read
    #     straight from this file (never a hand-copied second value) -- a golden-set edit can
    #     change what the step actually exercises.
    "sandbox-image": [
        "deploy/k8s/sandbox/image/**",
        "deploy/k8s/sandbox/deployment.yaml",
        "backend/src/rag_app/codefix/**",
        "backend/src/rag_app/__init__.py",
        "backend/eval/code_golden_set.json",
    ],
    # step_docker-prod() builds the production images and boots them with the real
    # docker-compose.yml/compose.prod.yml (TLS included -- same "own compose files, not the
    # gate stack" shape as restart-check above), then runs the blue/green switch and prod-boot
    # verification scripts against them. Its STEP_TABLE row landed in the same merge that
    # brought this fingerprint in, so it is live now, not a forward declaration.
    #
    # Traced from compose.prod.yml itself, not just the two Dockerfiles, since both real
    # images (not a thin wrapper) are built from their whole source tree and the stack boots
    # two more bind mounts verify_prod_boot.sh's checks actually depend on:
    #   - `backend/Dockerfile`'s `COPY src ./src` / `alembic.ini` / `migrations` (the last
    #     already in ALWAYS_INVALIDATE) bakes the backend app code into the image -- same
    #     reasoning as `restart-check`'s own "backend/src/**" entry above.
    #   - `backend/Dockerfile.jobs` is a DIFFERENT file from `backend/Dockerfile` (fnmatch has
    #     no wildcard in either name) and builds the `migrate` service's image, including its
    #     own lock file (`requirements-jobs.txt`, not one of the three lock files already in
    #     ALWAYS_INVALIDATE) and the `dbscripts` build context (`scripts/db/**`, below).
    #   - `frontend/Dockerfile`'s `COPY . .` bakes the whole frontend source tree into the
    #     image -- same reasoning `zap-baseline`/`security-headers` already apply to
    #     "frontend/**" above.
    #   - the `db-roles` service bind-mounts `./db:/secrag/db:ro` and
    #     `./scripts/db:/secrag/scripts/db:ro`, then runs `apply_roles.sh` against
    #     `roles.sql` before `migrate`/the backend are allowed to start.
    #   - the `caddy` service bind-mounts `./deploy/docker/Caddyfile:/etc/caddy/Caddyfile:ro`
    #     and `./deploy/docker/active:/etc/caddy/active` -- exactly what
    #     verify_prod_boot.sh's TLS check depends on.
    "docker-prod": [
        "docker-compose.yml",
        "compose.prod.yml",
        "backend/Dockerfile",
        "backend/Dockerfile.jobs",
        "backend/alembic.ini",
        "backend/requirements-jobs.txt",
        "backend/src/**",
        "frontend/Dockerfile",
        "frontend/**",
        "scripts/docker/**",
        "db/**",
        "scripts/db/**",
        "deploy/docker/**",
    ],
}

# Steps that boot the gate's own compose stack get compose.gate.yml added on top of their own
# fingerprint (see _GATE_STACK_FILES above). restart-check uses its own compose files, already
# listed directly in its fingerprint, so it is not in this set.
_USES_GATE_STACK: frozenset[str] = frozenset(
    {"eval", "zap-baseline", "security-headers", "backup-drill"}
)
_IS_K8S_STEP: frozenset[str] = frozenset(
    {
        "k8s-chaos",
        "k8s-backup-objlock",
        "k8s-autoscale",
        "k8s-policies",
        "k8s-restart-check",
        "k8s-eval",
    }
)


class UndeclaredStepError(ValueError):
    """Raised by key()/explain() for a step with no entry in STEP_FINGERPRINTS."""


def step_globs(step: str) -> list[str]:
    """The full glob list (step-specific + always-invalidate) for `step`.

    Raises UndeclaredStepError if `step` has no declared fingerprint -- the caller must treat
    an undeclared step as "always run", never as a silent full-repo match.
    """
    if step not in STEP_FINGERPRINTS:
        raise UndeclaredStepError(step)
    globs = list(ALWAYS_INVALIDATE)
    if step in _USES_GATE_STACK:
        globs += _GATE_STACK_FILES
    if step in _IS_K8S_STEP:
        globs += _K8S_BASE_FILES
    globs += STEP_FINGERPRINTS[step]
    return globs


def tracked_blob_shas(repo: Path) -> dict[str, str]:
    """path -> git blob sha for every file git tracks in `repo`'s current worktree/index.

    Uses `git ls-files -s` (never a file's mtime): the blob sha is content-addressed, so the
    same content always hashes the same way and a rename (same content, new path) is a
    different (path, sha) pair, which is exactly the "renamed file -> miss" behaviour wanted.
    """
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-s"],
        capture_output=True,
        text=True,
        check=True,
    )
    result: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if not line:
            continue
        meta, path = line.split("\t", 1)
        # meta = "<mode> <blob-sha> <stage>"
        blob_sha = meta.split()[1]
        result[path] = blob_sha
    return result


def _repo_head(repo: Path) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", "-q", "HEAD"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def matched_entries(step: str, repo: Path, base_sha: str) -> list[tuple[str, str]]:
    """Sorted (path, blob sha) pairs tracked in `repo` that match `step`'s fingerprint.

    `repo` must already be checked out at `base_sha` (that is how a merge train runs a step:
    it never hashes a tree it has not checked out) -- a mismatch is a caller bug, not a cache
    miss, so it raises rather than silently keying the wrong tree.
    """
    head = _repo_head(repo)
    if head is not None and head != base_sha:
        raise ValueError(
            f"repo HEAD {head} does not match base_sha {base_sha} passed to key()/explain() "
            "-- check out base_sha before fingerprinting it"
        )
    globs = step_globs(step)
    files = tracked_blob_shas(repo)
    return sorted((path, blob) for path, blob in files.items() if _glob_match(path, globs))


def _glob_match(path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, pat) for pat in globs)


def key(step: str, repo: Path, base_sha: str, tool_versions: str = "") -> str:
    """sha256 over the sorted (path, blob sha) pairs matching `step`'s fingerprint, plus
    `tool_versions` (caller-supplied, e.g. a container image digest -- not readable from git)
    and the store schema version, so a schema change never collides with an old key.

    `restart-check` additionally folds in `_restart_check_env_digest(repo)` -- see that
    function's docstring and the fingerprint table's own comment above."""
    entries = matched_entries(step, repo, base_sha)
    h = hashlib.sha256()
    h.update(f"schema={SCHEMA_VERSION}\n".encode())
    h.update(f"tool_versions={tool_versions}\n".encode())
    for path, blob in entries:
        h.update(f"{blob}  {path}\n".encode())
    if step == "restart-check":
        h.update(f"env_digest={_restart_check_env_digest(repo)}\n".encode())
    return h.hexdigest()


# --- JSON store --------------------------------------------------------------------------

DEFAULT_CACHE_DIR = Path(
    os.environ.get("GATE_CACHE_DIR", str(Path.home() / ".cache" / "secrag" / "gate-cache"))
)


def _store_path(cache_dir: Path) -> Path:
    return cache_dir / "store.json"


def _lock_path(cache_dir: Path) -> Path:
    return cache_dir / "store.json.lock"


def _load_store(cache_dir: Path) -> dict:
    """Missing or corrupt (bad JSON, wrong schema, wrong shape) -> an empty store, never a
    crash: the cache is an optimisation, so any doubt about its content is a plain miss."""
    path = _store_path(cache_dir)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return {"schema_version": SCHEMA_VERSION, "records": {}}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"schema_version": SCHEMA_VERSION, "records": {}}
    if (
        not isinstance(data, dict)
        or data.get("schema_version") != SCHEMA_VERSION
        or not isinstance(data.get("records"), dict)
    ):
        return {"schema_version": SCHEMA_VERSION, "records": {}}
    return data


def _write_store_atomic(cache_dir: Path, data: dict) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(cache_dir), prefix=".store-", suffix=".json.tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp_name, _store_path(cache_dir))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _with_lock(cache_dir: Path):
    """A context manager serialising concurrent record() calls across processes.

    fcntl.flock is POSIX-only (this project runs under WSL/Linux, never Windows natively), so
    importing it lazily keeps this module importable even if that ever changes; a platform
    without it just loses cross-process serialisation (record() still works, individually)."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    lock_file = open(_lock_path(cache_dir), "a+")  # closed by _unlock() below
    try:
        import fcntl

        fcntl.flock(lock_file, fcntl.LOCK_EX)
    except ImportError:
        pass
    return lock_file


def _unlock(lock_file) -> None:
    try:
        import fcntl

        fcntl.flock(lock_file, fcntl.LOCK_UN)
    except ImportError:
        pass
    lock_file.close()


def lookup(step: str, cache_key: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> dict | None:
    """Returns the stored record for (step, cache_key) iff it is a PASS -- a FAIL is never
    reused, an unknown (step, cache_key) pair or a corrupt/missing store is a plain miss
    (None)."""
    data = _load_store(cache_dir)
    record = data["records"].get(step, {}).get(cache_key)
    if record is None or record.get("result") != "PASS":
        return None
    return record


def record(
    step: str,
    cache_key: str,
    result: str,
    sha: str,
    duration: float,
    cache_dir: Path = DEFAULT_CACHE_DIR,
) -> None:
    """Stores the outcome of (step, cache_key); PASS and FAIL are both stored (FAIL only for
    `explain`/audit -- lookup() above never returns it). Serialised across processes with an
    advisory file lock so two concurrent writers never corrupt the store."""
    if result not in ("PASS", "FAIL"):
        raise ValueError(f"result must be PASS or FAIL, got {result!r}")
    lock_file = _with_lock(cache_dir)
    try:
        data = _load_store(cache_dir)
        data["records"].setdefault(step, {})[cache_key] = {
            "result": result,
            "sha": sha,
            "duration": duration,
            "recorded_at": time.time(),
        }
        _write_store_atomic(cache_dir, data)
    finally:
        _unlock(lock_file)


# --- CLI -----------------------------------------------------------------------------------


def _cmd_key(args: argparse.Namespace) -> int:
    try:
        k = key(args.step, Path(args.repo), args.base_sha, args.tool_versions)
    except UndeclaredStepError:
        print("UNDECLARED")
        return 0
    print(k)
    return 0


def _cmd_lookup(args: argparse.Namespace) -> int:
    if args.no_cache:
        print("MISS")
        return 1
    if args.key == "UNDECLARED":
        print("MISS")
        return 1
    found = lookup(args.step, args.key, Path(args.cache_dir))
    if found is None:
        print("MISS")
        return 1
    print(f"HIT {found['sha']} {found['duration']}")
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    if args.key == "UNDECLARED":
        # Nothing meaningful to cache for a step with no fingerprint; a no-op keeps callers
        # simple (they never need to special-case this before calling record()).
        return 0
    record(args.step, args.key, args.result, args.sha, args.duration, Path(args.cache_dir))
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    try:
        globs = step_globs(args.step)
    except UndeclaredStepError:
        print(f"undeclared step: {args.step} (always run, nothing to explain)")
        return 0
    print(f"fingerprint globs for {args.step}:")
    for g in globs:
        print(f"  {g}")
    entries = matched_entries(args.step, Path(args.repo), args.base_sha)
    print(f"matched {len(entries)} tracked file(s):")
    for path, blob in entries:
        print(f"  {blob}  {path}")
    if args.step == "restart-check":
        names = _restart_check_env_var_names(Path(args.repo))
        shown = ", ".join(names) if names else "(none)"
        print(f"restart-check .env/process-env value names (hashed, never shown): {shown}")
    print(f"key: {key(args.step, Path(args.repo), args.base_sha, args.tool_versions)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gate_cache.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_key = sub.add_parser("key")
    p_key.add_argument("step")
    p_key.add_argument("--repo", required=True)
    p_key.add_argument("--base-sha", required=True)
    p_key.add_argument("--tool-versions", default="")
    p_key.set_defaults(func=_cmd_key)

    p_lookup = sub.add_parser("lookup")
    p_lookup.add_argument("step")
    p_lookup.add_argument("key")
    p_lookup.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    p_lookup.add_argument("--no-cache", action="store_true")
    p_lookup.set_defaults(func=_cmd_lookup)

    p_record = sub.add_parser("record")
    p_record.add_argument("step")
    p_record.add_argument("key")
    p_record.add_argument("result", choices=["PASS", "FAIL"])
    p_record.add_argument("--sha", required=True)
    p_record.add_argument("--duration", required=True, type=float)
    p_record.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    p_record.set_defaults(func=_cmd_record)

    p_explain = sub.add_parser("explain")
    p_explain.add_argument("step")
    p_explain.add_argument("--repo", default=".")
    p_explain.add_argument("--base-sha", default="HEAD")
    p_explain.add_argument("--tool-versions", default="")
    p_explain.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    p_explain.set_defaults(func=_cmd_explain)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
