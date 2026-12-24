"""Static check for `deploy/k8s/base/services/valkey.yaml` (L5, 2026-12-22 security review,
block `sec-small-1`).

The Valkey password must never appear as a CLI argument to a process that actually runs with
the real (expanded) value -- `--requirepass "$VAR"`/`valkey-cli -a "$VAR"` put the secret in
that process's own `/proc/<pid>/cmdline`, visible via `ps` to anyone who can list processes in
the pod/node (the same leak class `DA-backup-jobs-in-net` fixed for the S3 credential). The
fix writes a config file from the secret (a shell BUILTIN, so the expanded value never becomes
a process's own argv) and starts `valkey-server` with only a file path on its argv; the
readiness probe uses `valkey-cli`'s own `REDISCLI_AUTH` env var instead of `-a`.

Pure YAML parsing -- no cluster/kustomize needed, runs under `--fast` and CI (same discipline
as `test_k8s_sealed_secrets.py`)."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
VALKEY_MANIFEST = REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "valkey.yaml"


def _load_documents() -> list[dict]:
    docs = [doc for doc in yaml.safe_load_all(VALKEY_MANIFEST.read_text(encoding="utf-8")) if doc]
    assert docs, f"no YAML documents found in {VALKEY_MANIFEST}"
    return docs


def _valkey_container() -> dict:
    for doc in _load_documents():
        if doc.get("kind") != "Deployment":
            continue
        for container in doc["spec"]["template"]["spec"]["containers"]:
            if container.get("name") == "valkey":
                return container
    raise AssertionError(f"no 'valkey' container found in {VALKEY_MANIFEST}")


def _flatten(command: object) -> str:
    """Join a ``command``/``args`` list (or a single string) into one string so a substring
    check covers every element regardless of how the manifest splits the command line."""
    if isinstance(command, str):
        return command
    return " ".join(str(part) for part in command)


def test_valkey_server_is_not_started_with_a_requirepass_cli_flag() -> None:
    """Fails on the pre-fix manifest (`--requirepass "$VALKEY_PASSWORD"`): the long-running
    `valkey-server` process must never receive the password as a `--requirepass` CLI flag --
    only a config-file PATH may appear on its argv. The bare word `requirepass` (no dashes) is
    fine -- that is the config-file DIRECTIVE, written by a shell builtin, never passed as a
    flag to any exec'd process."""
    container = _valkey_container()
    command_str = _flatten(container["command"])
    assert "--requirepass" not in command_str, (
        "valkey-server must not receive --requirepass on its command line (real value "
        "visible via /proc/<pid>/cmdline) -- write a config file instead"
    )


def test_valkey_server_command_references_a_config_file_path() -> None:
    """The fix's own positive proof: `valkey-server` must be started against a file, not
    bare flags, so the password lives in file content (restricted by file permissions),
    never in the process's own argv."""
    container = _valkey_container()
    command_str = _flatten(container["command"])
    assert "valkey-server" in command_str
    assert "/valkey.conf" in command_str, "valkey-server must be started with a config file path"


def test_valkey_readiness_probe_does_not_pass_a_or_requirepass_flags() -> None:
    """Fails on the pre-fix manifest (`valkey-cli -a "$VALKEY_PASSWORD"`): the probe's
    `valkey-cli` must authenticate via the `REDISCLI_AUTH` env var (its own documented
    mechanism), never via a `-a`/`--pass`/`--requirepass` CLI flag."""
    container = _valkey_container()
    probe_command = _flatten(container["readinessProbe"]["exec"]["command"])
    assert " -a " not in f" {probe_command} ", "readiness probe must not pass -a on the CLI"
    assert "--requirepass" not in probe_command
    assert "--pass " not in probe_command


def test_valkey_container_sets_rediscli_auth_from_the_secret_for_the_probe() -> None:
    """The probe's positive proof: `REDISCLI_AUTH` must be set from the same
    `valkey-credentials` secret so `valkey-cli` can authenticate without a CLI flag."""
    container = _valkey_container()
    env_names = {entry["name"]: entry for entry in container.get("env", [])}
    assert "REDISCLI_AUTH" in env_names, "container must set REDISCLI_AUTH for valkey-cli"
    secret_ref = env_names["REDISCLI_AUTH"]["valueFrom"]["secretKeyRef"]
    assert secret_ref["name"] == "valkey-credentials"
    assert secret_ref["key"] == "password"


def test_no_env_var_value_is_ever_interpolated_directly_as_a_cli_flag_argument() -> None:
    """Belt-and-braces (DA-sec-small-1-4 widened): neither the startup command nor the probe
    command nor any `args:` list may contain the shell interpolation shape `"$VAR"`/`$VAR`
    immediately after a `-`-prefixed flag anywhere -- with or without whitespace in between, so
    both `-a "$VAR"` and the no-space `-a"$VAR"`/`--pass="$VAR"` forms are caught -- the exact
    pattern that expands a secret into a long-running or exec'd process's own argv."""
    import re

    container = _valkey_container()
    commands = [container["command"], container["readinessProbe"]["exec"]["command"]]
    if "args" in container:
        commands.append(container["args"])
    for command in commands:
        command_str = _flatten(command)
        assert not re.search(
            r"-{1,2}[\w-]*=?\s*\"?\$\w+\"?", command_str
        ), f"a CLI flag is followed by an interpolated env var in: {command_str!r}"


def test_valkey_startup_command_never_passes_the_password_via_args() -> None:
    """DA-sec-small-1-4: a password-bearing fix could slip the value back in via `args:`
    instead of `command:` -- the container must not declare an `args` field at all (the whole
    password-handling script lives in the single `command` entry)."""
    container = _valkey_container()
    assert "args" not in container, (
        "the valkey container must not use 'args:' -- the password-handling logic belongs only "
        "in 'command:', where this test suite checks it"
    )


def test_valkey_startup_command_sets_a_restrictive_umask_before_writing_the_conf_file() -> None:
    """DA-sec-small-1-4: the conf file (which holds the plaintext password) must be created
    under `umask 077` so it comes out 0600 -- readable/writable by the container's own user
    only -- not the image's default (looser) umask."""
    container = _valkey_container()
    command_str = _flatten(container["command"])
    assert (
        "umask 077" in command_str
    ), "the startup command must set 'umask 077' before writing the password-bearing conf file"
    umask_index = command_str.index("umask 077")
    conf_write_index = command_str.index("/data/valkey.conf")
    assert umask_index < conf_write_index, "'umask 077' must run before the conf file is written"


def test_valkey_data_volume_is_memory_backed() -> None:
    """DA-sec-small-1-3: the plaintext password lives in `/data/valkey.conf` -- the `data`
    volume must be a `Memory`-backed (tmpfs) `emptyDir`, never disk-backed, so the password is
    never written to the node's disk."""
    for doc in _load_documents():
        if doc.get("kind") != "Deployment":
            continue
        for volume in doc["spec"]["template"]["spec"]["volumes"]:
            if volume.get("name") == "data":
                assert (
                    volume.get("emptyDir", {}).get("medium") == "Memory"
                ), "the 'data' emptyDir must use medium: Memory (tmpfs), not node disk"
                return
    raise AssertionError("no 'data' volume found in the valkey Deployment")
