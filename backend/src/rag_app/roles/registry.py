"""The `role_heartbeats` table (migration 0028): each running role instance periodically
records `{role, version, model(s), declared hardware}` here -- see migration 0028's own
docstring for the full design rationale (one row per process, staleness decided only by
`last_seen_at`).

Feeds later, still-dormant admin/observability features -- this module itself has no HTTP
route and no dormant/launched state of its own, it is a plain data-access helper called by
whatever process starts a role.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import math
import re
import uuid
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.settings.roles import Role

# `hardware` is a free-form jsonb column read later by admin/observability features;
# without a fixed allow-list a caller could put a hostname, IP, env var or path in there.
# Matches the existing `rag_app.eval.latency.machine_info()` hardware-fact shape
# (cpu/cpu_count/ram_gib/gpu) plus the `ram_gb`/`gpu_vram_gb` spelling already used by the
# model catalogue -- no network-identifying or secret-shaped key is on this list.
_ALLOWED_HARDWARE_KEYS: Final[frozenset[str]] = frozenset(
    {"cpu", "cpu_count", "ram_gib", "ram_gb", "gpu", "gpu_vram_gb"}
)
# Each key is still checked for VALUE shape, not just presence: a key name passing the
# allow-list says nothing about what a caller put inside it.
_SHORT_PLAIN_STRING_HARDWARE_KEYS: Final[frozenset[str]] = frozenset({"cpu", "gpu"})
_BOUNDED_NUMBER_HARDWARE_KEYS: Final[dict[str, tuple[float, float]]] = {
    "cpu_count": (1, 1024),
    "ram_gib": (0, 100_000),
    "ram_gb": (0, 100_000),
    "gpu_vram_gb": (0, 1024),
}
_MAX_STRING_VALUE_LEN: Final[int] = 256
# A value composed only of dot-separated labels (letters/digits/hyphens) looks like a
# hostname/FQDN, never a plain hardware-fact string (those use spaces/parens/commas).
_HOSTNAME_LIKE_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)


class DisallowedHardwareKeyError(ValueError):
    """Raised when ``hardware`` carries a key outside the fixed allow-list -- guards
    against a hostname, IP, env var, path or secret ever reaching this table, which
    `secrag_backup` can read."""


class DisallowedHardwareValueError(ValueError):
    """Raised when an allow-listed hardware key's VALUE is the wrong type, out of bounds,
    too long, or shaped like a hostname/IP address/filesystem path -- passing the key
    allow-list says nothing about what a caller put inside an allowed key."""


class InvalidModelEntryError(ValueError):
    """Raised when ``models`` contains anything other than a well-formed model identifier
    -- the column stores ids like ``"qwen2.5-7b"``, ``"qwen2.5:7b-instruct-q4_K_M"`` or
    ``"BAAI/bge-reranker-base"`` (this project's own catalogue/config defaults), never
    arbitrary objects, oversized text, or an IP/filesystem-path-shaped value."""


_MAX_MODEL_ID_LEN: Final[int] = 128
# A model identifier's OWN shape (distinct from the hardware hostname/path heuristic
# below): letters/digits plus `. _ - :` (catalogue ids use `-`, engine tags use `:`/`_`,
# e.g. "qwen2.5:7b-instruct-q4_K_M"), and AT MOST ONE `/` (Hugging-Face-style
# "org/model", e.g. "BAAI/bge-reranker-base") -- never more than one, never leading, never
# trailing (the required non-empty segment on each side of the optional `/` already rules
# those out structurally).
_MODEL_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_.:-]+(?:/[A-Za-z0-9_.:-]+)?")


def _looks_like_network_address_or_path(value: str) -> bool:
    if "/" in value or "\\" in value:
        return True
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return True
    return bool(_HOSTNAME_LIKE_RE.fullmatch(value))


def _validate_short_plain_string(
    label: str, value: Any, error_cls: type[ValueError] = DisallowedHardwareValueError
) -> None:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(f"{label} must be a non-empty string, got {value!r}")
    if len(value) > _MAX_STRING_VALUE_LEN:
        raise error_cls(f"{label} exceeds the maximum length of {_MAX_STRING_VALUE_LEN} characters")
    if _looks_like_network_address_or_path(value):
        raise error_cls(
            f"{label} looks like a hostname, IP address or filesystem path, not a plain"
            " hardware-fact string"
        )


def _validate_bounded_number(key: str, value: Any) -> None:
    # `bool` is a subclass of `int` in Python -- `isinstance(True, int)` is `True` -- so a
    # bool must be rejected explicitly, before the general numeric-type check.
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise DisallowedHardwareValueError(f"{key!r} must be a number, got {value!r}")
    if isinstance(value, float) and not math.isfinite(value):
        raise DisallowedHardwareValueError(f"{key!r} must be a finite number, got {value!r}")
    low, high = _BOUNDED_NUMBER_HARDWARE_KEYS[key]
    if not (low <= value <= high):
        raise DisallowedHardwareValueError(
            f"{key!r}={value!r} is outside the allowed range [{low}, {high}]"
        )


def _validate_hardware(hardware: dict[str, Any]) -> None:
    unknown = set(hardware) - _ALLOWED_HARDWARE_KEYS
    if unknown:
        raise DisallowedHardwareKeyError(
            f"hardware key(s) not allow-listed: {sorted(unknown)};"
            f" allowed: {sorted(_ALLOWED_HARDWARE_KEYS)}"
        )
    for key, value in hardware.items():
        if key in _SHORT_PLAIN_STRING_HARDWARE_KEYS:
            _validate_short_plain_string(f"hardware[{key!r}]", value)
        else:
            _validate_bounded_number(key, value)


def _validate_model_entry(entry: Any) -> None:
    if not isinstance(entry, str) or not entry:
        raise InvalidModelEntryError(f"a models entry must be a non-empty string, got {entry!r}")
    if len(entry) > _MAX_MODEL_ID_LEN:
        raise InvalidModelEntryError(
            f"a models entry exceeds the maximum length of {_MAX_MODEL_ID_LEN} characters"
        )
    if entry.startswith((".", "/")) or ".." in entry or "\\" in entry:
        raise InvalidModelEntryError(f"a models entry is not a well-formed model id: {entry!r}")
    try:
        ipaddress.ip_address(entry)
    except ValueError:
        pass
    else:
        raise InvalidModelEntryError(f"a models entry looks like an IP address: {entry!r}")
    if not _MODEL_ID_RE.fullmatch(entry):
        raise InvalidModelEntryError(f"a models entry is not a well-formed model id: {entry!r}")


def _validate_models(models: list[str]) -> None:
    for entry in models:
        _validate_model_entry(entry)


@dataclass(frozen=True)
class RoleHeartbeat:
    instance_id: uuid.UUID
    role: Role
    version: str
    models: list[str]
    hardware: dict[str, Any]
    started_at: dt.datetime
    last_seen_at: dt.datetime


def _row_to_heartbeat(row: Any) -> RoleHeartbeat:
    instance_id, role, version, models, hardware, started_at, last_seen_at = row
    return RoleHeartbeat(
        instance_id=instance_id,
        role=role,
        version=version,
        models=list(models) if isinstance(models, list) else json.loads(models),
        hardware=dict(hardware) if isinstance(hardware, dict) else json.loads(hardware),
        started_at=started_at,
        last_seen_at=last_seen_at,
    )


def record_heartbeat(
    session: Session,
    instance_id: uuid.UUID,
    role: Role,
    version: str,
    models: list[str],
    hardware: dict[str, Any],
) -> None:
    """Upserts this instance's row: a fresh ``INSERT`` the first time this ``instance_id``
    heartbeats (a new process start -- see this module's docstring: an ``instance_id`` is
    never reused across a restart), then an ``UPDATE`` of the volatile columns
    (``models``/``hardware`` can legitimately change across the process's own lifetime,
    e.g. a model reload) and ``last_seen_at`` on every later tick. One statement, so two
    concurrent heartbeats for two DIFFERENT instances never race each other; the same
    instance only ever heartbeats from its own single process, so no lock is needed either.

    Validates ``hardware``'s keys and values against a fixed allow-list/shape, and every
    ``models`` entry against its own model-identifier shape, BEFORE issuing any SQL -- a
    caller never pays for a half-written row on a rejected payload.

    Does **not** commit: the caller owns the transaction boundary, same as every other
    plain data-access helper in this module (``active_roles`` never commits either); a
    periodic-tick caller decides for itself when to commit its own session."""
    _validate_hardware(hardware)
    _validate_models(models)
    session.execute(
        text(
            """
            INSERT INTO role_heartbeats
                (instance_id, role, version, models, hardware, started_at, last_seen_at)
            VALUES (:instance_id, :role, :version, :models, :hardware, now(), now())
            ON CONFLICT (instance_id) DO UPDATE SET
                role = EXCLUDED.role,
                version = EXCLUDED.version,
                models = EXCLUDED.models,
                hardware = EXCLUDED.hardware,
                last_seen_at = now()
            """
        ),
        {
            "instance_id": instance_id,
            "role": role,
            "version": version,
            "models": json.dumps(models),
            "hardware": json.dumps(hardware),
        },
    )


def active_roles(session: Session, stale_after: dt.timedelta) -> list[RoleHeartbeat]:
    """Every instance whose ``last_seen_at`` is within ``stale_after`` of now -- a process
    that stopped heartbeating (crashed, or was scaled down) simply ages out of this list on
    its own; nothing deletes its row (see migration 0028's docstring).

    ``stale_after`` must be positive: zero or a negative window would silently return an
    empty list (or rows from the future), hiding a caller bug as "no instances running"."""
    if stale_after <= dt.timedelta(0):
        raise ValueError(f"stale_after must be positive, got {stale_after!r}")
    rows = session.execute(
        text(
            """
            SELECT instance_id, role, version, models, hardware, started_at, last_seen_at
            FROM role_heartbeats
            WHERE last_seen_at > now() - make_interval(secs => :stale_after_seconds)
            ORDER BY role, started_at
            """
        ),
        {"stale_after_seconds": stale_after.total_seconds()},
    ).all()
    return [_row_to_heartbeat(row) for row in rows]
