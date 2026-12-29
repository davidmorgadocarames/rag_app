"""Role capability setting (T16.8.1a, block 16b-roles-be): ``ROLE=api|worker|all``.

One image runs in one of three capability modes, chosen by a plain environment variable
(``ROLE``), never by an "am I on Azure/k8s/Docker" branch -- the SAME code path handles
every deployment target (X12). ``all`` is the default: a single small Docker install (or
any process that does not set ``ROLE`` at all) runs both the HTTP API and the background
job worker loop in the one process, exactly like today, so leaving the variable unset is
never a behaviour change for an existing install.

``api`` mounts the HTTP app only (no ``rag_app.jobs.worker.run_worker_loop`` call -- chat
generation and other job kinds are only ever claimed by a ``worker``/``all`` instance).
``worker`` runs only the job loop, no HTTP app -- used for the dedicated worker process/
Deployment (16b-roles-k8s).
"""

from __future__ import annotations

import os
from typing import Final, Literal

Role = Literal["api", "worker", "all"]

_VALID_ROLES: Final[frozenset[str]] = frozenset({"api", "worker", "all"})
_DEFAULT_ROLE: Final[Role] = "all"
_ENV_VAR: Final[str] = "ROLE"


class InvalidRoleError(ValueError):
    """Raised when ``ROLE`` is set to anything other than ``api``, ``worker`` or ``all``."""


def get_role(env: dict[str, str] | None = None) -> Role:
    """Reads and validates the ``ROLE`` env var. Unset or empty -> ``"all"`` (the previous,
    only behaviour, kept as the default so nothing changes for an install that never sets
    this variable). Any other value raises :class:`InvalidRoleError` -- fail fast at
    startup rather than silently running the wrong capability set."""
    source = env if env is not None else os.environ
    raw = source.get(_ENV_VAR, "").strip()
    if not raw:
        return _DEFAULT_ROLE
    if raw not in _VALID_ROLES:
        raise InvalidRoleError(f"invalid {_ENV_VAR}={raw!r}: must be one of {sorted(_VALID_ROLES)}")
    return raw  # type: ignore[return-value]  # narrowed by the membership check above


def runs_api(role: Role) -> bool:
    """Whether this process mounts the HTTP app."""
    return role in ("api", "all")


def runs_worker(role: Role) -> bool:
    """Whether this process runs the background job worker loop."""
    return role in ("worker", "all")
