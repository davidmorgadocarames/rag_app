"""Engine and session factory built from application settings."""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from rag_app.config import get_job_settings


def make_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine from settings (or an explicit URL).

    Only the database URL is read (``JobSettings``), so Jobs build engines without the
    API's secrets (T11.2.2).

    ``hide_parameters``: a database error (e.g. a unique violation on ``users.email``) never
    renders the bound values into its message, so tracebacks in the logs carry no e-mail
    address, token hash or ciphertext (T11.2.15).

    T15.14.2 fix round 5: ``DB_POOL_SIZE``/``DB_MAX_OVERFLOW`` are read straight from the
    environment (never added to ``JobSettings``/``Settings`` -- ``test_job_settings_have_no_
    api_secrets`` deliberately pins ``JobSettings`` to its minimal, exact field set, and these
    two are a gate-only pool-sizing knob, not a Job/API setting). Unset everywhere except
    `scripts/gate.sh`'s own native e2e backend (every existing deployment, incl. Azure) ->
    no pool kwarg is passed to ``create_engine`` at all, so SQLAlchemy's own QueuePool
    defaults (size 5 / max_overflow 10) are exactly what every caller already got before this
    change (proven by ``test_db.py``). Found as the real cause of a cascading e2e failure:
    the one native backend process serves every concurrent Playwright worker in `step_e2e`
    (13 spec files today) -- under real concurrent admin/login/MFA traffic that pool of 15
    connections ran out (``sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 10
    reached``), and every later request needing a connection then queued behind a 30s
    ``pool_timeout`` and failed, cascading into the broad "/chat -> /login" pattern seen
    across unrelated specs.
    """
    url = database_url or get_job_settings().database_url
    pool_kwargs: dict[str, int] = {}
    pool_size = os.environ.get("DB_POOL_SIZE")
    if pool_size is not None:
        pool_kwargs["pool_size"] = int(pool_size)
    max_overflow = os.environ.get("DB_MAX_OVERFLOW")
    if max_overflow is not None:
        pool_kwargs["max_overflow"] = int(max_overflow)
    return create_engine(url, future=True, hide_parameters=True, **pool_kwargs)


def make_session_factory(engine: Engine | None = None) -> sessionmaker[Session]:
    """Create a session factory bound to an engine."""
    return sessionmaker(bind=engine or make_engine(), expire_on_commit=False)
