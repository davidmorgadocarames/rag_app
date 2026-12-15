"""Access-mode setting (T15.10.3, DEC-078, DEBT-077) — see ``rag_app.settings``'s own
docstring for the migration path. Unlike ``AlertsSettings`` (the first, PARTIAL example),
this mixin is actually inherited by ``rag_app.config.Settings`` (DEBT-077 option A landed in
this same block — the Dockerfile narrow-COPY + ``test_backend_image.py`` allow-list were
extended to let ``config.py`` import ``rag_app.settings.*``), so there is no duplicated field
and no parity test to keep in sync here.
"""

from __future__ import annotations

from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AuthModeSettings(BaseSettings):
    """One setting, ``AUTH_MODE``: ``enterprise`` (accounts are admin-created only) or
    ``invite`` (also allows registration through a one-time, expiring invite link, 15-G2).
    No production default — ``validate_api_settings`` requires ``ENV=prod`` to set it
    explicitly; ``enterprise`` only fills in a dev/test-friendly default. An unknown value is
    rejected by pydantic's own ``Literal`` type the instant ``Settings()`` is constructed, in
    every environment.

    DEC-078 (2026-12-03, T15.10.3): this value was RENAMED from ``demo`` to ``invite`` — the
    old value is refused below with a clear, dedicated message (never silently accepted, and
    never only pydantic's generic "input should be 'enterprise' or 'invite'" Literal error),
    so an operator upgrading an old ``backend/.env``/deployment config finds out exactly why
    and what to change."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    auth_mode: Literal["enterprise", "invite"] = "enterprise"

    @field_validator("auth_mode", mode="before")
    @classmethod
    def _reject_the_renamed_demo_value(cls, v: object) -> object:
        """Runs BEFORE the ``Literal`` coercion, so ``demo`` never reaches pydantic's generic
        "not a valid value" error — it gets this specific, actionable one instead.

        DA-15-invite-1 (low): compares case/whitespace-insensitively (``AUTH_MODE=Demo`` or
        ``" demo "`` in an old deployment config is a plausible typo, not a deliberate new
        value) so it still gets the dedicated rename message instead of falling through to
        the generic Literal error."""
        if isinstance(v, str) and v.strip().lower() == "demo":
            raise ValueError(
                "AUTH_MODE=demo was renamed to AUTH_MODE=invite (DEC-078) -- 'demo' is no"
                " longer a valid value; update your configuration."
            )
        return v
