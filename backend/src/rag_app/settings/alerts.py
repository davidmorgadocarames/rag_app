"""Security-alert settings mixin (T15.11.2, DEBT-077) — see ``rag_app.settings``'s own
docstring for the migration path this is the first example of.

Sender identity is NOT duplicated here: a security alert e-mail reuses the existing
``SMTP_*``/``SMTP_FROM`` settings (``rag_app.config.Settings``, unchanged) — the sender is
"whatever SMTP relay this deployment is already configured with" (the Azure project's ACS
SMTP sender on Azure, the local operator's own SMTP from the installer elsewhere), exactly
like every other transactional e-mail this app sends (verification, password reset, …). Only
the RECIPIENT and the dedup/cap knobs are new, alert-specific settings.
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AlertsSettings(BaseSettings):
    """Mixed into ``rag_app.config.Settings`` — never instantiated on its own in the app
    (only in this module's own tests, to prove the mixin behaves identically alone and
    combined)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Empty = alerts disabled (no-op: rag_app.alerts.process_pending_alerts logs once and
    # returns without touching the database) — the same "empty = no-op" contract
    # SMTP_HOST already uses (rag_app.emailer), never a crash on a fresh install.
    alert_recipient: str = ""

    # Global cap: at most this many alert e-mails SENT (not occurrences recorded) per UTC
    # day, across every alert kind together — same "global, not per-key" shape as
    # DAILY_ANSWER_CAP/NEW_ACCOUNT_DAILY_CAP (rag_app.config), enforced by
    # rag_app.alerts.service's atomic reserve-under-WHERE upsert (X10), never a
    # SELECT-then-UPDATE. Must be >= 1 (there is no "0 = off" shape here: an operator who
    # wants alerts off entirely just leaves ALERT_RECIPIENT empty).
    alert_daily_cap: int = Field(default=20, ge=1)

    # A dedup_key with a pending occurrence is not re-sent until this many seconds have
    # passed since its last send — collapses a storm (many occurrences of the SAME kind in
    # a short window) into one e-mail. Default 3600 (1 hour) matches the hourly purge Job
    # cadence this is processed from (rag_app.purger.Purger._run_locked).
    alert_dedup_window_seconds: int = Field(default=3600, ge=0)
