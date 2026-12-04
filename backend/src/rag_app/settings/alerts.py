"""Security-alert settings — the TARGET shape (T15.11.2, DEBT-077) — see
``rag_app.settings``'s own docstring for the migration path this is the first (partial)
example of.

**Not actually mixed into ``rag_app.config.Settings`` yet.** The intended design — ``Settings``
inheriting from this mixin — turned out to be blocked by a PRE-EXISTING constraint this block
discovered: ``backend/Dockerfile``'s reranker-download layer does a narrow ``COPY`` of only
``rag_app/__init__.py`` + ``rag_app/config.py`` (DA-11bC-1) before the rest of ``src/`` exists
on disk, and ``test_backend_image.py::test_config_module_does_not_import_other_rag_app_modules``
enforces that ``config.py`` imports NOTHING else from ``rag_app`` — so ``config.py`` cannot
import this module. Instead, ``rag_app.config.Settings`` declares the SAME three fields
directly (see its own DEBT-077 comment), and
``test_settings_alerts.py::test_alert_fields_match_the_alertssettings_contract`` keeps the two
declarations in sync by comparing field specs, never by inheritance. A follow-up block can
switch ``Settings`` to actually inherit from this class once it ALSO extends the Dockerfile's
narrow COPY (and this test's allow-list) to include ``rag_app/settings/`` — tiny, dependency-free
(pydantic/pydantic_settings only, exactly like ``config.py`` itself) leaf modules that would not
meaningfully change that layer's cache-invalidation frequency. See
``status/blocks/15-H-alerts.md`` for the recorded follow-up.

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
    """The target contract ``rag_app.config.Settings``'s own three alert fields must stay
    in sync with (see this module's docstring for why it is not literal inheritance yet) —
    never instantiated in the running app itself, only in tests."""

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
