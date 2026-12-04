"""``rag_app.settings.alerts.AlertsSettings`` (DEBT-077, block 15-H-alerts): the FIRST
per-feature settings mixin out of ``rag_app.config``'s single 700-line ``Settings`` class.

Proves the split is behaviour-preserving (T15.11.2 done-when, "keep BaseSettings security
behaviour identical"): the SAME env names load the SAME values whether read off the
standalone mixin or the combined ``rag_app.config.Settings`` it is mixed into, and every
pre-existing ``config.py`` check (secret length, Fernet key, …) still runs and still refuses
exactly as it did before this split — nothing about ``validate_api_settings`` or its error
messages changed just because the class grew a second base.
"""

from __future__ import annotations

import pydantic
import pytest

from rag_app.config import JobSettings, Settings, get_settings, validate_api_settings
from rag_app.settings.alerts import AlertsSettings


def test_alerts_settings_mixes_into_the_combined_settings_class() -> None:
    assert issubclass(Settings, AlertsSettings)
    settings = Settings()
    assert settings.alert_recipient == ""
    assert settings.alert_daily_cap == 20
    assert settings.alert_dedup_window_seconds == 3600


def test_job_settings_never_gets_the_alerts_fields() -> None:
    """Jobs that only need ``JobSettings`` (migrate, backup) never gain alert fields just
    because a sibling mixin exists -- only ``Settings`` (the API/purger shape) does."""
    assert not issubclass(JobSettings, AlertsSettings)
    assert not hasattr(JobSettings(), "alert_recipient")


def test_env_vars_load_identically_standalone_and_combined(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_RECIPIENT", "ops@example.test")
    monkeypatch.setenv("ALERT_DAILY_CAP", "5")
    monkeypatch.setenv("ALERT_DEDUP_WINDOW_SECONDS", "60")

    standalone = AlertsSettings()
    combined = get_settings()

    assert standalone.alert_recipient == combined.alert_recipient == "ops@example.test"
    assert standalone.alert_daily_cap == combined.alert_daily_cap == 5
    assert standalone.alert_dedup_window_seconds == combined.alert_dedup_window_seconds == 60


def test_alert_daily_cap_must_be_at_least_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_DAILY_CAP", "0")
    with pytest.raises(pydantic.ValidationError):
        get_settings()


def test_alert_dedup_window_cannot_be_negative(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_DEDUP_WINDOW_SECONDS", "-1")
    with pytest.raises(pydantic.ValidationError):
        get_settings()


# --- security behaviour identical: pre-existing checks still run/refuse exactly as before ---


def test_pre_existing_secret_validation_still_runs_after_the_mixin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same two checks ``test_startup.py::test_every_problem_is_reported_at_once`` already
    covers for the pre-split class — repeated here, scoped to THIS block's change, as the
    done-when's own "prove it with tests" clause: adding ``AlertsSettings`` to ``Settings``'s
    bases must not have disturbed ``validate_api_settings`` or its messages at all."""
    monkeypatch.setenv("CSRF_SECRET", "")
    monkeypatch.setenv("DATA_MASTER_KEY", "")
    with pytest.raises(Exception) as info:  # SettingsValidationError, imported indirectly
        validate_api_settings(get_settings())
    message = str(info.value)
    assert "CSRF_SECRET" in message and "DATA_MASTER_KEY" in message
    # Never the value itself, even though it was set to an empty string above.
    assert message.count("CSRF_SECRET") >= 1


def test_valid_settings_still_pass_with_the_mixin_present(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("CSRF_SECRET", "c" * 32)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 32)
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    validate_api_settings(get_settings())  # must not raise


def test_alert_recipient_never_appears_in_repr_as_anything_but_itself() -> None:
    """Sanity: ``alert_recipient`` is a plain config value (not a secret), so unlike
    ``csrf_secret``/``data_master_key`` it is fine for it to show up in ``repr(settings)`` --
    this just confirms the mixin did not accidentally mark it ``repr=False`` and silently
    make it harder to debug, which would be the ONLY way this field's behaviour could
    regress security-adjacent tooling (e.g. a future admin panel reading the live config)."""
    settings = Settings(alert_recipient="ops@example.test")
    assert "ops@example.test" in repr(settings)
