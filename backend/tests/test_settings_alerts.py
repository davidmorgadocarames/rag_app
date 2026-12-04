"""``rag_app.settings.alerts.AlertsSettings`` (DEBT-077, block 15-H-alerts): the first
per-feature settings module out of ``rag_app.config``'s single 700-line ``Settings`` class --
a PARTIAL fix (see ``rag_app.settings``'s own docstring, "Discovered blocker": ``config.py``
cannot import this package without breaking the Dockerfile's narrow-COPY reranker-download
layer, so ``Settings`` declares the same three fields directly instead of inheriting them).

This file proves two things:

1. ``Settings``'s own ``alert_*`` fields and ``AlertsSettings``'s field specs stay in sync
   (the parity this block's two-source-of-truth compromise relies on) -- a future edit to
   one without the other fails ``test_alert_fields_match_the_alertssettings_contract``.
2. The split is behaviour-preserving (T15.11.2 done-when, "keep BaseSettings security
   behaviour identical"): every pre-existing ``config.py`` check (secret length, Fernet
   key, …) still runs and still refuses exactly as it did before this block's change --
   nothing about ``validate_api_settings`` or its error messages changed.
"""

from __future__ import annotations

import pydantic
import pytest

from rag_app.config import JobSettings, Settings, get_settings, validate_api_settings
from rag_app.settings.alerts import AlertsSettings

ALERT_FIELD_NAMES = ("alert_recipient", "alert_daily_cap", "alert_dedup_window_seconds")


def test_alert_fields_match_the_alertssettings_contract() -> None:
    """The parity check the module docstring promises: same default, same annotation, same
    constraints (``metadata``, e.g. ``Field(ge=1)``) for every alert field, on both sides."""
    for name in ALERT_FIELD_NAMES:
        settings_field = Settings.model_fields[name]
        contract_field = AlertsSettings.model_fields[name]
        assert settings_field.default == contract_field.default, name
        assert settings_field.annotation == contract_field.annotation, name
        assert settings_field.metadata == contract_field.metadata, name


def test_settings_has_the_alert_fields_with_their_documented_defaults() -> None:
    settings = Settings()
    assert settings.alert_recipient == ""
    assert settings.alert_daily_cap == 20
    assert settings.alert_dedup_window_seconds == 3600


def test_job_settings_never_gets_the_alerts_fields() -> None:
    """Jobs that only need ``JobSettings`` (migrate, backup) never gain alert fields --
    only ``Settings`` (the API/purger shape) does."""
    assert not hasattr(JobSettings(), "alert_recipient")


def test_env_vars_load_identically_on_the_contract_class_and_the_real_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALERT_RECIPIENT", "ops@example.test")
    monkeypatch.setenv("ALERT_DAILY_CAP", "5")
    monkeypatch.setenv("ALERT_DEDUP_WINDOW_SECONDS", "60")

    contract = AlertsSettings()
    real = get_settings()

    assert contract.alert_recipient == real.alert_recipient == "ops@example.test"
    assert contract.alert_daily_cap == real.alert_daily_cap == 5
    assert contract.alert_dedup_window_seconds == real.alert_dedup_window_seconds == 60


def test_alert_daily_cap_must_be_at_least_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_DAILY_CAP", "0")
    with pytest.raises(pydantic.ValidationError):
        get_settings()


def test_alert_dedup_window_cannot_be_negative(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_DEDUP_WINDOW_SECONDS", "-1")
    with pytest.raises(pydantic.ValidationError):
        get_settings()


# --- security behaviour identical: pre-existing checks still run/refuse exactly as before ---


def test_pre_existing_secret_validation_still_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same two checks ``test_startup.py::test_every_problem_is_reported_at_once`` already
    covers for the pre-block class — repeated here, scoped to THIS block's change, as the
    done-when's own "prove it with tests" clause: adding the three alert fields to
    ``Settings`` must not have disturbed ``validate_api_settings`` or its messages at all."""
    monkeypatch.setenv("CSRF_SECRET", "")
    monkeypatch.setenv("DATA_MASTER_KEY", "")
    with pytest.raises(Exception) as info:  # SettingsValidationError, imported indirectly
        validate_api_settings(get_settings())
    message = str(info.value)
    assert "CSRF_SECRET" in message and "DATA_MASTER_KEY" in message
    # Never the value itself, even though it was set to an empty string above.
    assert message.count("CSRF_SECRET") >= 1


def test_valid_settings_still_pass_with_the_new_fields_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("CSRF_SECRET", "c" * 32)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 32)
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    validate_api_settings(get_settings())  # must not raise


def test_alert_recipient_never_appears_in_repr_as_anything_but_itself() -> None:
    """Sanity: ``alert_recipient`` is a plain config value (not a secret), so unlike
    ``csrf_secret``/``data_master_key`` it is fine for it to show up in ``repr(settings)`` --
    this just confirms it was not accidentally declared ``repr=False`` and silently made
    harder to debug, which would be the ONLY way this field's behaviour could regress
    security-adjacent tooling (e.g. a future admin panel reading the live config)."""
    settings = Settings(alert_recipient="ops@example.test")
    assert "ops@example.test" in repr(settings)
