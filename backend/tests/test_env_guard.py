"""ENV setting and the fail-closed start-up guard for development-only flags (T11.0.10);
the registry is derived from field metadata, with a name-based backstop (DA-C-5)."""

from __future__ import annotations

from typing import Annotated, Optional

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pydantic import StrictBool, ValidationError

from rag_app.api.app import create_app
from rag_app.config import (
    DEV_ONLY_MARK,
    DEV_ONLY_NAME,
    DevOnlyFlagInProdError,
    Settings,
    check_dev_only_flags,
    dev_only_flag,
    dev_only_flags,
)


class _SettingsWithDummyFlag(Settings):
    """Settings plus a stand-in for a future dev-only feature (fake LLM, lab, …). The name
    does not look dev-only, so only the declaration makes it one."""

    sandbox_feature: bool = dev_only_flag("stand-in for a future development-only feature")


class _SettingsWithUndeclaredFlag(Settings):
    """A future dev flag whose author forgot `dev_only_flag`."""

    fake_llm: bool = False


@pytest.fixture(autouse=True)
def _no_env_from_outside(monkeypatch: pytest.MonkeyPatch) -> None:
    # Tests decide ENV themselves; the developer's shell or .env must not leak in.
    for name in ("ENV", "SANDBOX_FEATURE", "FAKE_LLM", "DEFENCE_LAB", "LAB_ENABLED"):
        monkeypatch.delenv(name, raising=False)


def test_env_defaults_to_prod_without_env_or_env_file() -> None:
    assert Settings(_env_file=None).env == "prod"


def test_env_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    assert Settings(_env_file=None).env == "dev"


def test_unknown_env_value_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_dummy_dev_flag_with_prod_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SANDBOX_FEATURE", "true")
    settings = _SettingsWithDummyFlag(_env_file=None)
    assert settings.env == "prod"
    with pytest.raises(DevOnlyFlagInProdError, match="sandbox_feature"):
        check_dev_only_flags(settings)  # registry derived from the declaration


def test_dummy_dev_flag_is_allowed_with_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SANDBOX_FEATURE", "true")
    check_dev_only_flags(_SettingsWithDummyFlag(_env_file=None))


def test_prod_without_dev_flags_starts() -> None:
    check_dev_only_flags(_SettingsWithDummyFlag(_env_file=None))


def test_the_registry_is_derived_from_the_field_declarations() -> None:
    # 13-D (T13.3.1) was the first dev-only flag to land; T15.9.1 (15-G1) added the second
    # real one, `auth_allow_open_signup` -- inherited by every `Settings` subclass, including
    # this test's own stand-in.
    assert dev_only_flags(_SettingsWithDummyFlag) == [
        "auth_allow_open_signup",
        "lab_enabled",
        "sandbox_feature",
    ]
    assert dev_only_flags(Settings) == ["auth_allow_open_signup", "lab_enabled"]


def test_lab_enabled_with_prod_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    """T13.3.1: the real field, not a stand-in -- ``ENV=prod`` (the default) refuses to start
    with the defence lab on."""
    monkeypatch.setenv("LAB_ENABLED", "true")
    settings = Settings(_env_file=None)
    assert settings.env == "prod"
    assert settings.lab_enabled is True
    with pytest.raises(DevOnlyFlagInProdError, match="lab_enabled"):
        check_dev_only_flags(settings)


def test_lab_enabled_is_allowed_with_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("LAB_ENABLED", "true")
    check_dev_only_flags(Settings(_env_file=None))


def test_an_undeclared_flag_with_a_dev_only_name_is_still_refused_in_prod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Backstop: forgetting `dev_only_flag` on e.g. `fake_llm` cannot open it in prod."""
    monkeypatch.setenv("FAKE_LLM", "true")
    # 13-D's `lab_enabled` and 15-G1's `auth_allow_open_signup` are both real fields on
    # `Settings` itself, so every subclass inherits them too (`dev_only_flags` reads
    # `model_fields`, which includes inherited ones).
    assert dev_only_flags(_SettingsWithUndeclaredFlag) == [
        "auth_allow_open_signup",
        "fake_llm",
        "lab_enabled",
    ]
    with pytest.raises(DevOnlyFlagInProdError, match="fake_llm"):
        check_dev_only_flags(_SettingsWithUndeclaredFlag(_env_file=None))


class _SettingsWithWrappedBools(Settings):
    """DA-C2-4: undeclared dev-named flags typed as bool wrappers, plus non-bool look-alikes."""

    fake_llm: bool | None = None
    defence_lab: Optional[bool] = None  # noqa: UP007 - the typing spelling is the point
    data_explorer: StrictBool = False
    debug_endpoints: Annotated[bool | None, "doc"] = None
    demo_label: str = "x"  # dev-looking name, but not a switch
    mock_count: int | None = None


def test_bool_wrappers_with_a_dev_only_name_are_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    # 13-D's real `lab_enabled` field and 15-G1's `auth_allow_open_signup` are inherited too
    # (see the comment above on the undeclared-flag test).
    assert dev_only_flags(_SettingsWithWrappedBools) == [
        "auth_allow_open_signup",
        "data_explorer",
        "debug_endpoints",
        "defence_lab",
        "fake_llm",
        "lab_enabled",
    ]
    monkeypatch.setenv("DEFENCE_LAB", "true")
    with pytest.raises(DevOnlyFlagInProdError, match="defence_lab"):
        check_dev_only_flags(_SettingsWithWrappedBools(_env_file=None))


@pytest.mark.parametrize(
    ("name", "looks_dev_only"),
    [
        ("fake_llm", True),
        ("defence_lab", True),
        ("data_explorer", True),
        ("code_fix_enabled", True),
        ("debug_endpoints", True),
        ("mock_embeddings", True),
        ("require_email_verification", False),
        ("device_name", False),
        ("develop", False),
    ],
)
def test_dev_only_name_pattern(name: str, looks_dev_only: bool) -> None:
    assert (DEV_ONLY_NAME.search(name) is not None) is looks_dev_only


def test_every_settings_field_that_looks_dev_only_is_declared_dev_only() -> None:
    """Fails when a field NAMED like a dev feature is added without `dev_only_flag`, and when
    a declared one is not a bool that defaults to off."""
    for name, field in Settings.model_fields.items():
        extra = field.json_schema_extra
        declared = isinstance(extra, dict) and extra.get(DEV_ONLY_MARK) is True
        if DEV_ONLY_NAME.search(name):
            assert declared, f"{name} looks development-only: declare it with dev_only_flag()"
        if declared:
            assert field.annotation is bool and field.default is False, name


def _valid(settings_cls: type[Settings]) -> Settings:
    """Settings that pass the fail-fast validation (T11.2.2), so the dev-flag guard is what
    the lifespan tests exercise."""
    return settings_cls(
        _env_file=None,
        database_url="postgresql+psycopg://u:p@127.0.0.1:15432/lifespan_unit",
        jwt_secret="j" * 40,
        csrf_secret="c" * 40,
        lockout_hmac_secret="l" * 40,
        audit_chain_hmac_secret="a" * 40,
        client_ip_hmac_keys="k" * 32,
        data_master_key=Fernet.generate_key().decode(),
        auth_mode="enterprise",  # T15.9.1: no default with ENV=prod
    )


@pytest.fixture()
def _no_fingerprint_db(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unit tests: the fingerprint check needs a database (tested in test_startup_db.py).
    monkeypatch.setattr("rag_app.api.app.check_master_key_fingerprint", lambda *_a: "match")


@pytest.fixture()
def _no_reranker_warmup(monkeypatch: pytest.MonkeyPatch) -> None:
    # T11.4.1: the lifespan warms up the real (heavy, downloaded) cross-encoder — unit tests
    # stub it so a successful lifespan here never loads it.
    class _Stub:
        def warm_up(self) -> None:
            return None

    monkeypatch.setattr("rag_app.api.app.reranking.get_shared_reranker", lambda: _Stub())


@pytest.fixture()
def _no_block_ip_cache_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """F111 (DEBT-104 fix): same shape as `_no_fingerprint_db`/`_no_reranker_warmup` above --
    `load_block_ip_cache_at_startup` (`rag_app.api.deps`, called from `lifespan` right after
    `startup_checks`) is unit-tested directly in `test_block_ip_enforce.py` (which monkeypatches
    `get_session_factory` to avoid a real engine); stubbing `get_session_factory`/pinning
    `DATABASE_URL` here instead would NOT be enough, because `get_session_factory` caches its
    sessionmaker in a process-wide `rag_app.api.deps._session_factory` singleton -- once an
    EARLIER, alphabetically-preceding test file in the same `pytest -m "not db"` run has built
    it for real (while the gate stack's own `DATABASE_URL` was ambient and reachable, exported
    by `scripts/gate.sh`'s `stack_up` before the `pytest` step even starts), it stays bound to
    that real engine for the rest of the process -- a later `monkeypatch.setenv("DATABASE_URL",
    ...)` in THIS test cannot retroactively change an already-built `Engine`'s connection
    (reproduced for real: F111). Stubbing the call itself, like the two fixtures above, sidesteps
    that cache entirely and keeps this test's only job (the registry lifespan task actually
    runs) unaffected."""
    monkeypatch.setattr("rag_app.api.app.load_block_ip_cache_at_startup", lambda: None)


@pytest.mark.usefixtures("_no_fingerprint_db")
def test_api_lifespan_refuses_to_start_with_a_dev_flag_in_prod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The guard runs at API start-up: the app never serves with a dev-only flag in prod."""
    monkeypatch.setenv("SANDBOX_FEATURE", "true")
    settings = _valid(_SettingsWithDummyFlag)
    monkeypatch.setattr("rag_app.api.app.get_settings", lambda: settings)
    with pytest.raises(DevOnlyFlagInProdError), TestClient(create_app()):
        pass


@pytest.mark.usefixtures("_no_fingerprint_db", "_no_reranker_warmup", "_no_block_ip_cache_load")
def test_api_lifespan_starts_with_the_real_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _valid(Settings)
    monkeypatch.setattr("rag_app.api.app.get_settings", lambda: settings)
    with TestClient(create_app()) as client:
        assert client.get("/health").status_code == 200
