"""Fail-fast settings validation in the API lifespan only; Jobs use JobSettings (T11.2.2);
master-key fingerprint helper (T11.2.4, unit part — the DB part is test_startup_db.py)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.config import (
    DEV_DATABASE_URL,
    JobSettings,
    Settings,
    SettingsValidationError,
    get_job_settings,
    validate_api_settings,
)
from rag_app.keycheck import fingerprint

BACKEND = Path(__file__).resolve().parents[1]
# T15.2.5: JWT_SECRET removed -- it is no longer read, validated or cleared by anything
# here (Settings has no such field any more).
SECRET_ENV = ("DATA_MASTER_KEY", "DATABASE_URL", "ENV")
GOOD_URL = "postgresql+psycopg://user:pw-not-echoed@127.0.0.1:15432/startup_unit"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in SECRET_ENV:
        monkeypatch.delenv(name, raising=False)


def _settings(**overrides: str) -> Settings:
    values = {
        "database_url": GOOD_URL,
        "csrf_secret": "c" * 32,
        "lockout_hmac_secret": "l" * 32,
        "audit_chain_hmac_secret": "a" * 32,
        "client_ip_hmac_keys": "k" * 32,
        "data_master_key": Fernet.generate_key().decode(),
        "auth_mode": "enterprise",  # T15.9.1: no default with ENV=prod (this helper's default)
        # T15.9.1: pinned explicitly (a kwarg always outranks the ambient env var) -- the
        # whole suite's AUTH_ALLOW_OPEN_SIGNUP=true default (conftest.py, for register-based
        # tests) must never leak into THIS helper's prod-settings construction and trip
        # check_dev_only_flags for tests that have nothing to do with registration.
        "auth_allow_open_signup": False,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def test_valid_settings_pass() -> None:
    validate_api_settings(_settings())


def test_jwt_secret_is_not_a_setting_at_all() -> None:
    """T15.2.5: passing it is silently ignored (``extra="ignore"``, same as any other
    unknown kwarg) -- there is no field, and nothing in ``validate_api_settings`` looks for
    one any more."""
    settings = _settings(jwt_secret="whatever")  # type: ignore[call-arg]
    assert not hasattr(settings, "jwt_secret")
    validate_api_settings(settings)  # still valid: the extra kwarg changed nothing


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"csrf_secret": "short-secret-value"}, "CSRF_SECRET must be at least 32 characters"),
        ({"csrf_secret": ""}, "CSRF_SECRET must be at least 32 characters"),
        (
            {"lockout_hmac_secret": "short-secret-value"},
            "LOCKOUT_HMAC_SECRET must be at least 32 characters",
        ),
        ({"lockout_hmac_secret": ""}, "LOCKOUT_HMAC_SECRET must be at least 32 characters"),
        (
            {"audit_chain_hmac_secret": "short-secret-value"},
            "AUDIT_CHAIN_HMAC_SECRET must be at least 32 characters",
        ),
        (
            {"audit_chain_hmac_secret": ""},
            "AUDIT_CHAIN_HMAC_SECRET must be at least 32 characters",
        ),
        ({"data_master_key": "not-a-fernet-key-SECRETVALUE"}, "DATA_MASTER_KEY is not a valid"),
        ({"data_master_key": ""}, "DATA_MASTER_KEY is not a valid"),
        ({"database_url": "mysql://u:pw-not-echoed@h/db"}, "must be a PostgreSQL URL"),
        ({"database_url": "not a url pw-not-echoed"}, "DATABASE_URL is not a database URL"),
        ({"database_url": "postgresql://u:pw-not-echoed@h:5432"}, "names no database"),
        ({"database_url": "   "}, "DATABASE_URL is empty"),
    ],
)
def test_each_invalid_setting_is_named_without_its_value(
    overrides: dict[str, str], expected: str
) -> None:
    with pytest.raises(SettingsValidationError) as info:
        validate_api_settings(_settings(**overrides))
    message = str(info.value)
    assert expected in message
    for value in overrides.values():
        if value.strip():
            assert value not in message
    assert "pw-not-echoed" not in message and "SECRETVALUE" not in message


def test_every_problem_is_reported_at_once() -> None:
    with pytest.raises(SettingsValidationError) as info:
        validate_api_settings(_settings(csrf_secret="x", data_master_key="y"))
    assert "CSRF_SECRET" in str(info.value) and "DATA_MASTER_KEY" in str(info.value)


def test_client_ip_hmac_keys_required_only_with_env_prod() -> None:
    with pytest.raises(SettingsValidationError, match="CLIENT_IP_HMAC_KEYS"):
        validate_api_settings(_settings(client_ip_hmac_keys=""))
    # dev is unaffected: the feature simply stays off (connection-address fallback, no
    # security event) until it is adopted end to end (12a-C/D, T12.1.7).
    validate_api_settings(_settings(client_ip_hmac_keys="", env="dev"))


# --- T15.9.1: AUTH_MODE / NEW_ACCOUNT_DAILY_CAP (DEC-072 = E1 + D1) ------------------------


def test_auth_mode_required_only_with_env_prod(monkeypatch: pytest.MonkeyPatch) -> None:
    """``_settings()`` always passes ``auth_mode`` explicitly (its own "good defaults" bag)
    -- this test bypasses it, like ``test_prod_refuses_the_development_database_default``
    does for ``database_url``, to prove the OMITTED case fails only with ``ENV=prod``."""
    monkeypatch.delenv("AUTH_MODE", raising=False)
    prod_settings = Settings(
        _env_file=None,
        csrf_secret="c" * 32,
        lockout_hmac_secret="l" * 32,
        client_ip_hmac_keys="k" * 32,
        data_master_key=Fernet.generate_key().decode(),
        database_url=GOOD_URL,
    )
    assert "auth_mode" not in prod_settings.model_fields_set
    with pytest.raises(SettingsValidationError, match="AUTH_MODE"):
        validate_api_settings(prod_settings)
    # dev is unaffected: the dev-friendly default fills in, same pattern as
    # CLIENT_IP_HMAC_KEYS above.
    dev_settings = Settings(
        _env_file=None,
        env="dev",
        csrf_secret="c" * 32,
        lockout_hmac_secret="l" * 32,
        audit_chain_hmac_secret="a" * 32,
        data_master_key=Fernet.generate_key().decode(),
        database_url=GOOD_URL,
    )
    validate_api_settings(dev_settings)


def test_auth_mode_unknown_value_is_rejected_by_pydantic_in_every_environment() -> None:
    """Fail-fast on an unknown value happens BEFORE ``validate_api_settings`` ever runs --
    pydantic's own ``Literal`` type rejects it the moment ``Settings()`` is constructed, in
    dev just as much as in prod."""
    with pytest.raises(ValueError, match="auth_mode"):
        Settings(_env_file=None, env="dev", auth_mode="not-a-real-mode")  # type: ignore[arg-type]


def test_auth_mode_defaults_to_enterprise() -> None:
    settings = Settings(_env_file=None)
    assert settings.auth_mode == "enterprise"


# --- T15.10.3 (DEC-078): AUTH_MODE=demo was renamed to AUTH_MODE=invite --------------------


def test_auth_mode_old_demo_value_is_refused_with_a_clear_rename_message() -> None:
    """The renamed value is refused with an explicit message naming the rename -- never
    silently accepted, and never only pydantic's generic Literal error (which would just say
    "input should be 'enterprise' or 'invite'" with no hint of WHY `demo` stopped working)."""
    with pytest.raises(ValueError, match="AUTH_MODE=demo was renamed to AUTH_MODE=invite"):
        Settings(_env_file=None, env="dev", auth_mode="demo")  # type: ignore[arg-type]


def test_auth_mode_old_demo_value_from_the_environment_is_also_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same refusal through the real `AUTH_MODE` env var, not only a constructor kwarg --
    this is how it is actually set in practice (``backend/.env``, docker-compose, Azure)."""
    monkeypatch.setenv("AUTH_MODE", "demo")
    with pytest.raises(ValueError, match="AUTH_MODE=demo was renamed to AUTH_MODE=invite"):
        Settings(_env_file=None, env="dev")


def test_auth_mode_invite_value_is_accepted() -> None:
    settings = Settings(_env_file=None, env="dev", auth_mode="invite")  # type: ignore[arg-type]
    assert settings.auth_mode == "invite"


@pytest.mark.parametrize("old_value", ["DEMO", "Demo", " demo ", "DEMO ", " Demo"])
def test_auth_mode_old_demo_value_is_refused_case_and_whitespace_insensitively(
    old_value: str,
) -> None:
    """DA-15-invite-1 (low): a case variant (``DEMO``/``Demo``) or stray whitespace (``"
    demo "``) in an old deployment config is a plausible typo, not a deliberate new value --
    it must get the same dedicated rename message, never pydantic's generic Literal error."""
    with pytest.raises(ValueError, match="AUTH_MODE=demo was renamed to AUTH_MODE=invite"):
        Settings(_env_file=None, env="dev", auth_mode=old_value)  # type: ignore[arg-type]


def test_new_account_daily_cap_zero_requires_env_dev() -> None:
    with pytest.raises(SettingsValidationError, match="NEW_ACCOUNT_DAILY_CAP"):
        validate_api_settings(_settings(new_account_daily_cap=0))  # type: ignore[arg-type]
    validate_api_settings(_settings(new_account_daily_cap=0, env="dev"))  # type: ignore[arg-type]


def test_new_account_daily_cap_negative_is_always_refused() -> None:
    with pytest.raises(SettingsValidationError, match="NEW_ACCOUNT_DAILY_CAP"):
        validate_api_settings(_settings(new_account_daily_cap=-1, env="dev"))  # type: ignore[arg-type]


def test_auth_allow_open_signup_refused_with_env_prod() -> None:
    """Same structural guarantee as ``lab_enabled`` -- a development-only flag can never be
    a production bypass (rag_app.config.check_dev_only_flags)."""
    from rag_app.config import DevOnlyFlagInProdError, check_dev_only_flags

    settings = _settings(env="prod", auth_allow_open_signup=True)  # type: ignore[arg-type]
    with pytest.raises(DevOnlyFlagInProdError):
        check_dev_only_flags(settings)


def test_prod_refuses_the_development_database_default() -> None:
    settings = Settings(_env_file=None, data_master_key=Fernet.generate_key().decode())
    assert settings.env == "prod" and settings.database_url == DEV_DATABASE_URL
    with pytest.raises(SettingsValidationError, match="DATABASE_URL is not set"):
        validate_api_settings(settings)


# --- T12.4.4: require_email_verification's ENV=prod default (DA-12bB-3) --------------------


def test_require_email_verification_defaults_true_in_prod(monkeypatch: pytest.MonkeyPatch) -> None:
    """``_default_require_email_verification_with_prod`` claims ``ENV=prod`` with the field
    left unset turns it on -- a direct unit test, not inference by reading the validator."""
    monkeypatch.delenv("REQUIRE_EMAIL_VERIFICATION", raising=False)
    settings = Settings(_env_file=None, env="prod")
    assert settings.require_email_verification is True


def test_require_email_verification_explicit_false_survives_prod_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The validator only FILLS IN the default: an explicit ``REQUIRE_EMAIL_VERIFICATION=false``
    (e.g. a demo account runbook step) stays honoured even with ``ENV=prod`` -- same
    "explicitly set" pattern as ``test_database_url_from_the_environment_counts_as_set``."""
    monkeypatch.delenv("REQUIRE_EMAIL_VERIFICATION", raising=False)
    settings = Settings(_env_file=None, env="prod", require_email_verification=False)
    assert settings.require_email_verification is False


def test_dev_accepts_the_development_database_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    settings = Settings(
        _env_file=None,
        csrf_secret="c" * 32,
        lockout_hmac_secret="l" * 32,
        audit_chain_hmac_secret="a" * 32,
        data_master_key=Fernet.generate_key().decode(),
    )
    validate_api_settings(settings)


def test_database_url_from_the_environment_counts_as_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", GOOD_URL)
    monkeypatch.setenv("CSRF_SECRET", "c" * 32)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 32)
    monkeypatch.setenv("AUDIT_CHAIN_HMAC_SECRET", "a" * 32)
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", "k" * 32)
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("AUTH_MODE", "enterprise")
    validate_api_settings(Settings(_env_file=None))


def test_settings_construction_never_fails_on_missing_secrets() -> None:
    """Validation lives in the lifespan only: importing/constructing settings is harmless."""
    settings = Settings(_env_file=None)
    assert settings.data_master_key == ""


def test_the_api_lifespan_refuses_invalid_settings_before_touching_the_db(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []
    monkeypatch.setattr("rag_app.api.app.get_settings", lambda: _settings(csrf_secret="short"))
    monkeypatch.setattr(
        "rag_app.api.app.check_master_key_fingerprint", lambda *a: calls.append(a) or "match"
    )
    with pytest.raises(SettingsValidationError), TestClient(create_app()):
        pass
    assert calls == []


def test_building_the_app_does_not_validate() -> None:
    """Without `with`, no lifespan runs: tests and tools may import/create the app freely."""
    client = TestClient(create_app())
    assert client.get("/health").status_code == 200


def test_the_api_lifespan_warms_up_the_shared_reranker(monkeypatch: pytest.MonkeyPatch) -> None:
    """T11.4.1: the lifespan loads and warms up the ONE shared reranker before the app starts
    serving traffic — so the first real chat request never pays the model-load/first-
    inference cost (that cost is paid here, once, at start-up instead)."""
    from rag_app.api import app as app_module

    calls: list[object] = []

    class _FakeReranker:
        def warm_up(self) -> None:
            calls.append(True)

    monkeypatch.setattr(app_module, "get_settings", lambda: _settings())
    monkeypatch.setattr(app_module, "check_master_key_fingerprint", lambda *_a: "match")
    monkeypatch.setattr(app_module.reranking, "get_shared_reranker", lambda: _FakeReranker())
    # F111 (DEBT-104 fix): `load_block_ip_cache_at_startup` builds its OWN engine from
    # `DATABASE_URL`/`JobSettings` (`rag_app.api.deps`/`rag_app.db.session`) -- a SEPARATE
    # settings read from the `get_settings` patched above, and cached in a process-wide
    # singleton once built for real. Same fix as `test_env_guard.py`'s own
    # `_no_block_ip_cache_load`.
    monkeypatch.setattr(app_module, "load_block_ip_cache_at_startup", lambda: None)
    with TestClient(create_app()):
        pass
    assert calls == [True]


def test_the_api_lifespan_fires_the_background_ollama_warm_up_before_the_reranker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T13.13.1 (DEBT-061): the lifespan triggers ``rag_app.warmup.trigger_warm_up`` BEFORE
    the (synchronous, blocking) reranker warm-up -- order matters (see the lifespan's own
    docstring and ADR 13-J4): Ollama's own cold start is the slowest thing in the whole
    pipeline, so firing its warm-up first lets it run concurrently with the ENTIRE rest of
    this backend's own start-up, not just whatever gap is left afterwards. This call must
    never block the lifespan on the embed call itself (proven in ``test_warmup.py`` at the
    unit level; here only the call site/order is checked, with fakes that return fast)."""
    from rag_app.api import app as app_module

    calls: list[str] = []

    class _FakeReranker:
        def warm_up(self) -> None:
            calls.append("reranker")

    monkeypatch.setattr(app_module, "get_settings", lambda: _settings())
    monkeypatch.setattr(app_module, "check_master_key_fingerprint", lambda *_a: "match")
    monkeypatch.setattr(app_module.reranking, "get_shared_reranker", lambda: _FakeReranker())
    monkeypatch.setattr(app_module.warmup, "trigger_warm_up", lambda: calls.append("ollama"))
    # F111 (DEBT-104 fix): same reasoning as the test above -- see that one's comment.
    monkeypatch.setattr(app_module, "load_block_ip_cache_at_startup", lambda: None)
    with TestClient(create_app()):
        pass
    assert calls == ["ollama", "reranker"]


def test_metrics_bind_addr_defaults_to_all_interfaces_but_is_configurable() -> None:
    """DA-11bA-2: compose's separate `prometheus` container needs a non-loopback bind to
    reach this port at all, so the default stays "0.0.0.0" — but it must be overridable
    (e.g. to "127.0.0.1" on Azure, where nothing scrapes it remotely today) without a code
    change, since ingress is configured once at `az containerapp create` time and never by
    this setting."""
    assert _settings().metrics_bind_addr == "0.0.0.0"
    assert _settings(metrics_bind_addr="127.0.0.1").metrics_bind_addr == "127.0.0.1"


def test_the_api_lifespan_passes_the_configured_bind_addr_to_the_metrics_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.api import app as app_module

    calls: list[tuple[int, str]] = []

    class _NoopReranker:
        def warm_up(self) -> None:
            pass

    def _fake_start(port: int, addr: str = "0.0.0.0") -> int:
        calls.append((port, addr))
        return port

    # test-port-fix: `start_metrics_server` is faked above (no real bind either way), but this
    # test is specifically about the PASS-THROUGH of `settings.metrics_port` -- pin it
    # explicitly rather than rely on conftest.py's test-wide `METRICS_PORT=0` default, so the
    # assertion below keeps proving the real call-site wiring, not the test default.
    monkeypatch.setattr(
        app_module,
        "get_settings",
        lambda: _settings(metrics_port=9100, metrics_bind_addr="127.0.0.1"),
    )
    monkeypatch.setattr(app_module, "check_master_key_fingerprint", lambda *_a: "match")
    monkeypatch.setattr(app_module.metrics, "start_metrics_server", _fake_start)
    monkeypatch.setattr(app_module.reranking, "get_shared_reranker", lambda: _NoopReranker())
    # F111 (DEBT-104 fix): same reasoning as the two tests above -- see the first one's comment.
    monkeypatch.setattr(app_module, "load_block_ip_cache_at_startup", lambda: None)
    with TestClient(create_app()):
        pass
    assert calls == [(9100, "127.0.0.1")]


def test_job_settings_have_no_api_secrets() -> None:
    fields = set(JobSettings.model_fields)
    assert fields == {"env", "database_url"}
    assert not {"jwt_secret", "data_master_key"} & fields
    assert JobSettings(_env_file=None).database_url == DEV_DATABASE_URL
    assert isinstance(get_job_settings(), JobSettings)


def test_a_job_starts_without_a_master_key(tmp_path: Path) -> None:
    """A Job process (no DATA_MASTER_KEY in its environment, no .env) imports the Job
    modules and builds its engine; the migrations env reads JobSettings only. JWT_SECRET is
    no longer part of this story at all (T15.2.5) -- the Job never carried it even before."""
    env = {k: v for k, v in os.environ.items() if k not in SECRET_ENV}
    env["PYTHONPATH"] = str(BACKEND / "src")
    env["DATABASE_URL"] = GOOD_URL
    code = (
        "import rag_app.erasure, rag_app.keycheck\n"
        "from rag_app.config import get_job_settings\n"
        "from rag_app.db.session import make_engine\n"
        "s = get_job_settings()\n"
        "e = make_engine()\n"
        "assert e.url.database == 'startup_unit', e.url.database\n"
        "assert not hasattr(s, 'jwt_secret') and not hasattr(s, 'data_master_key')\n"
        "print('job-ok')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "job-ok"
    migrations_env = (BACKEND / "migrations" / "env.py").read_text(encoding="utf-8")
    assert "get_job_settings" in migrations_env and "get_settings()" not in migrations_env


def test_fingerprint_is_stable_distinct_and_does_not_contain_the_key() -> None:
    a, b = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    assert fingerprint(a) == fingerprint(a)
    assert fingerprint(a) != fingerprint(b)
    assert len(fingerprint(a)) == 64
    assert a not in fingerprint(a) and a.rstrip("=")[:16] not in fingerprint(a)
