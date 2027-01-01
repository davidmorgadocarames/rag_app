"""Pure unit tests for ``rag_app.settings.roles``. No database, no process -- every case
fails on the OLD code (the module did not exist)."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from rag_app.roles import registry
from rag_app.settings.roles import (
    InvalidRoleError,
    get_role,
    runs_api,
    runs_worker,
)


def test_default_role_is_all_when_env_var_is_absent() -> None:
    assert get_role({}) == "all"


def test_default_role_is_all_when_env_var_is_empty_string() -> None:
    assert get_role({"SECRAG_ROLE": ""}) == "all"


def test_default_role_is_all_when_env_var_is_only_whitespace() -> None:
    assert get_role({"SECRAG_ROLE": "   "}) == "all"


@pytest.mark.parametrize("value", ["api", "worker", "all"])
def test_each_valid_role_round_trips(value: str) -> None:
    assert get_role({"SECRAG_ROLE": value}) == value


def test_surrounding_whitespace_is_trimmed() -> None:
    assert get_role({"SECRAG_ROLE": "  worker  "}) == "worker"


@pytest.mark.parametrize("bad", ["API", "Worker", "both", "apiworker", "0"])
def test_invalid_role_raises(bad: str) -> None:
    with pytest.raises(InvalidRoleError):
        get_role({"SECRAG_ROLE": bad})


def test_runs_api_true_for_api_and_all_false_for_worker() -> None:
    assert runs_api("api") is True
    assert runs_api("all") is True
    assert runs_api("worker") is False


def test_runs_worker_true_for_worker_and_all_false_for_api() -> None:
    assert runs_worker("worker") is True
    assert runs_worker("all") is True
    assert runs_worker("api") is False


@pytest.mark.parametrize("window", [dt.timedelta(0), dt.timedelta(seconds=-1)])
def test_active_roles_rejects_a_non_positive_staleness_window(window: dt.timedelta) -> None:
    """Validated before any SQL runs, so no database is needed: a session that would fail
    on use proves the check happens first."""

    class _NoSession:
        def execute(self, *_args: object, **_kwargs: object) -> object:
            raise AssertionError("active_roles must validate before querying")

    with pytest.raises(ValueError, match="stale_after must be positive"):
        registry.active_roles(_NoSession(), window)  # type: ignore[arg-type]


class _NoSession:
    """No DB round-trip ever happens -- a pure validation failure is caught before any SQL."""

    def execute(self, *_args: object, **_kwargs: object) -> object:
        raise AssertionError("record_heartbeat must validate before querying")

    def commit(self) -> None:
        raise AssertionError("record_heartbeat must validate before committing")


class _RecordingSession:
    """Records whether ``execute``/``commit`` were called, without needing a real database --
    ``record_heartbeat`` must never commit the caller's session."""

    def __init__(self) -> None:
        self.execute_calls = 0
        self.committed = False

    def execute(self, *_args: object, **_kwargs: object) -> object:
        self.execute_calls += 1
        return None

    def commit(self) -> None:
        self.committed = True


@pytest.mark.parametrize(
    "hardware",
    [
        {"hostname": "box1"},
        {"ip": "10.0.0.5"},
        {"path": "/home/user/private-data"},
        {"env": "production"},
        {"secret_key": "x"},
        {"gpu": "none", "hostname": "box1"},  # one bad key among good ones still rejects
        {"GPU": "none"},  # allow-list is case-sensitive, not case-insensitive
    ],
)
def test_record_heartbeat_rejects_a_hardware_key_outside_the_allow_list(
    hardware: dict[str, object],
) -> None:
    """Validated before any SQL runs -- `_NoSession` proves the check happens first, never
    after an INSERT is already issued."""
    with pytest.raises(registry.DisallowedHardwareKeyError):
        registry.record_heartbeat(
            _NoSession(),
            uuid.uuid4(),
            "worker",
            "v1",
            [],
            hardware,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "models",
    [
        [""],
        ["   "],
        [123],
        [None],
        ["qwen2.5:7b", 42],  # one bad entry among good ones still rejects
    ],
)
def test_record_heartbeat_rejects_an_invalid_model_entry(models: list[object]) -> None:
    with pytest.raises(registry.InvalidModelEntryError):
        registry.record_heartbeat(
            _NoSession(),
            uuid.uuid4(),
            "worker",
            "v1",
            models,
            {},  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "hardware",
    [
        {},
        {"cpu": "x86_64"},
        {"cpu_count": 8},
        {"ram_gib": 15.6},
        {"ram_gb": 16},
        {"gpu": "none"},
        {"gpu_vram_gb": 24},
        {"cpu": "x86_64", "cpu_count": 8, "gpu": "none"},
    ],
)
def test_record_heartbeat_accepts_every_allow_listed_hardware_key(
    hardware: dict[str, object],
) -> None:
    session = _RecordingSession()
    registry.record_heartbeat(
        session,
        uuid.uuid4(),
        "all",
        "v1",
        ["a"],
        hardware,  # type: ignore[arg-type]
    )
    assert session.execute_calls == 1


def test_record_heartbeat_never_commits_the_caller_session() -> None:
    """The caller owns the transaction boundary -- a hidden commit inside a plain
    data-access helper would force an early commit of whatever ELSE is pending on the
    caller's session."""
    session = _RecordingSession()
    registry.record_heartbeat(session, uuid.uuid4(), "all", "v1", [], {})
    assert session.committed is False


# --- hardware/model VALUE validation: passing the key allow-list is not enough ------------


@pytest.mark.parametrize(
    "hardware",
    [
        {"cpu": "my-internal-hostname.example.com"},  # FQDN-shaped
        {"cpu": "192.168.1.50"},  # IPv4
        {"gpu": "2001:db8::1"},  # IPv6
        {"gpu": "::1"},  # IPv6 loopback
        {"cpu": "/etc/passwd-ish-path/secret"},  # POSIX path
        {"cpu": "C:\\Users\\someone\\private-data"},  # Windows path
        {"gpu": "x" * 300},  # 300-char string, over the length cap
        {"cpu": ""},  # empty
        {"cpu": "   "},  # whitespace-only
        {"cpu": 123},  # wrong type
        {"gpu": None},  # wrong type
    ],
)
def test_record_heartbeat_rejects_a_network_or_path_or_malformed_string_value(
    hardware: dict[str, object],
) -> None:
    with pytest.raises(registry.DisallowedHardwareValueError):
        registry.record_heartbeat(
            _NoSession(),
            uuid.uuid4(),
            "worker",
            "v1",
            [],
            hardware,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "hardware",
    [
        {"cpu_count": True},  # bool is an int subclass in Python -- must not pass as a count
        {"ram_gib": False},
        {"ram_gib": float("nan")},
        {"ram_gb": float("inf")},
        {"gpu_vram_gb": float("-inf")},
        {"cpu_count": -1},  # negative
        {"ram_gb": -0.5},
        {"cpu_count": 0},  # below the minimum of 1
        {"cpu_count": 100_000},  # above the maximum of 1024
        {"gpu_vram_gb": 999_999},
        {"ram_gib": "16"},  # numeric-looking string is still the wrong type
        {"ram_gb": [16]},
        {"cpu_count": {"n": 8}},
    ],
)
def test_record_heartbeat_rejects_a_malformed_or_out_of_range_numeric_value(
    hardware: dict[str, object],
) -> None:
    with pytest.raises(registry.DisallowedHardwareValueError):
        registry.record_heartbeat(
            _NoSession(),
            uuid.uuid4(),
            "worker",
            "v1",
            [],
            hardware,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "hardware",
    [
        {"cpu": "AMD Ryzen™ 9 5900X 12-Core Processor"},  # unicode, not network/path-shaped
        {"gpu": "NVIDIA GeForce RTX 3090, 24576 MiB"},
        {"cpu_count": 16},
        {"ram_gib": 0},  # zero RAM is a valid (if unusual) edge value, not rejected
        {"gpu_vram_gb": 0.0},
    ],
)
def test_record_heartbeat_accepts_plausible_hardware_values_including_unicode(
    hardware: dict[str, object],
) -> None:
    session = _RecordingSession()
    registry.record_heartbeat(
        session,
        uuid.uuid4(),
        "all",
        "v1",
        [],
        hardware,  # type: ignore[arg-type]
    )
    assert session.execute_calls == 1


@pytest.mark.parametrize(
    "models",
    [
        ["192.168.1.50"],
        ["model-host.example.com"],
        ["/opt/models/secret"],
        ["x" * 300],
        ["qwen2.5:7b", "2001:db8::1"],  # one bad entry among good ones still rejects
    ],
)
def test_record_heartbeat_applies_the_same_value_discipline_to_model_entries(
    models: list[object],
) -> None:
    with pytest.raises(registry.InvalidModelEntryError):
        registry.record_heartbeat(
            _NoSession(),
            uuid.uuid4(),
            "worker",
            "v1",
            models,
            {},  # type: ignore[arg-type]
        )
