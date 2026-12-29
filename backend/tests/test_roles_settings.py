"""Pure unit tests for ``rag_app.settings.roles`` (T16.8.1a, block 16b-roles-be). No
database, no process -- every case fails on the OLD code (the module did not exist)."""

from __future__ import annotations

import pytest

from rag_app.settings.roles import (
    InvalidRoleError,
    get_role,
    runs_api,
    runs_worker,
)


def test_default_role_is_all_when_env_var_is_absent() -> None:
    assert get_role({}) == "all"


def test_default_role_is_all_when_env_var_is_empty_string() -> None:
    assert get_role({"ROLE": ""}) == "all"


def test_default_role_is_all_when_env_var_is_only_whitespace() -> None:
    assert get_role({"ROLE": "   "}) == "all"


@pytest.mark.parametrize("value", ["api", "worker", "all"])
def test_each_valid_role_round_trips(value: str) -> None:
    assert get_role({"ROLE": value}) == value


def test_surrounding_whitespace_is_trimmed() -> None:
    assert get_role({"ROLE": "  worker  "}) == "worker"


@pytest.mark.parametrize("bad", ["API", "Worker", "both", "apiworker", "0"])
def test_invalid_role_raises(bad: str) -> None:
    with pytest.raises(InvalidRoleError):
        get_role({"ROLE": bad})


def test_runs_api_true_for_api_and_all_false_for_worker() -> None:
    assert runs_api("api") is True
    assert runs_api("all") is True
    assert runs_api("worker") is False


def test_runs_worker_true_for_worker_and_all_false_for_api() -> None:
    assert runs_worker("worker") is True
    assert runs_worker("all") is True
    assert runs_worker("api") is False
