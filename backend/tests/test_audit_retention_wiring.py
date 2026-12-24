"""`request_log` has a 7-day retention sweep and a DB grant (migration `0021_request_log`),
but nothing ran it -- this test proves `rag_app.audit`'s daily `retain`/`loop` CLI now also
runs it, on the same `secrag_retention`-scoped connection, with no new DB role/service/
CronJob. Every DB-touching call is monkeypatched out (no `db_engine` fixture, no real
database) -- this only proves the CALL happens, which is exactly what was missing before
this fix (it fails on `next`: the old `rag_app.audit.main` never imports or calls
`rag_app.request_log.store.retention_sweep` at all)."""

from __future__ import annotations

from typing import Any

import pytest

from rag_app import audit
from rag_app.request_log import store as request_log_store


class _FakeEngine:
    def dispose(self) -> None:  # pragma: no cover - trivial
        pass


def test_retain_cli_also_sweeps_request_log_on_the_same_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []
    fake_engine = _FakeEngine()

    def fake_make_engine(*args: Any, **kwargs: Any) -> _FakeEngine:
        return fake_engine

    def fake_audit_sweep(engine: Any, **kwargs: Any) -> int:
        calls.append(("audit", engine))
        return 3

    def fake_request_log_sweep(engine: Any, **kwargs: Any) -> int:
        calls.append(("request_log", engine))
        return 5

    monkeypatch.setattr("rag_app.db.session.make_engine", fake_make_engine)
    monkeypatch.setattr(audit, "retention_sweep", fake_audit_sweep)
    monkeypatch.setattr(request_log_store, "retention_sweep", fake_request_log_sweep)

    exit_code = audit.main(["retain"])

    assert exit_code == 0
    # Both sweeps ran, request_log right after audit_events, on the SAME engine instance
    # (no second connection/role) -- the exact shape this fix's docstring promises.
    assert calls == [("audit", fake_engine), ("request_log", fake_engine)]


def test_loop_cli_also_sweeps_request_log_each_iteration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    iterations = {"n": 0}

    def fake_make_engine(*args: Any, **kwargs: Any) -> _FakeEngine:
        return _FakeEngine()

    def fake_audit_sweep(engine: Any, **kwargs: Any) -> int:
        calls.append("audit")
        return 0

    def fake_request_log_sweep(engine: Any, **kwargs: Any) -> int:
        calls.append("request_log")
        return 0

    def fake_sleep(_seconds: float) -> None:
        iterations["n"] += 1
        if iterations["n"] >= 2:
            raise SystemExit(0)  # stop the infinite `loop` branch after 2 iterations

    monkeypatch.setattr("rag_app.db.session.make_engine", fake_make_engine)
    monkeypatch.setattr(audit, "retention_sweep", fake_audit_sweep)
    monkeypatch.setattr(request_log_store, "retention_sweep", fake_request_log_sweep)
    monkeypatch.setattr("time.sleep", fake_sleep)

    with pytest.raises(SystemExit):
        audit.main(["loop", "--interval", "1"])

    assert calls == ["audit", "request_log"] * 2
