"""Unit tests for ``rag_app.tracing`` and ``rag_app.settings.tracing`` (T16.5.4, block 16-T).

No collector, no network: spans go to ``InMemoryExporter`` or an ``httpx.MockTransport``.
"""

from __future__ import annotations

import base64
import functools
import json
import logging
import threading
from collections.abc import Iterator

import httpx
import pytest

import rag_app
from rag_app import timing, tracing
from rag_app.settings.tracing import TracingSettings, tracing_settings_problems


@pytest.fixture(autouse=True)
def _reset_tracing() -> Iterator[None]:
    tracing.reset()
    yield
    tracing.reset()


def _memory(model: str = "") -> tracing.InMemoryExporter:
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter, model=model)
    return exporter


# --- off by default -------------------------------------------------------------------------


def test_tracing_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRACING_ENABLED", raising=False)
    assert TracingSettings(_env_file=None).tracing_enabled is False  # type: ignore[call-arg]


def test_disabled_settings_build_no_pipeline_and_no_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Off = nothing built: no exporter, no worker thread, spans are plain pass-throughs."""
    import rag_app.config as config

    settings = TracingSettings(_env_file=None, tracing_enabled=False)  # type: ignore[call-arg]
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    ran = False
    with tracing.span("request"):
        with timing.recorder(streaming=False), timing.stage("generate"):
            ran = True
    assert ran
    assert tracing._get_pipeline() is None
    assert not any(t.name == "rag-app-tracing" for t in threading.enumerate())


def test_enabled_but_misconfigured_stays_off_and_never_logs_values(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import rag_app.config as config

    secret = "s3cr3t-" + "value-for-test"
    settings = TracingSettings(  # type: ignore[call-arg]
        _env_file=None,
        tracing_enabled=True,
        tracing_endpoint="http://collector.example.org/api/public/otel",
        tracing_public_key="",
        tracing_secret_key=secret,
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    caplog.set_level(logging.ERROR, logger="rag_app.tracing")
    assert tracing._get_pipeline() is None
    assert "TRACING_PUBLIC_KEY" in caplog.text and "TRACING_ENDPOINT" in caplog.text
    assert secret not in caplog.text and "collector.example.org" not in caplog.text


# --- settings: fail-closed ----------------------------------------------------------------


def _settings(**kw: object) -> TracingSettings:
    base: dict[str, object] = {
        "tracing_enabled": True,
        "tracing_endpoint": "http://localhost:3000/api/public/otel",
        "tracing_public_key": "public-test",
        "tracing_secret_key": "secret-test",
    }
    base.update(kw)
    return TracingSettings(_env_file=None, **base)  # type: ignore[call-arg]


def test_complete_local_settings_have_no_problem() -> None:
    assert tracing_settings_problems(_settings()) == []


def test_disabled_settings_are_never_a_problem() -> None:
    assert tracing_settings_problems(_settings(tracing_enabled=False, tracing_endpoint="")) == []


@pytest.mark.parametrize(
    ("overrides", "setting"),
    [
        ({"tracing_endpoint": ""}, "TRACING_ENDPOINT"),
        ({"tracing_public_key": " "}, "TRACING_PUBLIC_KEY"),
        ({"tracing_secret_key": ""}, "TRACING_SECRET_KEY"),
        ({"tracing_endpoint": "ftp://localhost/otel"}, "TRACING_ENDPOINT"),
        ({"tracing_endpoint": "http://user:pw@localhost/otel"}, "TRACING_ENDPOINT"),
        ({"tracing_endpoint": "http://collector.example.org/otel"}, "TRACING_ENDPOINT"),
        ({"tracing_endpoint": "http://[2001:db8::1]/otel"}, "TRACING_ENDPOINT"),
    ],
)
def test_enabled_without_a_safe_complete_config_is_refused(
    overrides: dict[str, object], setting: str
) -> None:
    problems = tracing_settings_problems(_settings(**overrides))
    assert any(setting in p for p in problems), problems


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:3000/api/public/otel",
        "http://[::1]:3000/api/public/otel",
        "http://langfuse-web:3000/api/public/otel",
        "http://host.docker.internal:3000/api/public/otel",
        "https://collector.example.org/api/public/otel",
    ],
)
def test_local_http_or_any_https_endpoint_is_accepted(endpoint: str) -> None:
    assert tracing_settings_problems(_settings(tracing_endpoint=endpoint)) == []


# --- allow-list / redaction guard ---------------------------------------------------------


def test_filter_attributes_keeps_only_allow_listed_keys_of_the_right_shape() -> None:
    kept, dropped = tracing.filter_attributes(
        {
            "secrag.stage": "hybrid_search",
            "secrag.streaming": True,
            "secrag.chunk_ids": ("asvs-v5-0012", "cwe-79#2"),
            "secrag.chunk_scores": [0.9, 0.5],
            "gen_ai.usage.input_tokens": 120,
            "secrag.exam_run_id": "run-2026-12-21T17:00Z",
            # Every one of these must be dropped:
            "question": "how do I rotate keys",
            "user_id": 42,
            "secrag.intent": "how do I rotate keys",  # whitespace: user text shape
            "secrag.model": "a model name with spaces",
            "gen_ai.usage.output_tokens": True,  # bool is not an int here
            "secrag.ttft_ms": float("nan"),
            "secrag.loop_iteration": "3",
            "secrag.chunk_ids_extra": [1],
            "secrag.loop_iteration ": 1,
        }
    )
    assert kept == {
        "secrag.stage": "hybrid_search",
        "secrag.streaming": True,
        "secrag.chunk_ids": ["asvs-v5-0012", "cwe-79#2"],
        "secrag.chunk_scores": [0.9, 0.5],
        "gen_ai.usage.input_tokens": 120,
        "secrag.exam_run_id": "run-2026-12-21T17:00Z",
    }
    assert dropped == 9


def test_overlong_lists_and_strings_are_dropped() -> None:
    kept, dropped = tracing.filter_attributes(
        {
            "secrag.chunk_ids": [f"c{i}" for i in range(65)],
            "secrag.stage": "a" * 49,
            "secrag.exam_env_hash": "f" * 129,
            "secrag.chunk_scores": [0.1, "0.2"],
            "gen_ai.usage.input_tokens": 2**63,
            "secrag.ttft_ms": float("inf"),
        }
    )
    assert kept == {} and dropped == 6


def test_set_attributes_drops_text_and_counts_it() -> None:
    exporter = _memory()
    with tracing.span("request"):
        tracing.set_attributes({"secrag.intent": "followup", "answer": "some answer text"})
    (root,) = exporter.spans
    assert root.attributes["secrag.intent"] == "followup"
    assert "answer" not in root.attributes
    assert root.attributes["secrag.dropped_attributes"] == 1


def test_a_non_identifier_span_name_is_replaced() -> None:
    exporter = _memory()
    with tracing.span("What is my password?"):
        pass
    assert [s.name for s in exporter.spans] == [tracing.UNKNOWN_STAGE_SPAN]


# --- span tree / errors -------------------------------------------------------------------


def test_spans_form_one_trace_and_the_root_carries_the_model() -> None:
    exporter = _memory(model="qwen2.5:7b-instruct-q4_K_M")
    with tracing.span("request"):
        with tracing.span("retrieval", {"secrag.stage": "hybrid_search"}):
            pass
        tracing.record_span("generation", 0.25, {"secrag.stage": "generate"})
    child, recorded, root = exporter.spans
    assert {s.trace_id for s in exporter.spans} == {root.trace_id}
    assert root.parent_span_id is None and root.name == "request"
    assert child.parent_span_id == root.span_id == recorded.parent_span_id
    assert root.attributes["secrag.model"] == "qwen2.5:7b-instruct-q4_K_M"
    assert "secrag.model" not in child.attributes
    assert recorded.end_ns - recorded.start_ns == pytest.approx(0.25e9, rel=0.01)
    assert len(root.trace_id) == 32 and len(root.span_id) == 16


def test_each_request_gets_a_new_random_trace_id() -> None:
    exporter = _memory()
    for _ in range(2):
        with tracing.span("request"):
            pass
    assert exporter.spans[0].trace_id != exporter.spans[1].trace_id


def test_an_exception_is_recorded_by_class_only_and_propagates_unchanged() -> None:
    exporter = _memory()
    boom = ValueError("user text: my card number is 4111")
    with pytest.raises(ValueError) as caught, tracing.span("request"):
        raise boom
    assert caught.value is boom
    (root,) = exporter.spans
    assert root.error is True
    assert root.attributes["secrag.outcome"] == "error"
    assert root.attributes["secrag.error_type"] == "ValueError"
    assert "4111" not in json.dumps(tracing.otlp_json(exporter.spans))


def test_a_failing_exporter_never_fails_the_request(caplog: pytest.LogCaptureFixture) -> None:
    class _Broken:
        def export(self, _spans: object) -> None:
            raise RuntimeError("http://user:pw@collector refused")

    tracing.configure(_Broken())
    caplog.set_level(logging.WARNING, logger="rag_app.tracing")
    with tracing.span("request"):
        pass
    assert "RuntimeError" in caplog.text
    assert "refused" not in caplog.text


def test_trace_size_is_bounded() -> None:
    exporter = _memory()
    with tracing.span("request"):
        for _ in range(tracing.MAX_SPANS_PER_TRACE + 5):
            with tracing.span("loop_iteration"):
                pass
    assert len(exporter.spans) == tracing.MAX_SPANS_PER_TRACE
    root = exporter.spans[-1]
    assert root.name == "request"  # the root is always kept, with the overflow count
    assert root.attributes["secrag.dropped_spans"] == 6


# --- background export --------------------------------------------------------------------


def test_background_pipeline_exports_off_the_request_thread_and_flushes_on_shutdown() -> None:
    seen_threads: list[str] = []

    class _Recording(tracing.InMemoryExporter):
        def export(self, spans: object) -> None:  # type: ignore[override]
            seen_threads.append(threading.current_thread().name)
            super().export(spans)  # type: ignore[arg-type]

    exporter = _Recording()
    tracing.configure(exporter, background=True)
    with tracing.span("request"):
        pass
    pipeline = tracing._get_pipeline()
    assert pipeline is not None
    pipeline.shutdown()
    assert [s.name for s in exporter.spans] == ["request"]
    assert threading.current_thread().name not in seen_threads


def test_a_stuck_collector_drops_traces_instead_of_blocking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    release = threading.Event()

    class _Stuck:
        def export(self, _spans: object) -> None:
            release.wait(5)

    tracing.configure(_Stuck(), background=True)
    pipeline = tracing._get_pipeline()
    assert pipeline is not None
    try:
        for _ in range(pipeline.QUEUE_MAX + 50):
            with tracing.span("request"):
                pass
        assert pipeline.dropped_traces > 0
        assert "trace(s) dropped so far" in caplog.text
    finally:
        release.set()
        pipeline.shutdown()


# --- OTLP wire format ---------------------------------------------------------------------


def test_otlp_json_body_shape() -> None:
    exporter = _memory()
    with tracing.span("request", {"secrag.streaming": False}):
        with tracing.span(
            "rerank",
            {"secrag.chunk_ids": ["c4"], "secrag.ttft_ms": 1.5, "secrag.loop_iteration": 2},
        ):
            pass
    body = tracing.otlp_json(exporter.spans)
    (resource_spans,) = body["resourceSpans"]
    assert resource_spans["resource"]["attributes"] == [
        {"key": "service.name", "value": {"stringValue": "secrag-backend"}},
        {"key": "service.version", "value": {"stringValue": rag_app.__version__}},
    ]
    child, root = resource_spans["scopeSpans"][0]["spans"]
    assert "parentSpanId" not in root and child["parentSpanId"] == root["spanId"]
    assert root["status"] == {"code": 1} and root["kind"] == 1
    attrs = {a["key"]: a["value"] for a in child["attributes"]}
    assert attrs["secrag.chunk_ids"] == {"arrayValue": {"values": [{"stringValue": "c4"}]}}
    assert attrs["secrag.loop_iteration"] == {"intValue": "2"}
    assert attrs["secrag.ttft_ms"] == {"doubleValue": 1.5}
    assert int(child["endTimeUnixNano"]) >= int(child["startTimeUnixNano"])


def test_otlp_http_exporter_posts_json_with_basic_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        httpx, "Client", functools.partial(httpx.Client, transport=httpx.MockTransport(handler))
    )
    exporter = tracing.OtlpHttpExporter(
        "http://localhost:3000/api/public/otel/", "public-test", "secret-test", 2.0
    )
    span = tracing.FinishedSpan("request", "a" * 32, "b" * 16, None, 1, 2, {}, False)
    exporter.export([span])
    (request,) = requests
    assert str(request.url) == "http://localhost:3000/api/public/otel/v1/traces"
    expected = base64.b64encode(b"public-test:secret-test").decode()
    assert request.headers["authorization"] == f"Basic {expected}"
    assert (
        json.loads(request.content)["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"]
        == "a" * 32
    )


def test_otlp_http_exporter_raises_on_http_errors_so_the_pipeline_logs_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        functools.partial(
            httpx.Client, transport=httpx.MockTransport(lambda _r: httpx.Response(401))
        ),
    )
    exporter = tracing.OtlpHttpExporter("http://localhost:3000", "p", "s", 2.0)
    with pytest.raises(httpx.HTTPStatusError):
        exporter.export(
            [tracing.FinishedSpan("request", "a" * 32, "b" * 16, None, 1, 2, {}, False)]
        )


# --- start-up wiring (config.py) ----------------------------------------------------------


def test_settings_inherit_the_tracing_fields_off_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.config import Settings

    monkeypatch.delenv("TRACING_ENABLED", raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.tracing_enabled is False
    assert tracing_settings_problems(settings) == []


def test_api_start_is_refused_when_tracing_is_on_without_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.config import Settings, SettingsValidationError, validate_api_settings

    secret = "s3cr3t-" + "value-for-test"
    for name in ("TRACING_PUBLIC_KEY", "TRACING_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, tracing_enabled=True, tracing_secret_key=secret
    )
    with pytest.raises(SettingsValidationError) as caught:
        validate_api_settings(settings)
    message = str(caught.value)
    assert "TRACING_ENDPOINT" in message and "TRACING_PUBLIC_KEY" in message
    assert secret not in message
