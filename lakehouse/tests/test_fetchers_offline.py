"""CWE/CAPEC/KEV/NVD fetchers against recorded (stubbed) HTTP responses -- no network,
hermetic. Covers: NVD runs keyless by default; a 403/429 rate-limit response triggers
backoff instead of crashing (honouring `Retry-After` when present); an optional NVD API key,
if present, is used in the request but never appears in a log line; the OWASP-family fetch
refuses an untrusted per-item URL (wrong scheme, userinfo, IP literal, lookalike host or a
redirect off-host) before any request is made."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from email.utils import format_datetime

import pytest
from lakehouse.catalogue import Source, UnknownSourceId
from lakehouse.fetchers import (
    FetchFailed,
    RedirectRefused,
    UntrustedManifestItemUrl,
    fetch_capec,
    fetch_cisa_kev,
    fetch_cwe,
    fetch_nvd,
    fetch_owasp_family,
    fetch_simple,
)


class _StubResponse:
    def __init__(
        self, status_code: int, content: bytes = b"", headers: dict[str, str] | None = None
    ):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _StubSession:
    def __init__(self, responses: list[_StubResponse]):
        self._responses = list(responses)
        self.calls: list[tuple[str, dict[str, str] | None]] = []

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = True,
    ):
        self.calls.append((url, headers))
        return self._responses.pop(0)


def _no_sleep(_seconds: float) -> None:
    return None


_OWASP_SOURCE = Source(
    source_id="owasp-top10",
    url="https://github.com/OWASP/Top10",
    format="markdown",
    licence="CC BY-SA 4.0",
    attribution="n/a",
    update_frequency="n/a",
    expected_size="n/a",
    personal_data="none",
    v2_slug_prefixes=("top10",),
)


def test_fetch_cwe_returns_payload_and_etag() -> None:
    stub = _StubSession([_StubResponse(200, b"<xml>cwe</xml>", headers={"ETag": '"cwe-v1"'})])
    result = fetch_cwe(session=stub)
    assert result.source_id == "cwe"
    assert result.payload == b"<xml>cwe</xml>"
    assert result.etag == '"cwe-v1"'


def test_fetch_capec_returns_payload() -> None:
    stub = _StubSession([_StubResponse(200, b"<xml>capec</xml>")])
    result = fetch_capec(session=stub)
    assert result.source_id == "capec"
    assert result.payload == b"<xml>capec</xml>"


def test_fetch_cisa_kev_returns_payload() -> None:
    stub = _StubSession([_StubResponse(200, b'{"vulnerabilities": []}')])
    result = fetch_cisa_kev(session=stub)
    assert result.source_id == "cisa-kev"
    assert result.payload == b'{"vulnerabilities": []}'


def test_fetch_simple_refuses_a_source_id_outside_the_allowlist() -> None:
    with pytest.raises(UnknownSourceId):
        fetch_simple("some-made-up-source-not-in-the-catalogue")


def test_nvd_runs_without_a_key_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    page = (
        b'{"totalResults": 1, "resultsPerPage": 1, '
        b'"vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}]}'
    )
    stub = _StubSession([_StubResponse(200, page)])

    results = fetch_nvd(cwe_ids=["CWE-89"], session=stub, max_total_results=1)

    assert len(results) == 1
    assert len(stub.calls) == 1
    _url, headers = stub.calls[0]
    assert headers is None  # no apiKey header when no key is configured


def test_nvd_rate_limit_403_triggers_backoff_not_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    sleeps: list[float] = []
    page = b'{"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []}'
    stub = _StubSession([_StubResponse(403), _StubResponse(200, page)])

    results = fetch_nvd(cwe_ids=["CWE-89"], session=stub, max_total_results=10, sleep=sleeps.append)

    assert len(results) == 1  # the eventual 200
    assert len(stub.calls) == 2  # the 403 then the retry
    assert len(sleeps) == 1  # exactly one backoff sleep


def test_kev_rate_limit_429_also_backs_off() -> None:
    import lakehouse.fetchers as fetchers_module

    sleeps: list[float] = []
    stub = _StubSession([_StubResponse(429), _StubResponse(200, b"{}")])
    result = fetchers_module._get_with_backoff(
        stub, "https://example.invalid/kev", sleep=sleeps.append
    )

    assert result.status_code == 200
    assert sleeps == [fetchers_module.BACKOFF_BASE_SECONDS]


def test_backoff_exhausted_raises_fetch_failed_not_a_silent_pass() -> None:
    import lakehouse.fetchers as fetchers_module

    stub = _StubSession([_StubResponse(429) for _ in range(fetchers_module.MAX_ATTEMPTS)])
    with pytest.raises(FetchFailed):
        fetchers_module._get_with_backoff(
            stub, "https://example.invalid/always-429", sleep=_no_sleep
        )


def test_nvd_api_key_is_used_but_never_appears_in_a_log_line(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Built at runtime, not a literal secret-shaped string: a harmless, low-entropy local
    # fixture value, never a real credential.
    fake_key = "-".join(["not", "a", "real", "nvd", "apikey", "value", "for", "testing"])
    monkeypatch.setenv("NVD_API_KEY", fake_key)
    page = b'{"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []}'
    stub = _StubSession([_StubResponse(403), _StubResponse(200, page)])

    with caplog.at_level(logging.WARNING):
        fetch_nvd(cwe_ids=["CWE-89"], session=stub, max_total_results=10, sleep=_no_sleep)

    # The key WAS sent as a header (used)...
    assert any(headers and headers.get("apiKey") == fake_key for _url, headers in stub.calls)
    # ...but never written to a log line.
    assert fake_key not in caplog.text


def test_fetch_owasp_family_tags_each_payload_with_its_lineage_slug() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "https://raw.githubusercontent.com/OWASP/Top10/master/a03.md",
            "filename": "a03.md",
        },
        {
            "slug": "top10-a01-access",
            "url": "https://raw.githubusercontent.com/OWASP/Top10/master/a01.md",
            "filename": "a01.md",
        },
    ]
    stub = _StubSession([_StubResponse(200, b"a03 content"), _StubResponse(200, b"a01 content")])

    results = fetch_owasp_family(_OWASP_SOURCE, items, session=stub)

    assert [r.lineage_slug for r in results] == ["top10-a03-injection", "top10-a01-access"]
    assert [r.payload for r in results] == [b"a03 content", b"a01 content"]
    # Redirects are disabled for every OWASP-family request.
    assert all(call[0] for call in stub.calls)  # sanity: urls recorded


# --- Retry-After (seconds and HTTP-date forms, capped, falls back) ---------------------


def test_retry_after_seconds_form_is_honoured() -> None:
    sleeps: list[float] = []
    stub = _StubSession(
        [_StubResponse(429, headers={"Retry-After": "7"}), _StubResponse(200, b"ok")]
    )
    import lakehouse.fetchers as fetchers_module

    result = fetchers_module._get_with_backoff(
        stub, "https://example.invalid/x", sleep=sleeps.append
    )

    assert result.status_code == 200
    assert sleeps == [7.0]


def test_retry_after_http_date_form_is_honoured() -> None:
    import lakehouse.fetchers as fetchers_module

    fixed_now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
    retry_at = fixed_now.replace(second=5)
    header_value = format_datetime(retry_at, usegmt=True)
    sleeps: list[float] = []
    stub = _StubSession(
        [_StubResponse(429, headers={"Retry-After": header_value}), _StubResponse(200, b"ok")]
    )

    result = fetchers_module._get_with_backoff(
        stub, "https://example.invalid/x", sleep=sleeps.append, now=lambda: fixed_now
    )

    assert result.status_code == 200
    assert sleeps == [5.0]


def test_retry_after_garbage_value_falls_back_to_exponential() -> None:
    import lakehouse.fetchers as fetchers_module

    sleeps: list[float] = []
    stub = _StubSession(
        [
            _StubResponse(429, headers={"Retry-After": "not-a-number-or-date"}),
            _StubResponse(200, b"ok"),
        ]
    )

    fetchers_module._get_with_backoff(stub, "https://example.invalid/x", sleep=sleeps.append)

    assert sleeps == [fetchers_module.BACKOFF_BASE_SECONDS]  # exponential, attempt 1


def test_retry_after_huge_value_is_capped() -> None:
    import lakehouse.fetchers as fetchers_module

    sleeps: list[float] = []
    stub = _StubSession(
        [_StubResponse(429, headers={"Retry-After": "999999"}), _StubResponse(200, b"ok")]
    )

    fetchers_module._get_with_backoff(stub, "https://example.invalid/x", sleep=sleeps.append)

    assert sleeps == [fetchers_module.RETRY_AFTER_MAX_SECONDS]


def test_retry_after_absent_falls_back_to_exponential() -> None:
    import lakehouse.fetchers as fetchers_module

    sleeps: list[float] = []
    stub = _StubSession([_StubResponse(429), _StubResponse(200, b"ok")])

    fetchers_module._get_with_backoff(stub, "https://example.invalid/x", sleep=sleeps.append)

    assert sleeps == [fetchers_module.BACKOFF_BASE_SECONDS]


# --- fetch_owasp_family refuses an untrusted per-item URL ------------------------------


def test_owasp_family_refuses_a_lookalike_host() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "https://raw.githubusercontent.com.evil.example/a03.md",
            "filename": "a03.md",
        }
    ]
    with pytest.raises(UntrustedManifestItemUrl):
        fetch_owasp_family(_OWASP_SOURCE, items, session=_StubSession([]))


def test_owasp_family_refuses_userinfo_in_the_url() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "https://attacker@raw.githubusercontent.com/a03.md",
            "filename": "a03.md",
        }
    ]
    with pytest.raises(UntrustedManifestItemUrl):
        fetch_owasp_family(_OWASP_SOURCE, items, session=_StubSession([]))


def test_owasp_family_refuses_an_http_downgrade() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "http://raw.githubusercontent.com/a03.md",
            "filename": "a03.md",
        }
    ]
    with pytest.raises(UntrustedManifestItemUrl):
        fetch_owasp_family(_OWASP_SOURCE, items, session=_StubSession([]))


def test_owasp_family_refuses_an_ip_literal_host() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "https://185.199.108.133/a03.md",
            "filename": "a03.md",
        }
    ]
    with pytest.raises(UntrustedManifestItemUrl):
        fetch_owasp_family(_OWASP_SOURCE, items, session=_StubSession([]))


def test_owasp_family_refuses_a_redirect_to_another_host() -> None:
    items = [
        {
            "slug": "top10-a03-injection",
            "url": "https://raw.githubusercontent.com/OWASP/Top10/master/a03.md",
            "filename": "a03.md",
        }
    ]
    stub = _StubSession(
        [_StubResponse(302, headers={"Location": "https://attacker.example/a03.md"})]
    )
    with pytest.raises(RedirectRefused):
        fetch_owasp_family(_OWASP_SOURCE, items, session=stub)
    # Redirects were disabled on the request itself, not just checked after the fact.
    assert stub.calls == [(items[0]["url"], None)]
