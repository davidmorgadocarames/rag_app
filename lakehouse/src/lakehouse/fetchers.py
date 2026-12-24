"""Phase 19 bronze fetchers.

Every function here resolves its `source_id` through `catalogue.get_source()` first, so a
fetcher can never read a source outside the Phase 19 allow-list -- the same enforcement
`lakehouse/tests/test_source_allowlist.py` already covers for the catalogue itself;
`test_fetchers_offline.py` and `test_allowlist.py` cover it at the fetcher/asset layer too.

CWE/CAPEC/CISA-KEV are one-shot GETs (`fetch_simple`). NVD paginates per CWE id, bounded by
a 3-year date window and a total-results cap (`fetch_nvd`) -- both public-rate-limited APIs,
so every GET goes through `_get_with_backoff`, which retries on HTTP 403/429 with exponential
backoff instead of crashing, and never logs the request headers (an optional NVD API key, if
the user typed one into their own local `.env`, rides in there; only the URL and status code
are ever logged).

`fetch_owasp_family` re-fetches corpus-v2 manifest items (OWASP top10/cheatsheets/ASVS) for
bronze lineage tracking -- a history/audit trail of what those documents looked like at fetch
time, never the thing that decides which corpus version the app serves.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

import requests

from .catalogue import Source, get_source

logger = logging.getLogger(__name__)

RETRYABLE_STATUSES = frozenset({403, 429})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_ATTEMPTS = 5
BACKOFF_BASE_SECONDS = 1.0
REQUEST_TIMEOUT_SECONDS = 30
RETRY_AFTER_MAX_SECONDS = 120.0  # cap: never honour an absurdly long server-requested wait

NVD_DATE_WINDOW = timedelta(days=365 * 3)
NVD_MAX_RESULTS_PER_PAGE = 2000
NVD_MAX_TOTAL_RESULTS = 100_000  # plan decision: CVEs for corpus CWEs, last 3 years, <= 100k
NVD_API_KEY_ENV_VAR = "NVD_API_KEY"  # optional, local .env only -- never a k8s secret, never CI

# The only host every OWASP-family manifest item's URL may point to (the real corpus fetcher,
# scripts/fetch_corpus.py, only ever builds raw.githubusercontent.com URLs). A manifest item
# comes from Dagster run config at materialization time, not from the fixed catalogue, so its
# URL is untrusted input -- see `_validate_owasp_item_url`.
OWASP_ALLOWED_HOST = "raw.githubusercontent.com"


class HttpResponse(Protocol):
    status_code: int
    content: bytes
    headers: Mapping[str, str]

    def raise_for_status(self) -> None: ...


class HttpSession(Protocol):
    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = True,
    ) -> HttpResponse: ...


class UntrustedManifestItemUrl(ValueError):
    """An OWASP-family manifest item's URL failed the scheme/host check -- refused before any
    network request is made."""


class RedirectRefused(RuntimeError):
    """A fetch that disabled redirects (OWASP-family items) got a 3xx response anyway -- it is
    never followed."""


def _validate_owasp_item_url(url: str) -> None:
    """https only, no userinfo, no IP-literal host, host must be exactly
    `OWASP_ALLOWED_HOST` (never a lookalike such as a subdomain or a suffix trick)."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise UntrustedManifestItemUrl(f"{url!r}: only https is allowed, got {parts.scheme!r}")
    if parts.username or parts.password:
        raise UntrustedManifestItemUrl(f"{url!r}: a URL with userinfo is never allowed")
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UntrustedManifestItemUrl(f"{url!r}: an IP-literal host is never allowed")
    if host.lower() != OWASP_ALLOWED_HOST:
        raise UntrustedManifestItemUrl(
            f"{url!r}: host {host!r} is not the allowed OWASP host {OWASP_ALLOWED_HOST!r}"
        )


@dataclass(frozen=True)
class FetchedPayload:
    """One raw payload bronze may append -- see `bronze.append_bronze` for the Delta row
    shape. `lineage_slug` is only set for OWASP-family items (the corpus-v2 slug this
    payload re-fetches); `None` for CWE/CAPEC/KEV/NVD, which have no prior corpus-v2 slug."""

    source_id: str
    url: str
    payload: bytes
    etag: str | None = None
    last_modified: str | None = None
    lineage_slug: str | None = None


class FetchFailed(RuntimeError):
    """A fetch exhausted its retry budget against a retryable (403/429) status."""


def _retry_after_seconds(
    response: HttpResponse, *, now: Callable[[], datetime] = lambda: datetime.now(UTC)
) -> float | None:
    """Parses a `Retry-After` response header (seconds or HTTP-date form, RFC 9110 §10.2.3).
    Returns `None` on an absent or unparseable value (the caller falls back to exponential
    backoff) or a non-negative number of seconds, capped at `RETRY_AFTER_MAX_SECONDS` so a
    malicious or misconfigured upstream can never stall a fetch for an absurd duration."""
    raw = response.headers.get("Retry-After") or response.headers.get("retry-after")
    if not raw:
        return None
    raw = raw.strip()
    if raw.isdigit():
        seconds = float(raw)
    else:
        try:
            when = parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            return None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - now()).total_seconds()
    return max(0.0, min(seconds, RETRY_AFTER_MAX_SECONDS))


def _get_with_backoff(
    session: HttpSession,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_attempts: int = MAX_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    allow_redirects: bool = True,
) -> HttpResponse:
    """GET with exponential backoff on HTTP 403/429 (the NVD/CISA public rate limits) instead
    of crashing, honouring a `Retry-After` response header when the server sends one. Never
    logs `headers` -- an optional API key may be in there; only the URL and status code ever
    reach the logger. When `allow_redirects=False` (the OWASP-family path), a 3xx response is
    never followed -- it is refused outright (`RedirectRefused`)."""
    attempt = 0
    while True:
        attempt += 1
        response = session.get(
            url, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=allow_redirects
        )
        if not allow_redirects and response.status_code in REDIRECT_STATUSES:
            raise RedirectRefused(
                f"GET {url} returned a redirect (HTTP {response.status_code}) -- never followed"
            )
        if response.status_code not in RETRYABLE_STATUSES:
            response.raise_for_status()
            return response
        if attempt >= max_attempts:
            raise FetchFailed(
                f"GET {url} failed after {attempt} attempts (last status {response.status_code})"
            )
        retry_after = _retry_after_seconds(response, now=now)
        wait = (
            retry_after if retry_after is not None else BACKOFF_BASE_SECONDS * (2 ** (attempt - 1))
        )
        logger.warning(
            "GET %s got HTTP %s, backing off %.1fs (attempt %d/%d)%s",
            url,
            response.status_code,
            wait,
            attempt,
            max_attempts,
            " [Retry-After honoured]" if retry_after is not None else "",
        )
        sleep(wait)


def _etag(response: HttpResponse) -> str | None:
    return response.headers.get("ETag") or response.headers.get("etag")


def _last_modified(response: HttpResponse) -> str | None:
    return response.headers.get("Last-Modified") or response.headers.get("last-modified")


def fetch_simple(source_id: str, *, session: HttpSession | None = None) -> FetchedPayload:
    """One-shot GET for a source whose whole payload is a single document (CWE zip, CAPEC
    xml, CISA KEV json). Raises `UnknownSourceId` (via `get_source`) for anything outside the
    catalogue allow-list."""
    source = get_source(source_id)
    sess = session or requests.Session()
    response = _get_with_backoff(sess, source.url)
    return FetchedPayload(
        source_id=source_id,
        url=source.url,
        payload=response.content,
        etag=_etag(response),
        last_modified=_last_modified(response),
    )


def fetch_cwe(*, session: HttpSession | None = None) -> FetchedPayload:
    return fetch_simple("cwe", session=session)


def fetch_capec(*, session: HttpSession | None = None) -> FetchedPayload:
    return fetch_simple("capec", session=session)


def fetch_cisa_kev(*, session: HttpSession | None = None) -> FetchedPayload:
    return fetch_simple("cisa-kev", session=session)


def _nvd_api_key() -> str | None:
    """Optional key the user typed into their own local `.env` (TF51). Read by name only --
    the value itself is never logged (see `_get_with_backoff`'s own contract)."""
    return os.environ.get(NVD_API_KEY_ENV_VAR) or None


def fetch_nvd(
    *,
    cwe_ids: Iterable[str],
    today: date | None = None,
    session: HttpSession | None = None,
    max_results_per_page: int = NVD_MAX_RESULTS_PER_PAGE,
    max_total_results: int = NVD_MAX_TOTAL_RESULTS,
    sleep: Callable[[float], None] | None = None,
) -> list[FetchedPayload]:
    """NVD 2.0 API, filtered by the corpus CWEs and a 3-year date window, one page per bronze
    row. Keyless by default (TF51); paginates per CWE id (the API accepts one `cweId` per
    call) bounded by `max_total_results` across every CWE combined."""
    source = get_source("nvd")
    sess = session or requests.Session()
    end = today or date.today()
    start = end - NVD_DATE_WINDOW
    api_key = _nvd_api_key()
    headers = {"apiKey": api_key} if api_key else None

    payloads: list[FetchedPayload] = []
    remaining = max_total_results
    for cwe_id in sorted(set(cwe_ids)):
        start_index = 0
        while remaining > 0:
            page_size = min(max_results_per_page, remaining)
            url = (
                f"{source.url}?cweId={cwe_id}"
                f"&pubStartDate={start.isoformat()}T00:00:00.000"
                f"&pubEndDate={end.isoformat()}T23:59:59.999"
                f"&resultsPerPage={page_size}&startIndex={start_index}"
            )
            response = _get_with_backoff(sess, url, headers=headers, sleep=sleep or time.sleep)
            payloads.append(
                FetchedPayload(
                    source_id="nvd",
                    url=url,
                    payload=response.content,
                    etag=_etag(response),
                    last_modified=_last_modified(response),
                )
            )
            body: dict[str, Any] = _json_loads(response.content)
            total_results = int(body.get("totalResults", 0))
            got = len(body.get("vulnerabilities", []))
            advanced = got or page_size
            start_index += advanced
            remaining -= advanced
            if got == 0 or start_index >= total_results:
                break
    return payloads


def _json_loads(payload: bytes) -> dict[str, Any]:
    import json

    return json.loads(payload)


def select_manifest_items_for_source(
    source: Source, manifest_items: Iterable[Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """Every manifest item whose slug prefix (before the first `-`) matches this source's
    `v2_slug_prefixes` -- the same rule `catalogue.already_in_v2` uses. A source with no
    declared prefix (CWE/CAPEC/KEV/NVD) never selects anything."""
    if not source.v2_slug_prefixes:
        return []
    return [
        item
        for item in manifest_items
        if str(item["slug"]).split("-", 1)[0] in source.v2_slug_prefixes
    ]


def fetch_owasp_family(
    source: Source,
    manifest_items: Iterable[Mapping[str, Any]],
    *,
    session: HttpSession | None = None,
) -> list[FetchedPayload]:
    """Re-fetches each given corpus-v2 manifest item's own URL -- bronze lineage tracking for
    the OWASP document families. The caller selects which items to pass in
    (`select_manifest_items_for_source`); this function does not filter further.

    Each item's URL is untrusted input (it comes from Dagster run config at materialization
    time, not from the fixed catalogue): every URL is checked against
    `_validate_owasp_item_url` BEFORE any network request, and the request itself disables
    redirects (`RedirectRefused` on any 3xx) so a compromised/misconfigured upstream cannot
    smuggle the fetch onto a different host via a redirect either."""
    sess = session or requests.Session()
    payloads = []
    for item in manifest_items:
        url = str(item["url"])
        _validate_owasp_item_url(url)
        response = _get_with_backoff(sess, url, allow_redirects=False)
        payloads.append(
            FetchedPayload(
                source_id=source.source_id,
                url=url,
                payload=response.content,
                etag=_etag(response),
                last_modified=_last_modified(response),
                lineage_slug=str(item["slug"]),
            )
        )
    return payloads
