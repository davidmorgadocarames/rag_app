"""Pipeline-tracing settings (T16.5.4, block 16-T; DEC-071/DEC-077/DEC-123).

Tracing is OFF by default on every target and the app never needs a trace backend to run:
with ``TRACING_ENABLED=false`` nothing is built, no thread starts and no network call is made.
Turned on, ``rag_app.tracing`` exports anonymous per-request spans (stage names, durations,
never user text) over OTLP/HTTP to a self-hosted Langfuse (``deploy/langfuse/``) or any other
OTLP/HTTP collector -- the endpoint and the two keys are the only engine-specific settings.

**Fail-closed:** enabled with a missing endpoint/key, or with a plain-``http`` endpoint on a
non-local host (the Basic-auth keys and the trace metadata would cross the network in clear),
is a configuration error: :func:`tracing_settings_problems` names the settings (never a value)
and ``rag_app.config.validate_api_settings`` refuses the API start with it.
``rag_app.tracing`` re-checks the same list before building an exporter, so a Job/CLI that
skips the API's start-up checks stays untraced instead of exporting with a bad config.

Not a ``dev_only_flag``: the spans carry no personal data and go to the operator's own
collector, so a production operator may turn tracing on (DEC-071 "B+ cloud" already allowed
it in production behind this flag).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Hosts a plain-http endpoint may point at: this machine, or a container/cluster name that
# stays on the local Docker/k3d network (a single-label compose service name, or the two
# "the host as seen from a container" names Docker Desktop and k3d provide).
_LOCAL_HTTP_HOSTS = frozenset({"localhost", "host.docker.internal", "host.k3d.internal"})


class TracingSettings(BaseSettings):
    """Tracing settings, inherited by ``rag_app.config.Settings`` (DEBT-077 recipe)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    tracing_enabled: bool = False
    # OTLP/HTTP base URL; spans are POSTed to "<endpoint>/v1/traces". Self-hosted Langfuse:
    # http://localhost:3000/api/public/otel (deploy/langfuse/README.md).
    tracing_endpoint: str = ""
    # Langfuse project keys (HTTP Basic auth "public:secret"). Empty = not configured.
    tracing_public_key: str = ""
    tracing_secret_key: SecretStr = SecretStr("")
    # Per-export HTTP timeout. The export runs on a background thread, never on a request,
    # so this only bounds how long a stuck collector can hold one batch (and the exit flush).
    tracing_timeout_seconds: float = Field(default=2.0, gt=0, le=10)


def _http_host_is_local(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    return host in _LOCAL_HTTP_HOSTS or "." not in host


def tracing_settings_problems(settings: TracingSettings) -> list[str]:
    """Every tracing misconfiguration, by setting name only (empty list = fine or disabled)."""
    if not settings.tracing_enabled:
        return []
    problems: list[str] = []
    endpoint = settings.tracing_endpoint.strip()
    if not endpoint:
        problems.append("TRACING_ENDPOINT must be set while TRACING_ENABLED is true")
    else:
        parts = urlsplit(endpoint)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            problems.append("TRACING_ENDPOINT must be an http(s) URL with a host")
        elif parts.username or parts.password:
            problems.append("TRACING_ENDPOINT must not embed credentials (use the key settings)")
        elif parts.scheme == "http" and not _http_host_is_local(host):
            problems.append(
                "TRACING_ENDPOINT must use https unless it points at this machine or a local"
                " container name (the keys would cross the network in clear)"
            )
    if not settings.tracing_public_key.strip():
        problems.append("TRACING_PUBLIC_KEY must be set while TRACING_ENABLED is true")
    if not settings.tracing_secret_key.get_secret_value().strip():
        problems.append("TRACING_SECRET_KEY must be set while TRACING_ENABLED is true")
    return problems
