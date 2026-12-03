"""rag_app.sessions.device_hint_from_user_agent (T15.2.1): pure, no DB needed -- unlike
test_sessions.py (`pytest.mark.db`), this file runs even without TEST_DATABASE_URL."""

from __future__ import annotations

import pytest

from rag_app import sessions

pytestmark = pytest.mark.security


@pytest.mark.parametrize(
    ("user_agent", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)"
            " Chrome/120.0.0.0 Safari/537.36",
            "Chrome on Windows",
        ),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"
            " (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
            "Safari on macOS",
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15"
            " (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
            "Safari on iOS",
        ),
        (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)"
            " Chrome/120.0.0.0 Safari/537.36",
            "Chrome on Linux",
        ),
        ("some-weird-custom-client/1.0", "Unknown device"),
    ],
)
def test_device_hint_from_user_agent(user_agent: str | None, expected: str | None) -> None:
    assert sessions.device_hint_from_user_agent(user_agent) == expected


def test_device_hint_never_contains_the_raw_header_verbatim() -> None:
    """T15.2.1's own Done-when ("no raw IP") extends to the whole hint: it must be a coarse
    LABEL, never an echo of the real header (which can carry far more detail than a browser
    + OS name, e.g. exact minor versions)."""
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
    hint = sessions.device_hint_from_user_agent(ua)
    assert hint is not None and hint != ua
    assert "537.36" not in hint and "120.0.0.0" not in hint
