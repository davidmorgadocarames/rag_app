"""DA-12bB-1 (T12.4.4, F3/OWASP-A07): ``/auth/register`` must cost the SAME whether the
address already has an account or not -- not just return the same body. Mirrors
``backend/tests/test_security.py::test_login_timing_does_not_distinguish_a_real_account_from_a_missing_one``
but at the route level, since the discriminating cost here is the whole register handler
(the argon2 hash plus the attempted DB writes), not a single function call.
"""

from __future__ import annotations

import time
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")  # best-effort emailer: no real network, no jitter
    return db_engine


def _client() -> TestClient:
    app = create_app()
    # A FRESH SignupTracker per request (never shared across the repeated calls below): the
    # repeated register attempts this test makes would otherwise trip the per-IP signup
    # velocity risk check (rag_app.risk, >= 5 recent signups from the same address) long
    # before the timing measurement completes -- same override as
    # backend/tests/security/test_client_tampering.py.
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    # T12.4.8: same reasoning -- a fresh EmailAbuseLimiter per app, not the process-wide
    # singleton, so this test's many repeated register calls never trip the new per-IP cap.
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _new_email() -> str:
    return f"register-timing-{uuid.uuid4().hex[:12]}@example.test"


def test_register_timing_does_not_distinguish_an_existing_account_from_a_new_one(
    api_env: Engine,
) -> None:
    """DA-12bB-1: the existing-email branch (``IntegrityError`` on the unique index) must
    pay the same argon2-hash + DB-write cost as the brand-new-account branch. A regression to
    "no hash, no DB write on the existing branch" would make that branch's typical cost close
    to instant -- a ratio nothing like the ~1x this test allows.

    Hardened (DEBT-050 same-file-family sweep, 15-C-fix7): same final shape as
    ``test_password_reset.py``'s
    ``test_forgot_password_timing_does_not_distinguish_an_existing_account_from_an_unknown_one``
    (DEBT-050, see that test's own docstring for the full reproduction history across three
    successively-hardened shapes) -- **3 independent trials, median of the 3 trial ratios**,
    each trial a 5-pair warm-up + ABBA-alternated ``samples=25`` measurement compared by
    MEDIAN. A sequential block (the original shape) is vulnerable to a shared-CI-runner
    hiccup landing entirely inside ONE block; a fixed measurement order is vulnerable to a
    systematic drift across the whole run; and even ABBA-alternated single-trial medians
    were shown locally to occasionally catch a genuine, transient I/O stall on the
    existing-account branch's extra DB write (one bad trial in ~20). Taking the median OF 3
    trial ratios tolerates exactly one such bad trial while still catching a REAL,
    persistent regression (which would make every trial bad, not just one). The ``2.0x``
    floor per trial is unchanged -- loose enough for normal jitter on a handful of samples,
    tight enough that a real regression (many-x, not borderline) still fails it."""
    import statistics

    client = _client()
    existing_email = _new_email()
    register = client.post(
        "/auth/register", json={"email": existing_email, "password": _password()}
    )
    assert register.status_code == 202, register.text

    samples = 25
    trials = 3

    def _call_existing() -> float:
        start = time.perf_counter()
        response = client.post(
            "/auth/register", json={"email": existing_email, "password": _password()}
        )
        elapsed = time.perf_counter() - start
        assert response.status_code == 202, response.text
        return elapsed

    def _call_new() -> float:
        start = time.perf_counter()
        response = client.post(
            "/auth/register", json={"email": _new_email(), "password": _password()}
        )
        elapsed = time.perf_counter() - start
        assert response.status_code == 202, response.text
        return elapsed

    def _one_trial() -> float:
        # Warm-up: 5 alternating pairs, not 1 -- lets a cold connection pool / first-query
        # cache fill settle before any measured sample.
        for _ in range(5):
            _call_new()
            _call_existing()

        existing_samples: list[float] = []
        new_samples: list[float] = []
        for i in range(samples):
            # ABBA alternation, not a fixed order -- cancels a systematic drift across the
            # trial (see the docstring above).
            if i % 2 == 0:
                existing_samples.append(_call_existing())
                new_samples.append(_call_new())
            else:
                new_samples.append(_call_new())
                existing_samples.append(_call_existing())

        existing_med = statistics.median(existing_samples)
        new_med = statistics.median(new_samples)
        return max(existing_med, new_med) / min(existing_med, new_med)

    trial_ratios = [_one_trial() for _ in range(trials)]
    ratio = statistics.median(trial_ratios)
    assert ratio < 2.0, (
        f"timing differs too much between an existing account and a new one across "
        f"{trials} trials: per-trial ratios {[round(r, 2) for r in trial_ratios]}, "
        f"median {ratio:.2f} >= 2.0 -- an attacker could time-distinguish them (tolerance "
        "documented above: both must pay the same real argon2 + DB-write cost)"
    )
