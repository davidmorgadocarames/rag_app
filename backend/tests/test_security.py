"""Unit tests for password hashing.

T15.2.5: the JWT roundtrip tests that used to live here (``create_token``/``decode_token``)
are removed along with the functions themselves -- see ``rag_app.security``'s module
docstring."""

from __future__ import annotations

import secrets
import time
from types import SimpleNamespace

from argon2 import PasswordHasher

from rag_app.security import (
    dummy_password_hash,
    hash_password,
    maybe_rehash_password,
    verify_password,
)


def test_password_roundtrip() -> None:
    digest = hash_password("correct horse battery staple")
    assert digest != "correct horse battery staple"  # not stored in plaintext
    assert verify_password("correct horse battery staple", digest) is True
    assert verify_password("wrong password", digest) is False


# --- T12.4.1: constant-time login (F3, user enumeration via timing) ------------------------


def test_dummy_password_hash_is_a_real_verifiable_argon2_hash() -> None:
    """``dummy_password_hash()`` must be a genuine argon2 hash (so ``verify_password`` pays
    the real argon2 cost against it), stable within one process, and never a password any
    real account could plausibly have."""
    digest = dummy_password_hash()
    assert digest == dummy_password_hash()  # cached, stable within the process
    assert digest.startswith("$argon2")
    assert verify_password("anything", digest) is False


def test_login_timing_does_not_distinguish_a_real_account_from_a_missing_one() -> None:
    """T12.4.1 (F3, OWASP-A07): the login route calls ``verify_password`` against the REAL
    hash when the account exists and against ``dummy_password_hash()`` when it does not --
    both are genuine argon2 hashes, so the verify cost is paid identically either way. This
    measures the hash-verify step directly (no HTTP/DB round trip): argon2's own cost
    (tens of milliseconds per call) dominates any OS-scheduling jitter at this repetition
    count, which is what keeps the tolerance below both robust on a loaded machine AND tight
    enough to actually catch a regression to the old "skip verify_password entirely when no
    user matches" shape (that regression would make the "missing account" path close to
    instant -- a ratio near 0, nothing like the ~1x this test allows).

    Hardened (DEBT-050 same-file-family sweep, 15-C-fix7): same shape as
    ``test_password_reset.py``'s forgot-password timing test (DEBT-050) and
    ``test_register_timing.py``'s register timing test -- two SEQUENTIAL blocks of calls
    compared by a raw mean ratio -- so hardened the same way even though THIS test never
    actually flaked: a pure in-process ``verify_password`` call has no HTTP/DB round trip to
    pick up shared-runner jitter from, which is why its tolerance held in practice, but the
    structural fragility (one hiccup, or a systematic drift, anywhere across a whole
    sequential/fixed-order run skews the comparison) is identical. ``samples=15`` calls
    (same count as the old ``repeats``), ABBA-alternated (not a fixed "real always first"
    order -- cancels any systematic drift across the run) and compared by MEDIAN; the
    ``2.0x`` floor is unchanged."""
    import statistics

    real_hash = hash_password("a-real-password-" + secrets.token_hex(8))
    dummy_hash = dummy_password_hash()
    samples = 15

    def _call(digest: str) -> float:
        start = time.perf_counter()
        verify_password("a-wrong-guess", digest)
        return time.perf_counter() - start

    # Warm up (first argon2 call sometimes pays a one-off cost, e.g. CPU feature detection)
    # so the measured loops below are not skewed by whichever branch happens to run first.
    for _ in range(3):
        verify_password("warmup", real_hash)
        verify_password("warmup", dummy_hash)

    real_samples: list[float] = []
    dummy_samples: list[float] = []
    for i in range(samples):
        # ABBA alternation, not a fixed order -- see the docstring above.
        if i % 2 == 0:
            real_samples.append(_call(real_hash))
            dummy_samples.append(_call(dummy_hash))
        else:
            dummy_samples.append(_call(dummy_hash))
            real_samples.append(_call(real_hash))

    real_med = statistics.median(real_samples)
    dummy_med = statistics.median(dummy_samples)
    ratio = max(real_med, dummy_med) / min(real_med, dummy_med)
    assert ratio < 2.0, (
        f"timing differs too much between a real account ({real_med * 1000:.1f} ms/call "
        f"median) and a missing one ({dummy_med * 1000:.1f} ms/call median) -- an attacker"
        " could time-distinguish them (tolerance documented above: both pay the same real"
        " argon2 cost)"
    )


# --- ASVS V11.2.2 (block asvs-crypto): rehash-on-login mechanism (crypto agility) -----------


def test_maybe_rehash_password_rehashes_a_hash_with_stale_argon2_parameters() -> None:
    """RED-on-old-code proof: pre-block, ``rag_app.security`` has no
    ``maybe_rehash_password`` at all (an ``ImportError`` above would already fail this whole
    module). Deliberately weaker params than ``_hasher``'s current defaults (time_cost=3,
    memory_cost=65536, parallelism=4) simulate a password hashed under yesterday's argon2
    configuration."""
    stale_hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    password = "a-real-password-" + secrets.token_hex(8)
    stale_hash = stale_hasher.hash(password)
    user = SimpleNamespace(password_hash=stale_hash)

    maybe_rehash_password(user, password)

    assert user.password_hash != stale_hash
    assert verify_password(password, user.password_hash) is True


def test_maybe_rehash_password_is_a_noop_when_the_hash_already_matches_current_params() -> None:
    """A hash already produced under ``_hasher``'s CURRENT parameters (``hash_password``'s
    own output) is left byte-for-byte unchanged -- every ordinary login today, before argon2
    parameters are ever actually changed in ``security.py``."""
    password = "a-real-password-" + secrets.token_hex(8)
    current_hash = hash_password(password)
    user = SimpleNamespace(password_hash=current_hash)

    maybe_rehash_password(user, password)

    assert user.password_hash == current_hash


def test_maybe_rehash_password_does_nothing_without_a_stored_hash() -> None:
    """A user with no password hash at all (SSO-only / invite-not-redeemed shape elsewhere in
    this codebase) must never reach argon2's ``check_needs_rehash`` with ``None`` -- a no-op,
    not a crash."""
    user = SimpleNamespace(password_hash=None)
    maybe_rehash_password(user, "irrelevant")
    assert user.password_hash is None
