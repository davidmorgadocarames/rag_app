"""Unit tests for per-user encryption (crypto-shred building blocks)."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet, InvalidToken

from rag_app.crypto import decrypt, encrypt, generate_user_key, unwrap_key, wrap_key


def _set_master(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def test_key_wrap_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_master(monkeypatch)
    key = generate_user_key()
    assert unwrap_key(wrap_key(key)) == key


def test_content_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_master(monkeypatch)
    key = generate_user_key()
    assert decrypt(key, encrypt(key, "secret message")) == "secret message"


def test_wrong_key_cannot_decrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_master(monkeypatch)
    key_a = generate_user_key()
    key_b = generate_user_key()
    token = encrypt(key_a, "secret")
    with pytest.raises(InvalidToken):
        decrypt(key_b, token)


def test_missing_data_master_key_fails_clearly_not_a_bare_fernet_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A test (or deployment) that forgets DATA_MASTER_KEY must not crash with Fernet's own
    generic, setting-agnostic message -- the error must name the setting. Set to the empty
    string, not deleted: an unset env var falls back to backend/.env locally (pydantic-settings
    precedence), which would mask this on a machine that has a real key there -- an explicit
    empty value always wins over the file, in CI and locally alike."""
    monkeypatch.setenv("DATA_MASTER_KEY", "")
    with pytest.raises(ValueError, match="DATA_MASTER_KEY"):
        wrap_key(generate_user_key())


def test_malformed_data_master_key_fails_clearly_not_a_bare_fernet_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", "not-a-valid-fernet-key")
    with pytest.raises(ValueError, match="DATA_MASTER_KEY"):
        wrap_key(generate_user_key())


# --- block asvs-crypto: MultiFernet master-key registry (ASVS V11.2.2, crypto agility) ------


def test_wrap_under_old_master_key_fails_without_data_master_key_previous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED-on-old-code proof: a per-user key wrapped under an OLD master key cannot be
    unwrapped once ``DATA_MASTER_KEY`` has rotated to a new one and nothing lists the old key
    -- exactly today's single-``Fernet`` behaviour (the ``MultiFernet`` registry below is what
    fixes this when the old key IS listed in ``DATA_MASTER_KEY_PREVIOUS``)."""
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", old_key)
    wrapped = wrap_key(generate_user_key())

    monkeypatch.setenv("DATA_MASTER_KEY", new_key)
    monkeypatch.delenv("DATA_MASTER_KEY_PREVIOUS", raising=False)
    with pytest.raises(InvalidToken):
        unwrap_key(wrapped)


def test_multifernet_registry_still_unwraps_a_key_wrapped_under_an_old_master_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GREEN: the SAME wrapped key from the test above unwraps once the old key is listed in
    ``DATA_MASTER_KEY_PREVIOUS`` -- "new key encrypts, old keys decrypt" (ASVS V11.2.2)."""
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", old_key)
    user_key = generate_user_key()
    wrapped = wrap_key(user_key)

    monkeypatch.setenv("DATA_MASTER_KEY", new_key)
    monkeypatch.setenv("DATA_MASTER_KEY_PREVIOUS", old_key)
    assert unwrap_key(wrapped) == user_key


def test_multifernet_registry_always_wraps_with_the_current_key_never_an_old_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The registry's own contract: a NEW wrap always uses the first (current) key, never one
    of the "old keys, decrypt-only" entries -- proven by dropping the old key afterwards and
    confirming the freshly wrapped key is STILL readable (it was never wrapped under it)."""
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", new_key)
    monkeypatch.setenv("DATA_MASTER_KEY_PREVIOUS", old_key)
    user_key = generate_user_key()
    wrapped = wrap_key(user_key)

    monkeypatch.delenv("DATA_MASTER_KEY_PREVIOUS", raising=False)  # old key fully dropped
    assert unwrap_key(wrapped) == user_key


def test_multifernet_registry_supports_more_than_one_previous_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two rotations back-to-back: a key wrapped under the OLDEST of three still unwraps
    while both prior keys remain listed (comma-separated, order after the current one does
    not matter -- MultiFernet tries every one)."""
    oldest, middle, current = (Fernet.generate_key().decode() for _ in range(3))
    monkeypatch.setenv("DATA_MASTER_KEY", oldest)
    user_key = generate_user_key()
    wrapped = wrap_key(user_key)

    monkeypatch.setenv("DATA_MASTER_KEY", current)
    monkeypatch.setenv("DATA_MASTER_KEY_PREVIOUS", f"{middle},{oldest}")
    assert unwrap_key(wrapped) == user_key


def test_multifernet_registry_tolerates_the_same_key_listed_as_both_current_and_previous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-asvs-crypto-2: the brief's "same key twice" case (an operator lists the key they
    are about to rotate AWAY FROM in ``DATA_MASTER_KEY_PREVIOUS`` before actually changing
    ``DATA_MASTER_KEY`` -- or simply forgets to drop it after a no-op "rotation" back to the
    same value). ``MultiFernet`` just tries a redundant ``Fernet`` instance built from the
    same key material -- encrypt/wrap and decrypt/unwrap still both work, never raising."""
    same_key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", same_key)
    monkeypatch.setenv("DATA_MASTER_KEY_PREVIOUS", same_key)
    user_key = generate_user_key()
    wrapped = wrap_key(user_key)
    assert unwrap_key(wrapped) == user_key
