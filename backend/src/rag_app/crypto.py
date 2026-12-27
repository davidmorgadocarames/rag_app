"""Per-user encryption for GDPR crypto-shredding.

Each user has a data key (Fernet) that encrypts their content. The data key is stored
wrapped by a master key (from settings). Deleting the wrapped key makes the user's
ciphertext unrecoverable; combined with hard deletion (see rag_app.erasure) this gives
defense-in-depth erasure that also covers ciphertext lingering in backups.

**Master-key agility (ASVS V11.2.2, block asvs-crypto).** ``_master()`` returns a
``cryptography.fernet.MultiFernet`` built from ``DATA_MASTER_KEY`` (current, always first)
and ``DATA_MASTER_KEY_PREVIOUS`` (comma-separated old keys, decrypt-only) -- the same
"current key first, old keys after" convention ``rag_app.client_ip``'s
``CLIENT_IP_HMAC_KEYS`` already uses for HMAC key rotation. ``MultiFernet.encrypt``/
``.wrap`` *always* uses the first (current) key; ``.decrypt``/``.unwrap`` tries every key in
order, so a row wrapped under a key that has since been rotated out of ``DATA_MASTER_KEY``
(but not yet dropped from ``DATA_MASTER_KEY_PREVIOUS``) still reads. ``rag_app.keyrewrap``
is the deliberate, offline, one-shot way to actually re-wrap every row onto a NEW current
key; this registry is what makes that rotation possible without a maintenance-window
restart split into two incompatible single-key processes -- see
``docs/security/KEY_MANAGEMENT.md`` for the full swap/re-encrypt procedure.

**Per-user data keys stay single-``Fernet`` on purpose.** Each per-user key
(:func:`generate_user_key`) is generated once, fresh, for exactly one user -- it never has
an "old version" of itself to decrypt, so :class:`MultiFernet` (a multi-KEY-VERSION-of-the-
SAME-secret concept) does not apply to :func:`encrypt`/:func:`decrypt`. Only the ONE master
key that wraps every per-user key needs agility.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, MultiFernet

from rag_app.config import get_settings


def _master_keys() -> list[str]:
    """``DATA_MASTER_KEY`` (current) first, then every non-empty, comma-separated entry of
    ``DATA_MASTER_KEY_PREVIOUS`` (old keys, decrypt-only) -- same order convention as
    ``rag_app.client_ip``'s ``CLIENT_IP_HMAC_KEYS``."""
    settings = get_settings()
    previous = [k.strip() for k in settings.data_master_key_previous.split(",") if k.strip()]
    return [settings.data_master_key, *previous]


def _master() -> MultiFernet:
    """Build the master-key ``MultiFernet``, failing clearly (naming the setting, never the
    value) when ``DATA_MASTER_KEY``/``DATA_MASTER_KEY_PREVIOUS`` is missing or malformed --
    ``Fernet(...)`` on its own only raises "Fernet key must be 32 url-safe base64-encoded
    bytes.", which gives no clue which of possibly several keys is wrong or that a setting is
    even involved; every direct caller of :func:`wrap_key`/:func:`unwrap_key` (tests, the SSO
    login path, etc.) hits this before ``validate_api_settings`` -- the API lifespan's own
    fail-fast check -- ever gets a chance to run, so this is the only place that actually
    catches a misconfigured key for those callers."""
    try:
        return MultiFernet([Fernet(key.encode()) for key in _master_keys()])
    except ValueError as exc:
        raise ValueError(
            "DATA_MASTER_KEY (or an entry in DATA_MASTER_KEY_PREVIOUS) is not a valid Fernet"
            " key (32 url-safe base64-encoded bytes) -- check that setting, never the key"
            " value itself"
        ) from exc


def generate_user_key() -> bytes:
    """Generate a new per-user data key (Fernet key)."""
    return Fernet.generate_key()


def wrap_key(user_key: bytes) -> bytes:
    """Encrypt a per-user key with the CURRENT master key for storage (``MultiFernet``
    always encrypts with the first key in its list -- never an old one)."""
    return _master().encrypt(user_key)


def unwrap_key(wrapped_key: bytes) -> bytes:
    """Decrypt a stored per-user key with the current OR any listed previous master key."""
    return _master().decrypt(wrapped_key)


def encrypt(user_key: bytes, plaintext: str) -> bytes:
    return Fernet(user_key).encrypt(plaintext.encode())


def decrypt(user_key: bytes, token: bytes) -> str:
    return Fernet(user_key).decrypt(token).decode()
