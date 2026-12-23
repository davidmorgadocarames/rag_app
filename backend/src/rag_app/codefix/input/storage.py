"""T20.1.5 -- storage: only in the conversation/artifacts tables, encrypted; purge steps.

This pipeline never opens its own file or table: a prepared snippet is meant to ride on the
SAME encrypted conversation/artifact rows every other message already uses
(``rag_app.crypto``, wired into the DB models by the conversations/artifacts API -- 20.2/20.4
own that wiring, outside this block's ``touches``). Because of that, the existing per-user
crypto-shredding erasure (``rag_app.erasure``: deleting the user's wrapped data key makes
every one of their rows permanently unreadable) already purges a stored snippet too -- no new
purge code is needed for this block.

These two helpers exist only so a caller does not have to import ``rag_app.crypto`` and
hand-rolled JSON directly: they encrypt/decrypt the fields a :class:`...pipeline.
CodeInputResult` carries. **Never** pass ``raw_snippet``/anything but ``result.
redacted_snippet`` here -- that is the whole point of T20.1.3.
"""

from __future__ import annotations

import json
from typing import Any

from rag_app.crypto import decrypt, encrypt


def encrypt_redacted_snippet(user_key: bytes, redacted_snippet: str, language: str) -> bytes:
    """Encrypt the already-redacted snippet + language with the user's own data key."""
    payload: dict[str, Any] = {"snippet": redacted_snippet, "language": language}
    return encrypt(user_key, json.dumps(payload))


def decrypt_redacted_snippet(user_key: bytes, blob: bytes) -> dict[str, Any]:
    """Inverse of :func:`encrypt_redacted_snippet`."""
    data: dict[str, Any] = json.loads(decrypt(user_key, blob))
    return data
