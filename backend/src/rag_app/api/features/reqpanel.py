"""Discovery shim (T15.10.1): the real implementation lives in ``rag_app.api.
admin_requests`` (block 15-reqpanel-be's own declared file); this one-line import triggers
that module's own ``register_router`` call as a side effect of being imported -- the same
"a new feature is a new file under ``rag_app.api.features``, nothing in ``api.app`` changes"
contract 15-modular established, without moving the actual route/schema code out of its
declared home."""

from __future__ import annotations

from rag_app.api import admin_requests  # noqa: F401
