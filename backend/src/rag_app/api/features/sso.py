"""Discovery shim (X13): the real implementation lives in ``rag_app.api.sso``;
this module registers it ``stage="dormant"`` -- neither
route exists in the normal (prod) shape, same "a new feature is a new file under
``rag_app.api.features``, nothing in ``api.app`` changes" contract this package already
follows (see ``rag_app.api.features.data_export`` for the exact same shape)."""

from __future__ import annotations

from rag_app.api import registry, sso

FEATURE_ID = "sso"

registry.register_router(FEATURE_ID, sso.router, stage="dormant")
