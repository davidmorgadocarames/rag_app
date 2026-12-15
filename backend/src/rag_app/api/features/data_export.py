"""Discovery shim (T15.19.1, DEC-076): the real implementation lives in
``rag_app.api.data_export`` (block dsar-export's own declared file); this module registers it
``stage="dormant"`` -- none of its three routes exist in the normal (prod) shape, same "a new
feature is a new file under ``rag_app.api.features``, nothing in ``api.app`` changes" contract
15-modular established (see ``rag_app.api.features.switches`` for the ``stage="launched"``
counterpart of this exact shim shape)."""

from __future__ import annotations

from rag_app.api import data_export, registry

FEATURE_ID = "data-export"

registry.register_router(FEATURE_ID, data_export.router, stage="dormant")
