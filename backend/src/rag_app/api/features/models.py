"""Discovery shim (T15.10.1): the real implementation lives in ``rag_app.api.models``
(block 15-model-be's own declared file); this one-line import triggers that module's own
``register_router`` call as a side effect of being imported -- the same "a new feature is a
new file under ``rag_app.api.features``, nothing in ``api.app`` changes" contract 15-modular
established, without moving the actual route/schema code out of its declared home (same
shape as ``rag_app.api.features.reqpanel``'s shim for ``rag_app.api.admin_requests``).

Living-graph note (F59): this file itself was not named in ``PARALLEL_PLAN.md``'s
``touches`` for ``15-model-be`` (only ``backend/src/rag_app/api/models.py`` was) -- it is
the same mandatory, near-zero-risk wiring file every other non-core feature router needs to
be discovered at all (``reqpanel.py``, ``stream_v2.py``, ``switches.py``, ``doc_bucket.py``,
``dummy_feature.py`` are its siblings); flagged under "Deviations" in this block's report for
the orchestrator to add to the graph."""

from __future__ import annotations

from rag_app.api import models  # noqa: F401
