"""The live requests panel backend (T15.15.1, block 15-reqpanel-be): a metadata-only request
log, its filters/actions API and its retention sweep. See ``rag_app.request_log.store`` and
``rag_app.db.models.RequestLog``."""

from __future__ import annotations
