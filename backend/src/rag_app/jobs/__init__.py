"""Generic async job queue (T17.2.1-3, block 17-D1): see `rag_app.jobs.queue` (the Postgres
`jobs` table, claim/lease/cancel primitives) and `rag_app.jobs.worker` (the worker loop:
back-off, idempotent claim/retry, cancellation). `rag_app.api.features.jobs` is the dormant
HTTP surface (create, status poll, SSE progress, cancel)."""

from __future__ import annotations
