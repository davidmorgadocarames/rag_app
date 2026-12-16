"""Quota/bucket mechanisms distinct from `rag_app.usage_cap`/`rag_app.token_budget` (global
answer cap and per-day LLM token spend respectively) -- this package holds per-account,
per-CHANNEL token buckets (T17.3b.6, block docgen-bucket), the first consumer being document
generation (17-doc-gen/17-mcp-docgen, both dormant/not built yet)."""

from __future__ import annotations
