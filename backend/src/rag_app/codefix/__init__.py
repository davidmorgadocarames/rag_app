"""Secure code-fix suggestions (Phase 20).

Dormant (X13, DEC-076): nothing in this package is imported by any route, task or MCP tool
yet. 20.1 (block 20-A2, this package's first content) only prepares a pasted snippet safely
-- size limits, a language-selector heuristic, secret redaction, untrusted-data wrapping and
encrypted-storage helpers (see ``rag_app.codefix.input``). The LangGraph ``code_fix`` task
(20.2), the static-verification sandbox (20.3) and the UI/MCP wiring (20.4) will call into it
behind ``CODE_FIX_ENABLED`` in later blocks. Per X13, security controls are never dormant
themselves -- only the feature that will eventually call them is: the redaction and
untrusted-wrapping functions here are fully active and tested from this block on, they are
simply not reachable yet because nothing routes user input to them.
"""

from __future__ import annotations
