"""Optional generic OIDC SSO: off by default, tested with Dex.

See ``docs/SSO.md`` for the design, ``rag_app.api.features.sso`` for where the HTTP layer
is registered (``stage="dormant"`` until launched, X13), and this package's own modules for
the pieces: ``oidc`` (authorization-code + PKCE, ID-token verification), ``claims`` (group/
MFA claim reading), ``department_mapping`` (claim value -> department), ``login``
(find-or-create account + session issuance)."""

from __future__ import annotations
