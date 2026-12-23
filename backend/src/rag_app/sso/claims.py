"""Claim handling: the group/MFA checks this feature needs, kept apart from
``oidc.py`` (token mechanics) so each half is testable with a plain claim dict -- no network,
no crypto.

**Admin never from the IdP.** No function anywhere in this package ever reads a
``role``, ``admin`` or similarly admin-shaped claim -- grep this package: there is no such
read. A brand-new SSO account (``rag_app.sso.login.find_or_create_user``) is always created
with the database's own default role (``'user'``), exactly like
``rag_app.api.admin.admin_create_user``'s own account creation never sets ``role=`` either."""

from __future__ import annotations

from typing import Any

# RFC 8176 ("Authentication Method Reference Values") factors that represent an actual
# second factor presented at THIS authentication -- "pwd" alone (password only) is
# deliberately excluded. "swk" (possession of a software key) and "fpt"
# (fingerprint biometric) are deliberately NOT in this set -- RFC 8176 does not say either
# one was used ALONGSIDE another factor, only that it was used; a login with `amr: ["fpt"]`
# and nothing else is single-factor biometric, not multi-factor. `otp`/`hwk`/`sms` stay
# because each one, by its own RFC 8176 definition, already implies a possession/knowledge
# factor distinct from a password; `mfa` is the IdP saying "multi-factor" outright.
MFA_AMR_VALUES = frozenset({"otp", "hwk", "sms", "mfa"})
# `acr` has no single fixed vocabulary across IdPs; this is the common convention (Dex,
# Keycloak, Entra) for "multi-factor was used", checked as a fallback when `amr` is absent.
# An assurance-level string (e.g. InCommon Silver) names a TRUST LEVEL, not
# literally "multi-factor was performed" -- dropped rather than treated as equivalent.
MFA_ACR_VALUES = frozenset({"mfa", "multi_factor"})


def claim_shows_mfa(claims: dict[str, Any]) -> bool:
    """True when the ID token itself reports an MFA factor -- ``amr`` (a list) or
    ``acr`` (a single string), whichever the IdP sends. Never inferred from anything else
    (e.g. never "trust it because the option is off" -- that decision belongs to the
    caller, not this function)."""
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    if MFA_AMR_VALUES.intersection(amr):
        return True
    return claims.get("acr") in MFA_ACR_VALUES


def group_values(claims: dict[str, Any], group_claim: str) -> list[str]:
    """The configured claim's values as a list of strings. Dex and most IdPs send `groups`
    as a JSON array, but a single string is tolerated too (same lenient array/scalar
    handling ``claim_shows_mfa`` gives ``amr``). Anything else (missing, wrong type) is
    treated as "no groups" -- never an error, the caller falls back to the demo
    department."""
    raw = claims.get(group_claim)
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(v) for v in raw]
    return []
