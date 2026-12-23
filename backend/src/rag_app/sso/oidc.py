"""Generic OIDC client: authorization-code + PKCE against
any self-hosted IdP (tested with Dex). ID-token signatures are verified against the IdP's
OWN published JWKS through PyJWT's ``PyJWKClient`` with a fixed algorithm allow-list --
never a client-supplied key, never ``alg: none`` -- the same "proven library, explicit
algorithm" discipline the rest of this project's token handling already follows."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient

ALLOWED_ID_TOKEN_ALGORITHMS = ("RS256", "ES256")
HTTP_TIMEOUT_SECONDS = 5.0
PKCE_VERIFIER_BYTES = 64


class OidcError(RuntimeError):
    """The IdP, or the ID token it returned, could not be trusted. The message is shown to
    the caller, so it never carries a token, secret or internal id."""


@dataclass(frozen=True)
class OidcProviderConfig:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


@dataclass(frozen=True)
class PkceChallenge:
    verifier: str
    challenge: str  # S256 over `verifier`


def generate_pkce() -> PkceChallenge:
    """RFC 7636: a fresh, high-entropy verifier per login attempt and its S256 challenge."""
    verifier = secrets.token_urlsafe(PKCE_VERIFIER_BYTES)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return PkceChallenge(verifier=verifier, challenge=challenge)


def discover_provider(issuer: str) -> OidcProviderConfig:
    """Fetches ``<issuer>/.well-known/openid-configuration`` -- the three endpoints this
    client needs, nothing else. Raises :class:`OidcError` on any network/shape problem
    (fail closed, never a half-configured client), or if the document's own ``issuer``
    does not match ``issuer`` itself (OIDC Discovery 4.3: "the Issuer value returned MUST
    be identical to the Issuer URL that was directly used to retrieve the configuration
    information" -- without this check, ``verify_id_token``'s own `issuer=` match is only
    ever checked against whatever the discovery response itself claimed, never against
    what was actually configured)."""
    normalised_issuer = issuer.rstrip("/")
    url = normalised_issuer + "/.well-known/openid-configuration"
    try:
        resp = httpx.get(url, timeout=HTTP_TIMEOUT_SECONDS)
        resp.raise_for_status()
        doc = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise OidcError("could not reach the identity provider's discovery document") from exc
    try:
        doc_issuer = doc["issuer"]
        if not isinstance(doc_issuer, str) or doc_issuer.rstrip("/") != normalised_issuer:
            raise OidcError("the identity provider's discovery document names a different issuer")
        return OidcProviderConfig(
            issuer=doc_issuer,
            authorization_endpoint=doc["authorization_endpoint"],
            token_endpoint=doc["token_endpoint"],
            jwks_uri=doc["jwks_uri"],
        )
    except KeyError as exc:
        raise OidcError("the identity provider's discovery document is incomplete") from exc


def build_authorization_url(
    provider: OidcProviderConfig,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    nonce: str,
    pkce_challenge: str,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid profile email groups",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    }
    return f"{provider.authorization_endpoint}?{urlencode(params)}"


def exchange_code_for_id_token(
    provider: OidcProviderConfig,
    *,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    pkce_verifier: str,
) -> str:
    """Returns the raw (not yet verified) ``id_token`` from the token endpoint. Raises
    :class:`OidcError` if the exchange fails or the response carries no ID token."""
    try:
        resp = httpx.post(
            provider.token_endpoint,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": pkce_verifier,
            },
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise OidcError("the identity provider refused the authorization code") from exc
    id_token = body.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise OidcError("the identity provider's token response carries no ID token")
    return id_token


_JWKS_CLIENTS: dict[str, PyJWKClient] = {}


def _jwks_client(jwks_uri: str) -> PyJWKClient:
    # One cached client per jwks_uri for this process -- PyJWKClient already caches the
    # fetched keys internally (`cache_keys=True`); this dict only avoids re-parsing the URI
    # on every single login.
    client = _JWKS_CLIENTS.get(jwks_uri)
    if client is None:
        # timeout= matches HTTP_TIMEOUT_SECONDS (every other network call this module
        # makes) -- PyJWKClient's own default is 30s, well past what this package treats
        # as "the identity provider is unreachable" everywhere else.
        client = PyJWKClient(jwks_uri, cache_keys=True, lifespan=300, timeout=HTTP_TIMEOUT_SECONDS)
        _JWKS_CLIENTS[jwks_uri] = client
    return client


def verify_id_token(
    id_token: str, *, provider: OidcProviderConfig, client_id: str, nonce: str
) -> dict[str, Any]:
    """Verifies ``iss``, ``aud``, ``exp``/``iat`` and the signature against the IdP's own
    JWKS (``algorithms=`` is a fixed allow-list -- never ``alg: none``, never a key the
    caller supplied), then the one check PyJWT does not do itself: ``nonce`` must match this
    exact login attempt (anti replay-of-a-stale-token). Raises :class:`OidcError` on any
    mismatch; never returns a partially-checked claim set."""
    try:
        signing_key = _jwks_client(provider.jwks_uri).get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=list(ALLOWED_ID_TOKEN_ALGORITHMS),
            audience=client_id,
            issuer=provider.issuer,
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise OidcError("the identity provider's ID token failed verification") from exc
    if claims.get("nonce") != nonce:
        raise OidcError("the identity provider's ID token does not match this login attempt")
    return claims
