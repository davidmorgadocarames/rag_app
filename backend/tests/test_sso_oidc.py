"""Pure OIDC-mechanics tests (no DB, no network): PKCE, the authorization URL, and ID-token
verification against a locally-signed test token -- no real IdP involved here (see
``test_api_sso.py`` for the route-level flow and ``docs/SSO.md`` for the manual check
against a real test IdP)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from rag_app.sso import oidc

ISSUER = "https://idp.example.test"
CLIENT_ID = "secrag-test-client"


@dataclass
class _FakeSigningKey:
    key: object


class _FakeJwksClient:
    def __init__(self, key: object) -> None:
        self._key = key

    def get_signing_key_from_jwt(self, token: str) -> _FakeSigningKey:
        return _FakeSigningKey(key=self._key)


def _provider() -> oidc.OidcProviderConfig:
    return oidc.OidcProviderConfig(
        issuer=ISSUER,
        authorization_endpoint=f"{ISSUER}/auth",
        token_endpoint=f"{ISSUER}/token",
        jwks_uri=f"{ISSUER}/keys",
    )


def _mock_jwks(monkeypatch: pytest.MonkeyPatch, public_key: object) -> None:
    monkeypatch.setattr(oidc, "_jwks_client", lambda jwks_uri: _FakeJwksClient(public_key))


def _signed_token(private_key: rsa.RSAPrivateKey, **claim_overrides: object) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
        "nonce": "test-nonce",
    }
    claims.update(claim_overrides)
    return jwt.encode(claims, private_key, algorithm="RS256")


@pytest.fixture()
def rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def test_pkce_challenge_is_the_s256_hash_of_the_verifier() -> None:
    import base64
    import hashlib

    challenge = oidc.generate_pkce()
    digest = hashlib.sha256(challenge.verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    assert challenge.challenge == expected
    assert "=" not in challenge.challenge


def test_two_pkce_challenges_never_collide() -> None:
    a = oidc.generate_pkce()
    b = oidc.generate_pkce()
    assert a.verifier != b.verifier
    assert a.challenge != b.challenge


def test_authorization_url_carries_every_required_parameter() -> None:
    url = oidc.build_authorization_url(
        _provider(),
        client_id=CLIENT_ID,
        redirect_uri="https://app.example.test/api/auth/sso/callback",
        state="state-value",
        nonce="nonce-value",
        pkce_challenge="challenge-value",
    )
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "idp.example.test"
    params = parse_qs(parsed.query)
    assert params["response_type"] == ["code"]
    assert params["client_id"] == [CLIENT_ID]
    assert params["state"] == ["state-value"]
    assert params["nonce"] == ["nonce-value"]
    assert params["code_challenge"] == ["challenge-value"]
    assert params["code_challenge_method"] == ["S256"]


def test_verify_id_token_accepts_a_correctly_signed_token(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    token = _signed_token(private_key)
    claims = oidc.verify_id_token(
        token, provider=_provider(), client_id=CLIENT_ID, nonce="test-nonce"
    )
    assert claims["sub"] == "user-1"


def test_verify_id_token_rejects_a_nonce_mismatch(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    token = _signed_token(private_key)
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(
            token, provider=_provider(), client_id=CLIENT_ID, nonce="a-different-nonce"
        )


def test_verify_id_token_rejects_a_wrong_audience(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    token = _signed_token(private_key, aud="someone-elses-client")
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(token, provider=_provider(), client_id=CLIENT_ID, nonce="test-nonce")


def test_verify_id_token_rejects_a_wrong_issuer(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    token = _signed_token(private_key, iss="https://not-the-real-idp.example.test")
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(token, provider=_provider(), client_id=CLIENT_ID, nonce="test-nonce")


def test_verify_id_token_rejects_an_expired_token(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    token = _signed_token(private_key, exp=int(time.time()) - 10)
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(token, provider=_provider(), client_id=CLIENT_ID, nonce="test-nonce")


def test_verify_id_token_never_accepts_the_none_algorithm(
    monkeypatch: pytest.MonkeyPatch, rsa_keypair: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]
) -> None:
    # A token self-signed with `alg: none` and no signature at all -- the classic JWT
    # forgery. `jwt.decode`'s fixed `algorithms=` allow-list (never read from the token
    # itself, and a real key is still handed to it here) means this must fail on the
    # algorithm alone, not merely because no real key was available.
    _private_key, public_key = rsa_keypair
    _mock_jwks(monkeypatch, public_key)
    now = int(time.time())
    unsigned = jwt.encode(
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "attacker",
            "iat": now,
            "exp": now + 300,
            "nonce": "test-nonce",
        },
        key="",
        algorithm="none",
    )
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(
            unsigned, provider=_provider(), client_id=CLIENT_ID, nonce="test-nonce"
        )


# --- discover_provider: issuer must match (OIDC Discovery 4.3) ---------------------------


class _FakeResponse:
    def __init__(self, body: dict[str, object]) -> None:
        self._body = body

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return self._body


def _discovery_body(issuer: str) -> dict[str, object]:
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/auth",
        "token_endpoint": f"{issuer}/token",
        "jwks_uri": f"{issuer}/keys",
    }


def test_discover_provider_accepts_a_matching_issuer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        oidc.httpx, "get", lambda url, timeout: _FakeResponse(_discovery_body(ISSUER))
    )
    provider = oidc.discover_provider(ISSUER)
    assert provider.issuer == ISSUER


def test_discover_provider_tolerates_a_trailing_slash_on_either_side(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        oidc.httpx, "get", lambda url, timeout: _FakeResponse(_discovery_body(ISSUER + "/"))
    )
    provider = oidc.discover_provider(ISSUER)
    assert provider.issuer == ISSUER + "/"


def test_discover_provider_refuses_a_mismatched_issuer(monkeypatch: pytest.MonkeyPatch) -> None:
    # The document claims a DIFFERENT issuer than the one actually configured/fetched --
    # OIDC Discovery 4.3 requires these to match; without this check, `verify_id_token`'s
    # own `issuer=` comparison would only ever be checked against whatever this (possibly
    # attacker-influenced) document itself claimed.
    monkeypatch.setattr(
        oidc.httpx,
        "get",
        lambda url, timeout: _FakeResponse(_discovery_body("https://not-the-configured-idp.test")),
    )
    with pytest.raises(oidc.OidcError):
        oidc.discover_provider(ISSUER)
