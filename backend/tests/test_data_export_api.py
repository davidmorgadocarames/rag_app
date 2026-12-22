"""``POST/GET /account/export*`` HTTP surface (T15.19.1, block dsar-export, dormant/X13):
dormant-by-default proof (same "two shapes" discipline as ``test_registry_dummy_feature.py``/
``test_stream_v2_api.py``), MFA re-authentication gate, the schema test (every included
category present, every excluded one absent), the 24h cap, and the one-use/15-minute download
link -- all through the real routes, ``preview_all=True`` (the normal shape has none of these
routes at all, proved first below)."""

from __future__ import annotations

import datetime as dt
import io
import json
import uuid
import zipfile

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.crypto import encrypt, generate_user_key, unwrap_key, wrap_key
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import Conversation, Message, User, UserKey
from rag_app.security import hash_password

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def _client(*, preview_all: bool = False) -> TestClient:
    return TestClient(create_app(preview_all=preview_all), base_url=BASE_URL)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _make_verified_user(db_engine: Engine, password: str) -> tuple[uuid.UUID, str]:
    email = f"export-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        key = generate_user_key()
        user = User(email=email, password_hash=hash_password(password), email_verified=True)
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(key)))
        session.commit()
        return user.id, email


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    response = client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return _csrf_header(response)


def _enroll_confirm_and_step_up(
    client: TestClient, csrf: dict[str, str], password: str
) -> dict[str, str]:
    """Returns a FRESH csrf header (step-up rotates the session/CSRF cookies)."""
    enroll = client.post(
        "/account/mfa/enroll", json={"current_password": password}, headers=csrf
    )
    assert enroll.status_code == 200, enroll.text
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=csrf,
    )
    assert confirm.status_code == 200, confirm.text
    totp = pyotp.TOTP(secret)
    next_code = totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))
    step_up = client.post("/account/mfa/step-up", json={"code": next_code}, headers=csrf)
    assert step_up.status_code == 200, step_up.text
    return _csrf_header(step_up)


def _zip_payload(zip_bytes: bytes) -> dict[str, object]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        assert "README.md" in zf.namelist()
        return json.loads(zf.read("data.json"))


# --- dormant two-shape proof ---------------------------------------------------------------


def test_routes_are_404_in_prod_shape(api_env: Engine) -> None:
    client = _client()
    assert client.post("/account/export").status_code == 404
    assert client.get("/account/export/status").status_code == 404
    assert client.get("/account/export/download", params={"token": "x"}).status_code == 404


def test_request_route_exists_in_preview_all_but_needs_auth(api_env: Engine) -> None:
    client = _client(preview_all=True)
    response = client.post("/account/export")
    assert response.status_code in (401, 403)


# --- MFA re-authentication gate -------------------------------------------------------------


def test_no_mfa_enrolled_means_no_export(api_env: Engine) -> None:
    """ "No MFA -> no export": an account that never enrolled MFA can never have
    ``mfa_verified_at`` set at all, so ``require_permission_and_mfa`` refuses -- there is no
    separate flag to bypass."""
    password = _password()
    user_id, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    response = client.post("/account/export", headers=csrf)
    assert response.status_code == 403
    with api_env.connect() as conn:
        count = conn.execute(
            text("SELECT count(*) FROM data_exports WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert count == 0


# --- schema, happy path -----------------------------------------------------------------------


def test_export_contains_every_included_category_and_none_of_the_excluded(
    api_env: Engine,
) -> None:
    password = _password()
    user_id, email = _make_verified_user(api_env, password)
    other_password = _password()
    _, other_email = _make_verified_user(api_env, other_password)

    with Session(api_env) as session:
        conv = Conversation(user_id=user_id)
        session.add(conv)
        session.flush()
        user = session.get(User, user_id)
        assert user is not None and user.key is not None
        key = unwrap_key(user.key.wrapped_key)
        session.add(
            Message(
                conversation_id=conv.id,
                role="user",
                content_encrypted=encrypt(key, "what is XSS?"),
            )
        )
        session.commit()

    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    csrf = _enroll_confirm_and_step_up(client, csrf, password)

    response = client.post("/account/export", headers=csrf)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] in ("pending", "running", "done")  # the background job may finish fast

    status_response = client.get("/account/export/status")
    assert status_response.status_code == 200, status_response.text
    status_body = status_response.json()
    assert status_body["status"] == "done", status_body  # TestClient runs BackgroundTasks inline
    token = status_body["download_token"]
    assert token

    download = client.get("/account/export/download", params={"token": token})
    assert download.status_code == 200, download.text
    assert download.headers["content-type"] == "application/zip"
    payload = _zip_payload(download.content)

    for key_name in (
        "schema_version",
        "generated_at",
        "profile",
        "conversations",
        "artefacts",
        "settings",
        "consents",
        "audit_actions",
        "mfa",
        "traces",
    ):
        assert key_name in payload, f"missing included category: {key_name}"

    assert payload["profile"]["email"] == email
    assert payload["mfa"]["enabled"] is True
    assert payload["conversations"][0]["messages"][0]["content"] == "what is XSS?"

    raw = download.content
    with api_env.connect() as conn:
        password_hash = conn.execute(
            text("SELECT password_hash FROM users WHERE id = :u"), {"u": user_id}
        ).scalar_one()
    assert password_hash.encode() not in raw  # excluded: password hash
    assert other_email.encode() not in raw  # excluded: another user's data


def test_second_export_within_24h_is_refused(api_env: Engine) -> None:
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    csrf = _enroll_confirm_and_step_up(client, csrf, password)

    first = client.post("/account/export", headers=csrf)
    assert first.status_code == 202, first.text

    second = client.post("/account/export", headers=csrf)
    assert second.status_code == 429, second.text


def test_download_link_works_once_and_then_fails(api_env: Engine) -> None:
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    csrf = _enroll_confirm_and_step_up(client, csrf, password)

    client.post("/account/export", headers=csrf)
    token = client.get("/account/export/status").json()["download_token"]
    assert token

    first = client.get("/account/export/download", params={"token": token})
    assert first.status_code == 200

    second = client.get("/account/export/download", params={"token": token})
    assert second.status_code == 404


def test_download_link_expires_after_15_minutes(api_env: Engine) -> None:
    password = _password()
    user_id, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    csrf = _enroll_confirm_and_step_up(client, csrf, password)

    client.post("/account/export", headers=csrf)
    token = client.get("/account/export/status").json()["download_token"]
    assert token

    with api_env.begin() as conn:
        conn.execute(
            text(
                "UPDATE data_exports SET expires_at = now() - interval '1 second'"
                " WHERE user_id = :u"
            ),
            {"u": user_id},
        )

    response = client.get("/account/export/download", params={"token": token})
    assert response.status_code == 404
