"""``POST/GET /account/export*`` HTTP surface (T15.19.1, block dsar-export, dormant/X13;
hardened by block sec-dsar-export, P10): dormant-by-default proof (same "two shapes"
discipline as ``test_registry_dummy_feature.py``/``test_stream_v2_api.py``), MFA
re-authentication gate, the schema test (every included category present, every excluded one
absent), the 24h cap, and the session-bound, one-use, 15-minute, 2FA-re-checked download --
all through the real routes, ``preview_all=True`` (the normal shape has none of these routes
at all, proved first below)."""

from __future__ import annotations

import datetime as dt
import io
import json
import uuid
import zipfile
from pathlib import Path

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
REPO_ROOT = Path(__file__).resolve().parents[2]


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
    secret, _recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)
    totp = pyotp.TOTP(secret)
    next_code = totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))
    step_up = client.post("/account/mfa/step-up", json={"code": next_code}, headers=csrf)
    assert step_up.status_code == 200, step_up.text
    return _csrf_header(step_up)


def _enroll_and_confirm(
    client: TestClient, csrf: dict[str, str], password: str
) -> tuple[str, list[str], dict[str, str]]:
    """Enrol + confirm only (no step-up call) -- ``/account/mfa/confirm`` already satisfies
    THIS session's login-time MFA proof (``rag_app.api.admin.mfa_confirm``'s own
    ``session_service.set_mfa_verified`` call), which is all ``require_permission_and_mfa``
    needs. Leaves the secret's one-time-step counter untouched by a step-up call, so a
    caller that also needs a FRESH download code afterwards (this file's download tests) has
    one still available via the SAME ``totp.at(now + interval)`` trick used below -- the
    code is generated for the NEXT step, but accepted immediately because
    ``verify_totp_code_with_step``'s window checks the step either side of the real current
    one too (same reasoning ``_enroll_confirm_and_step_up`` above already relies on). Returns
    the raw secret, the plaintext recovery codes (so a caller can complete a SECOND session's
    own login-MFA step with a recovery code instead of a TOTP step -- the recovery-code claim
    is a separate resource, so it never consumes the one "free" extra TOTP step the trick
    above relies on) and the SAME csrf header (unlike step-up, confirm never rotates the
    session/CSRF cookies)."""
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    assert enroll.status_code == 200, enroll.text
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=csrf,
    )
    assert confirm.status_code == 200, confirm.text
    recovery_codes = confirm.json()["recovery_codes"]
    return secret, recovery_codes, csrf


def _next_code(secret: str) -> str:
    """The NEXT, not-yet-claimed TOTP step for ``secret`` -- see ``_enroll_and_confirm``'s
    own comment for why this is accepted immediately with no real waiting."""
    totp = pyotp.TOTP(secret)
    return totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))


def _zip_payload(zip_bytes: bytes) -> dict[str, object]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        assert "README.md" in zf.namelist()
        return json.loads(zf.read("data.json"))


# --- dormant two-shape proof ---------------------------------------------------------------


def test_routes_are_404_in_prod_shape(api_env: Engine) -> None:
    client = _client()
    assert client.post("/account/export").status_code == 404
    assert client.get("/account/export/status").status_code == 404
    assert (
        client.post(
            "/account/export/download", json={"export_id": str(uuid.uuid4()), "code": "x"}
        ).status_code
        == 404
    )


def test_request_route_exists_in_preview_all_but_needs_auth(api_env: Engine) -> None:
    client = _client(preview_all=True)
    response = client.post("/account/export")
    assert response.status_code in (401, 403)


# --- P10 part 1: no `?token=` anywhere ------------------------------------------------------


def test_no_query_string_download_token_anywhere_in_export_code() -> None:
    """Done-when (block sec-dsar-export, scope 1): ``?token=`` is gone from backend,
    frontend and BFF rows -- fails on pre-fix code, which built/consumed exactly that query
    string in every one of these files."""
    checked = [
        REPO_ROOT / "backend" / "src" / "rag_app" / "api" / "data_export.py",
        REPO_ROOT / "backend" / "src" / "rag_app" / "privacy" / "export.py",
        REPO_ROOT / "frontend" / "lib" / "api" / "dataExport.ts",
        REPO_ROOT / "frontend" / "app" / "account" / "export" / "page.tsx",
        REPO_ROOT / "frontend" / "lib" / "bffRoutesFeatures.ts",
    ]
    for path in checked:
        text_ = path.read_text(encoding="utf-8")
        assert "?token=" not in text_, f"{path} still builds/reads a query-string token"
        assert "token=" not in text_, f"{path} still references a bare token= query string"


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
    secret, _recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)

    response = client.post("/account/export", headers=csrf)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] in ("pending", "running", "done")  # the background job may finish fast
    export_id = body["id"]

    status_response = client.get("/account/export/status")
    assert status_response.status_code == 200, status_response.text
    status_body = status_response.json()
    assert status_body["status"] == "done", status_body  # TestClient runs BackgroundTasks inline
    assert "download_token" not in status_body  # P10 part 1: no longer exposed at all

    download = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": _next_code(secret)},
        headers=csrf,
    )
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
        "sessions",
        "departments",
        "request_log",
        "usage",
        "audit_actions",
        "mfa",
        "traces",
    ):
        assert key_name in payload, f"missing included category: {key_name}"

    assert payload["profile"]["email"] == email
    assert payload["profile"]["role"] == "user"
    assert payload["mfa"]["enabled"] is True
    assert payload["conversations"][0]["messages"][0]["content"] == "what is XSS?"
    assert payload["sessions"], "the requesting session itself should be listed"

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


# --- P10 part 1+2+3: the download itself -----------------------------------------------------


def test_download_works_once_and_then_fails(api_env: Engine) -> None:
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    secret, recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)

    request_response = client.post("/account/export", headers=csrf)
    export_id = request_response.json()["id"]

    first = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": _next_code(secret)},
        headers=csrf,
    )
    assert first.status_code == 200, first.text

    # A genuinely FRESH, still-valid code (a recovery code -- a separate resource from the
    # TOTP step counter above) against the now-already-downloaded export: refused because
    # the EXPORT is consumed, never because the code itself was bad.
    second = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": recovery_codes[0]},
        headers=csrf,
    )
    assert second.status_code == 404, second.text


def test_download_expires_after_15_minutes(api_env: Engine) -> None:
    password = _password()
    user_id, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    secret, _recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)

    request_response = client.post("/account/export", headers=csrf)
    export_id = request_response.json()["id"]

    with api_env.begin() as conn:
        conn.execute(
            text(
                "UPDATE data_exports SET expires_at = now() - interval '1 second'"
                " WHERE user_id = :u"
            ),
            {"u": user_id},
        )

    response = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": _next_code(secret)},
        headers=csrf,
    )
    assert response.status_code == 404, response.text


def test_download_refuses_missing_wrong_and_replayed_codes_the_same_generic_way(
    api_env: Engine,
) -> None:
    """No oracle between failure kinds (missing/wrong/replayed): every bad code gets the
    SAME 403 and the export stays unclaimed -- fails on pre-fix code, which had no code
    check at the download step at all."""
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    secret, _recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)

    request_response = client.post("/account/export", headers=csrf)
    export_id = request_response.json()["id"]

    missing = client.post(
        "/account/export/download", json={"export_id": export_id, "code": ""}, headers=csrf
    )
    assert missing.status_code == 403
    wrong = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": "000000"},
        headers=csrf,
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == missing.json()["detail"]  # same generic message

    # A real, valid code, used once, then replayed -- the SECOND use must also be refused
    # (same anti-replay claim as every other step-up route in this codebase).
    code = _next_code(secret)
    ok = client.post(
        "/account/export/download", json={"export_id": export_id, "code": code}, headers=csrf
    )
    assert ok.status_code == 200, ok.text
    replay = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": code},
        headers=csrf,
    )
    assert replay.status_code in (403, 404)  # already claimed either way -- never a 200 twice


def test_download_refuses_another_users_export_id_the_same_generic_way(
    api_env: Engine,
) -> None:
    """Anti-enumeration: a foreign export id gets the SAME generic 404 as an expired/
    already-claimed one -- never a distinguishable "not yours" response."""
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    secret, _recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)
    client.post("/account/export", headers=csrf)

    other_password = _password()
    _, other_email = _make_verified_user(api_env, other_password)
    other_client = _client(preview_all=True)
    other_csrf = _login(other_client, other_email, other_password)
    other_secret, _other_recovery_codes, other_csrf = _enroll_and_confirm(
        other_client, other_csrf, other_password
    )
    other_request = other_client.post("/account/export", headers=other_csrf)
    other_export_id = other_request.json()["id"]

    response = client.post(
        "/account/export/download",
        json={"export_id": other_export_id, "code": _next_code(secret)},
        headers=csrf,
    )
    assert response.status_code == 404

    unknown = client.post(
        "/account/export/download",
        json={"export_id": str(uuid.uuid4()), "code": _next_code(secret)},
        headers=csrf,
    )
    assert unknown.status_code == 404
    assert unknown.json()["detail"] == response.json()["detail"]  # same generic message

    # negative control: the OTHER user's own code against their OWN export id still works.
    own = other_client.post(
        "/account/export/download",
        json={"export_id": other_export_id, "code": _next_code(other_secret)},
        headers=other_csrf,
    )
    assert own.status_code == 200, own.text


def test_a_different_session_of_the_same_user_cannot_download_and_the_code_is_not_burned(
    api_env: Engine,
) -> None:
    """P10 part 2 (session binding) + Risk #2 (a correct code whose download claim then
    fails for an unrelated reason is never burned): a SECOND login session of the SAME
    account, holding a real export id, gets the generic 404 (wrong session hash); the SAME
    code can then be retried from the ORIGINAL (correct) session and still works -- fails on
    pre-fix code, which had no session binding and committed on every attempt regardless."""
    password = _password()
    _, email = _make_verified_user(api_env, password)
    client = _client(preview_all=True)
    csrf = _login(client, email, password)
    secret, recovery_codes, csrf = _enroll_and_confirm(client, csrf, password)
    request_response = client.post("/account/export", headers=csrf)
    export_id = request_response.json()["id"]

    # A genuinely SEPARATE, fully-authenticated session of the SAME account -- completed
    # with a recovery code (a resource independent of the TOTP step counter below), so it
    # never consumes the one "free" extra TOTP step `_next_code` relies on.
    other_session_client = _client(preview_all=True)
    other_session_csrf = _login(other_session_client, email, password)
    complete_other = other_session_client.post(
        "/auth/login/mfa", json={"code": recovery_codes[0]}, headers=other_session_csrf
    )
    assert complete_other.status_code == 200, complete_other.text
    # /auth/login/mfa deliberately does not rotate the session -- the CSRF cookie from the
    # earlier /auth/login response is still the live one.

    code = _next_code(secret)
    wrong_session_attempt = other_session_client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": code},
        headers=other_session_csrf,
    )
    assert wrong_session_attempt.status_code == 404

    retry = client.post(
        "/account/export/download",
        json={"export_id": export_id, "code": code},
        headers=csrf,
    )
    assert retry.status_code == 200, retry.text
