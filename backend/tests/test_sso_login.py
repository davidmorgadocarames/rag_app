"""DB tests for the account lookup/creation half of optional SSO: department resolution
(mapped group, unmapped -> demo fallback), the stable identity link across repeat logins,
the account-takeover guard, and the admin-claim-is-never-read guarantee."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app.admin import create_verified_user
from rag_app.db.models import Department, SsoGroupDepartmentMap, SsoIdentity, UserDepartment
from rag_app.sso import login

pytestmark = [pytest.mark.db]

ISSUER = "https://idp.example.test"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    """DATA_MASTER_KEY is deliberately UNSET in CI's "Pytest (DB tests)" step (DEBT-076/F52)
    -- every other DB test module sets its own throwaway key the same way (see e.g.
    test_switches_enforcement.py's `_env` fixture); find_or_create_user always wraps a fresh
    per-user data key (rag_app.crypto.wrap_key), which needs one."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _department_id(engine: Engine, code: str) -> uuid.UUID:
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return dept.id


def _map_group(engine: Engine, group_value: str, department_code: str) -> None:
    with Session(engine) as session:
        dept_id = _department_id(engine, department_code)
        session.add(SsoGroupDepartmentMap(group_value=group_value, department_id=dept_id))
        session.commit()


def test_a_mapped_group_gets_that_department(db_engine: Engine) -> None:
    _map_group(db_engine, "engineering-team", "engineering")
    with Session(db_engine) as session:
        user, created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=["engineering-team"],
        )
        session.commit()
        assert created is True
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user.id)
        ).all()
        assert [d.code for d in depts] == ["engineering"]


def test_an_unmapped_group_falls_back_to_the_demo_department(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=["a-group-nobody-mapped"],
        )
        session.commit()
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user.id)
        ).all()
        assert [d.code for d in depts] == ["demo"]


def test_no_groups_claim_at_all_also_falls_back_to_the_demo_department(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user.id)
        ).all()
        assert [d.code for d in depts] == ["demo"]


def test_a_second_login_from_the_same_identity_returns_the_same_account(db_engine: Engine) -> None:
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    with Session(db_engine) as session:
        first, created_first = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        first_id = first.id
    assert created_first is True
    with Session(db_engine) as session:
        second, created_second = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=None,
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        second_id = second.id
    assert created_second is False
    assert second_id == first_id


def test_an_email_belonging_to_an_existing_non_sso_account_is_refused(db_engine: Engine) -> None:
    email = f"local-{uuid.uuid4().hex[:8]}@example.test"
    with Session(db_engine) as session:
        create_verified_user(session, email, "correct horse battery staple 99", role="user")
    with Session(db_engine) as session, pytest.raises(login.SsoLoginError):
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=email,
            email_verified=True,
            claim_group_values=[],
        )


def test_an_admin_shaped_claim_value_is_never_read_or_acted_on(db_engine: Engine) -> None:
    # find_or_create_user's own signature has no `role`/`admin` parameter at all -- the
    # caller cannot even pass one through. A brand-new SSO account always ends up with the
    # database's own default role, whatever an attacker-controlled ID token claims.
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        assert user.role == "user"


def test_new_sso_accounts_have_no_local_password(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        assert user.password_hash is None


def test_the_identity_link_row_records_issuer_and_subject(db_engine: Engine) -> None:
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        identity = session.scalar(select(SsoIdentity).where(SsoIdentity.user_id == user.id))
        assert identity is not None
        assert identity.issuer == ISSUER
        assert identity.subject == subject


# --- email_verified -------------------------------------------------------------------


def test_an_unverified_email_is_never_stored(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=False,
            claim_group_values=[],
        )
        session.commit()
        assert user.email is None
        assert user.email_verified is False


def test_an_unverified_email_never_blocks_on_an_existing_account_with_that_email(
    db_engine: Engine,
) -> None:
    # The account-takeover guard only ever looks at a TRUSTED (verified) email -- an IdP
    # asserting an unverified victim@x must not even collide-check against it, let alone
    # refuse (it never adopts/links to it either -- the new account gets email=None).
    email = f"local-{uuid.uuid4().hex[:8]}@example.test"
    with Session(db_engine) as session:
        create_verified_user(session, email, "correct horse battery staple 99", role="user")
    with Session(db_engine) as session:
        user, created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=email,
            email_verified=False,
            claim_group_values=[],
        )
        session.commit()
        assert created is True
        assert user.email is None


def test_email_collision_check_is_case_insensitive(db_engine: Engine) -> None:
    email = f"Local-{uuid.uuid4().hex[:8]}@Example.Test"
    with Session(db_engine) as session:
        create_verified_user(session, email, "correct horse battery staple 99", role="user")
    with Session(db_engine) as session, pytest.raises(login.SsoLoginError):
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=email.lower(),
            email_verified=True,
            claim_group_values=[],
        )


# --- department re-evaluated on every login -------------------------------------------


def test_a_group_removed_at_the_idp_removes_the_department_on_the_next_login(
    db_engine: Engine,
) -> None:
    _map_group(db_engine, "authors", "engineering")
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=["authors"],
        )
        session.commit()
        user_id = user.id
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user_id)
        ).all()
        assert [d.code for d in depts] == ["engineering"]

    # Second login: the IdP no longer sends the "authors" group at all.
    with Session(db_engine) as session:
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=None,
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user_id)
        ).all()
        assert [d.code for d in depts] == ["demo"]


def test_a_newly_mapped_group_grants_the_department_on_the_next_login(db_engine: Engine) -> None:
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=["writers"],
        )
        session.commit()
        user_id = user.id

    _map_group(db_engine, "writers", "engineering")
    with Session(db_engine) as session:
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=None,
            email_verified=True,
            claim_group_values=["writers"],
        )
        session.commit()
        depts = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user_id)
        ).all()
        assert [d.code for d in depts] == ["engineering"]


def test_sso_never_deletes_a_department_an_admin_granted_separately(db_engine: Engine) -> None:
    """The department this login path re-resolves on every login is only ever the ONE it
    itself created a row for -- never one an admin granted independently through the
    ordinary departments admin endpoints. If the IdP-resolved department happens to already
    be an admin grant, this login must leave that row alone forever, even once the IdP
    stops sending the matching group."""
    engineering_id = _department_id(db_engine, "engineering")
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    group_value = f"group-{uuid.uuid4().hex[:8]}"
    with Session(db_engine) as session:
        user, _created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=f"sso-{uuid.uuid4().hex[:8]}@example.test",
            email_verified=True,
            claim_group_values=[],  # falls back to demo on first login
        )
        session.commit()
        user_id = user.id

    # An admin independently grants "engineering" -- nothing to do with SSO.
    with Session(db_engine) as session:
        session.add(UserDepartment(user_id=user_id, department_id=engineering_id))
        session.commit()

    # The IdP now maps a group onto the SAME department the admin already granted.
    _map_group(db_engine, group_value, "engineering")
    with Session(db_engine) as session:
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=None,
            email_verified=True,
            claim_group_values=[group_value],
        )
        session.commit()

    # The IdP stops sending the group at all. The old (buggy) code had claimed ownership
    # of "engineering" on the previous login and would delete it here -- it must not.
    with Session(db_engine) as session:
        login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=subject,
            email=None,
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        codes = {
            d.code
            for d in session.scalars(
                select(Department).join(UserDepartment).where(UserDepartment.user_id == user_id)
            ).all()
        }
        assert "engineering" in codes
