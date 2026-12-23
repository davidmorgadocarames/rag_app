"""SSO login orchestration: the account lookup/creation and department
resolution once an ID token has been verified (``rag_app.sso.oidc.verify_id_token``). Kept
apart from the HTTP layer (``rag_app.api.sso``) so it is testable with a plain claim dict and
a DB session -- no network, no cookies.

**Admin never from the IdP.** See ``rag_app.sso.claims``'s own module docstring --
no function here reads a ``role``/``admin``-shaped claim; a brand-new account is always left
at the database's own default role (``'user'``). Local admin accounts, including the
break-glass one (password + MFA, created through ``rag_app.admin``'s existing CLI, never
through this module), are completely untouched by SSO: this package has no code path that
promotes, demotes or removes any account."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.crypto import generate_user_key, wrap_key
from rag_app.db.models import SsoIdentity, User, UserDepartment, UserKey
from rag_app.keyrewrap_guard import acquire_writer_lock, rotation_in_progress
from rag_app.sso import department_mapping


class SsoLoginError(RuntimeError):
    """The login cannot proceed. The message is shown to the caller, so it never carries an
    internal id, a claim value or a secret."""


class RotationInProgressError(SsoLoginError):
    """A ``rag_app.keyrewrap`` rotation currently holds the maintenance advisory lock --
    the same guard every other account-creating write in this codebase already takes."""


def find_or_create_user(
    session: Session,
    *,
    issuer: str,
    subject: str,
    email: str | None,
    claim_group_values: list[str],
) -> tuple[User, bool]:
    """Returns ``(user, created)`` for this ``(issuer, subject)`` IdP identity -- creating
    the account on first login, department assigned in the SAME transaction (no account is
    ever left without one). Caller commits; caller also issues the session.

    **Account-takeover guard:** an ``email`` that already names a ``users`` row with NO
    matching ``sso_identities`` row (a local password-based or admin-invited account) is
    refused -- SSO never silently adopts an account it was not already linked to."""
    identity = session.scalar(
        select(SsoIdentity).where(SsoIdentity.issuer == issuer, SsoIdentity.subject == subject)
    )
    if identity is not None:
        user = session.get(User, identity.user_id)
        if user is None or user.deleted_at is not None:
            raise SsoLoginError("this identity's account no longer exists")
        return user, False

    if email:
        existing = session.scalar(select(User).where(User.email == email))
        if existing is not None:
            raise SsoLoginError(
                "an account already exists for this email through another sign-in method"
            )

    if rotation_in_progress(session):
        raise RotationInProgressError(
            "maintenance: key rotation in progress -- retry after it finishes"
        )
    acquire_writer_lock(session)

    department = department_mapping.resolve_department(session, claim_group_values)
    # No `role=` here: the column's own DB default ('user') applies -- the offline
    # `rag_app.admin` CLI is the only writer of role='admin', anywhere.
    user = User(email=email, password_hash=None, email_verified=True)
    session.add(user)
    session.flush()
    session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
    session.add(SsoIdentity(user_id=user.id, issuer=issuer, subject=subject))
    session.add(UserDepartment(user_id=user.id, department_id=department.id))
    session.flush()
    audit.record_event(
        session, audit.EVENT_SSO_ACCOUNT_CREATED, user_id=user.id, target=department.code
    )
    return user, True
