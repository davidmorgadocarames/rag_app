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

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.crypto import generate_user_key, wrap_key
from rag_app.db.models import Department, SsoIdentity, User, UserDepartment, UserKey
from rag_app.keyrewrap_guard import acquire_writer_lock, rotation_in_progress
from rag_app.sso import department_mapping


class SsoLoginError(RuntimeError):
    """The login cannot proceed. The message is shown to the caller, so it never carries an
    internal id, a claim value or a secret."""


class RotationInProgressError(SsoLoginError):
    """A ``rag_app.keyrewrap`` rotation currently holds the maintenance advisory lock --
    the same guard every other account-creating write in this codebase already takes."""


def _apply_department(session: Session, identity: SsoIdentity, department: Department) -> None:
    """Re-resolves the ONE department SSO itself manages for this account on
    EVERY login, not just the first -- a group removed at the IdP removes the department
    here too, instead of the first-login assignment lasting forever. Only the department
    `identity.department_id` itself last granted is ever touched; any OTHER department
    membership an admin granted separately (the four-eyes `department_grants_pending` path)
    is untouched -- this function only ever adds/removes the ONE row it itself owns.

    **Ownership, not just "the current one":** `identity.department_id` is only ever set to
    a department whose `UserDepartment` row THIS function itself just inserted -- never one
    that already existed (an admin grant). If the IdP-resolved department happens to be one
    an admin already granted separately, this login leaves that row alone and simply forgets
    it owns anything (`identity.department_id = None`) -- otherwise a later IdP group change
    would delete the admin's own grant, not something SSO ever created."""
    if identity.department_id == department.id:
        return
    if identity.department_id is not None:
        session.execute(
            delete(UserDepartment).where(
                UserDepartment.user_id == identity.user_id,
                UserDepartment.department_id == identity.department_id,
            )
        )
        identity.department_id = None
    existing = session.get(UserDepartment, (identity.user_id, department.id))
    if existing is None:
        session.add(UserDepartment(user_id=identity.user_id, department_id=department.id))
        identity.department_id = department.id
    audit.record_event(
        session,
        audit.EVENT_SSO_DEPARTMENT_CHANGED,
        user_id=identity.user_id,
        target=department.code,
    )


def find_or_create_user(
    session: Session,
    *,
    issuer: str,
    subject: str,
    email: str | None,
    email_verified: bool,
    claim_group_values: list[str],
) -> tuple[User, bool]:
    """Returns ``(user, created)`` for this ``(issuer, subject)`` IdP identity -- creating
    the account on first login, department (re-)assigned in the SAME transaction on EVERY
    login (no account is ever left without one). Caller commits; caller also
    issues the session.

    **Account-takeover guard:** an ``email`` that already names a ``users`` row with NO
    matching ``sso_identities`` row (a local password-based or admin-invited account) is
    refused -- SSO never silently adopts an account it was not already linked to. The
    comparison is case-insensitive: the rest of this app's email handling is
    not, but this guard's whole purpose is "the same mailbox, one account" and a bare case
    difference is not a different mailbox.

    **email_verified:** an ``email`` the IdP itself does not assert as
    verified is NEVER used to link or create an account -- a victim's own, real but
    unverified-at-the-IdP address could otherwise let an attacker pre-create (or silently
    adopt) an account under it. Such a login still succeeds, just with no email stored
    (``email=None``) -- identical in shape to every other account that has never set one."""
    identity = session.scalar(
        select(SsoIdentity).where(SsoIdentity.issuer == issuer, SsoIdentity.subject == subject)
    )
    if identity is not None:
        user = session.get(User, identity.user_id)
        if user is None or user.deleted_at is not None:
            raise SsoLoginError("this identity's account no longer exists")
        department = department_mapping.resolve_department(session, claim_group_values)
        _apply_department(session, identity, department)
        return user, False

    trusted_email = email if (email and email_verified) else None
    if trusted_email:
        existing = session.scalar(
            select(User).where(func.lower(User.email) == trusted_email.lower())
        )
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
    user = User(email=trusted_email, password_hash=None, email_verified=bool(trusted_email))
    session.add(user)
    session.flush()
    session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
    new_identity = SsoIdentity(
        user_id=user.id, issuer=issuer, subject=subject, department_id=department.id
    )
    session.add(new_identity)
    session.add(UserDepartment(user_id=user.id, department_id=department.id))
    session.flush()
    audit.record_event(
        session, audit.EVENT_SSO_ACCOUNT_CREATED, user_id=user.id, target=department.code
    )
    return user, True
