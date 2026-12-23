"""Group -> department resolution: reads the admin-managed
``rag_app.db.models.SsoGroupDepartmentMap`` table, falling back to the placeholder demo
department (the same one every other account-creation path falls back to) -- never an
error, never a default ROLE with permissions: a department with no company-document
ACL/tool access is the only thing an unmapped or unrecognised group ever grants."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from rag_app.db.models import Department, SsoGroupDepartmentMap


class NoDemoDepartmentError(RuntimeError):
    """No ``Department.is_demo`` row exists -- a deployment bug (0024's own migration
    always seeds exactly one), never a normal runtime condition."""


def resolve_department(session: Session, claim_group_values: list[str]) -> Department:
    """The FIRST mapped department among ``claim_group_values``, in the order the IdP sent
    them -- a user in more than one mapped group gets whichever one the IdP listed first
    (no precedence rule invented beyond that: this table is a flat lookup). Falls back to
    the demo department when ``claim_group_values`` is empty or none of them are mapped."""
    if claim_group_values:
        rows = session.scalars(
            select(SsoGroupDepartmentMap).where(
                SsoGroupDepartmentMap.group_value.in_(claim_group_values)
            )
        ).all()
        by_value = {row.group_value: row.department_id for row in rows}
        for value in claim_group_values:
            department_id = by_value.get(value)
            if department_id is not None:
                department = session.get(Department, department_id)
                if department is not None:
                    return department
    demo = session.scalar(select(Department).where(Department.is_demo.is_(True)))
    if demo is None:
        raise NoDemoDepartmentError("no placeholder demo department is seeded")
    return demo
