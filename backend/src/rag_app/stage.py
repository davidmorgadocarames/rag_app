"""The dormant-code mechanism core (T15.10.1, DEC-076): ``stage`` is the ONE thing that
decides whether a feature's routes, lifespan tasks and background job steps actually run.

See ``docs/DORMANT_FEATURES.md`` for the convention this implements. Three layers, never
confused (that page's own wording):

1. **``stage`` in code** -- ``dormant`` / ``launched`` / ``retired``. Changed only by a
   reviewed commit; the same value on every deployment target. This module.
2. **``rollout`` from the admin panel** -- off/%/groups/everyone, only for an already
   ``launched`` feature. Built in ``15-dormant``/``15-switches-be``; this module has nothing
   to say about it (a `launched` feature is always mounted here -- `rollout` layers a
   FURTHER, orthogonal gate on top, at request time, not at mount time).
3. **The deployment target's own capability** -- X12-intro's ``local_only``/``k8s_only``
   flags; also out of scope here.

**Dormant means "does not exist"**, not merely hidden: :func:`is_mounted` returning
``False`` is what makes ``api.registry``/``purger`` leave a feature's router, lifespan task
or job step out of the app/process entirely -- a request to a dormant route never reaches a
403/permission check, it gets a plain 404 because the route was never registered with
Starlette at all.

**Security controls are never dormant** (docs/DORMANT_FEATURES.md): a registration may set
``security_control=True`` (see ``api.registry``/``purger``) to bypass ``stage`` entirely --
it is mounted/run regardless of ``stage``, even if someone mistakenly marks it ``dormant``.
That bypass lives in the registries (``api/registry.py``, ``purger.py``), not here; this
module only answers "is this ``stage`` mounted on its own".

``preview_all`` is the second of the two required test shapes (prod-shape /
preview-all) -- "mount every dormant feature too, for review/testing" -- never read from
live settings or exposed to a caller; only ``create_app(preview_all=...)`` and the walkers
pass it explicitly.
"""

from __future__ import annotations

from typing import Literal

Stage = Literal["dormant", "launched", "retired"]

STAGES: tuple[Stage, ...] = ("dormant", "launched", "retired")


def is_mounted(stage: Stage, *, preview_all: bool = False) -> bool:
    """Whether a feature at ``stage`` should be mounted/run right now.

    - ``launched`` -- always ``True``, on every shape.
    - ``dormant`` -- ``True`` only in the ``preview_all`` shape (review/testing); ``False``
      (not mounted at all -- the "does not exist" guarantee) in the normal, prod shape.
    - ``retired`` -- always ``False``. A retired feature never comes back just because
      someone is previewing everything; retiring is a one-way door (new code, not merely a
      flag flip, undoes it).
    """
    if stage == "launched":
        return True
    if stage == "dormant":
        return preview_all
    return False
