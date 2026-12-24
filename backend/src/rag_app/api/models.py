"""``/models`` and the per-conversation model choice (T15.16.1, block 15-model-be): the
model catalogue's HTTP surface.

- ``GET /models`` -- every currently OFFERED model (id + label only -- provider/deployment
  stay internal, see ``rag_app.models_catalog.catalog``'s own docstring).
- ``GET``/``PATCH /conversations/{conversation_id}/model`` -- read/set which offered model a
  conversation uses. ``PATCH`` refuses (404) anything
  ``rag_app.models_catalog.catalog.get_available_model`` does not currently offer -- a
  disabled, never-evaluated, retired or unknown id are all indistinguishable here, same
  no-existence-leak shape ``_get_owned_conversation`` already uses for the conversation
  itself.

**Dormant (X13).** Registered ``stage="dormant"`` -- in the normal (prod) shape none of
these three routes exist at all (plain 404s); ``create_app(preview_all=True)`` mounts them
for the walkers/tests. DEC-123 (2026-12-13, Azure frozen = final) scopes this block to
"backend + API only": nothing here is wired into the live chat pipeline yet (``model_id`` is
stored and validated, never read by ``generation.py``/``api.conversations``'s own
``/chat/stream``) -- that wiring, and the frontend picker (T15.16.2), are later blocks.

``model_id`` lives on the ``conversations`` row (this block's ``*_conversation_model``
migration -- numbered at merge time, so never hard-coded here) but
is read/written through ``text()`` only, never the ORM ``Conversation`` model
(``rag_app.db.models``, owned by a concurrently-running block at the time this was written) --
same precedent ``rag_app.sessions.create_session`` already established for
``users.last_login_at``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import text

from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.conversations import _get_owned_conversation
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.api.schemas import StrictModel
from rag_app.authz import declare_owned_route, require_permission
from rag_app.csrf import require_csrf
from rag_app.models_catalog.catalog import available_models, get_available_model

FEATURE_ID = "models-catalog"
LIST_PATH = "/models"
CONVERSATION_MODEL_PATH = "/conversations/{conversation_id}/model"

router = APIRouter()


class ModelSummary(BaseModel):
    id: str
    label: str


class ConversationModelOut(BaseModel):
    model_id: str | None


class SetConversationModelRequest(StrictModel):
    model_id: str


@router.get(
    LIST_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", LIST_PATH), matrix=False)),
        Depends(rate_limit_account("models_list")),
    ],
)
def list_models(session: SessionDep, user: CurrentUserDep) -> list[ModelSummary]:
    del user  # authentication only -- the list itself is not per-user
    return [ModelSummary(id=entry.id, label=entry.label) for entry in available_models(session)]


@router.get(
    CONVERSATION_MODEL_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(
            require_permission("user:base", route=("GET", CONVERSATION_MODEL_PATH), matrix=False)
        ),
        Depends(rate_limit_account("models_get_conversation_model")),
    ],
)
def get_conversation_model(
    conversation_id: str, session: SessionDep, user: CurrentUserDep
) -> ConversationModelOut:
    conv = _get_owned_conversation(session, user.id, conversation_id)
    model_id = session.execute(
        text("SELECT model_id FROM conversations WHERE id = :cid"), {"cid": conv.id}
    ).scalar_one()
    return ConversationModelOut(model_id=model_id)


declare_owned_route("GET", CONVERSATION_MODEL_PATH, "conversation_id")


@router.patch(
    CONVERSATION_MODEL_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission("user:base", route=("PATCH", CONVERSATION_MODEL_PATH), matrix=False)
        ),
        Depends(rate_limit_account("models_set_conversation_model")),
    ],
)
def set_conversation_model(
    conversation_id: str,
    request: SetConversationModelRequest,
    session: SessionDep,
    user: CurrentUserDep,
) -> ConversationModelOut:
    conv = _get_owned_conversation(session, user.id, conversation_id)
    entry = get_available_model(session, request.model_id)
    if entry is None:
        # Disabled / never-evaluated / retired / unknown id: all indistinguishable (no
        # existence leak) -- T15.16.1's own done-when, enforced on the write path too.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "model not available")
    session.execute(
        text("UPDATE conversations SET model_id = :model_id WHERE id = :cid"),
        {"model_id": entry.id, "cid": conv.id},
    )
    session.commit()
    return ConversationModelOut(model_id=entry.id)


declare_owned_route("PATCH", CONVERSATION_MODEL_PATH, "conversation_id")


registry.register_router(FEATURE_ID, router, stage="dormant")
