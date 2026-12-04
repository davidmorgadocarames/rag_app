"""Streaming v2 HTTP surface (T15.13.1): dormant-by-default proof + route-declaration checks
that need no database -- same "two shapes" discipline as ``test_registry_dummy_feature.py``.
A DB-backed end-to-end flow (start -> SSE replay -> stop) is a documented follow-up for the
orchestrator's batch ``--full`` (this block's gate mode is ``--fast`` only, per its brief)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.api.features import stream_v2
from rag_app.authz import OWNED_OBJECT_ROUTES


def test_stream_v2_routes_are_404_in_prod_shape() -> None:
    client = TestClient(create_app())
    assert client.post(stream_v2.CHAT_PATH, json={"question": "q"}).status_code == 404
    assert client.get("/stream/v2/00000000-0000-0000-0000-000000000000").status_code == 404
    assert (
        client.post("/stream/v2/00000000-0000-0000-0000-000000000000/stop").status_code == 404
    )


def test_stream_v2_chat_route_exists_in_preview_all_shape_but_needs_auth() -> None:
    """Exists (gated by its own real auth+permission+rate-limit+CSRF, same as a real feature
    would be if previewed) -- unauthenticated gets 401/403, never 404: the route is there,
    only the caller is not."""
    client = TestClient(create_app(preview_all=True))
    response = client.post(stream_v2.CHAT_PATH, json={"question": "q"})
    assert response.status_code in (401, 403)


def test_stream_v2_task_routes_declare_ownership() -> None:
    """The generated ownership-coverage walker (T15.1.1,
    ``test_ownership_route_walker.py``/``test_dormant_two_shape_walkers.py``) needs every
    ``{task_id}`` route registered via ``declare_owned_route`` -- proven directly here
    (no DB needed) rather than only indirectly through those shared files."""
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    assert ("GET", stream_v2.EVENTS_PATH) in owned_keys
    assert ("POST", stream_v2.STOP_PATH) in owned_keys


def test_stream_v2_sse_event_formatting_carries_id_and_event_type() -> None:
    line = stream_v2._sse_event(3, "token", {"text": "hi"})
    assert line.startswith("id: 3\n")
    assert "event: token\n" in line
    assert '"text": "hi"' in line
    assert line.endswith("\n\n")
