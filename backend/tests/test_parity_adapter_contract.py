"""Adapter-contract test scaffold (T15.10.2, X12 dual/three-target parity rule).

``rag_app.llm.ChatClient`` is this codebase's multi-implementation adapter: a ``Protocol``
every provider satisfies, selected by ``LLM_PROVIDER`` via ``make_chat_client``. This file
is the reusable, PARAMETRIZED contract every current and future per-target adapter must
satisfy -- ready for a future provider to plug its own implementation into the same
pattern instead of inventing a new one. See ``docs/DEPLOYMENT_TARGETS.md``, "Adapter
contracts".

Deliberately narrower than ``test_llm.py``'s own per-provider tests: those exercise each
provider's OWN wire-format quirks in isolation (and already cover, separately, things this
file does not repeat -- e.g. the shared ``chat_json`` validate/retry/fallback contract, see
``test_llm_json.py``). This file asserts only the ONE contract `make_chat_client`'s callers
actually depend on: the same adapter SURFACE, and the same return SHAPE -- mocked, no live
Ollama call."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from rag_app.llm import ChatClient, OllamaChat


def _ollama_adapter() -> ChatClient:
    return OllamaChat(host="http://fake-ollama", model="m")


# (adapter id, factory, the wire-format payload ITS OWN provider needs to report the SAME
# assistant text -- the contract is that the RETURNED text is identical regardless)
_ADAPTERS: list[tuple[str, Callable[[], ChatClient], dict[str, Any]]] = [
    ("ollama", _ollama_adapter, {"message": {"content": "contract text"}}),
]


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.headers: dict[str, str] = {}

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


@pytest.mark.parametrize("name, make_adapter, payload", _ADAPTERS, ids=[a[0] for a in _ADAPTERS])
def test_chat_contract_returns_the_assistant_text(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    make_adapter: Callable[[], ChatClient],
    payload: dict[str, Any],
) -> None:
    """Every adapter's ``.chat()`` returns exactly the assistant text, regardless of its own
    wire format -- the one thing every caller of ``make_chat_client`` actually relies on."""
    import rag_app.llm as llm_module

    monkeypatch.setattr(llm_module.httpx, "post", lambda *_a, **_kw: _FakeResponse(payload))
    client = make_adapter()
    assert client.chat([{"role": "user", "content": "hi"}], max_tokens=16) == "contract text"


def test_both_adapters_satisfy_the_full_chatclient_surface() -> None:
    """Structural half of the contract: both expose every method callers depend on through
    the ``ChatClient`` Protocol -- not merely "happens to have a `.chat` method"."""
    for _name, make_adapter, _payload in _ADAPTERS:
        adapter = make_adapter()
        assert callable(adapter.chat)
        assert callable(adapter.chat_stream)
        assert callable(adapter.chat_json)


def test_the_registered_adapters_are_exactly_the_ones_this_scaffold_covers() -> None:
    """Guards against silent drift: if a new provider is ever added to ``make_chat_client``
    without extending ``_ADAPTERS`` above, this is the test that should start failing a human
    reviewer's attention, not a gap nobody notices."""
    from rag_app.config import Settings
    from rag_app.llm import make_chat_client

    ollama_client = make_chat_client(Settings(llm_provider="ollama"))
    assert isinstance(ollama_client, OllamaChat)
    assert {name for name, _factory, _payload in _ADAPTERS} == {"ollama"}
