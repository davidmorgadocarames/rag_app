"""Unit tests for ``rag_app.agents.registry`` (T17.1.8, DEC-094 F1: single tool registry +
per-request allow-list of at most 5 visible tools)."""

from __future__ import annotations

import pytest

from rag_app.agents import registry
from rag_app.agents.tools import (
    COMPARE_CORPUS_VERSIONS,
    SEARCH_CORPUS,
    TOOL_SPECS,
    SearchCorpusArgs,
    ToolContext,
    ToolScope,
    ToolSpec,
)
from rag_app.switches import store as switches_store

# --- the table test (Done-when): every intent x department maps to <= 5 tools -------------


@pytest.mark.parametrize("intent", list(registry.known_intents()))
@pytest.mark.parametrize("department", [None, registry.DEMO_DEPARTMENT, "engineering"])
def test_every_intent_times_department_maps_to_at_most_five_tools(
    intent: str, department: str | None
) -> None:
    allow_list = registry.build_allow_list(intent, department)
    assert len(allow_list) <= registry.MAX_VISIBLE_TOOLS
    assert len(set(allow_list)) == len(allow_list)  # no duplicates
    # DEC-153 H1: what the request sees is EXACTLY a table row, never a trimmed one.
    key = department if department == registry.DEMO_DEPARTMENT else registry.ANY_DEPARTMENT
    assert allow_list == registry._VISIBLE_TOOLS.get((intent, key), ())


def test_the_chat_intent_gets_no_tools_at_all() -> None:
    """DEC-094: "the plain chat never gets model-chosen retrieval" -- not even one tool."""
    assert registry.build_allow_list(registry.CHAT_INTENT) == ()
    assert registry.build_allow_list(registry.CHAT_INTENT, registry.DEMO_DEPARTMENT) == ()


def test_an_unknown_intent_gets_no_tools_fail_closed() -> None:
    assert registry.build_allow_list("some-future-intent-nobody-registered") == ()


def test_the_demo_department_only_ever_sees_simple_tools() -> None:
    allow_list = registry.build_allow_list(
        registry.ARTIFACT_REQUEST_INTENT, registry.DEMO_DEPARTMENT
    )
    assert allow_list  # at least one simple tool exists today
    for name in allow_list:
        assert TOOL_SPECS[name].simple is True


def test_a_normal_department_can_see_non_simple_tools_too() -> None:
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT, "engineering")
    assert any(not TOOL_SPECS[name].simple for name in allow_list)


# --- call_tool refusal (Done-when: "unknown tool refused") ---------------------------------


def test_call_tool_refuses_a_tool_outside_the_allow_list() -> None:
    ctx = ToolContext(session=None)
    allow_list = registry.build_allow_list(registry.CHAT_INTENT)  # empty
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("search_corpus", allow_list, ctx, query="x")


def test_call_tool_refuses_a_name_that_is_not_registered_at_all() -> None:
    ctx = ToolContext(session=None)
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("delete_everything", ("delete_everything",), ctx)


def test_call_tool_runs_an_allowed_registered_tool() -> None:
    ctx = ToolContext(session=None)
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT)
    result = registry.call_tool("search_corpus", allow_list, ctx, query="anything")
    assert "<<<search_corpus>>>" in result


def test_call_tool_refuses_a_tool_switched_off_by_the_admin_emergency_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(switches_store, "is_tool_switched_off", lambda _session, _tool_id: True)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT)
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("search_corpus", allow_list, ctx, query="anything")


# --- DEC-153 H1: explicit mapping, loud caps (no auto-inclusion, no silent slice) ----------


def _noop_spec(name: str, *, simple: bool = True, exposure: str = "internal") -> ToolSpec:
    return ToolSpec(name, "test tool", simple=simple, run=lambda _ctx: "", exposure=exposure)  # type: ignore[arg-type]


def test_the_shipped_table_and_registry_validate() -> None:
    registry.validate_registry()


@pytest.mark.parametrize("department", [None, registry.DEMO_DEPARTMENT, "engineering"])
def test_a_newly_registered_tool_is_not_visible_until_mapped(
    monkeypatch: pytest.MonkeyPatch, department: str | None
) -> None:
    monkeypatch.setitem(TOOL_SPECS, "brand_new_tool", _noop_spec("brand_new_tool"))
    registry.validate_registry()  # registering alone is valid ...
    for intent in registry.known_intents():  # ... but shows up nowhere
        assert "brand_new_tool" not in registry.build_allow_list(intent, department)


def test_a_mapped_new_tool_becomes_visible(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(TOOL_SPECS, "brand_new_tool", _noop_spec("brand_new_tool"))
    monkeypatch.setitem(
        registry._VISIBLE_TOOLS, ("some_intent", registry.ANY_DEPARTMENT), ("brand_new_tool",)
    )
    registry.validate_registry()
    assert registry.build_allow_list("some_intent", "engineering") == ("brand_new_tool",)


def test_a_mapping_over_the_cap_fails_instead_of_being_sliced() -> None:
    names = tuple(f"tool_{i}" for i in range(registry.MAX_VISIBLE_TOOLS + 1))
    specs = {name: _noop_spec(name) for name in names}
    with pytest.raises(registry.ToolTableError, match="the cap is 5"):
        registry.validate_registry({("artifact_request", registry.ANY_DEPARTMENT): names}, specs)


def test_a_mapping_naming_an_unregistered_tool_fails() -> None:
    with pytest.raises(registry.ToolTableError, match="unregistered"):
        registry.validate_registry({("x", registry.ANY_DEPARTMENT): ("ghost_tool",)}, {})


def test_a_mapping_naming_a_tool_twice_fails() -> None:
    specs = {"a": _noop_spec("a")}
    with pytest.raises(registry.ToolTableError, match="twice"):
        registry.validate_registry({("x", registry.ANY_DEPARTMENT): ("a", "a")}, specs)


def test_a_demo_row_naming_a_non_simple_tool_fails() -> None:
    specs = {"heavy": _noop_spec("heavy", simple=False)}
    with pytest.raises(registry.ToolTableError, match="non-simple"):
        registry.validate_registry({("x", registry.DEMO_DEPARTMENT): ("heavy",)}, specs)


def test_the_demo_department_never_falls_back_to_the_any_department_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(
        registry._VISIBLE_TOOLS, ("some_intent", registry.ANY_DEPARTMENT), ("search_corpus",)
    )
    assert registry.build_allow_list("some_intent", registry.DEMO_DEPARTMENT) == ()
    assert registry.build_allow_list("some_intent", "engineering") == ("search_corpus",)


# --- DEC-153 H2/H5: exposure + external cap (the hook 17-F's tools/list uses) -------------


def test_external_tool_names_lists_only_external_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(TOOL_SPECS, "web_only_tool", _noop_spec("web_only_tool"))
    external = registry.external_tool_names()
    assert "web_only_tool" not in external
    assert external
    assert all(TOOL_SPECS[name].exposure == "external" for name in external)


def test_the_shipped_external_tools_are_exactly_the_four_corpus_tools() -> None:
    """DA-17-C1-6: pins the DEC-153 inventory (rows 1-4 external) -- flipping one tool's
    exposure, or registering a fifth external tool, must be a visible test change."""
    external = registry.external_tool_names()
    assert len(external) == 4
    assert set(external) == {
        "search_corpus",
        "get_document_section",
        "compare_corpus_versions",
        "verify_content_against_corpus",
    }


def test_more_than_eight_external_tools_fail_at_validation() -> None:
    names = [f"ext_{i}" for i in range(registry.MAX_EXTERNAL_TOOLS + 1)]
    specs = {name: _noop_spec(name, exposure="external") for name in names}
    with pytest.raises(registry.ToolTableError, match="external cap is 8"):
        registry.validate_registry({}, specs)


def test_eight_external_tools_are_allowed() -> None:
    names = [f"ext_{i}" for i in range(registry.MAX_EXTERNAL_TOOLS)]
    specs = {name: _noop_spec(name, exposure="external") for name in names}
    registry.validate_registry({}, specs)
    assert len(registry.external_tool_names(specs)) == registry.MAX_EXTERNAL_TOOLS


# --- M4: argument schema/size validation happens in call_tool, before `run` ----------------


def test_call_tool_rejects_an_oversized_query_argument() -> None:
    """Fails on old code: `call_tool` passed `kwargs` straight to `run` with no schema at
    all, so an oversized `query` would have reached `search_corpus` unchanged."""
    ctx = ToolContext(session=None)
    allow_list = (SEARCH_CORPUS,)
    with pytest.raises(registry.ToolArgumentError):
        registry.call_tool(SEARCH_CORPUS, allow_list, ctx, query="x" * 2001)


def test_call_tool_rejects_an_unexpected_extra_argument() -> None:
    ctx = ToolContext(session=None)
    allow_list = (SEARCH_CORPUS,)
    with pytest.raises(registry.ToolArgumentError):
        registry.call_tool(SEARCH_CORPUS, allow_list, ctx, query="ok", extra_injected="x")


def test_call_tool_rejects_a_string_version_for_compare_corpus_versions() -> None:
    ctx = ToolContext(session=None, scope=ToolScope(department=None))
    allow_list = (COMPARE_CORPUS_VERSIONS,)
    with pytest.raises(registry.ToolArgumentError):
        registry.call_tool(
            COMPARE_CORPUS_VERSIONS,
            allow_list,
            ctx,
            document="h",
            from_version="1",
            to_version=2,
        )


def test_call_tool_validates_before_the_tool_body_ever_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Done-when: "validated before the tool runs" -- a schema violation must never reach
    `ToolSpec.run` at all."""
    called = {"n": 0}

    def _exploding_run(_ctx: object, **_kwargs: object) -> str:
        called["n"] += 1
        raise AssertionError("must never run")

    monkeypatch.setitem(
        TOOL_SPECS,
        "schema_tool",
        ToolSpec(
            "schema_tool",
            "test tool",
            simple=True,
            run=_exploding_run,
            args_model=SearchCorpusArgs,
        ),
    )
    ctx = ToolContext(session=None)
    with pytest.raises(registry.ToolArgumentError):
        registry.call_tool("schema_tool", ("schema_tool",), ctx, query="x" * 5000)
    assert called["n"] == 0


def test_call_tool_refuses_a_tool_with_no_args_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-SAB-3: a spec with no `args_model` must be refused (fail closed), never run with
    unvalidated kwargs. Fails on the fix-round-0 code, which passed it through."""
    called = {"n": 0}

    def _run(_ctx: object, **_kwargs: object) -> str:
        called["n"] += 1
        return "ran"

    monkeypatch.setitem(
        TOOL_SPECS,
        "unvalidated_tool",
        ToolSpec("unvalidated_tool", "test tool", simple=True, run=_run),
    )
    ctx = ToolContext(session=None)
    with pytest.raises(registry.ToolArgumentError, match="no argument schema"):
        registry.call_tool("unvalidated_tool", ("unvalidated_tool",), ctx, anything="x")
    assert called["n"] == 0
