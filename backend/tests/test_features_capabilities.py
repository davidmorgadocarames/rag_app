"""Drift test for the chat-assistant capabilities list. Fails on the old code:
``rag_app.features.FeatureEntry`` has no ``user_capability`` field at all, so even the import
below would fail.

The "which ``features.REGISTRY`` ids are a chat-assistant capability worth naming" line is a
reviewed, documented judgment call (``assistant.identity._USER_FACING_CAPABILITY_IDS``'s own
docstring) -- this file is the structural guard that the call itself can never silently drift:
an id added to that allow-list without also giving its ``FeatureEntry`` a ``user_capability``
sentence fails here, not merely ships an empty/missing bullet with no signal.
"""

from __future__ import annotations

import dataclasses

import pytest

from rag_app import features
from rag_app.assistant import identity


def _missing_sentence_ids(
    allow_list: tuple[str, ...], registry: tuple[features.FeatureEntry, ...]
) -> list[str]:
    by_id = {entry.id: entry for entry in registry}
    return [
        feature_id
        for feature_id in allow_list
        if feature_id not in by_id or by_id[feature_id].user_capability is None
    ]


def test_every_user_facing_capability_id_is_a_real_registry_entry() -> None:
    registry_ids = {entry.id for entry in features.REGISTRY}
    missing = [fid for fid in identity._USER_FACING_CAPABILITY_IDS if fid not in registry_ids]
    assert missing == []


def test_every_user_facing_capability_id_has_a_sentence_today() -> None:
    """Checked against the REAL, current registry (never a mocked-away shortcut) -- proves
    today's allow-list is genuinely drift-free, not merely that the mechanism below works."""
    assert _missing_sentence_ids(identity._USER_FACING_CAPABILITY_IDS, features.REGISTRY) == []


def test_a_planted_user_facing_entry_with_no_sentence_is_caught(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED on the old code (no ``user_capability`` field, no drift check at all): plants a
    synthetic allow-listed id whose own entry has no sentence, and proves the SAME check the
    previous test relies on reports it instead of silently passing."""
    planted = dataclasses.replace(
        next(e for e in features.REGISTRY if e.id == "rag-rerank"),
        id="planted-user-facing-feature-with-no-sentence",
        user_capability=None,
    )
    patched_registry = (*features.REGISTRY, planted)
    patched_ids = (*identity._USER_FACING_CAPABILITY_IDS, planted.id)

    assert _missing_sentence_ids(patched_ids, patched_registry) == [planted.id]


def test_a_planted_entry_with_a_sentence_is_not_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard above is specific to a MISSING sentence -- a new, correctly-filled-in entry
    must not be a false positive."""
    planted = dataclasses.replace(
        next(e for e in features.REGISTRY if e.id == "rag-rerank"),
        id="planted-user-facing-feature-with-a-sentence",
        user_capability=("do a thing", "hacer algo"),
    )
    patched_registry = (*features.REGISTRY, planted)
    patched_ids = (*identity._USER_FACING_CAPABILITY_IDS, planted.id)

    assert _missing_sentence_ids(patched_ids, patched_registry) == []


def test_removing_an_id_from_the_registry_entirely_is_caught_too() -> None:
    """An allow-listed id that no longer exists in the registry at all (a rename/removal
    nobody updated the allow-list for) is reported the same way as a missing sentence --
    never silently skipped by a ``KeyError``."""
    assert _missing_sentence_ids(("this-id-does-not-exist",), features.REGISTRY) == [
        "this-id-does-not-exist"
    ]
