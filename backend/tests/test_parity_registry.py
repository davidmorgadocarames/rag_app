"""Unit tests for the registry's own half of the X12 `parity` gate step (T15.10.2, DEC-073):
``FeatureEntry.local_only``/``k8s_only`` (alongside the pre-existing ``azure_only``) and
``rag_app.features.check_target_exceptions_documented``, which cross-checks them against
``docs/DEPLOYMENT_TARGETS.md``'s "Justified exceptions" table.

The Done-when this module proves (T15.10.2): `parity` fails on an unlisted local-only flag.
"""

from __future__ import annotations

from rag_app.features import (
    REGISTRY,
    FeatureEntry,
    check_target_exceptions_documented,
    target_only_flags,
)


def _dummy_entry(**overrides: object) -> FeatureEntry:
    base: dict[str, object] = {
        "id": "dummy-parity-feature",
        "name": "Dummy parity feature",
        "phase": "X12-intro",
        "status": "enabled",
        "docs": "docs/DEPLOYMENT_TARGETS.md",
    }
    base.update(overrides)
    return FeatureEntry(**base)  # type: ignore[arg-type]


# --- target_only_flags -----------------------------------------------------------------------


def test_target_only_flags_is_empty_for_an_ordinary_entry() -> None:
    assert target_only_flags(_dummy_entry()) == ()


def test_target_only_flags_reports_every_flag_set() -> None:
    entry = _dummy_entry(azure_only=True, k8s_only=True)
    assert target_only_flags(entry) == ("azure_only", "k8s_only")


def test_target_only_flags_reports_local_only_alone() -> None:
    entry = _dummy_entry(local_only=True)
    assert target_only_flags(entry) == ("local_only",)


# --- check_target_exceptions_documented: the Done-when itself --------------------------------


def test_check_target_exceptions_documented_fails_on_an_unlisted_local_only_flag() -> None:
    """T15.10.2's own Done-when: a `local_only` entry with NO row in
    docs/DEPLOYMENT_TARGETS.md's exceptions table fails the check."""
    entry = _dummy_entry(local_only=True)
    doc_text = "# Deployment targets\n\nnothing here mentions the dummy feature.\n"
    problems = check_target_exceptions_documented((entry,), deployment_targets_text=doc_text)
    assert len(problems) == 1
    assert "dummy-parity-feature" in problems[0]
    assert "local_only" in problems[0]


def test_check_target_exceptions_documented_fails_on_an_unlisted_k8s_only_flag() -> None:
    entry = _dummy_entry(k8s_only=True)
    doc_text = "| `some-other-feature` | `k8s_only` | unrelated |\n"
    problems = check_target_exceptions_documented((entry,), deployment_targets_text=doc_text)
    assert len(problems) == 1
    assert "dummy-parity-feature" in problems[0]
    assert "k8s_only" in problems[0]


def test_check_target_exceptions_documented_passes_once_the_id_is_listed() -> None:
    entry = _dummy_entry(local_only=True)
    doc_text = (
        "## Justified exceptions\n\n"
        "| Feature id | Target-only | Justification |\n"
        "|---|---|---|\n"
        "| `dummy-parity-feature` | `local_only` | needs a real cluster to make sense |\n"
    )
    problems = check_target_exceptions_documented((entry,), deployment_targets_text=doc_text)
    assert problems == []


def test_check_target_exceptions_documented_passes_for_an_ordinary_entry_with_no_doc_at_all() -> (
    None
):
    """An entry that sets none of the three flags needs no row anywhere -- an EMPTY doc is
    fine for it."""
    entry = _dummy_entry()
    problems = check_target_exceptions_documented((entry,), deployment_targets_text="")
    assert problems == []


def test_check_target_exceptions_documented_reports_every_offending_entry() -> None:
    entries = (
        _dummy_entry(id="dummy-a", azure_only=True),
        _dummy_entry(id="dummy-b", local_only=True),
        _dummy_entry(id="dummy-c"),  # ordinary entry, never reported
    )
    problems = check_target_exceptions_documented(entries, deployment_targets_text="")
    ids_reported = {problem.split(":", 1)[0] for problem in problems}
    assert ids_reported == {"dummy-a", "dummy-b"}


# --- the REAL registry against the REAL, committed doc ----------------------------------------


def test_the_real_registry_has_no_undocumented_target_only_exceptions() -> None:
    """Reads the real docs/DEPLOYMENT_TARGETS.md off disk (``deployment_targets_text=None``)
    against the real REGISTRY -- fails the moment a future entry sets `azure_only`/
    `local_only`/`k8s_only` without a matching doc row, same as the gate's `parity` step."""
    assert check_target_exceptions_documented(REGISTRY) == []


def test_at_least_one_real_entry_already_exercises_the_documented_path() -> None:
    """Not a vacuous pass: `azure-internal-ingress` already sets `azure_only` today, so the
    check above is actually exercising the "documented" branch, not merely "nothing to check"."""
    target_only_entries = [entry for entry in REGISTRY if target_only_flags(entry)]
    assert any(entry.id == "azure-internal-ingress" for entry in target_only_entries)


# --- DA-X12-intro-2: a lowercase backticked id in ANOTHER table must not count as documented --


def test_a_lowercase_backticked_id_in_another_table_does_not_count_as_documented() -> None:
    """Before DA-X12-intro-2, `_documented_exception_ids` matched ANY Markdown table row whose
    first cell is a lowercase backtick-quoted id, anywhere in the document -- not only rows
    under '## Justified exceptions'. A doc with no exceptions section at all, but some OTHER
    table that happens to start a row with a lowercase-id-shaped backtick cell, must still
    report the entry as undocumented."""
    entry = _dummy_entry(local_only=True)
    doc_text = (
        "## Some other table\n\n"
        "| Feature id | Note |\n"
        "|---|---|\n"
        "| `dummy-parity-feature` | this row is NOT in the Justified exceptions section |\n"
    )
    problems = check_target_exceptions_documented((entry,), deployment_targets_text=doc_text)
    assert len(problems) == 1
    assert "dummy-parity-feature" in problems[0]


def test_the_same_id_in_the_justified_exceptions_section_does_count() -> None:
    """Control for the test above: the identical row, moved under '## Justified exceptions',
    DOES document the entry -- proving the scoping change above isn't simply "never match
    anything"."""
    entry = _dummy_entry(local_only=True)
    doc_text = (
        "## Justified exceptions\n\n"
        "| Feature id | Note |\n"
        "|---|---|\n"
        "| `dummy-parity-feature` | this row IS in the Justified exceptions section |\n"
    )
    problems = check_target_exceptions_documented((entry,), deployment_targets_text=doc_text)
    assert problems == []
