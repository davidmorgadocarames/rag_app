"""`` third_party_licenses`` gate-adjacent tool: licence inventory from the two lock
files, and the "flagged but not named in README" trip-wire."""

from __future__ import annotations

import email.message
import importlib.metadata
import json
from pathlib import Path

import pytest

from rag_app.devtools import third_party_licenses as tpl


def _meta(classifiers: list[str] | None = None, **fields: str) -> email.message.Message:
    # ``importlib.metadata.metadata()`` returns an ``email.message.Message``-compatible
    # object (a ``PackageMetadata``); a plain ``Message`` duck-types the two methods
    # ``pip_licence`` uses (``get``, ``get_all``) without needing the real package installed.
    msg = email.message.Message()
    for key, value in fields.items():
        msg[key] = value
    for classifier in classifiers or []:
        msg["Classifier"] = classifier
    return msg


def _lookup(table: dict[str, email.message.Message]) -> tpl.MetadataLookup:
    def _get(name: str) -> email.message.Message:
        if name not in table:
            raise importlib.metadata.PackageNotFoundError(name)
        return table[name]

    return _get


# --- pip_licence ------------------------------------------------------------------------


def test_classifier_is_authoritative_over_a_noisy_free_text_license_field() -> None:
    # scipy's real-world shape: its own BSD-3-Clause classifier, but a free-text `License`
    # field that embeds bundled third-party notices mentioning "GPL" (OpenBLAS/GCC runtime)
    # -- the classifier must win, or a permissively-licensed package would false-flag.
    meta = _meta(
        classifiers=["License :: OSI Approved :: BSD License"],
        License="Copyright (c) ... see also: GPL-3.0-or-later WITH GCC-exception-3.1 ...",
    )
    licence = tpl.pip_licence("scipy", _lookup({"scipy": meta}))
    assert licence == "BSD License"
    assert not tpl._flagged(licence)


def test_no_classifier_falls_back_to_the_free_text_license_field() -> None:
    # pymupdf's real-world shape: no License classifier at all, only the free-text field.
    meta = _meta(License="Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License")
    licence = tpl.pip_licence("pymupdf", _lookup({"pymupdf": meta}))
    assert "AFFERO GPL" in licence
    assert tpl._flagged(licence)


def test_a_proprietary_classifier_is_flagged() -> None:
    meta = _meta(classifiers=["License :: Other/Proprietary License"])
    licence = tpl.pip_licence("pymupdf-layout", _lookup({"pymupdf-layout": meta}))
    assert tpl._flagged(licence)


def test_an_mit_classifier_is_not_flagged() -> None:
    meta = _meta(classifiers=["License :: OSI Approved :: MIT License"])
    licence = tpl.pip_licence("fastapi", _lookup({"fastapi": meta}))
    assert not tpl._flagged(licence)


def test_a_package_not_installed_is_unknown_and_flagged() -> None:
    licence = tpl.pip_licence("never-installed-pkg", _lookup({}))
    assert licence.startswith("UNKNOWN")
    assert tpl._flagged(licence)


def test_license_expression_field_is_used_when_no_classifier() -> None:
    meta = _meta(**{"License-Expression": "MIT"})
    licence = tpl.pip_licence("fastapi", _lookup({"fastapi": meta}))
    assert licence == "MIT"
    assert not tpl._flagged(licence)


# --- read_pip_pins / read_npm_entries -----------------------------------------------------


def test_read_pip_pins_ignores_hash_and_via_continuation_lines(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock.txt"
    lock.write_text(
        "alembic==1.14.0 \\\n"
        "    --hash=sha256:deadbeef\n"
        "    # via -r requirements.txt\n"
        "pymupdf==1.28.2 \\\n"
        "    --hash=sha256:cafef00d\n",
        encoding="utf-8",
    )
    assert tpl.read_pip_pins(lock) == [("alembic", "1.14.0"), ("pymupdf", "1.28.2")]


def test_read_npm_entries_skips_dev_and_strips_the_nested_path(tmp_path: Path) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "packages": {
                    "": {"name": "root"},
                    "node_modules/next": {"version": "16.5.0", "license": "MIT"},
                    "node_modules/eslint": {
                        "version": "9.0.0",
                        "license": "MIT",
                        "dev": True,
                    },
                    "node_modules/next/node_modules/nested-dep": {
                        "version": "1.0.0",
                        "license": "AGPL-3.0",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    entries = tpl.read_npm_entries(lock)
    assert ("next", "16.5.0", "MIT") in entries
    assert ("nested-dep", "1.0.0", "AGPL-3.0") in entries
    assert not any(name == "eslint" for name, _, _ in entries)


# --- README section matching ---------------------------------------------------------------


README_FIXTURE = """# Project

Some intro text mentioning pymupdf in passing (should not count, wrong section).

## Licences and attribution

- pymupdf, pymupdf4llm and pymupdf-layout are AGPL-3.0 (or Artifex commercial).

## License

MIT
"""


def test_read_readme_section_stops_at_the_next_heading() -> None:
    section = tpl.read_readme_section(README_FIXTURE)
    assert "pymupdf" in section.lower()
    assert "MIT" not in section  # that text is in the NEXT section, not this one


def test_named_in_readme_is_case_insensitive() -> None:
    section = tpl.read_readme_section(README_FIXTURE)
    assert tpl.named_in_readme("PyMuPDF", section)
    assert tpl.named_in_readme("pymupdf-layout", section)
    assert not tpl.named_in_readme("psycopg", section)


def test_mention_outside_the_section_does_not_count() -> None:
    # A mention before the "## Licences and attribution" heading must not satisfy the
    # check -- otherwise any package name appearing anywhere in the README would pass.
    text = "pymupdf appears here.\n\n## Licences and attribution\n\nNothing about it here.\n"
    section = tpl.read_readme_section(text)
    assert not tpl.named_in_readme("pymupdf", section)


def test_a_backtick_quoted_glob_covers_every_package_sharing_that_prefix() -> None:
    # sharp's bundled libvips ships the same LGPL fact under 10 per-platform package names
    # -- a README should be able to name the family once as `@img/sharp-libvips-*` rather
    # than enumerate all 10.
    section = "the native libvips builds bundled by sharp (`@img/sharp-libvips-*`)."
    assert tpl.named_in_readme("@img/sharp-libvips-darwin-arm64", section)
    assert tpl.named_in_readme("@img/sharp-libvips-linux-x64", section)
    assert not tpl.named_in_readme("@img/sharp-win32-x64", section)  # different prefix


def test_a_bold_markdown_marker_is_never_mistaken_for_a_glob() -> None:
    # "**not**" ends in "**" right after a word -- must not be read as a "not*" glob
    # (no backticks), which would make an unrelated package named "nothing-special" match.
    section = "this repository's MIT licence, **not** Artifex's."
    assert not tpl.named_in_readme("nothing-special", section)


# --- unlisted_flagged / render_markdown -----------------------------------------------------


def test_unlisted_flagged_reports_only_the_ones_missing_from_readme() -> None:
    section = tpl.read_readme_section(README_FIXTURE)
    entries = [
        tpl.LicenceEntry("pypi", "pymupdf", "1.28.2", "AGPL-3.0", True),
        tpl.LicenceEntry("pypi", "psycopg", "3.2.3", "LGPL-3.0", True),
        tpl.LicenceEntry("npm", "next", "16.5.0", "MIT", False),
    ]
    unlisted = tpl.unlisted_flagged(entries, section)
    assert [e.name for e in unlisted] == ["psycopg"]


def test_render_markdown_lists_unlisted_entries_in_their_own_section() -> None:
    section = tpl.read_readme_section(README_FIXTURE)
    entries = [
        tpl.LicenceEntry("pypi", "pymupdf", "1.28.2", "AGPL-3.0", True),
        tpl.LicenceEntry("pypi", "psycopg", "3.2.3", "LGPL-3.0", True),
    ]
    markdown = tpl.render_markdown(entries, section)
    assert "| pypi | pymupdf | 1.28.2 | AGPL-3.0 | yes |" in markdown
    assert "| pypi | psycopg | 3.2.3 | LGPL-3.0 | no |" in markdown
    assert "- `psycopg` (pypi 3.2.3): LGPL-3.0" in markdown


def test_render_markdown_with_nothing_unlisted_says_so() -> None:
    markdown = tpl.render_markdown([], "")
    assert "None." in markdown


# --- main() end-to-end: drift + the unlisted-flagged check ----------------------------------


@pytest.fixture
def fixture_root(tmp_path: Path) -> Path:
    (tmp_path / "backend").mkdir()
    (tmp_path / "frontend").mkdir()
    (tmp_path / "docs").mkdir()
    pytest_version = importlib.metadata.version("pytest")
    (tmp_path / tpl.PIP_LOCK_FILE).write_text(
        f"pytest=={pytest_version} \\\n    --hash=sha256:deadbeef\n",
        encoding="utf-8",
    )
    (tmp_path / tpl.NPM_LOCK_FILE).write_text(
        json.dumps(
            {
                "packages": {
                    "": {},
                    "node_modules/agpl-demo": {
                        "version": "1.0.0",
                        "license": "AGPL-3.0-or-later",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / tpl.README_FILE).write_text(
        "# Demo\n\n## Licences and attribution\n\n- agpl-demo is AGPL-3.0-or-later.\n\n"
        "## License\n\nMIT\n",
        encoding="utf-8",
    )
    return tmp_path


def test_main_writes_the_file_then_check_passes_clean(fixture_root: Path) -> None:
    assert tpl.main(["--root", str(fixture_root)]) == 0
    output = fixture_root / tpl.OUTPUT_FILE
    assert output.exists()
    assert "agpl-demo" in output.read_text(encoding="utf-8")
    # Nothing flagged is unlisted (pytest = permissive, agpl-demo IS named) -> --check is clean.
    assert tpl.main(["--root", str(fixture_root), "--check"]) == 0


def test_check_fails_on_drift_when_a_lock_file_changes_after_generation(
    fixture_root: Path,
) -> None:
    assert tpl.main(["--root", str(fixture_root)]) == 0
    # A new pin appears in the lock file; the committed doc is now stale.
    with (fixture_root / tpl.NPM_LOCK_FILE).open("r+", encoding="utf-8") as fh:
        data = json.load(fh)
        data["packages"]["node_modules/another-pkg"] = {"version": "2.0.0", "license": "MIT"}
        fh.seek(0)
        fh.truncate()
        json.dump(data, fh)
    assert tpl.main(["--root", str(fixture_root), "--check"]) == 1


def test_check_fails_when_a_new_copyleft_package_is_not_named_in_the_readme(
    fixture_root: Path,
) -> None:
    assert tpl.main(["--root", str(fixture_root)]) == 0
    with (fixture_root / tpl.NPM_LOCK_FILE).open("r+", encoding="utf-8") as fh:
        data = json.load(fh)
        data["packages"]["node_modules/surprise-gpl-pkg"] = {
            "version": "1.0.0",
            "license": "GPL-3.0-only",
        }
        fh.seek(0)
        fh.truncate()
        json.dump(data, fh)
    # Regenerate (not --check) so the file itself is no longer stale, isolating the
    # assertion to the unlisted-flagged failure mode rather than drift.
    assert tpl.main(["--root", str(fixture_root)]) == 0
    assert tpl.main(["--root", str(fixture_root), "--check"]) == 1
