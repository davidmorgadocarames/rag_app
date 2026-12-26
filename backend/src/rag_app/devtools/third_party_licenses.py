"""Generates ``docs/THIRD_PARTY_LICENSES.md`` from the two lock files that pin what the
shipped images actually contain: ``backend/requirements.lock.txt`` (the backend image's
own closure; licence read from the audited Python environment's installed METADATA) and
``frontend/package-lock.json`` (the npm lock's own ``license`` field per package -- no
environment lookup needed, it is already in the lock).

The point of this file is not completeness for its own sake: it is the trip-wire for a NEW
copyleft, SSPL, explicitly proprietary/commercial, or unlabelled dependency landing in a
shipped image. ``README.md``'s "Licences and attribution" section is expected to name every
such package; :func:`unlisted_flagged` reports the ones that are not (yet) named there, so
a reviewer makes the call instead of the generator silently deciding either way.

    python -m rag_app.devtools.third_party_licenses [--root REPO] [--check]

``--check`` (no write): exit 1 if the regenerated content differs from the committed file
(drift), or print the flagged-but-unlisted packages and exit 1 if there are any. With no
flag, the file is (re)written.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PIP_LOCK_FILE = "backend/requirements.lock.txt"
NPM_LOCK_FILE = "frontend/package-lock.json"
OUTPUT_FILE = "docs/THIRD_PARTY_LICENSES.md"
README_FILE = "README.md"
README_SECTION_HEADING = "## Licences and attribution"

# A top-level pin line: "name==version \" or "name==version" (continuation backslash for
# the indented --hash lines that follow is stripped before matching).
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)")

# Any of these appearing in the resolved licence text means "needs a README line": the
# AGPL/GPL family incl. LGPL, SSPL, and an explicit proprietary/commercial grant. A single
# "gpl" substring check deliberately also catches AGPL and LGPL.
_FLAG_KEYWORDS = ("gpl", "sspl", "proprietary", "commercial")

MetadataLookup = Callable[[str], importlib.metadata.PackageMetadata]


@dataclass(frozen=True)
class LicenceEntry:
    ecosystem: str  # "pypi" | "npm"
    name: str
    version: str
    licence: str  # display text; "UNKNOWN" (or similar) when nothing usable was found
    flagged: bool  # True: copyleft/SSPL/proprietary/commercial/unknown


def _flagged(licence_text: str) -> bool:
    stripped = licence_text.strip()
    if not stripped:
        return True
    low = stripped.lower()
    # pip_licence()/the npm "license" field both return a string starting with "UNKNOWN"
    # when nothing usable was found -- that is exactly as much a "needs a README line (or
    # a fix)" case as a positively-identified copyleft licence, never a silent pass.
    if low.startswith("unknown"):
        return True
    return any(k in low for k in _FLAG_KEYWORDS)


def read_pip_pins(lock_path: Path) -> list[tuple[str, str]]:
    """Top-level ``name==version`` pins from a ``pip-compile``-style hash-locked file."""
    pins: list[tuple[str, str]] = []
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        match = _PIN.match(raw.rstrip())
        if match:
            pins.append((match.group(1), match.group(2)))
    return pins


def pip_licence(name: str, metadata_lookup: MetadataLookup) -> str:
    """Resolve a pip package's licence from its installed METADATA.

    A ``License ::`` classifier, when present, is authoritative and used alone: several
    packages' free-text ``License``/``License-Expression`` fields embed bundled
    third-party notices (observed on scipy: its own BSD-3-Clause text is followed by the
    OpenBLAS/GCC-runtime notices it bundles, which mention "GPL" even though scipy itself
    is BSD) -- a classifier never does that. Only when NO classifier exists (observed on
    pymupdf/pymupdf4llm: no classifier at all, the AGPL/commercial dual grant is only in
    the free-text ``License`` field) does this fall back to ``License-Expression`` then
    ``License`` (first line only, which is enough to classify it).
    """
    try:
        meta = metadata_lookup(name)
    except importlib.metadata.PackageNotFoundError:
        return "UNKNOWN (package metadata not found in the audited environment)"
    classifiers = [
        c.removeprefix("License :: OSI Approved :: ").removeprefix("License :: ")
        for c in (meta.get_all("Classifier") or [])
        if c.startswith("License")
    ]
    if classifiers:
        return "; ".join(classifiers)
    expr = meta.get("License-Expression")
    if expr:
        return str(expr)
    lic = meta.get("License")
    if lic:
        return str(lic).strip().splitlines()[0][:200]
    return "UNKNOWN"


def read_npm_entries(lock_path: Path) -> list[tuple[str, str, str]]:
    """``(name, version, licence)`` for every non-dev entry of an npm lockfile v3."""
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    entries: list[tuple[str, str, str]] = []
    for key, pkg in data.get("packages", {}).items():
        if key == "" or pkg.get("dev"):
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        entries.append((name, str(pkg.get("version", "")), str(pkg.get("license", ""))))
    return entries


def build_entries(root: Path, metadata_lookup: MetadataLookup) -> list[LicenceEntry]:
    entries: list[LicenceEntry] = []
    for name, version in read_pip_pins(root / PIP_LOCK_FILE):
        licence = pip_licence(name, metadata_lookup)
        entries.append(LicenceEntry("pypi", name, version, licence, _flagged(licence)))
    for name, version, licence in read_npm_entries(root / NPM_LOCK_FILE):
        entries.append(LicenceEntry("npm", name, version, licence, _flagged(licence)))
    return sorted(entries, key=lambda e: (e.ecosystem, e.name.lower()))


def read_readme_section(readme_text: str, heading: str = README_SECTION_HEADING) -> str:
    """Text of the named ``##`` section only (up to the next ``##`` heading or EOF)."""
    start = readme_text.find(heading)
    if start == -1:
        return ""
    rest = readme_text[start + len(heading) :]
    end = rest.find("\n## ")
    return rest if end == -1 else rest[:end]


# A backtick-quoted glob ending in "*", e.g. `` `@img/sharp-libvips-*` `` -- the backticks
# (never matching plain bold/italic "**text**" markdown) keep this to deliberate globs only.
_README_PREFIX = re.compile(r"`([\w@/.-]+)\*`")


def named_in_readme(name: str, readme_section: str) -> bool:
    """A package is "named" either verbatim, or via a README prefix glob written as a
    backtick-quoted code span ending in ``*`` (e.g. `` `@img/sharp-libvips-*` ``) that the
    package name starts with -- covers a bundle that ships the same licence under many
    per-platform package names (sharp's libvips builds: 10 suffixes for one real licensing
    fact) without the README having to enumerate every one by name."""
    low_name = name.lower()
    low_section = readme_section.lower()
    if low_name in low_section:
        return True
    return any(low_name.startswith(prefix) for prefix in _README_PREFIX.findall(low_section))


def unlisted_flagged(entries: list[LicenceEntry], readme_section: str) -> list[LicenceEntry]:
    """Flagged entries whose package name is not mentioned in the README section."""
    return [e for e in entries if e.flagged and not named_in_readme(e.name, readme_section)]


def render_markdown(entries: list[LicenceEntry], readme_section: str) -> str:
    lines = [
        "# Third-party licences",
        "",
        "Generated from `backend/requirements.lock.txt` (installed METADATA) and"
        " `frontend/package-lock.json` (non-dev entries) by"
        " `backend/src/rag_app/devtools/third_party_licenses.py`. Every package below ships"
        " in the backend or frontend image. This file is informational, not legal advice.",
        "",
        "| Ecosystem | Package | Version | Licence | Named in README? |",
        "| --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        named = "yes" if named_in_readme(e.name, readme_section) else "no"
        lines.append(f"| {e.ecosystem} | {e.name} | {e.version} | {e.licence} | {named} |")

    unlisted = unlisted_flagged(entries, readme_section)
    lines += ["", "## Copyleft/proprietary/unknown, not yet named in README"]
    if unlisted:
        lines.append(
            "Found by this generator and reported for a licensing decision -- not an"
            " approval or a legal conclusion either way."
        )
        for e in unlisted:
            lines.append(f"- `{e.name}` ({e.ecosystem} {e.version}): {e.licence}")
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Third-party licence inventory generator.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--check", action="store_true", help="exit 1 on drift, never write")
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()

    readme_section = read_readme_section((root / README_FILE).read_text(encoding="utf-8"))
    entries = build_entries(root, importlib.metadata.metadata)
    generated = render_markdown(entries, readme_section)
    output_path = root / OUTPUT_FILE

    unlisted = unlisted_flagged(entries, readme_section)
    for e in unlisted:
        print(f"  NEEDS A DECISION: {e.name} ({e.ecosystem} {e.version}): {e.licence}")

    if args.check:
        committed = output_path.read_text(encoding="utf-8") if output_path.exists() else ""
        if committed != generated:
            print(f"third-party-licences: {output_path} is stale -- regenerate it")
            return 1
        return 1 if unlisted else 0

    output_path.write_text(generated, encoding="utf-8")
    print(f"third-party-licences: wrote {output_path} ({len(entries)} packages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
