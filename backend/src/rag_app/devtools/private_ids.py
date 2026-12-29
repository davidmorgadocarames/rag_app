"""Detector for private SecRAG planning id shapes (DEC-/DEBT-/DA- ids, T-row ids, F-row ids and,
optionally, internal block names) appearing in tracked files or commit messages of the PUBLIC
repo.

This module only *detects* -- it never fails a build by itself. Two callers wire it up:

- ``rag_app.devtools.private_names`` (the existing gate step) reports every hit found in a
  tracked file as a WARN line with a running count; the step's exit code is governed only by its
  own pre-existing private-file-name / wording checks (unchanged). That module also exposes
  ``--fail-on-added <base-ref>``: when given, it additionally fails if any line ADDED since
  ``git merge-base HEAD <base-ref>`` matches one of these id shapes. Default: not passed, so the
  gate step's behaviour today is WARN-only (a later block flips this on, once the existing tree
  has been swept -- see the private, git-excluded sweep proposal this block followed).
- ``.githooks/commit-msg`` runs the equivalent shapes (duplicated in shell, see that file) against
  a new commit message and warns on stderr; it never blocks (always exits 0).

Patterns are generic and self-contained: a DEC-/DEBT-/DA-/T-row/F-row id is recognisable from its
shape alone, so no private file needs to be read to catch them. Internal block names (ordinary
slugs with no public shape of their own) are different: they are matched only against an
*optional* local denylist file, never against anything committed to this repo. Set the
``SECRAG_PRIVATE_IDS_FILE`` environment variable to a path OUTSIDE the repo (one block id per
line, blank lines and ``#`` comments ignored, purely numeric ids skipped to avoid plain
version-number noise); an unset variable or a missing file means block names are simply not
checked -- generic patterns only, which is always safe to ship in the public repo.

False-positive guards (each checked against this repo's real content; see the regression tests
in ``backend/tests/test_private_ids.py``):

- A public CVE id, an HTTP status code, an ASVS id (``V<major>.<minor>.<n>``), an OWASP
  Top-10/LLM-Top-10 id (``A<nn>`` / ``LLM<nn>``) and a plain k8s/semver version
  (``v<major>.<minor>.<patch>``) never match any pattern here: none of them starts with the
  literal ``DEC-``/``DEBT-``/``DA-``/``T``/``F`` prefix this module looks for in the right shape.
- A bare ``T1``-style CSS/HTML class name never matches the T-row pattern, which requires at
  least the two-part dotted shape (``T<n{1,2}>.<n+>[<letter>]?[.<n+>]``), not a bare token.
- A bare ``F1`` (e.g. an ML "F1 score") never matches the F-row pattern, which requires 2-3
  digits, not one; a ruff/flake8 ``noqa:`` code list (``# noqa: F401``) is stripped before
  matching, so a real lint suppression never WARNs.
- A real-world tool name that merely contains the letters ``DA`` (``CUDA-12``, ``IDA-Pro``) never
  matches the DA pattern: the required word boundary right before ``DA-`` fails because the
  preceding character (``U``, ``I``) is itself a word character, regardless of case.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ENV_BLOCK_NAMES_FILE = "SECRAG_PRIVATE_IDS_FILE"

# A `noqa: F401` / `noqa:F811,E501` ruff/flake8 suppression comment is public tooling syntax, not
# a private F-row id -- stripped before the F-row pattern (or any other) runs, so it never WARNs.
_NOQA_CODES_RE = re.compile(
    r"\bnoqa\b\s*:?\s*[A-Za-z]+[0-9]+(?:\s*,\s*[A-Za-z]+[0-9]+)*", re.IGNORECASE
)

# Generic, self-contained id shapes -- no private file needed to recognise these. Only the DA
# suffix (after the literal, case-sensitive "DA-" prefix) allows lower-case letters, because the
# real-world id shape is mostly `DA-<lowercase-block-slug>-<n>` (a block slug is lowercase, not
# all-caps like the DEC/DEBT prefixes themselves) -- never a concrete block id here, by the same
# rule this module enforces on everything else it scans.
_GENERIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DEC", re.compile(r"\bDEC-[0-9]{2,3}\b")),
    ("DEBT", re.compile(r"\bDEBT-[0-9]+\b")),
    ("DA", re.compile(r"\bDA-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\b")),
    ("T-row", re.compile(r"\bT[0-9]{1,2}\.[0-9]+[a-z]?(?:\.[0-9]+)?\b")),
    ("F-row", re.compile(r"\bF[0-9]{2,3}\b")),
)


@dataclass(frozen=True)
class IdHit:
    source: str
    line: int
    label: str
    text: str

    def __str__(self) -> str:
        return f"{self.source}:{self.line}: [{self.label}] {self.text.strip()}"


def load_block_name_patterns(env_var: str = ENV_BLOCK_NAMES_FILE) -> tuple[re.Pattern[str], ...]:
    """Block-name patterns from an optional local denylist file OUTSIDE the repo, read from the
    path in `env_var`.

    Unset env var or missing file -> empty tuple: every caller of this function then falls back
    to the generic patterns only, which is the safe default on a machine where the file was
    never created."""
    path_str = os.environ.get(env_var)
    if not path_str:
        return ()
    return load_block_name_patterns_from_path(Path(path_str))


def load_block_name_patterns_from_path(path: Path) -> tuple[re.Pattern[str], ...]:
    """Same as `load_block_name_patterns`, but for a given path directly (no env var lookup) --
    used by callers that already resolved the path, and by tests."""
    if not path.is_file():
        return ()
    patterns: list[re.Pattern[str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        name = raw.split("#", 1)[0].strip()
        if not name:
            continue
        if not re.search(r"[A-Za-z]", name):
            # Purely numeric ids (e.g. a phase number) are excluded -- see the module docstring.
            continue
        patterns.append(re.compile(rf"\b{re.escape(name)}\b"))
    return tuple(patterns)


def _match_generic(text: str) -> str | None:
    sanitized = _NOQA_CODES_RE.sub("", text)
    for label, pattern in _GENERIC_PATTERNS:
        if pattern.search(sanitized):
            return label
    return None


def _match_block(text: str, block_patterns: tuple[re.Pattern[str], ...]) -> bool:
    return any(pattern.search(text) for pattern in block_patterns)


def find_id_hits(
    lines: list[str],
    source: str,
    block_patterns: tuple[re.Pattern[str], ...] = (),
    start_line: int = 1,
) -> list[IdHit]:
    """Every line in `lines` (1-indexed from `start_line`) that matches a generic id shape or
    one of `block_patterns` (reported with label "block")."""
    hits: list[IdHit] = []
    for offset, line in enumerate(lines):
        number = start_line + offset
        label = _match_generic(line)
        if label is not None:
            hits.append(IdHit(source, number, label, line))
        elif _match_block(line, block_patterns):
            hits.append(IdHit(source, number, "block", line))
    return hits


def check_file(path: Path, block_patterns: tuple[re.Pattern[str], ...] = ()) -> list[IdHit]:
    """Every id-shaped line in a tracked file on disk."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return find_id_hits(lines, str(path), block_patterns)


class AddedLinesError(RuntimeError):
    """Raised when `added_lines` cannot compute a diff against `base_ref` -- e.g. no common
    merge-base (an unknown ref, or a shallow clone without `fetch-depth: 0`). Callers print this
    as a one-line error instead of letting the underlying `CalledProcessError` traceback
    through."""


def added_lines(root: Path, base_ref: str) -> list[tuple[str, int, str]]:
    """(file, line_no, text) for every line ADDED in `git diff <merge-base>..HEAD`, where
    `<merge-base>` is `git merge-base HEAD <base_ref>` run from `root`."""
    try:
        merge_base = subprocess.run(
            ["git", "-C", str(root), "merge-base", "HEAD", base_ref],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        raise AddedLinesError(
            f"no merge-base between HEAD and {base_ref!r}" + (f": {detail}" if detail else "")
        ) from exc
    diff = subprocess.run(
        ["git", "-C", str(root), "diff", "-U0", f"{merge_base}..HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    out: list[tuple[str, int, str]] = []
    current_file = ""
    next_line = 0
    # A "+++ b/<path>" line is only a real file header right after a "--- a/<path>" line (the
    # standard unified-diff pair); any other line starting with "+++ " is an ADDED content line
    # whose own text happens to start with "++ " (diff's leading "+" marker plus that content) --
    # it must fall through to the generic "starts with +" handling below, not be misparsed as a
    # header.
    prev_line = ""
    for raw in diff.splitlines():
        if raw.startswith("+++ ") and (
            prev_line.startswith("--- ") or prev_line.startswith("diff --git ")
        ):
            current_file = raw[6:] if raw.startswith("+++ b/") else raw[4:]
            prev_line = raw
            continue
        if raw.startswith("--- ") or raw.startswith("diff --git "):
            prev_line = raw
            continue
        prev_line = raw
        if raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            next_line = int(match.group(1)) if match else 0
            continue
        if raw.startswith("+"):
            out.append((current_file, next_line, raw[1:]))
            next_line += 1
    return out


def find_added_id_hits(
    root: Path, base_ref: str, block_patterns: tuple[re.Pattern[str], ...] = ()
) -> list[IdHit]:
    """Only the hits among lines ADDED since `base_ref`'s merge-base with HEAD."""
    hits: list[IdHit] = []
    for file_name, line_no, text in added_lines(root, base_ref):
        label = _match_generic(text)
        if label is not None:
            hits.append(IdHit(file_name, line_no, label, text))
        elif _match_block(text, block_patterns):
            hits.append(IdHit(file_name, line_no, "block", text))
    return hits
