"""ASVS V11.1.2 (block asvs-crypto): ``docs/security/CRYPTO_INVENTORY.md`` must stay honest
over time. A regex scan of ``backend/src`` (never test files -- see the module-level note
below) for the crypto-shaped call sites named in the plan (``Fernet``, ``MultiFernet``,
``hmac.new``, ``hashlib.sha256``/``sha1``/``md5``, ``PasswordHasher``, ``secrets.token_*``)
collects every source FILE that contains at least one hit; every such file must be named
somewhere in the inventory doc.

**Scan granularity: per FILE, not per exact line (trade-off, documented in the ADR).** A
pure line-number match would make this test fail on every unrelated edit that merely shifts
line numbers inside an already-inventoried file (a comment added above a `Fernet(...)` call,
for example) -- noise that looks like drift but is not. Per-file granularity still catches
the thing that actually matters for V11.1.2 (a NEW primitive appearing in a file the
inventory never mentions at all), at the cost of not proving every individual call site is
still cited at its CURRENT line (a known limitation, same honesty the plan asked for: "say
which trade-off was chosen"). The doc's own tables still cite `file:line` for human readers;
only the AUTOMATED check here is file-grained.

**Scope: `backend/src` only, never test files.** Matches the plan's own wording (DEC-156
rows 7-9) and avoids the trivial false-positive of this very test file's own docstring (and
every fixture across `backend/tests` that legitimately constructs throwaway Fernet keys)
being flagged as an undocumented primitive.

**Known gap (also documented in the inventory doc §6 and the ADR):** the regex only matches
the LITERAL call shapes named above -- `pyotp.random_base32()` (MFA TOTP secret) and
`secrets.choice` (MFA recovery codes) are real primitives this test does not scan for at
all; a human review at the next `asvs`-leaf re-score is the documented follow-up, not a
silent gap.
"""

from __future__ import annotations

import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SRC_ROOT = _REPO_ROOT / "backend" / "src" / "rag_app"
_INVENTORY = _REPO_ROOT / "docs" / "security" / "CRYPTO_INVENTORY.md"

# The exact primitive shapes named in the plan (status/proposals/2026-12-21_plan_asvs-
# no-cumplidos.md rows #7-9) -- see the module docstring's "Known gap" for what this
# deliberately does NOT cover.
_PRIMITIVE_RE = re.compile(
    r"\b(?:Fernet|MultiFernet)\(" r"|\bhmac\.new\(" r"|\bhashlib\.(?:sha256|sha1|md5)\("
    r"|\bPasswordHasher\(" r"|\bsecrets\.token_\w+\("
)


def _files_with_crypto_primitives(root: Path) -> set[Path]:
    """Every ``.py`` file under ``root`` containing at least one match, as a path relative
    to ``root`` (e.g. ``Path("crypto.py")``, ``Path("devtools/backup_drill.py")``)."""
    hits: set[Path] = set()
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if _PRIMITIVE_RE.search(text):
            hits.add(path.relative_to(root))
    return hits


def test_every_file_with_a_crypto_primitive_is_named_in_the_inventory() -> None:
    inventory_text = _INVENTORY.read_text(encoding="utf-8")
    found = _files_with_crypto_primitives(_SRC_ROOT)
    assert found, "the scan itself found nothing -- almost certainly a broken regex/path"
    missing = sorted(
        str(relpath) for relpath in found if relpath.as_posix() not in inventory_text
    )
    assert not missing, (
        "file(s) with a crypto-shaped call site are not named anywhere in "
        f"docs/security/CRYPTO_INVENTORY.md: {missing}"
    )


def test_the_scan_fails_on_a_planted_unlisted_primitive(tmp_path: Path) -> None:
    """Done-when (T15.24.7): the drift test must itself fail when a NEW, unlisted primitive
    is planted, and pass again once it is removed -- proven here with a throwaway file under
    a temp directory (never committed), not by editing the real inventory doc."""
    planted = tmp_path / "planted_crypto_user.py"
    planted.write_text(
        "from cryptography.fernet import Fernet\n\n\ndef f() -> bytes:\n"
        "    return Fernet(Fernet.generate_key()).encrypt(b'x')\n",
        encoding="utf-8",
    )
    empty_inventory = tmp_path / "EMPTY_INVENTORY.md"
    empty_inventory.write_text("# nothing listed here\n", encoding="utf-8")

    found = _files_with_crypto_primitives(tmp_path)
    assert Path("planted_crypto_user.py") in found

    inventory_text = empty_inventory.read_text(encoding="utf-8")
    missing = [relpath for relpath in found if relpath.as_posix() not in inventory_text]
    assert missing, "the planted primitive must be reported as missing against an empty inventory"

    # ... and the SAME scan passes once the file is listed (the real inventory's own state).
    listed_inventory = tmp_path / "LISTED_INVENTORY.md"
    listed_inventory.write_text("planted_crypto_user.py: dev-only throwaway\n", encoding="utf-8")
    listed_text = listed_inventory.read_text(encoding="utf-8")
    assert all(relpath.as_posix() in listed_text for relpath in found)
