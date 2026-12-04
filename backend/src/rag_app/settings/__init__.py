"""Per-feature Settings mixins (DEBT-077, block 15-H-alerts) — a **partial** fix; read the
"Discovered blocker" section below before using this package for a new feature.

``rag_app.config.Settings`` (707 lines before this block) was a single growing
``pydantic_settings.BaseSettings`` subclass — every new feature's settings meant another
insertion into that one hot file, which collided with every OTHER parallel block doing the
same thing. The ORIGINAL intended fix: each feature declares its own mixin here, and
``Settings`` inherits from all of them, so adding a feature's settings never touches
``config.py``'s body at all.

**Discovered blocker (this block, 2026-12-04): ``config.py`` cannot import this package
yet.** ``backend/Dockerfile``'s reranker-download layer does a narrow ``COPY`` of only
``rag_app/__init__.py`` + ``rag_app/config.py`` (DA-11bC-1) BEFORE the rest of ``src/`` is
staged, so that layer's ``python -c "from rag_app.config import get_settings; ..."`` only
ever has those two files on disk — and
``test_backend_image.py::test_config_module_does_not_import_other_rag_app_modules`` statically
enforces that ``config.py`` (and ``__init__.py``) import NOTHING else from ``rag_app``, lazily
or otherwise (an AST walk, not just top-level imports). A mixin imported from ``config.py``
would build fine in every unit test but break the real ``docker build``. This block's own
first attempt (``class Settings(JobSettings, AlertsSettings):`` with a module-level import)
was caught by exactly that test and had to be reverted — see
``status/blocks/15-H-alerts.md``'s DEBT-077 section for the full account.

**What THIS block actually shipped instead** (``settings/alerts.py``'s ``AlertsSettings``):
a same-shape "target contract" class, never inherited from. ``rag_app.config.Settings``
declares the identical three fields directly in its OWN body (see its DEBT-077 comment
there), and ``test_settings_alerts.py::test_alert_fields_match_the_alertssettings_contract``
compares field specs (default, type, constraints) between the two so they cannot silently
drift apart. This is NOT the hot-file-collision fix DEBT-077 wanted — a new field still means
editing ``config.py``'s body — but it DOES give a later block a tested, documented target
shape and a ready-made parity test to build the real fix against.

**The real fix, for a follow-up block (recorded as a DEBT-077 follow-up, not yet actioned):**

1. Extend ``backend/Dockerfile``'s narrow-COPY layer to also stage ``rag_app/settings/``
   (the whole directory, not per-file — every future settings module then needs NO Dockerfile
   edit either, which is the actual point): add one more ``COPY backend/src/rag_app/settings
   ./src/rag_app/settings`` line right next to the existing ``config.py``/``__init__.py`` COPY,
   BEFORE the download layer.
2. Extend ``test_backend_image.py``'s allow-list so ``config.py`` MAY import
   ``rag_app.settings.*`` specifically (never a blanket allow of ``rag_app.*``) — these
   modules are deliberately tiny and dependency-free (pydantic/pydantic_settings only, exactly
   like ``config.py`` itself), so allowing them does not reintroduce the problem the narrow
   COPY exists to avoid.
3. Verify with a REAL ``docker build`` (not just the static tests) that the download layer
   still caches correctly across a code-only change elsewhere in ``src/`` — this needs
   ``gate.sh --full`` or a manual build, which this block's own gate mode (``--fast`` only)
   could not run; do this verification before merging the follow-up.
4. Only then switch ``rag_app.config.Settings`` to actually inherit
   (``class Settings(JobSettings, AlertsSettings, ...):``), delete the three duplicated
   fields from ``config.py``'s body, and delete the parity test (inheritance makes it
   unconditionally true, so it would become vacuous).
5. From there on, a NEW feature's settings genuinely need only steps 1 (create the mixin) and
   2 (add it to ``Settings``'s bases, one line) below — no Dockerfile/test edit per feature,
   only the one-time fix above.

**Adding a new feature's settings (today, until the follow-up lands):** create
``rag_app/settings/<feature>.py`` with your own mixin (the same ``model_config`` shape
``AlertsSettings`` uses) as the documented target shape, THEN declare the identical fields
directly in ``rag_app.config.Settings`` (same two-source-of-truth-with-a-parity-test pattern
this block used for ``alerts``) until the follow-up above lands and real inheritance becomes
possible.

**Security behaviour unaffected either way** (T15.11.2 done-when): the parity-test approach
changes nothing about ``Settings``'s actual field set, defaults, validation or env names —
``test_settings_alerts.py`` also re-proves the pre-existing ``config.py`` checks (CSRF_SECRET,
LOCKOUT_HMAC_SECRET, DATA_MASTER_KEY, …) still run and still refuse exactly as before.
"""

from __future__ import annotations
