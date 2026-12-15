"""Per-feature Settings mixins (DEBT-077; block 15-H-alerts started it, 15-invite completed
the mechanical fix, T15.10.3).

``rag_app.config.Settings`` was a single growing ``pydantic_settings.BaseSettings``
subclass — every new feature's settings meant another insertion into that one hot file,
which collided with every OTHER parallel block doing the same thing. Each feature declares
its own mixin here, and ``Settings`` inherits from all of them (``class Settings(JobSettings,
AuthModeSettings, AlertsSettings):``), so adding a feature's settings never touches
``config.py``'s body at all.

**History (why this took two blocks):** ``backend/Dockerfile``'s reranker-download layer
does a narrow ``COPY`` of only ``rag_app/__init__.py`` + ``rag_app/config.py`` (DA-11bC-1)
BEFORE the rest of ``src/`` is staged, and
``test_backend_image.py::test_config_module_does_not_import_other_rag_app_modules``
statically enforced that ``config.py`` (and ``__init__.py``) imported NOTHING else from
``rag_app`` at all. ``15-H-alerts`` (2026-12-04) discovered this importing its own
``AlertsSettings`` mixin, and shipped a same-shape "target contract" class instead (never
inherited), with ``test_settings_alerts.py`` keeping ``Settings``'s duplicated fields in sync
by comparing field specs — see ``status/blocks/15-H-alerts.md`` for the full account.
``15-invite`` (2026-12-14, DEBT-077 option A) landed the actual fix: the Dockerfile's narrow
COPY now also stages the whole ``rag_app/settings/`` directory, and the allow-list test now
lets ``config.py`` import ``rag_app.settings.*`` specifically (never a blanket ``rag_app.*``
allow) — these modules are deliberately tiny and dependency-free (pydantic/pydantic_settings
only, exactly like ``config.py`` itself), so allowing them does not reintroduce the problem
the narrow COPY exists to avoid. ``AlertsSettings``'s three fields are now genuinely inherited
(the old parity test, which inheritance makes unconditionally true, was deleted) and the new
``AuthModeSettings`` (``auth_mode``, T15.10.3/DEC-078's demo->invite rename) was built as real
inheritance from the start.

**Adding a new feature's settings (today):** create ``rag_app/settings/<feature>.py`` with
your own mixin (the same ``model_config`` shape ``AlertsSettings``/``AuthModeSettings`` use)
and add it to ``Settings``'s bases in ``config.py`` — no Dockerfile/test edit needed per
feature, only this one-time fix.

**Security behaviour unaffected** (T15.11.2/T15.10.3 done-when): real inheritance changes
nothing about ``Settings``'s actual field set, defaults, validation or env names — the
pre-existing ``config.py`` checks (CSRF_SECRET, LOCKOUT_HMAC_SECRET, DATA_MASTER_KEY, …)
still run and still refuse exactly as before.
"""

from __future__ import annotations
