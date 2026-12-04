"""Per-feature Settings mixins (DEBT-077, block 15-H-alerts).

``rag_app.config.Settings`` (707 lines before this block) was a single growing
``pydantic_settings.BaseSettings`` subclass — every new feature's settings meant another
insertion into that one hot file, which collided with every OTHER parallel block doing the
same thing. This package is the escape hatch: **the migration path for adding a new
feature's settings from here on**:

1. Create ``rag_app/settings/<feature>.py`` with its own mixin::

       from pydantic_settings import BaseSettings, SettingsConfigDict

       class FooSettings(BaseSettings):
           model_config = SettingsConfigDict(
               env_file=".env", env_file_encoding="utf-8", extra="ignore"
           )

           foo_thing: str = ""

   (the SAME ``model_config`` shape ``rag_app.config.JobSettings``/``AlertsSettings`` use —
   pydantic-settings reads the class hierarchy's OWN ``model_config``, not a shared global,
   so every mixin repeats these three lines; they must stay identical across mixins or the
   LAST one in the MRO silently wins for ``env_file``/``extra``, see
   ``test_settings_alerts.py``'s ``test_every_settings_mixin_shares_the_same_model_config``).
2. Add the mixin to ``rag_app.config.Settings``'s bases — the ONLY edit ``config.py`` itself
   needs: ``class Settings(JobSettings, AlertsSettings, FooSettings):``. No field, validator
   or doc string for the new feature touches the rest of the 700-line file.
3. If the setting needs START-UP validation (a required secret, a range check — most
   don't), add ONE check inside ``rag_app.config.validate_api_settings`` by name, exactly
   like the existing checks there; this one step still touches ``config.py`` because
   ``validate_api_settings`` is the single place every API-start-up check runs from, and
   splitting THAT across files would mean every check has to re-derive "did a problem
   already get collected" bookkeeping — not worth it for how rarely a setting needs
   constructor-time validation at all (most fields, like this block's own
   ``alert_daily_cap``, just validate themselves via a plain pydantic ``Field`` constraint).
4. Document the new env var(s) in ``.env.example`` (never in ``backend/.env`` — that file is
   git-ignored and a deny rule blocks reading/editing it for every agent).

This block (15-H-alerts) did ONLY the ``alerts`` slice (``settings/alerts.py``) — the full
split (every existing field in ``config.py`` moved into its own mixin) is explicitly out of
scope for one block; see ``status/blocks/15-H-alerts.md`` for the remaining fields and the
recommended order (DEBT-077 follow-up).

**Security behaviour is unchanged by this split** (T15.11.2 done-when): the combined
``Settings`` class still validates the SAME env names, the SAME secret-length/Fernet-key
rules, and never logs a secret — ``test_settings_alerts.py`` proves the mixin shape produces
byte-identical ``Settings`` behaviour to the single-class shape it replaces for every field
AlertsSettings adds, and that the pre-existing ``config.py`` checks (CSRF_SECRET,
LOCKOUT_HMAC_SECRET, DATA_MASTER_KEY, …) still run and still refuse exactly as before.
"""

from __future__ import annotations
