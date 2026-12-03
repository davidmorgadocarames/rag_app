"""Per-feature backend modules (T15.10.1, DEC-076): every module directly under this
package self-registers its router(s)/lifespan task(s) via ``rag_app.api.registry`` as a
side effect of being imported. ``rag_app.api.registry.discover_feature_modules()`` imports
every module here once -- adding a feature is "create a new file in this package", nothing
in ``rag_app.api.app`` (or any other existing file) needs to change.

Deliberately empty otherwise: this package is a discovery TARGET, not a place for shared
code (a feature module imports whatever it needs from the rest of ``rag_app`` normally).
"""

from __future__ import annotations
