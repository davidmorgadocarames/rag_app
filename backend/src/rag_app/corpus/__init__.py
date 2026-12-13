"""Configurable corpus profile + render-safety metadata validation (T17.pre.6, DEC-093).

See ``rag_app.corpus.profile`` for the ``CorpusProfile`` type and the registry, and
``rag_app.corpus.metadata_validate`` for the validator every corpus item's free-text
metadata passes through before it is trusted. ``docs/corpus/CORPUS_PROFILE.md`` has the
full design + the self-reported boundaries.
"""

from __future__ import annotations
