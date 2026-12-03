"""Per-feature JOB modules (T15.10.1, DEC-076): every module directly under this package
self-registers its ``rag_app.purger`` job step(s) as a side effect of being imported.
``rag_app.purger.discover_job_feature_modules()`` imports every module here once, from the
Jobs CLI (``python -m rag_app.erasure purge`` / the compose loop / the Azure Job) -- adding a
feature's background job step is "create a new file in this package", nothing in
``purger.py`` needs to change.

**Never import ``fastapi`` (or anything that pulls it in) from a module here** -- the Jobs
image (``requirements-jobs.txt``) does not install it (see ``rag_app.purger``'s own
module-docstring). A feature that needs both a router AND a job step puts the router in
``rag_app.api.features`` and the job step here, in two separate files -- see
``rag_app.api.features.dummy_feature`` / ``rag_app.job_features.dummy_feature`` for the
worked example.
"""

from __future__ import annotations
