# Sandbox runner image (T20.3.1, block 20-C1). Built context: repo root (needs backend/src AND
# this directory) -- e.g. `docker build -f deploy/k8s/sandbox/image/Dockerfile .` from the repo
# root. NOT built by this block (user rule for tonight, 2026-12-22: no docker build/run) -- a
# heavy run deferred to the orchestrator; manifest-level checks (kubeconform/kube-linter) in this
# same block already validate the k8s side independently of this image existing.
#
# Deliberately minimal: copies ONLY rag_app's top-level `__init__.py` (3 lines, no heavy import)
# plus `codefix/__init__.py` and `codefix/sandbox_service.py` -- never the rest of `backend/src`
# (which pulls in torch/sentence-transformers via rag_app.config at import time). This keeps the
# sandbox image's own dependency surface to fastapi/pydantic/uvicorn + the analyser CLIs
# themselves, nothing that could read app settings/secrets even if it wanted to (TF56).
#
# PENDING (self-reported, out of this infra-only block's scope -- P20-D1/P20-D3, a later block):
#   - bandit/semgrep versions below are representative pins, NOT yet hash-locked with
#     `--require-hashes` (same convention as backend/requirements-jobs.txt) -- needs a real
#     `uv pip compile` run (network access, a heavy run) before this image is ever built.
#   - the Semgrep CE "own rule pack" (one rule set per category, with tests, licensed in
#     LICENSES-DATA.md) is not written yet -- SEMGREP_RULES_DIR below is an empty placeholder.
#   - the self-contained ESLint flat config (`@typescript-eslint` + a security plugin) is not
#     written yet -- ESLINT_CONFIG_PATH below is an empty placeholder; `npm ci` for the eslint
#     toolchain is commented out until that config exists (installing it now would be dead
#     weight with nothing to configure).
# Non-root USER, read-only-FS compatibility (no writes outside /scratch, the k8s Deployment's
# tmpfs mount) and the FastAPI service itself are the parts T20.3.1 actually delivers.
FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

WORKDIR /app

RUN set -eux; \
    pip install --no-cache-dir \
      "fastapi==0.142.2" "pydantic==2.10.4" "uvicorn==0.34.0" \
      "bandit==1.8.0" "semgrep==1.97.0"
# ESLint (Node-based) is intentionally NOT installed yet -- see PENDING above.

COPY backend/src/rag_app/__init__.py /app/rag_app/__init__.py
COPY backend/src/rag_app/codefix/__init__.py /app/rag_app/codefix/__init__.py
COPY backend/src/rag_app/codefix/sandbox_service.py /app/rag_app/codefix/sandbox_service.py
# P20-D1 rule pack / P20-D3 ESLint config land here once written (see PENDING above).
RUN mkdir -p /opt/sandbox/semgrep-rules

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SANDBOX_WORKDIR=/scratch

# Never root at run time (defense in depth alongside the Deployment's own
# runAsNonRoot/runAsUser -- sandbox_service.py's own _refuse_root() is a THIRD, in-process check).
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin secrag
USER 10001

EXPOSE 8090
CMD ["python3", "-m", "rag_app.codefix.sandbox_service"]
