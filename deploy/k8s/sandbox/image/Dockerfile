# Sandbox runner image (T20.3.1, block 20-C1; rule pack populated in block 20-C1b). Built
# context: repo root (needs backend/src AND this directory) -- e.g.
# `docker build -f deploy/k8s/sandbox/image/Dockerfile .` from the repo root. NOT built by this
# block either (image rebuild needs the PC -- deferred to the orchestrator, per the block's own
# brief); manifest-level checks (kubeconform/kube-linter) validate the k8s side independently of
# this image existing.
#
# Deliberately minimal: copies ONLY rag_app's top-level `__init__.py` (3 lines, no heavy import)
# plus `codefix/__init__.py` and `codefix/sandbox_service.py` -- never the rest of `backend/src`
# (which pulls in torch/sentence-transformers via rag_app.config at import time). This keeps the
# sandbox image's own dependency surface to fastapi/pydantic/uvicorn + the analyser CLIs
# themselves, nothing that could read app settings/secrets even if it wanted to (TF56).
#
# PENDING (self-reported, out of scope for this block too):
#   - bandit/semgrep/eslint/@typescript-eslint/parser versions below are representative pins,
#     NOT yet hash-locked with `--require-hashes`/`npm ci` against a committed lockfile (same
#     convention as backend/requirements-jobs.txt) -- needs a real `uv pip compile`/`npm install`
#     + lockfile commit (network access, a heavy run) before this image is ever built.
# Non-root USER, read-only-FS compatibility (no writes outside /scratch, the k8s Deployment's
# tmpfs mount) and the FastAPI service itself are the parts T20.3.1 actually delivers; this
# block's own contribution is the Semgrep rule pack + self-contained ESLint config
# (deploy/k8s/sandbox/image/semgrep-rules/**, eslint-security.config.js) and wiring them in here.

# Node is needed only to run ESLint + its TypeScript parser (both are plain JS programs) -- never
# to execute analysed snippets (this image never executes untrusted code, only statically
# analyses its text). A separate stage keeps the final image's base on python:3.12-slim (no apt
# package manager churn for Node) and installs the Node packages with network access at BUILD
# time only; ESLINT_CONFIG_PATH's own `require("@typescript-eslint/parser")` resolves at RUN time
# via NODE_PATH below, with no network fetch at run time (same self-contained requirement as the
# Semgrep rule pack).
FROM node:22-slim@sha256:43ac6c60b8f89723f746e8a92ce91abd5017e627ce1ddfe4238355d3a30b772c AS node-tools
WORKDIR /tools
RUN npm install --no-save --no-audit --no-fund \
      "eslint@9.17.0" "@typescript-eslint/parser@8.19.1"

FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

WORKDIR /app

RUN set -eux; \
    pip install --no-cache-dir \
      "fastapi==0.142.2" "pydantic==2.10.4" "uvicorn==0.34.0" \
      "bandit==1.8.0" "semgrep==1.97.0"

# Node binary + the eslint/parser packages built in the node-tools stage above (no npm/network
# access needed here). ESLint's own CLI shim (`node_modules/.bin/eslint`) is a `#!/usr/bin/env
# node` script -- `/usr/local/bin` already holds the copied `node` binary, so it resolves via
# PATH without a symlink.
COPY --from=node-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=node-tools /tools/node_modules /opt/sandbox/node_modules
RUN ln -s /opt/sandbox/node_modules/.bin/eslint /usr/local/bin/eslint

COPY backend/src/rag_app/__init__.py /app/rag_app/__init__.py
COPY backend/src/rag_app/codefix/__init__.py /app/rag_app/codefix/__init__.py
COPY backend/src/rag_app/codefix/sandbox_service.py /app/rag_app/codefix/sandbox_service.py
# Block 20-C1b: the Semgrep rule pack (one .yaml per golden-set category; the `tests/` fixtures
# are dev-only, not copied into the image) and the self-contained ESLint flat config.
COPY deploy/k8s/sandbox/image/semgrep-rules/*.yaml /opt/sandbox/semgrep-rules/
COPY deploy/k8s/sandbox/image/eslint-security.config.js /opt/sandbox/eslint.config.js

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SANDBOX_WORKDIR=/scratch \
    NODE_PATH=/opt/sandbox/node_modules

# Never root at run time (defense in depth alongside the Deployment's own
# runAsNonRoot/runAsUser -- sandbox_service.py's own _refuse_root() is a THIRD, in-process check).
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin secrag
USER 10001

EXPOSE 8090
CMD ["python3", "-m", "rag_app.codefix.sandbox_service"]
