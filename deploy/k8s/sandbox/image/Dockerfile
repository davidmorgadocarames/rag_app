# Sandbox runner image: a FastAPI service that statically analyses a code snippet with
# bandit/semgrep/eslint and returns findings, never executing the snippet itself. Built
# context: repo root (needs backend/src AND this directory) -- e.g.
# `docker build -f deploy/k8s/sandbox/image/Dockerfile .` from the repo root. Manifest-level
# checks (kubeconform/kube-linter) validate the k8s side independently of this image existing.
#
# Deliberately minimal: copies ONLY rag_app's top-level `__init__.py` (3 lines, no heavy import)
# plus `codefix/__init__.py` and `codefix/sandbox_service.py` -- never the rest of `backend/src`
# (which pulls in torch/sentence-transformers via rag_app.config at import time). This keeps the
# sandbox image's own dependency surface to fastapi/pydantic/uvicorn + the analyser CLIs
# themselves, nothing that could read app settings/secrets even if it wanted to.
#
# PENDING (self-reported):
#   - bandit/semgrep/eslint/@typescript-eslint/parser versions below are representative pins,
#     NOT yet hash-locked with `--require-hashes`/`npm ci` against a committed lockfile (same
#     convention as backend/requirements-jobs.txt) -- needs a real `uv pip compile`/`npm install`
#     + lockfile commit (network access, a heavy run) before this image ships anywhere real.
# Non-root USER, read-only-FS compatibility (no writes outside /scratch, the k8s Deployment's
# tmpfs mount), the FastAPI service itself, the Semgrep rule pack and the self-contained ESLint
# config (deploy/k8s/sandbox/image/semgrep-rules/**, eslint-security.config.js) are all wired
# together in this file.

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

# fastapi (the service itself) and semgrep (one of the analysers) cannot share a single pip
# resolver: fastapi>=0.142 requires opentelemetry-api>=1.44, semgrep==1.97.0 pins
# opentelemetry-api~=1.25 -- a hard, unresolvable conflict if installed together. Bandit has no
# such conflict and stays in the main environment; semgrep gets its own venv so its dependency
# graph (and future upgrades) never has to track the service's own pins, or vice versa. The
# `semgrep` binary is symlinked onto PATH the same way the Node stage below symlinks `eslint`.
RUN set -eux; \
    pip install --no-cache-dir \
      "fastapi==0.142.2" "pydantic==2.10.4" "uvicorn==0.34.0" "bandit==1.8.0"; \
    python3 -m venv /opt/sandbox/semgrep-venv; \
    /opt/sandbox/semgrep-venv/bin/pip install --no-cache-dir \
      "setuptools<81" "semgrep==1.97.0"; \
    ln -s /opt/sandbox/semgrep-venv/bin/semgrep /usr/local/bin/semgrep
# ^ "setuptools<81": semgrep 1.97.0's own opentelemetry-instrumentation dependency still imports
# the legacy `pkg_resources` module at import time; setuptools versions >=81 dropped it, which
# made every single semgrep invocation crash before even reaching the rule scan.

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
# The Semgrep rule pack (one .yaml per golden-set category; the `semgrep --test` fixture files
# that sit next to each rule file, dev-only, are not matched by this glob and never copied into
# the image) and the self-contained ESLint flat config.
COPY deploy/k8s/sandbox/image/semgrep-rules/*.yaml /opt/sandbox/semgrep-rules/
COPY deploy/k8s/sandbox/image/eslint-security.config.js /opt/sandbox/eslint.config.js

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SANDBOX_WORKDIR=/scratch \
    NODE_PATH=/opt/sandbox/node_modules \
    HOME=/scratch
# HOME=/scratch (not the useradd-created /nonexistent): Semgrep writes its own settings/cache
# directory (~/.semgrep) on every single invocation, even with --metrics=off. With no writable
# HOME it fails to create that directory, but with an exit code that collides with "ran fine, no
# findings" -- every Semgrep call silently returned zero findings instead of visibly crashing.
# /scratch is the one writable (tmpfs) path this read-only-root-FS image has at run time.

# Never root at run time (defense in depth alongside the Deployment's own
# runAsNonRoot/runAsUser -- sandbox_service.py's own _refuse_root() is a THIRD, in-process check).
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin secrag
USER 10001

EXPOSE 8090
CMD ["python3", "-m", "rag_app.codefix.sandbox_service"]
