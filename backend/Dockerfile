# SecRAG backend (FastAPI). Build context: ./backend
# Base pinned by digest (X1, DEC-020): same tag/digest as Dockerfile.jobs's base — bump
# deliberately in both files together: docker buildx imagetools inspect python:3.12-slim.
FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

WORKDIR /app

# System deps kept minimal; torch is installed CPU-only (pinned, from its own index) to keep
# the image small, then the runtime pins from PyPI. DEBT-008: both steps install from a
# hash-locked lock file (--require-hashes refuses anything not listed with a matching hash);
# torch stays its own RUN layer so its large wheel keeps its own Docker cache layer (DA-B2-3)
# — requirements.lock.txt also pins torch (same hash), so re-installing it here is a no-op.
COPY requirements-torch.lock.txt requirements.lock.txt ./
RUN pip install --no-cache-dir --require-hashes --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-torch.lock.txt \
    && pip install --no-cache-dir --require-hashes --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.lock.txt

ENV PYTHONPATH=/app/src

# T11.4.2: bake the cross-encoder reranker into this image's Hugging Face cache at build
# time, at config.py's PINNED reranker_model/reranker_revision — reading the SAME Settings
# the app reads at runtime, so the baked snapshot can never drift from what the running app
# asks for (single source of truth, no separate ARG to keep in sync; test_backend_
# dockerfile.py guards this file against ever reintroducing one). HF_HUB_OFFLINE=1 (set only
# AFTER this download layer, which still needs the network) then means every load — the
# lifespan's warm-up (T11.4.1) and any fallback construction — comes from this cache only,
# never the network, even on a cold start with no egress: this also removes the Hugging Face
# Hub as a runtime supply-chain surface (DA-B-7) for the deployed container.
#
# DA-11bC-1: this layer COPIES ONLY the files `get_settings()` actually needs
# (`rag_app/__init__.py`, `rag_app/config.py`, and the per-feature `rag_app/settings/`
# package config.py is now allowed to import from — DEBT-077 option A, 15-invite; neither
# `__init__.py`/`config.py` imports any other `rag_app` module, and `config.py` may only
# import `rag_app.settings.*`, both guarded by test_backend_image.py) instead of the whole
# `src/` tree. Docker's layer cache is sequential: an earlier `COPY src ./src` (which changes
# on nearly every commit) would have invalidated this ~2.1-2.3 GB download on every ordinary
# code-only change, in both a local `docker build` and CI's `backend-image` job (no
# registry/GHA cache is configured there either — see ci.yml). Ordinary commits now reuse
# this layer from cache; only a `reranker_model`/`reranker_revision` bump (or a change to one
# of these files) re-runs the download. `rag_app/settings/` is copied as a whole directory
# (not per-file) so a future feature's own settings module needs no Dockerfile edit either.
COPY src/rag_app/__init__.py src/rag_app/config.py ./src/rag_app/
COPY src/rag_app/settings ./src/rag_app/settings
# T15.11.3 (15-H-containers): the baked snapshot must land under /app (owned by the non-root
# `secrag` user created near the end of this file), never the default ~/.cache/huggingface —
# while this RUN step still executes as root (HOME=/root), the runtime CrossEncoder load
# would otherwise look in /root/.cache, which the non-root USER below cannot read. Placed
# right before the download RUN step (not earlier) so only this step's own ~2.1-2.3 GB
# download re-runs when this line changes, never the smaller pip-install layers above it.
ENV HF_HOME=/app/.cache/huggingface
# ignore_patterns (T11.5.3, 11b block F) excludes redundant weight formats some Hub repos
# ship alongside safetensors (bge-reranker-base's own repo carries BOTH a 1.1 GB
# pytorch_model.bin AND a 1.1 GB model.safetensors for the SAME weights, plus an onnx/
# export this repo never uses, per decision 8 -- transformers/sentence_transformers already
# prefer safetensors automatically when both exist) -- found by actually inspecting this
# image's baked HF cache after adopting a new model, not assumed; v2-m3's own repo only ever
# shipped safetensors, so this was invisible before.
RUN python -c "\
from huggingface_hub import snapshot_download; \
from rag_app.config import get_settings; \
s = get_settings(); \
snapshot_download(s.reranker_model, revision=s.reranker_revision, ignore_patterns=['*.bin', '*.h5', '*.ot', '*.msgpack', 'onnx/*', '*.onnx'])"

ENV HF_HUB_OFFLINE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The rest of the source tree: changes on nearly every commit, but never invalidates the
# download layer above (already run, from the smaller COPY).
COPY src ./src
COPY alembic.ini ./
COPY migrations ./migrations

# T15.11.3 (15-H-containers): never root at run time (same convention as Dockerfile.jobs).
# `chown` happens BEFORE the user switch, while this RUN step still runs as root; it covers
# /app as a whole, including the HF_HOME cache above, so the new user can read it. The root
# FS stays read-only at the compose level (docker-compose.yml, a /tmp tmpfs only) — confirmed
# locally that the offline rerank still succeeds under --read-only --tmpfs /tmp alone (the
# CrossEncoder's own cache-read file locks under hub/.locks/** never need a NEW write once
# the lock file already exists from this build step; see the block report).
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin secrag \
    && chown -R secrag:secrag /app
USER 10001

EXPOSE 8000

# The API only. Migrations never run at container start (T11.2.5): locally the compose one-shot
# `migrate` runs them before the backend starts; on Azure the migration Job, started by CD
# before the apps are updated. The lifespan refuses to start on invalid settings or a
# master-key fingerprint mismatch (T11.2.2, T11.2.4).
CMD ["uvicorn", "rag_app.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
