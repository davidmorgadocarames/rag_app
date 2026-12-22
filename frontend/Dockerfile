# SecRAG frontend (Next.js, standalone). Build context: ./frontend
# Base pinned by digest (node:22-slim = Node 22.23.3; multi-arch index digest resolved
# 2026-09-27); bump deliberately: docker buildx imagetools inspect node:22-slim.
ARG NODE_IMAGE=node:22-slim@sha256:43ac6c60b8f89723f746e8a92ce91abd5017e627ce1ddfe4238355d3a30b772c

FROM ${NODE_IMAGE} AS builder
WORKDIR /app
# Same npm as WSL and the gate (package.json engines: npm >= 11).
RUN npm install -g --no-fund --no-audit npm@11.20.0
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# No build-time backend URL any more (T12.1.7): the UI calls relative /api/... paths only,
# proxied by the BFF route handlers using the server-side BACKEND_URL (set at run time).
RUN npm run build

FROM ${NODE_IMAGE} AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder --chown=node:node /app/.next/standalone ./
COPY --from=builder --chown=node:node /app/.next/static ./.next/static
EXPOSE 3000
# T15.11.3 (15-H-containers): never root at run time. `node:22-slim` already ships a
# non-root `node` user (uid 1000) -- no `useradd` needed, unlike backend/Dockerfile's slim
# base. The standalone server writes nothing under /app at run time (no ISR/`next/image`
# optimisation cache in this app, confirmed by grep — see 15-H-containers block report);
# the compose/k8s read-only root FS (docker-compose.yml) needs only a `/tmp` tmpfs, same as
# any other Node process. Numeric on purpose (DA-15-H-containers-3): k8s `runAsNonRoot` can
# only verify a numeric uid -- a bare name makes the kubelet refuse to start the pod.
USER 1000:1000
CMD ["node", "server.js"]
