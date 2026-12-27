# Deployment targets (X12, DEC-073)

> T15.10.2. This is the single source of truth for "where does this project run, and how
> different is it allowed to be". The `parity` gate step (`scripts/gate/parity.sh`, wired into
> `scripts/gate.sh`) enforces the two checkable halves of this document against the real code:
> the registry's own exceptions list and the settings matrix below. The render check (third
> half) is purely structural (does the config for each target still parse) and needs no entry
> here.

**Azure frozen (DEC-091, 2026-12-09, [`docs/adr/adr_azure_freeze.md`](adr/adr_azure_freeze.md)):**
from this block on, **Docker single server** and **Kubernetes (local only)** are the two
actively maintained, parity-tested targets. **Azure Container Apps** is kept as a frozen,
re-creatable example — the exact code/infra that ran through phase 14 is preserved at tag
`azure-final` and read-only branch `azure` (credentials are not revoked). **CD and the
Azure-only deploy tooling were removed from `next`/`main` (DEC-098, 2026-12-10)** — not merely
gated — so a debugging/fix branch off `next` never carries Azure-only code forward; they exist
only on the `azure` branch now (`.github/workflows/cd.yml`, `scripts/cd/**`, `deploy/azure/**`,
most of `scripts/azure/**`). The parity machinery below (the `azure_only` registry flags, the
settings matrix, the adapter-contract pattern) is left in place rather than removed, since
Azure can be brought back on request (`AZ-cycle`/`AZ-video`); it simply stops being exercised
live.

## The three targets

The project runs, from the **same images and the same code**, on exactly three targets:

| Target | What it is | Where the config lives |
|---|---|---|
| **Azure Container Apps** | the hosted cloud option (`secrag-cae`) — **frozen since 2026-12-09 (DEC-091), re-creatable, not actively maintained** | Azure CLI commands in the private runbook (no committed main-app env template — see "Known boundary" below); `deploy/azure/jobs/*.yaml` for the Jobs — removed from `next`/`main` (DEC-098), lives only on the `azure` branch now; the exact frozen state is tag `azure-final` / branch `azure` |
| **Docker single server** | self-hosted, one machine, `docker compose` | `docker-compose.yml` + `.env` (copy of `.env.example`) for development; `compose.prod.yml` (a standalone file, non-root images, TLS-terminating reverse proxy, blue/green deploy on the same host) for the production shape |
| **Kubernetes (local only, no AKS)** | self-hosted, a real cluster (k3d locally, any conformant cluster in principle) | `deploy/k8s/base/**` + `deploy/k8s/overlays/local/**` |

There is no fourth target and no managed Kubernetes option (DEC-073: AKS was considered and
rejected — the `aks` overlay directory that still exists under `deploy/k8s/overlays/` as of
this block is being replaced by the local-only shape, 16a-0/DEC-082; it is not one of the three
targets above and the `parity` step's render check does not exercise it).

## The parity rule

Same images, same application code, on every target. Differences are **only** allowed in:

- configuration (environment variables / `ConfigMap` data — never a compile-time branch),
- `deploy/azure/**`,
- `deploy/k8s/overlays/**`,
- the production `docker-compose.yml`.

There is no "am I running on Azure?" branch anywhere in `backend/src/rag_app` — a feature that
genuinely cannot run everywhere declares that through a **capability setting**
(`FeatureEntry.azure_only` / `local_only` / `k8s_only`, below) and/or `Settings`, never through
code that asks "which cloud am I in". Dev-only features fail closed in production on **every**
target (`rag_app.config.check_dev_only_flags`, unconditionally — not an Azure-specific check).

The wake-up / cold-start UX (`stack-coldstart-warmup`) is expected to work on every target; it is
not azure_only even though cold starts are most visible there (Container Apps scale-to-zero).

## Justified exceptions

A `FeatureEntry` (`backend/src/rag_app/features.py`) sets `azure_only=True` /
`local_only=True` / `k8s_only=True` only for a feature that **genuinely cannot** run, or makes
no sense, on the other targets — never as a shortcut for "didn't get to porting it yet" (that
is `dev_only` + a dormant `stage`, not a target-only flag; see `docs/DORMANT_FEATURES.md`).
Every such entry needs a row below, naming the id **exactly** (backtick-quoted) — the `parity`
gate step reads this table and fails the moment a registry entry sets one of the three flags
without a matching row here.

| Feature id | Target-only | Justification |
|---|---|---|
| `azure-internal-ingress` | `azure_only` | Container Apps' internal ingress (no public backend URL) is an Azure-specific capability of that platform's ingress controller; Docker/Kubernetes expose the backend directly behind their own gateway instead — there is nothing to port, the other two targets simply never have this property. |

**Categories expected to grow this table in later blocks** (named in the X12 rule itself,
DEC-073 — not yet real `FeatureEntry` rows as of this block, since none of the underlying
capabilities are registered product features yet):

- **Azure-only** (cost/platform tooling that only exists because Azure bills this way):
  scale-to-zero cost saving, Azure cost tooling.
- **Local-only** (self-hosted-only capabilities, usually because they assume a cluster or a
  long-lived process Azure Container Apps does not offer): KEDA-based autoscaling /
  multi-replica, CloudNativePG failover, Valkey, Kyverno admission policies, GPU inference,
  Prometheus history (`PROMETHEUS_URL` is empty on Azure today — R6-4, see the settings matrix
  below — there is no managed Prometheus there). **Lakehouse/Dagster** (own `lakehouse/`
  project, own venv, own dedicated S3 store in k3d): dev tooling with no backend route and no
  `FeatureEntry` (nothing to disable/enable, X13 "nothing dormant"), never shipped in a backend
  image, never run against Azure.

A feature that is merely *not wired up yet* everywhere is `dev_only` + `stage="dormant"`
(X13), never one of these three flags — the three flags are a **permanent** property of the
feature, not a temporary one.

## Settings matrix

Settings whose *correct value genuinely differs by target* (never a bug — each row below has a
cited reason). `.env.example` is the Docker/self-hosted template; the Kubernetes columns read
`deploy/k8s/base/backend/configmap.yaml` / `deploy/k8s/base/jobs/configmap.yaml`; the Azure
column is read off the already-landed decisions in `docker-compose.yml`'s own comments and
`backend/src/rag_app/config.py` (see "Known boundary" below for what is and is not committed).

| Setting | Azure Container Apps | Docker single server | Kubernetes (local) | Why |
|---|---|---|---|---|
| `ENV` | `prod` (never `dev` — `.env.example`'s own warning) | `dev` locally, `prod` in the production compose | `prod` (`backend-config` ConfigMap) | dev-only features must fail closed everywhere except a developer's own machine (`check_dev_only_flags`). |
| `LLM_PROVIDER` | `azure_openai` | `ollama` (default) | `ollama` (default) | the hosted cloud target pays per call for a managed model; both self-hosted targets run the free local model instead (`stack-llm-provider`). |
| `OLLAMA_HOST` | not set when `LLM_PROVIDER=azure_openai` (embeddings still need a reachable Ollama for `bge-m3` even then) | `http://localhost:11434` (native, never a containerised Ollama — ADR phase11) | `http://ollama-host.secrag.svc.cluster.local:11434` (in-cluster Service DNS, selector-less — same native host Ollama) | each target reaches the SAME kind of host process, through a different address shape. |
| `PROMETHEUS_URL` | empty (R6-4: no managed Prometheus on Azure) | `http://prometheus:9090` (compose network) | `http://prometheus.secrag.svc.cluster.local:9090` | Prometheus **history** (the admin dashboard's time-range queries) is a local-only capability (see "Categories" above); Azure still gets live values via the in-process registry, just no history. |
| `ADMIN_LIVE_MODE` | unset → safe default `polling` (T13.4.1/T13.4.2: a long-lived SSE connection is unreliable behind Container Apps' internal ingress + scale-to-zero) | `sse` (compose default) | `sse` (`backend-config` ConfigMap) | the self-hosted targets have no scale-to-zero/internal-ingress constraint, so they keep the richer live-update transport. |
| `SMTP_HOST` / `SMTP_PORT` | Azure Communication Services SMTP (private runbook, real credentials) | `mailpit:1025` (a throwaway local inbox, no auth/TLS, T12.1.11) | `mailpit.secrag.svc.cluster.local:1025` (same throwaway inbox, in-cluster) | only the Azure target sends real e-mail; both self-hosted targets default to a local sink so a fresh install never silently tries to send mail with no credentials. |
| `FRONTEND_ORIGIN` / `PUBLIC_APP_URL` | the deployed Azure Static Web App / Container App URL (runbook) | `http://localhost:<DEV_FRONTEND_PORT>` | `http://secrag.localtest.me` (Gateway hostname, T16.1.1) | each target's public hostname is necessarily different; all three are compared against the browser's `Origin`/`Host` header the same way. |

**Known boundary (self-reported):** unlike the Docker and Kubernetes columns above, there is no
committed env template for Azure's main backend/frontend Container Apps — those values are set
with `az containerapp update --set-env-vars` by hand, per the private runbook, and are
deliberately never committed (several of the Azure-only values above are secrets). The `parity`
step's settings-matrix check therefore only verifies this table itself is complete and that
every named setting is real (appears in at least one of the two *committed* templates); it
cannot — and does not try to — diff the Azure column against a file, because no such file
exists by design. This is a real, accepted gap in automated cross-target enforcement for the
cloud column specifically, not an oversight.

## Adapter contracts

A capability that genuinely needs a different implementation per target is written once behind
a shared interface, with one concrete adapter per target, and a **shared, parametrized contract
test** that every adapter must pass — never a copy-pasted test per adapter that silently drifts.

The project's own first (and, as of this block, only) example of this shape already exists:
`rag_app.llm.ChatClient` (a `Protocol`), with `OllamaChat` (the self-hosted targets' adapter) and
`AzureOpenAIChat` (the cloud target's adapter) both satisfying it, selected by `LLM_PROVIDER`
(`make_chat_client`). `backend/tests/test_parity_adapter_contract.py` is the scaffold: a small,
parametrized suite asserting the one contract every caller of `make_chat_client` actually relies
on (both adapters return the extracted assistant text in the same shape, and both satisfy the
full `ChatClient` surface) — ready for the next genuinely target-swappable capability (a
storage/queue adapter, Phase 16) to add its own two-or-more concrete implementations to the same
pattern instead of inventing a new one.

## End of the project

~~Per X12, Azure stays, at the end of the project, only as a keyless example deployment —
every target must keep working with no Azure subscription at all.~~ **Superseded by DEC-091
(2026-12-09):** Azure is frozen now, well before the end of the project (block `AZ-freeze`,
`docs/adr/adr_azure_freeze.md`), not kept as a live keyless example — the rest of the plan
(blocks `END-keyless`/the original `END-promo`) is absorbed into this decision. Every target
must still keep working with no Azure subscription at all (that half of the rule is
unchanged): Docker and Kubernetes never required one, and nothing added after this block may
make them depend on one.

## Follow-ups

- `16a-k8s-prep`, `16a-overlay` and `16a-docker` are soft-ordered after this block (they add the
  first real `local_only`/`k8s_only` registry entries and the first real adapters beyond
  `ChatClient`); each one adds its own row to the two tables above.
- `gate.sh --final` (T15.10.6, DEC-076 — zero dormant features, required before Phase 22's
  freeze) is documented in `docs/DEFINITION_OF_DONE.md`'s "Gate modes" table.
- **Scheduled housekeeping jobs stay in parity too.** `request_log`'s 7-day retention sweep was a real gap: the cleanup command and
  DB grant existed but nothing scheduled it on either self-hosted target. Fixed by reusing
  `rag_app.audit`'s existing daily `secrag_retention`-role job rather than adding a new one
  — no divergence to record here (no `FeatureEntry` flag, no settings-matrix row): the
  Docker `audit-retention` compose service and the k8s `audit-retention` CronJob both run
  the exact same `python -m rag_app.audit retain` command. The k8s CronJob still ships
  `suspend: true` (a sealed secret value + the real jobs image are still
  pending — see `docs/adr/adr_phase16_kubernetes.md`'s own update), same temporary boundary
  every other k8s Job in this repo currently carries, not a target-specific exception.
