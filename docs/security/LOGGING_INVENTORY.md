# SecRAG — Logging inventory

> ASVS 5.0 V16.1.1 ("an inventory... documenting the logging performed at each layer... what
> events are being logged, log formats, where that logging is stored, how it is used, how
> access to it is controlled, and for how long logs are kept"). Block `asvs-data-docs`
> (DEC-156, phase 15, T15.24.10). Closes `docs/security/ASVS_L2_MATRIX.md` row V16.1.1
> (previously `not met`): `rag_app.audit` already documents its own event types and
> retention in its own module docstring; this document ties **every** logging layer
> together in one place, which is what the row actually asked for.

## 1. Application security audit log (`audit_events`)

- **What**: one row per security-relevant event — login, lockout, MFA, role change, admin
  action, erasure, password reset, session revocation, rate-limit block, CSP report,
  defence-lab run. Event-type constants and emitters: `backend/src/rag_app/audit.py`.
- **Format**: structured DB row (`event_type`, `user_id`, `target`, `result`, `ip_hmac`,
  `created_at`) — never free-text, never PII in `target` (module docstring).
- **Storage**: Postgres table `audit_events`.
- **Access**: `secrag_app` has `INSERT, SELECT` plus `UPDATE (target)` only (the broad
  `UPDATE`/`DELETE` grant is revoked right after creation; `UPDATE (target)` is granted back
  on that one column only, for the request-path erasure scrub that pseudonymises
  `target` on login_failure/lockout rows — `backend/migrations/versions/
  0010_session_device_hint.py` — the migration that creates `audit_events` and sets its
  `AUDIT_GRANTS`, despite the filename); every other column stays append-only for
  `secrag_app`. `secrag_purger` has `SELECT, UPDATE (user_id)` only (pseudonymise on
  erasure); `secrag_retention` has `SELECT, DELETE` only. Read in the
  product through the admin audit panel only (`AuditEventOut`,
  `backend/src/rag_app/api/schemas.py:404-422`).
- **Retention**: 90 days (`AUDIT_RETENTION_DAYS = 90`, `backend/src/rag_app/audit.py:165`),
  swept by the daily retention Job (`retention_sweep`, `audit.py:175-188`).

## 2. Live-requests metadata log (`request_log`)

- **What**: one row per request an admin may want to see or act on (chat, chat_stream,
  login...) — **never the request's content**, by construction of the writer function's
  own signature (`backend/src/rag_app/db/models.py:415-446`).
- **Format**: structured DB row (`kind`, `result`, `latency_ms`, `tokens`,
  `suspicion_reason`, `ip_hmac`).
- **Storage**: Postgres table `request_log`.
- **Access**: `secrag_app` has `INSERT, SELECT` only; `secrag_purger` has `UPDATE (user_id)`
  only; `secrag_retention` has `SELECT, DELETE` only (`backend/migrations/versions/
  0021_request_log.py`). Read through the admin "live requests" panel only.
- **Retention**: 7 days (DEC-106; `REQUEST_LOG_RETENTION_DAYS = 7`,
  `backend/src/rag_app/request_log/store.py:92`), swept by the standalone CLI's own
  `retention_sweep` (`request_log/store.py:286-299`).

## 3. Application process log (stdout, structured)

- **What**: two independent streams on the same process, both to stdout:
  - **Per-answer timing**: one JSON line per answer (stage durations, `ttft_ms`,
    `total_ms`) — fixed stage-name vocabulary only, **no question/answer text, no user id,
    no IP** (`backend/src/rag_app/timing.py:1-14`, enforced by
    `test_no_pii_in_the_timing_record`'s allow-list per that module's own docstring).
  - **General application log**: Python `logging` records from every module
    (`logging.getLogger(__name__)` convention), level-gated, uvicorn's own startup/shutdown
    lines included.
- **Format**: JSON (timing) / plain text (general), one line per record.
- **Storage**: the container's stdout — captured by Docker's `json-file` log driver
  (`docker-compose.yml`, default driver, no override) in Compose, or the platform's log
  collection in k8s/Azure (pod stdout → node log driver → Log Analytics on Azure, when that
  target is live).
- **Access**: `docker compose logs <service>` / `kubectl logs` — host/cluster-admin access
  only, not exposed through any app API.
- **Retention**: governed by the log driver's own rotation (Docker Desktop default) or the
  platform's log-retention policy (Azure Log Analytics, when live) — not a SecRAG-owned
  setting; no app code writes these files directly.

## 4. Uvicorn access log

- **What**: one line per HTTP request (`client_addr`, method, path, HTTP version, status).
- **Format**: uvicorn's own default access-log line format.
- **Storage**: same stdout stream as §3 (uvicorn's `uvicorn.access` logger).
- **Access**: same as §3.
- **Retention**: same as §3.
- **Redaction**: `AccessLogRedactor` rewrites every query-string value to `[redacted]`
  before any handler formats the line (`backend/src/rag_app/logsafe.py:1-58`) — e-mail
  verification/reset links carry a raw token as a query parameter, so this log would
  otherwise leak live tokens into every layer below it. Installed once by `create_app`
  (`install_log_redaction`).

## 5. Postgres server log

- **What**: the database engine's own log (connection events, errors, slow queries if
  enabled). `log_error_verbosity=terse` drops `DETAIL` lines that could echo a submitted
  value (e.g. a unique-constraint violation's "Key (email)=(…) already exists",
  `docker-compose.yml:40-43`, DA-G2-1).
- **Format**: Postgres's own text log format.
- **Storage**: the `db` container's stdout (same Docker log driver as §3); on Azure,
  CNPG/managed Postgres's own log sink, when that target is live.
- **Access**: host/cluster-admin only; never exposed to the app or any API.
- **Retention**: platform/driver default, same caveat as §3.

## 6. Prometheus (metrics, not logs, listed for completeness)

- **What**: time-series metrics scraped from the backend's internal metrics port
  (`secrag_chat_stage_seconds`, `secrag_chat_step_seconds`, etc., T11.3.2/T13.8.1) — no
  log lines, but still "logging performed... what events" in spirit for an audit reading
  this inventory top to bottom.
- **Storage**: Prometheus's own TSDB (`docker-compose.yml`).
- **Retention**: 7 days (`--storage.tsdb.retention.time=7d`, `docker-compose.yml:325`),
  explicitly a throwaway monitoring window, not an audit trail (`docker-compose.yml:389`).
- **Access**: Prometheus/Grafana UI, local network only in Compose.

## 7. Alertmanager

- **What**: fired-alert state (which alert, when it started/resolved) — routes to the
  local SMTP sink (`deploy/prometheus/alertmanager.yml:1-22`), never a log store of its
  own beyond its in-memory/notification-log state.
- **Storage**: Alertmanager's own notification log (ephemeral, container-local); the
  actual durable record of "an alert fired" is the e-mail it sends plus
  `rag_app.alerts`'s own dedup state in Postgres (`security_alerts`/`security_alert_daily`
  tables, §8 of `docs/security/DATA_CLASSIFICATION.md`).
- **Retention**: no fixed retention configured (ephemeral container state); the durable
  side (`security_alerts`) has no separate sweep today — tracked as the same kind of
  "not yet built, correctness does not depend on it" note `rag_app.switches`' own module
  docstring already applies to `switches` row expiry.
- **Access**: cluster-admin only (k8s) / local Compose network only.

## 8. Langfuse (block `16-T`, not yet merged)

- **Status**: planned, not yet in `next` at the time this document was written (soft
  dependency on blocks `21-B`, `16-T`, `asvs-auth-recovery`). This section is a placeholder
  row so the inventory's shape already has a slot for it; the `16-T` block (or a follow-up
  to this one) fills in What/Format/Storage/Access/Retention once that block's own logging
  surface is code, not a proposal — tracked under this block's own report rather than
  guessed here.

## 9. Cross-references

- `docs/security/DATA_CLASSIFICATION.md` §1 — which protection level may appear in which of
  the layers above (e.g. L1 may appear anywhere; L3/L4 must never appear in §3/§4/§5
  plaintext).
- `docs/security/THREAT_MODEL.md` — the Repudiation row(s) these logs support (closed
  further by block `asvs-audit`'s `EVENT_AUTHZ_DENIED`/`EVENT_UNEXPECTED_ERROR` additions,
  not yet merged at the time of writing).
