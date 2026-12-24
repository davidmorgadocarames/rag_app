# SecRAG — detection baseline

This page is the blue-team counterpart of `docs/security/PENTEST_ROE.md`: for each critical
event category the project cares about, which existing sensor/alert already covers it, and
what proves it. "Existing alerts" means the mail-alert pipeline in
`backend/src/rag_app/alerts/` (`alerts/service.py::process_pending_alerts`) — this page does
not add a second alerting mechanism; it documents which `rag_app.audit.EVENT_*` kinds already
feed that pipeline and maps the critical-event list onto that vocabulary.

No real attack traffic is used anywhere on this page or in the tests it describes — every
detection below is proven with a recorded/fake ("planted") event, never a live exploit run
against a target (see `docs/security/PENTEST_ROE.md` §1).

## Critical event categories

| Category | Covered by | Query / mechanism |
|---|---|---|
| Auth bypass / lockout evasion | `rag_app.audit.EVENT_LOGIN_FAILURE`, `EVENT_LOCKOUT`, `EVENT_MFA_LOCKOUT`, `EVENT_MFA_STEPUP_FAILURE` | `scripts/attack/detect/auth_bypass.jq` |
| Privilege escalation | `rag_app.audit.EVENT_ROLE_CHANGE`, `EVENT_ADMIN_ACTION` | `scripts/attack/detect/privilege_escalation.jq` |
| Data exfiltration signal | `rag_app.audit.EVENT_EXPORT_DOWNLOADED` (the data-export feature is currently dormant, but the event type is recorded whenever that code path runs, so the query is ready for when it is active) | `scripts/attack/detect/data_exfiltration.jq` |
| Tool / API abuse | `rag_app.audit.EVENT_RATE_LIMIT_BLOCK` | `scripts/attack/detect/tool_abuse.jq` |
| Container / pod shell | k8s-level sensors, not the app audit log — Falco's own stock "Terminal shell in container" rule for an *interactive* shell node-wide (it requires `proc.tty != 0`, so a non-interactive `kubectl exec pod -- sh -c ...` is not covered by it), plus this project's own "Non-interactive shell spawned in the app namespace" rule for that gap and the compiler-pod-specific rule group (shell exec, interactive or not), both in `security-lab/k3d/falco/rules.yaml`; the k8s API audit policy (`security-lab/k3d/audit-policy.yaml`) records the same `pods/exec` calls at `RequestResponse` level as a second, independent trace | see "Falco / k8s audit" below |
| Audit-log tampering | the database grants on `audit_events` itself, not a query over its own contents (a tampered log cannot be trusted to detect its own tampering) | `backend/tests/security/test_db_roles.py::test_secrag_app_cannot_update_audit_events` and `::test_secrag_app_cannot_delete_audit_events` — a real connection as the restricted app role gets a real `permission denied` from Postgres; already covers this category, no new test added here |

The "Non-interactive shell spawned in the app namespace" rule allow-lists, by exact command
line rather than by pod alone, the two known-legitimate non-interactive shells this manifest
set already runs: Valkey's own container entrypoint and readiness probe
(`deploy/k8s/base/services/valkey.yaml`), and the roles Job's one-shot
`apply_roles.sh` run (`deploy/k8s/base/jobs/roles-job.yaml`) — without it the rule would
raise a WARNING on every valkey pod every 10 seconds and on every roles Job run. An
unexpected shell running any other command in those same pods still raises the rule.

No gap was found that needs a new `EVENT_*` constant: every app-level category above already
has a recorded event type reachable through `rag_app.audit.record_event`'s existing
vocabulary.

## `scripts/attack/detect/`

Each `*.jq` file is a filter over an exported `audit_events` log in JSON Lines form — one JSON
object per line, same field names as `rag_app.db.models.AuditEvent`
(`event_type`/`user_id`/`target`/`result`/`ip_hmac`/`created_at`). The project's tool list
names "DuckDB/jq" for this job; DuckDB is not installed or pinned anywhere in this repository
yet (it is planned as a dedicated project's own virtual environment elsewhere, never the
shared backend one), so these queries use `jq`, which is already part of this environment and
needs no new dependency — the smallest tool that does the whole job.

`scripts/attack/detect/run_detect.sh <category> <audit-log.jsonl> [min-count]` runs one
category's filter and writes the matches under
`~/secrag-attack-results/<run>/detect/<category>.json`, the same results-directory
discipline every other `scripts/attack/*.sh` wrapper in this project follows.

**These queries flag single events, not thresholds — read them as signals, not alerts.**
Every `login_failure`, `role_change`/`admin_action` or `rate_limit_block` is a hit on its
own; `privilege_escalation` does not (yet) include `account_created_by_admin`/
`invite_created`, and `data_exfiltration` does not (yet) include `export_requested`. The
optional `min-count` argument (default 1, unchanged behaviour) turns a category's output
into a simple rate signal: only events belonging to a `user_id` with at least `min-count`
matches are kept. Events with no `user_id` at all are never grouped together with each
other for this threshold: each is treated as its own one-item group, so they are dropped
whenever `min-count` > 1 instead of being wrongly combined into a single inflated "unknown
user" group.

`backend/tests/security/test_detect_rules.py` plants exactly one fixture event per category
inside a larger noise log and proves each category's query finds its own planted event and
only that one — the literal "one planted event per critical category is found by its own
query" requirement — and proves the `min-count` threshold option. It lives under
`backend/tests/` so the gate and CI actually collect it.

## Falco / k8s audit (plan A vs plan B)

`scripts/attack/check_btf.sh` found BTF present on this host's kernel
(`/sys/kernel/btf/vmlinux`). Because the k3d lab's nodes are themselves Docker containers
sharing this same host kernel, the same file was checked directly inside a running k3d node
container and is present there too — **plan A applies** (Falco's modern eBPF probe), not the
no-BTF fallback (k8s API audit only + a tracked debt row). No debt row is opened for this
block.

`security-lab/k3d/falco/` holds the Falco rule file and Helm values (pinned chart version,
see `falco/README.md`) for this lab target. Falco's probe taps the whole node's syscalls
regardless of namespace (there is no per-namespace "watch" switch), so the app-namespace
scoping happens inside each custom rule's own condition (`k8s.ns.name = "secrag"`), not at
the Helm-values level. The *interactive* "a shell was spawned in a pod" case is covered by
Falco's own stock ruleset (ships a "Terminal shell in container" rule, `proc.tty != 0`);
this project's own additions are a "Non-interactive shell spawned in the app namespace" rule
for the case the stock rule misses, and the LaTeX-compiler-pod rule group (shell exec —
interactive or not, network connection, file opened outside `/work`, with an allow-list for
the paths a TeX compile legitimately reads at runtime) — see
`security-lab/k3d/falco/rules.yaml` for the exact conditions and
`security-lab/k3d/falco/README.md` for why it is not applied to the orchestrator's cluster
from this block.

**Boundary, stated plainly rather than claimed:** the LaTeX compiler pod these rules target
is not deployed in this environment yet (the service that would run it has not merged); its
expected name (`texcompile...`) follows the manifest paths already planned for that future
deployment (`deploy/k8s/base/texcompile/**`, `docker/texcompile/**`).
The rule group's logic is proven against a stand-in event (a synthetic "shell spawned in a
pod named like the future compiler deployment" fixture) in
`backend/tests/security/test_falco_compiler_rules.py` (lives under `backend/tests/` so the
gate and CI actually collect it) — this proves the rule's *condition* would match the right
event shape, not that a real Falco process running against the real pod alerts. Running the
rules against the real pod, once it exists, through an actual Falco process is a follow-up
for whichever later block brings that pod up, not something this block can claim.
