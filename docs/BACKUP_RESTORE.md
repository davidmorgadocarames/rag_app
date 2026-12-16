# Backup, restore and the undeletable (Object Lock) layer

> T16.7.5 (16a-backup). Azure is frozen (DEC-091/098/123) — this document covers the two
> actively maintained targets only: local Docker single server and local Kubernetes (k3d).
> Azure's own encrypted-backup path (`scripts/db/backup.sh --blob`, Azure Blob + age) predates
> this block, is unaffected by it, and is not described here (see the `azure` branch).

## What exists already (unchanged by this block)

- `scripts/db/backup.sh --file`: `pg_dump` as the read-only `secrag_backup` role → `age`
  (recipient-only encryption) → a local directory (default `~/secrag-db-backups`, mode 0700),
  with retention pruning by file-name timestamp (X9).
- `scripts/db/backup_drill.sh`: the full DB-level proof (T11.2.10) — backup → erase a test
  account via the real request path → restore with the OFFLINE copy of the age key → the
  account stays erased, the other account and a large table are intact. Gate step
  `backup-drill` (`db` stack).
- Kubernetes: CNPG's own `ScheduledBackup` (`deploy/k8s/base/cnpg/scheduledbackup.yaml`) runs
  Barman Cloud backups + continuous WAL archiving to the in-cluster SeaweedFS S3 store
  (`deploy/k8s/base/services/seaweedfs.yaml`), retention 14 days
  (`Cluster.spec.backup.retentionPolicy`).

Neither of the above was, on its own, **undeletable**: a Docker host or cluster with enough
access to run a backup also had enough access to delete every copy of it (ransomware, a
compromised credential, an operator mistake).

## This block: an undeletable (Object Lock / WORM) layer

### Verification evidence (first task of this row)

Checked against the pinned SeaweedFS image **before** writing any of the rest of this block:
`chrislusf/seaweedfs@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9`
(tag `4.55`, the same digest `deploy/k8s/base/services/seaweedfs.yaml` and
`deploy/backup/compose.backup.yml` run). Method: a throwaway standalone container (never the
k3d cluster, never the gate stack), driven first with `boto3` (sanity check) and then with
this block's own pure-stdlib client (`scripts/backup/local/s3_objlock.py`) to prove the
*script*, not just the *server*, behaves correctly. Real HTTP round trips, not a mock.

Result: **SeaweedFS 4.55 supports real S3 Object Lock.** Observed, in order:

1. `CreateBucket` with `x-amz-bucket-object-lock-enabled: true` succeeds and **automatically
   enables bucket versioning** (object lock requires it; SeaweedFS does this itself, matching
   AWS S3).
2. `PutBucketObjectLockConfiguration` (default retention, `Mode=COMPLIANCE`, N days) is
   accepted and `GetBucketObjectLockConfiguration` reflects it back.
3. Every object `PUT` afterwards is **automatically locked** for N days — no per-object call
   needed (see "Design decision" below for why this matters).
4. `DeleteObject` of a locked version → **refused, HTTP 403 `AccessDenied`** (confirmed both
   via `boto3`'s bulk `delete_objects` and via this script's own `DeleteObject`).
5. `PutObjectRetention` asking for a **shorter** retention than the object already has →
   **refused, HTTP 403** — real S3 `COMPLIANCE`-mode semantics (retention can only be
   extended, never shortened), confirmed with `boto3` independently of this script.
6. Overwriting the same key (`PUT` again) **succeeds** (creates a new version, as a versioned
   bucket does) and the **original, locked version's bytes are unchanged** afterwards.

Because every check passed, the restic + `rest-server --append-only` fallback the row named as
a backstop was **not needed**.

### Verification evidence -- credential scope (DA-16a-backup-2 fix, 2026-12-15)

The checks above only ever tried a **plain delete** with the app's own credential
(`seaweedfs-credentials`, the same identity CNPG's Barman Cloud path uses to write backups,
confirmed shared: `cnpg/cluster.yaml:75,78` and `objlock-init-job.yaml:49,54` both reference it,
no separate identity exists in the tree). They never asked whether that SAME credential could
instead attack the lock's *configuration* rather than the object. `s3_objlock.py
verify-credential-scope` (run by both `backup-drill`'s throwaway container and
`k8s-backup-objlock`'s in-cluster check) ran three attacks against a baseline object already
locked under the bucket's then-current default retention:

1. **`PutBucketObjectLockConfiguration`, lowering the bucket's default retention to 1 day, then
   removing the default-retention rule entirely** -- both calls **SUCCEEDED** (HTTP 200; the app
   credential CAN reconfigure the bucket's object-lock settings). The pre-existing baseline
   version's own `DeleteObject` was still **refused (HTTP 403)** afterwards -- a version already
   under a `COMPLIANCE` lock keeps its own retention regardless of a later bucket-config change.
   **But a brand-new object written after the rule was removed got NO lock at all** (confirmed:
   `GetObjectRetention` on it returned `404 ObjectLockConfigurationNotFoundError`, and
   `DeleteObject` on it succeeded immediately, HTTP 204) -- the credential that writes backups
   can disable protection for every *future* backup, even though every *past* one stays locked.
2. **`PutBucketVersioning(Suspended)`** -- **refused (HTTP 409 `InvalidBucketState`)** by
   SeaweedFS 4.55, matching real AWS S3's own rule that an Object-Lock-enabled bucket cannot have
   its versioning suspended. The baseline version's `DeleteObject` was refused (403) both before
   and after this attempt, as expected.
3. **Multi-Object (bulk) `DeleteObjects`, then `DeleteBucket`**, both targeting the bucket while
   the baseline version still existed in it -- bulk delete did not report the version as
   `<Deleted>` (its per-key result was an error, HTTP 200 envelope), and `DeleteBucket` was
   refused (HTTP 409 `BucketNotEmpty`).

`verify-credential-scope` then **heals** the bucket -- re-applies the intended default retention
-- so running the check never leaves a test (or, if ever mispointed, a real) bucket permanently
unprotected for the writes that follow it; re-running `drill` immediately afterward confirms a
new object is locked again. **Fix round 2 (DA-16a-backup-2-r2):** that heal now runs
unconditionally -- an early attack failure, an unexpected exception, or a clean pass all go
through the same `finally` -- and a heal failure is itself reported (non-zero exit) without
overwriting a more specific earlier failure reason. `scripts/backup/local/test_s3_objlock.py`
(pure stdlib `unittest` + a fake S3 client, run by the `backup-drill` gate step before the real
container check) proves this on every exit path, including the heal running on an early-fail.

**Conclusion: the "undeletable ... including an administrator" claim holds for every object
already written before an attack** -- none of the three attacks, nor any other S3 call tried,
could delete or remove an already-locked version. It does **not** hold for the bucket's
*configuration*: the one credential used for every routine backup write can also disable the
default-retention rule for everything written *after* that point, with no separate,
more-restricted identity in the way. Wording below updated to say exactly this, not more.

### Design decision: bucket-wide default retention, never per-object calls

Because `PutObjectRetention` cannot shorten an existing `COMPLIANCE` lock (point 5 above),
`scripts/backup/local/s3_objlock.py` never calls it. `init-bucket` sets the retention **once**,
at the bucket level; every later `push`/`drill` object inherits it automatically. This is also
the only way a backup written by CNPG's own Barman Cloud client — which has no idea this
feature exists — gets locked at all.

### `scripts/backup/local/s3_objlock.py`

Pure standard library (`hashlib`/`hmac`/`urllib`), no new dependency (DEC-100: Azure's SDK has
no S3 concept and never ships this feature (DEC-123); the AWS SigV4 signing this needs is "a
few lines" of stdlib, not a reason to add `boto3` to the backend). One implementation, used
directly on the Docker host (`push.sh`/`drill.sh`/`init_bucket.sh`, `python3` is already a hard
requirement of `scripts/db/backup_lib.sh`) and mounted into a Kubernetes ConfigMap for the `jobs`
image (`deploy/k8s/base/backup/`) — X12 parity, one file.

```
s3_objlock.py init-bucket             --endpoint URL --bucket NAME --retention-days N [--mode COMPLIANCE|GOVERNANCE]
s3_objlock.py push                    --endpoint URL --bucket NAME --file PATH --key KEY
s3_objlock.py drill                   --endpoint URL --bucket NAME [--prefix drill/]
s3_objlock.py verify-credential-scope --endpoint URL --bucket NAME [--retention-days N] [--mode COMPLIANCE|GOVERNANCE]
```

Credentials: `ACCESS_KEY_ID` / `SECRET_ACCESS_KEY` environment variables (same names as the
`seaweedfs-credentials` Secret already uses for CNPG's own Barman Cloud target) — never on the
command line, never printed.

### Known limitation (self-reported, per workflow rule)

**Object Lock can only be enabled at bucket *creation* time — S3 and SeaweedFS both refuse to
enable it retroactively on an existing bucket.** `init-bucket` is therefore idempotent in a
specific, limited way: if the bucket does not exist, it creates it locked; if it already
exists, it reports whether it is locked and **never** attempts to change that. This block's own
development k3d cluster is a live example: its `secrag-backups` bucket was created (by an
earlier CNPG backup run, before `objlock-init-job.yaml` existed) **without** lock, and running
`init-bucket` against it today only prints a warning — it is not retroactively protected. A
fresh install that runs `objlock-init-job.yaml` / `init_bucket.sh` **before** the first backup
is protected from day one. Migrating an existing, already-unlocked install requires an operator
to create a new locked bucket and copy (or let age out) the old backups — not scripted here, as
no production SecRAG install exists yet to migrate.

### Retention trade-off

The Object Lock default retention (7 days, `COMPLIANCE`) is deliberately **shorter** than
CNPG's own `Cluster.spec.backup.retentionPolicy` (14 days). By the time Barman Cloud's ordinary
pruning deletes a backup older than 14 days, that backup's lock already expired 7 days earlier
— routine retention pruning is never blocked. Object Lock only refuses an *early* delete
(accidental or malicious) in a backup's first week. A shop that wants the two numbers to match
exactly would need Barman Cloud's pruning to run with `--bypass-governance-retention` once the
lock mode is `GOVERNANCE` (not used here — `COMPLIANCE` was chosen because, for an
**already-locked object**, it cannot be bypassed by anyone, including an administrator, which
is the point of "undeletable"; see "Verification evidence — credential scope" above for the
precise, narrower boundary of that guarantee — it does not cover the bucket's own
*configuration*, which the same write credential can still weaken for future objects).

**Residual risk + proposed follow-up (DA-16a-backup-2, not implemented this round):** because
`seaweedfs-credentials` is the one identity both this block's `push.sh`/CronJob and CNPG's
Barman Cloud path use, compromising it is enough to disable future protection (point 1 above).
A restricted-identity follow-up — a separate, write-only (`PutObject` only, no
`PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket`) credential for the
routine write path, with the admin-capable credential kept offline and used only by
`init-bucket` at install time — would close this gap; SeaweedFS's IAM supports per-identity
`actions` lists. Proposed as a DEC, not built here (DEC-100: a new identity + IAM policy + Secret
split is a design decision for the orchestrator/user, not a fix-round scope).

### 16a-backup-iam (DEC-146 = A + C, 2026-12-15) — the identity-split fix was attempted and is BLOCKED upstream; the detective control is built and real

**Self-reported finding, found while implementing DEC-146 option A:** the restricted-identity
follow-up proposed above cannot be made effective on the pinned SeaweedFS digest/invocation this
project uses (`chrislusf/seaweedfs@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9`,
tag 4.55, started as `weed server -dir=/data -s3 -s3.config=<identities.json> ...` — the exact
command `deploy/k8s/base/services/seaweedfs.yaml` and `deploy/backup/compose.backup.yml` both
run). Proven live, three independent ways, against a throwaway container with a correctly-loaded
`s3_config.json` (verbatim copy of `weed s3 -h`'s own documented example, no parse error, no
"Failed to load IAM configuration" error once `security.toml`'s `jwt.filer_signing.key` is also
set — see below):

1. A `PutObject` with a **completely unrelated, never-configured access key** (not present in
   the identities file at all) succeeds against an existing, already-locked bucket.
2. A `PutObject` with a **known access key but the wrong secret** (so the SigV4 signature is
   cryptographically invalid) succeeds too.
3. A raw `PUT` with **no `Authorization` header at all** succeeds — confirmed from a *different*
   container on the Docker bridge network (ruling out any loopback/port-mapping quirk on the
   test harness side), and confirmed for `DeleteObject` too (204) against a plain, non-locked
   test bucket.

**Fix round 1 (16a-backup-iam, DA finding 2): the one case that most directly tests the
"undeletable ... including an administrator" claim under this same no-auth-enforced finding —
`DeleteObject` with no/wrong credentials against an ALREADY-LOCKED object version — was missing
above and has now been run, against a fresh throwaway container (same pinned digest, no project
volume, torn down after):** a baseline object was written and locked under a 1-day `COMPLIANCE`
default retention; `DeleteObject` on that exact locked version was then tried three ways —
the real credential (`403 AccessDenied`, as already known), a **known access key with the wrong
secret** (`403 AccessDenied`), and a **raw `DELETE` with no `Authorization` header at all**
(`403 AccessDenied`) — all three refused identically, and a re-read afterwards confirmed the
object's bytes are unchanged. **This CONFIRMS the claim holds for `DeleteObject` specifically,
even without correct auth**: SeaweedFS's Object Lock refusal on an already-locked version is
enforced by the lock itself, not by identity, so the complete absence of auth enforcement found
above does not open a path to delete a locked version. The claim above still does NOT cover the
*bucket's configuration* (point 1 of this section) — only the per-version delete path was
re-verified here.

Only ONE thing is genuinely gated by identity in this setup: `-autoCreateBucket`'s own
admin-only rule (an unauthenticated `PUT` that would auto-create a bucket is refused, 403) — this
is a bucket-*creation*-time check, unrelated to reads/writes/deletes on a bucket that already
exists. Every per-object and per-bucket-config S3 call tested (`PutObject`, `DeleteObject`,
`DeleteObjects` bulk, `PutBucketObjectLockConfiguration`, `PutBucketVersioning`, `DeleteBucket`)
is accepted or refused purely on its own merits (the Object Lock mechanism itself, or S3's own
rules like "can't delete a non-empty bucket") — **never** on the caller's identity or actions
list. Splitting `seaweedfs-credentials` into a write-only identity and an admin identity would
therefore be security theatre today: the write-only identity's `actions: ["Write"]` restriction
would not actually stop it from calling `PutBucketObjectLockConfiguration`/`PutBucketVersioning`/
`DeleteBucket`, because NOTHING stops any caller, authenticated or not, from calling them on an
existing bucket. This is a materially **worse** residual risk than DEC-146 originally scoped (it
assumed identity *actions* were the gate; they are not enforced at all in this configuration).

**Superseded by 16a-s3-auth below for the specific four calls named here:** identity `actions`
are still not the gate (this finding stands), but a bucket-wide *policy* Deny is a different S3
mechanism, proven to stop exactly these four calls for ANY caller — see "16a-s3-auth (DEC-147
root-cause fix + DEC-146 option A, real)" below.

**Per the senior-engineer workflow's "row is wrong/impossible" rule, option A is not implemented
as a real control this round.** Options for the orchestrator/user:
- **(A1)** Investigate further (a different SeaweedFS invocation shape — e.g. a standalone
  `weed filer` + `weed s3 -filer=... -config=...` instead of the combined `server -s3` flags, or
  a newer/older SeaweedFS release) in a dedicated follow-up block, then retry the identity split.
  Real fix, unknown effort/feasibility.
- **(A2)** Accept this as a documented residual risk (the single shared credential — and in fact
  any guessed/absent credential — can read/write/delete anything in the store today) and rely on
  the network boundary (SeaweedFS is only reachable inside the cluster/compose network, never
  exposed) plus the detective control below. Zero extra work.
- **(A3)** Put a reverse proxy / `NetworkPolicy` in front of SeaweedFS that blocks the specific
  dangerous query strings (`?object-lock`, `?versioning`, bucket-root `DELETE`) for the backup
  write path, enforcing the restriction at the network layer instead of relying on SeaweedFS's
  own (non-functional) IAM. Bigger, not attempted this round.

Recommendation: **(A2)** for now, pending the user's decision on whether (A1) is worth a
dedicated investigation block.

**Option C (detective control) was built and IS real, independent of the above finding:**
`s3_objlock.py drill --expected-retention-days N` now also calls the new
`get_bucket_default_retention()` and FAILS the whole drill (before writing any test object) if
the bucket's live default retention (mode + days) does not exactly match `N`/the configured
mode, or if the default-retention rule is missing entirely. Proven for real against a throwaway
container: removing the default-retention rule (the exact DA-16a-backup-2 attack-a weakening)
makes the next `drill` run print `RETENTION DRIFT` and exit 1, where it previously printed
`PASS` regardless. Wired into:
- `scripts/backup/local/drill.sh` (Docker, `--expected-retention-days "${BACKUP_OBJLOCK_RETENTION_DAYS:-7}"`)
  — the signal is the same as today (exit status + log line), per DEC-145 (open).
- `deploy/k8s/base/backup/objlock-drill-cronjob.yaml` (`--expected-retention-days=7`, matching
  `objlock-init-job.yaml`'s own `--retention-days=7`) — a drift makes the CronJob's Job fail,
  which is the **existing** `RestoreDrillFailed` alert (`deploy/prometheus/alerts/backup.yml`,
  `kube_job_status_failed{job_name=~"backup-objlock-drill-.*"}`) — no new metric needed; that
  rule's description now names "a changed default retention" as one of its causes.
- `scripts/gate.sh`'s `backup_drill_objlock` and `step_k8s-backup-objlock` (both now pass
  `--expected-retention-days`, proving the check against both the throwaway container and the
  live in-cluster SeaweedFS).
- Unit-tested without a server: `scripts/backup/local/test_s3_objlock.py`'s
  `GetBucketDefaultRetentionTest` (XML parsing) and `DrillRetentionDriftTest` (the drill's
  early-fail branch) — 7 new tests, all independent of the IAM-enforcement finding above.

**Fix round 1 (DA finding 1): "RETENTION DRIFT" vs "could not verify" are now DISTINCT.**
`get_bucket_default_retention()` used to return the same `(None, None)` both when the bucket
genuinely has no default-retention rule (a real drift) AND on any non-200 response (a 403 from a
momentarily-wrong credential, a 500 server error, or — if the request fails at the socket level
— a connection timeout). `cmd_drill` reported both identically as "RETENTION DRIFT", which would
send an on-call responder chasing a security-incident theory for what may just be a transient
blip. Now: a non-200 response raises (the caller sees the real HTTP status/body) and a
network-level failure propagates as the underlying `OSError`/`URLError`; `drill` catches both
and prints a **separate** `"FAIL (could not verify)"` message with **exit code 2** (vs exit 1
for a confirmed drift) — still fail-closed (the drill still fails either way, so the existing
`RestoreDrillFailed` alert still fires), but the message/exit code now tells the two cases
apart. 2 new unit tests (`test_non_200_while_checking_retention_is_inconclusive_not_drift`,
`test_network_error_while_checking_retention_is_inconclusive_not_drift`) plus the updated
`get_bucket_default_retention` test cover this; the same `cmd_drill` code path runs on both
Docker (`drill.sh`) and Kubernetes (`objlock-drill-cronjob.yaml`), so one set of tests covers
both (X12 parity).

### 16a-s3-auth (DEC-147 root-cause fix + DEC-146 option A, real, 2026-12-16)

**DEC-147's actual root cause, found by probing the REAL running stores (never by guessing):**
`kubectl port-forward` to the live in-cluster `seaweedfs` Service already refused an anonymous
request, an unknown access key and a known-key-wrong-secret request (all `403 AccessDenied`)
*before* this block changed anything — `deploy/k8s/base/services/seaweedfs.yaml` already mounted
a correctly-formed identities file via the `seaweedfs-s3-config` sealed Secret. The gap was in
the TWO Docker-mode places that run the same image: `deploy/backup/compose.backup.yml`'s
`backup-store` service and `scripts/gate.sh`'s own throwaway `backup-drill` test container —
**neither ever passed `-s3.config` or mounted any identity file at all.** With no `-s3.config`,
SeaweedFS's S3 gateway runs fully open (fail-open): confirmed live that an anonymous client
could `ListBuckets`/`CreateBucket`/`PutObject`/`GetObject`/`DeleteObject`, all with no
`Authorization` header whatsoever. This is a DIFFERENT, more basic gap than the 16a-backup-iam
finding above: that finding assumed identities WERE loaded and found `actions` were not
enforced; this one found that in Docker mode no identities were loaded in the first place.

**Fix:** both places now write an identities file from the same access/secret pair the client
scripts already require (`BACKUP_OBJLOCK_ACCESS_KEY_ID`/`SECRET_ACCESS_KEY` for compose, the
existing `gate`/`gate` test credential for the gate's throwaway container) before starting
`weed`, then pass `-s3.config=<that file>` — the same shape
`deploy/k8s/base/services/seaweedfs.yaml` already used. The credential values are passed as
container environment (scoped to that one container, `$$VAR` escaped so Compose never bakes the
value into the command/argv) and verified live to never appear in `docker top`'s process list.
`scripts/backup/local/s3_objlock.py verify-auth-enforced` (new command) proves, against a real
server, that anonymous/unknown-key/wrong-secret are all refused AND the real credential still
works — wired into `scripts/gate.sh`'s `backup_drill_objlock` (throwaway container) and
`step_k8s-backup-objlock` (the live in-cluster SeaweedFS, regression guard for the k8s side,
which was already correct).

**DEC-146 option A, real this time:** the per-identity `actions` finding above still holds (not
retested, not needed — see below), but a **bucket POLICY** with an explicit `Deny` is a
DIFFERENT S3 mechanism and was proven live to work, even overriding the SAME identity's own
`actions: ["Admin"]`: against a throwaway container, `PutBucketPolicy` with a `Deny` on
`s3:DeleteObject`/`s3:PutBucketObjectLockConfiguration`/`s3:PutBucketVersioning`/
`s3:DeleteBucket` for `Principal: "*"` made that SAME admin-capable identity get `403
AccessDenied` on all four afterwards, while `PutObject` kept working normally. `init-bucket`
(`cmd_init_bucket`) now applies this policy on every branch (newly created, already locked,
already unlocked) — idempotent, so re-running `init-bucket` also HEALS a policy an attacker (or
an operator) removed or weakened; the existing `backup-objlock-init` Job does this automatically
since it already runs `init-bucket`. `Principal: "*"` (not a specific identity) on purpose: this
project has never shown per-identity `actions` to be a reliable boundary on this SeaweedFS
build, so the Deny does not depend on telling identities apart at all.

Tested: `scripts/backup/local/test_s3_objlock.py`'s `VerifyAuthEnforcedTest` (6 tests, fake
clients, no network), `DenyPolicyTest` (3 tests, policy JSON shape + `init-bucket` applies it on
every branch) and `PutGetBucketPolicyTest` (5 tests, `S3Client` status handling) — 14 new tests,
29 total in the file, all pass. `backend/tests/test_k8s_seaweedfs_networkpolicy.py` (5 tests, new
file) asserts the A3 NetworkPolicy shape below. Real end-to-end: proven live against a throwaway
container (auth enforcement, bucket policy Deny) and the real `compose.backup.yml` stack
(identity generation from env, `verify-auth-enforced` PASS, `init-bucket`/`drill` still work,
idempotent re-run).

### DEC-147 A3: NetworkPolicy (defence in depth on top of the auth fix, Kubernetes only)

Even with S3 auth enforced, `deploy/k8s/base/services/seaweedfs.yaml` now also ships a
`seaweedfs-ingress` NetworkPolicy so nothing in the `secrag` namespace can even open a TCP
connection to the S3 port except the three legitimate callers: CNPG's own pods
(`cnpg.io/cluster: secrag-pg`, Barman Cloud's backup/restore client), the one-shot
`backup-objlock-init` Job and the weekly `backup-objlock-drill` CronJob. A separate rule allows
SeaweedFS's own pod as a source on every port — required, not cosmetic: this single pod runs
master+volume+filer+S3 as one `weed server` process, and its own sub-components register with
each other via the **pod's own IP**, not only loopback (confirmed live in the container's own
logs: `+ s3@<pod-ip>:18333 noticed .filer <pod-ip>:8888.18888`) — without that rule the policy
would also block SeaweedFS's own internal master/volume/filer traffic.

**Verified live on the real cluster (2026-12-16), not just read from the manifest:** applying
the policy kept the `seaweedfs` Deployment `1/1 Available` with no pod restart (the kubelet's own
`tcpSocket` readiness probe, which originates from the node rather than a pod, was unaffected);
a disposable check from an existing `mailpit` pod (no matching label) to
`seaweedfs.secrag.svc.cluster.local:8333` timed out/refused (`nc -zv` exit 1), while a check from
the real `secrag-pg-1` CNPG pod to the same address succeeded. The Docker-mode network boundary
(A3's compose half) is explicitly **out of this block's scope** — it waits for the user's choice
between a doc-only note and an actual internal Docker network (recorded as a deviation in this
block's report).

### Docker mode

```
BACKUP_OBJLOCK_ACCESS_KEY_ID=... BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... \
  docker compose -f deploy/backup/compose.backup.yml up -d backup-store   # once
BACKUP_OBJLOCK_ENDPOINT=http://127.0.0.1:8333 BACKUP_OBJLOCK_BUCKET=secrag-backups \
  BACKUP_OBJLOCK_ACCESS_KEY_ID=... BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... \
  scripts/backup/local/init_bucket.sh                                   # once, also applies
                                                                          # the Deny policy above

# periodic (cron / Task Scheduler, DEBT-022):
scripts/backup/local/push.sh     # backup.sh --file, then uploads the dump, locked
scripts/backup/local/drill.sh    # backup_drill.sh (unchanged) + the Object Lock proof
```

`deploy/backup/compose.backup.yml`'s `backup-store` service runs the same pinned SeaweedFS
digest **on the same Docker host** by default — this protects against accidental/malicious
deletion of a backup file, **not** against losing the whole host (disk failure, host
compromise). A real production install should point `BACKUP_OBJLOCK_ENDPOINT`/`BUCKET` at a
genuinely separate host or disk (NAS, a second machine, a cloud S3 bucket with Object Lock) —
the mechanism works against any S3-compatible endpoint, the bundled container only exists so a
single-server install has something to point at on day one.

### Kubernetes mode

`deploy/k8s/base/backup/objlock-init-job.yaml` (one-shot) and `objlock-drill-cronjob.yaml`
(weekly, Sunday 04:00) run the same `s3_objlock.py`, mounted from the `objlock-scripts`
ConfigMap, against the in-cluster SeaweedFS and the existing `seaweedfs-credentials` Secret.

**Self-reported boundary, same one `k8s-restart-check`/`k8s-eval` already have:** the `jobs`
image these manifests reference (`secrag-registry:5050/secrag/jobs:placeholder`) has no
scripted build+push step yet (16a-k8s-prep, T16.7.11) — on today's cluster these Jobs sit in
`ImagePullBackOff`, same as `purge-cronjob.yaml` already does. The manifests themselves are
kubeconform/kube-linter clean (`scripts/k8s/smoke-16-1.sh`). The gate's `step_k8s-backup-objlock`
works around this by proving the mechanism a different way: it port-forwards to the **live**
in-cluster `seaweedfs` Service and runs `s3_objlock.py` directly with the real
`seaweedfs-credentials` Secret, against a disposable test bucket (never `secrag-backups`, the
real Barman Cloud target) — real in-cluster parity evidence without needing the real image.
Wiring `objlock-init-job.yaml` into `scripts/k8s/deploy-local.sh`'s apply-and-wait ordering
(it must complete before CNPG's first `ScheduledBackup` run) is left for whoever lands the real
`jobs` image, since the Job cannot actually run until then.

## Signals for alerting (16a-alerting matches on these; not edited by this block)

| Signal | Target | Metric / check | Notes |
|---|---|---|---|
| Backup failed | Kubernetes | `cnpg_collector_last_failed_backup_timestamp` (CNPG's own exporter, port 9187) rising, or `cnpg_collector_last_available_backup_timestamp` not advancing | Already scraped, verified live on this cluster — no new code |
| Drill overdue | Kubernetes | `time() - kube_cronjob_status_last_successful_time{namespace="secrag",cronjob="backup-objlock-drill"} > <period>` | `kube-state-metrics` already runs in this cluster |
| Drill failed (incl. a retention drift, 16a-backup-iam) | Kubernetes | `kube_job_status_failed{namespace="secrag",job_name=~"backup-objlock-drill-.*"} > 0` | same source; the drill Job now also fails if `s3_objlock.py drill --expected-retention-days` detects the bucket's default retention no longer matches `objlock-init-job.yaml`'s value — see "16a-backup-iam" above |
| Backup/drill failed or overdue (incl. a retention drift) | Docker | exit code of `scripts/backup/local/push.sh` / `drill.sh`, and the absence of a fresh `backup-drill: PASS (object lock verified)` line | no Prometheus assumed on a single-server install; the app notifier reads the script's exit status/log, per T16.7.6 |

## Restore

Unchanged: `scripts/db/restore.sh` (Docker mode, offline age key) and CNPG's native
`Backup`/PITR restore (Kubernetes mode) both restore from whichever copy is reachable —
locally, from SeaweedFS, or (once pulled down with `s3_objlock.py`'s underlying GET, or any S3
client) from the Object Lock bucket itself. Object Lock changes nothing about how a restore
reads a dump — it only changes whether a dump can be *deleted* before its time.

**Docker-mode restore is exercised; Kubernetes-mode restore is asserted, not drilled (DA
low note).** `scripts/db/backup_drill.sh`'s full row-count proof (T11.2.10, run by the gate's
`backup-drill` step) actually performs a Docker-mode restore and checks the data. The
Kubernetes-mode claim rests on CNPG's own documented PITR behaviour, not on a drill run against
this cluster — `k8s-chaos`'s `backup-restore` check already `SKIP`s here for the pre-existing
`jobs:placeholder` boundary (16a-k8s-prep, T16.7.11), so no restore has ever actually been
exercised in Kubernetes mode on this repo. Treat the Kubernetes restore path as unverified until
that drill runs for real.
