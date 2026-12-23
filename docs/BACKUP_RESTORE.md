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

**Superseded by 16a-s3-auth below, and corrected by its fix round 1.** A bucket-wide *policy*
Deny is a different S3 mechanism, proven to stop the named calls for ANY caller — see
"16a-s3-auth (DEC-147 root-cause fix + DEC-146 option A, real)" below. **The "identity `actions`
are not enforced at all" finding above turned out to be a symptom of the SAME more basic gap
DEC-147 found and fixed (auth not enforced at all in this test environment, which trivially also
makes `actions` look unenforced)** — once that root cause was fixed and re-tested with a
correctly-loaded two-identity config (16a-s3-auth fix round 1), per-identity `actions` DO
correctly gate `PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket`/
`PutBucketPolicy`/`DeleteBucketPolicy` after all — see "16a-s3-auth fix round 1" below for the
live proof. The bucket-policy Deny is defense-in-depth on top of that, not the only working
mechanism as first believed.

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
  `kube_cronjob_status_last_schedule_time{...} > kube_cronjob_status_last_successful_time{...}`)
  — no new metric needed; that rule's description already names "a changed default retention"
  as one of its causes.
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

#### 16a-s3-auth fix round 1 (orchestrator 2026-12-16 06:32 decision, DA-16a-s3-auth-2/-3)

The DA review of the first commit (`a72840e`) found two problems with the Deny policy above
before it was ever merged.

**DA-16a-s3-auth-2: `s3:DeleteObject` removed from the Deny.** The original policy denied
`DeleteObject` unconditionally, for `Principal: "*"`. That refused EVERY delete, including one
on a version whose Object Lock had already expired — which would have silently stopped CNPG/
Barman Cloud's own routine pruning of backups older than the retention window, contradicting
this very document's "Retention trade-off" section ("by the time Barman Cloud's ordinary pruning
deletes a backup older than 14 days, that backup's lock already expired 7 days earlier —
routine retention pruning is never blocked"). Fixed by removing `s3:DeleteObject` from the Deny
entirely: Object Lock's OWN enforcement (the lock subsystem, independent of any bucket policy)
already refuses `DeleteObject` on an in-force version for every identity — proven again here,
live, specifically for the identity that does routine writes:

```
$ ACCESS_KEY_ID=<write> SECRET_ACCESS_KEY=<write> ADMIN_ACCESS_KEY_ID=<admin> ADMIN_SECRET_ACCESS_KEY=<admin> \
    python3 scripts/backup/local/s3_objlock.py verify-expired-lock-deletable \
    --endpoint http://127.0.0.1:18441 --bucket fix1-exp --wait-seconds 3
  ok: set expirytest/20261216T064327Z-expiry.test (version 670e571faa6090579c7464665d613ed1) to expire in 3s
  ok: the write identity's DeleteObject refused while the lock is in force (HTTP 403)
  ok: the write identity's DeleteObject succeeded once the retention date passed (HTTP 204)
verify-expired-lock-deletable: PASS
```

(Throwaway SeaweedFS container, pinned digest, Object Lock enabled with NO bucket-wide default
retention rule so the test object's own short-lived `PutObjectRetention` is a first-ever lock,
not a shortening — see `s3_objlock.py`'s `verify-expired-lock-deletable` docstring.)

**DA-16a-s3-auth-3: identity split, for real this time.** The one commit reviewed had a single
`Admin`-capable identity doing both daily writes (`push.sh`/`drill.sh`/Barman) and holding the
power to remove its own Deny policy (`PutBucketPolicy`/`DeleteBucketPolicy`, which `Admin`
grants) — defeating the backstop for the exact threat DEC-147 was written against ("any workload
that can reach the S3 port can write ... a leaked write credential"). Fixed: two identities now.
- **WRITE identity** (`backup-writer`, `actions: ["Read","Write","List","Tagging",
  "GetBucketObjectLockConfiguration","GetObjectRetention"]`, no `Admin`) — used by
  `push.sh`/`drill.sh`/CNPG's Barman Cloud client for all routine traffic. The last two actions
  are read-only and needed because `drill`'s own `--expected-retention-days` detective control
  (16a-backup-iam, DEC-146 option C) and its per-object retention confirmation call them.
- **ADMIN identity** (`admin`, `actions: ["Admin"]`) — used ONLY by `init_bucket.sh`/
  `objlock-init-job.yaml`, once, at install time. Never mounted into any recurring
  Job/CronJob/Pod.

The Deny policy now names the WRITE identity specifically as its `Principal`, instead of the old
`Principal: "*"` (which denied the admin identity too). **The design originally tried here was
`NotPrincipal`** (deny everyone EXCEPT the admin identity) — a generic exclusion that would not
need updating if a third identity were ever added. It was rejected LIVE by the pinned SeaweedFS
build:

```
$ curl ... -X PUT '.../bucket?policy' -d '{"Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"arn:...:user/admin"},...}]}'
HTTP/1.1 400 Bad Request
<Error><Code>InvalidPolicyDocument</Code><Message>The content of the policy document is invalid.</Message>...
```

Confirmed from the pinned build's own source
(`weed/s3api/policy_engine/bucket_policy.go::ValidateBucketPolicy`): every bucket-policy
statement must specify `Principal` unconditionally, and a separate check
(`policy_engine/types.go`) forbids combining `Principal` and `NotPrincipal` in the same
statement — so `NotPrincipal`-only is not usable for a SeaweedFS 4.55 *bucket* policy at all
(it IS implemented and tested upstream for an identity's own *attached* policy, a different
advanced-IAM-only feature this project does not use). Naming the write identity directly by
`Principal` works exactly as well for this deployment, because exactly two identities exist.
**Self-reported boundary:** if a third non-admin identity is ever added, it must be added to
this Deny's `Principal` list too — it is not automatically covered the way a working
`NotPrincipal` would have been.

Live proof (throwaway container, pinned digest, same two identities the real deployment uses):

```
$ python3 scripts/backup/local/s3_objlock.py verify-bucket-config-denied \
    --endpoint http://127.0.0.1:18443 --bucket secrag-gate-objlock-credscope \
    --write-identity-name gate --retention-days 7
  ok: write identity refused PutBucketObjectLockConfiguration (HTTP 403)
  ok: write identity refused PutBucketVersioning (HTTP 403)
  ok: write identity refused DeleteBucket (HTTP 403)
  ok: write identity refused PutBucketPolicy (HTTP 403)
  ok: write identity refused DeleteBucketPolicy (HTTP 403)
  ok: admin identity's PutBucketVersioning was not refused BY THE POLICY (HTTP 409)
  ok: admin identity can still PutBucketObjectLockConfiguration (default retention restored to 7d COMPLIANCE)
  ok: admin identity re-applied the Deny policy (heal)
verify-bucket-config-denied: PASS
```

(The admin identity's `PutBucketVersioning(Suspended)` call gets `409 InvalidBucketState`, not
`200` — a real S3/SeaweedFS rule that refuses suspending versioning on ANY Object-Lock-enabled
bucket, for every identity, policy or no policy; this is not a policy denial and the check
treats it as "not refused by the policy", not as a failure.)

**Kubernetes:** `objlock-init-job.yaml` now reads a NEW `seaweedfs-admin-credentials` Secret
(admin identity) instead of `seaweedfs-credentials` (now the write identity, still what CNPG's
Barman Cloud client and `objlock-drill-cronjob.yaml` read) and passes
`--write-identity-name=backup-writer`. The `seaweedfs-s3-config` Secret mounted into the
SeaweedFS pod itself must contain BOTH identities. Regenerating these three sealed Secrets needs
real, cluster-bound credentials this project's rules never let an agent generate or print (F43)
— `scripts/k8s/seal-seaweedfs-identities.sh` is a new script the user/orchestrator runs
themselves, against the live cluster, to do this (generates both identities with
`openssl rand`, seals each with `kubeseal`, writes only the resulting ciphertext into
`deploy/k8s/overlays/local/sealed-secrets.yaml`, never prints a plaintext value). Until that
script is run, the committed `seaweedfs-credentials`/`seaweedfs-s3-config` SealedSecrets are
STALE (still the single pre-split identity) and `backup-objlock-init` will fail to start
(`seaweedfs-admin-credentials` does not exist yet) — this is intentional: a k8s secret rotation
needs a human in the loop, not a silently-applied agent change.

**Docker:** `deploy/backup/compose.backup.yml`'s `backup-store` now generates BOTH identities
into the server's `s3_config.json` (`chmod 600`, DA-16a-s3-auth-4) from two separate pairs of
env vars — `BACKUP_OBJLOCK_ACCESS_KEY_ID`/`SECRET_ACCESS_KEY` (write) and
`BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID`/`ADMIN_SECRET_ACCESS_KEY` (admin, init-bucket only).
`init_bucket.sh` now requires the admin pair and passes `--write-identity-name`; `push.sh`/
`drill.sh` are unchanged (still the write pair only).

Tested: `scripts/backup/local/test_s3_objlock.py`'s `VerifyExpiredLockDeletableTest` (5 tests)
and `VerifyBucketConfigDeniedTest` (5 tests) — 10 new tests, 40 total in the file, all pass, no
network (fake clients, `time.sleep` patched to a no-op). Proved red on the old commit (`a72840e`)
without stashing (F80): copied `git show a72840e:scripts/backup/local/s3_objlock.py` into a
throwaway directory and ran this fix round's test file against it — 13 failures/errors (exactly
the new/changed properties this fix addresses, including `test_deny_policy_json_shape` failing
on the old `Principal: "*"` + `s3:DeleteObject` shape); 40/40 pass against the fixed code.

### DEC-147 A3: NetworkPolicy (defence in depth on top of the auth fix, Kubernetes)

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
the real `secrag-pg-1` CNPG pod to the same address succeeded.

**Docker (A3's compose half):** `deploy/backup/compose.backup.yml`'s `backup-store` sits on
its own dedicated `backup-net` compose network (explicit, not the implicit per-project
default). `internal: true` is still not used for `backup-net` — now because the
`objlock-job` service below (not `backup-store`'s own egress) must also be able to reach an
operator-chosen EXTERNAL S3 endpoint (NAS/cloud), which an internal network would block; the
original "the host port needs it" reason (below) no longer applies, there is no host port any
more.

**Verified live (throwaway project/credentials, pinned `curlimages/curl` digest, everything
removed after — same proof `backend/tests/test_compose_dev.py::
test_backup_store_network_isolation_live` runs on every gate):** a container explicitly
joined to `backup-net` opens a TCP connection to `backup-store:8333` by its Compose DNS name
(gets a `403` — S3 auth, fixed separately by `16a-s3-auth`, still refuses it); a container that
is NOT a member of that network cannot even resolve the name (`Resolving timed out`).

**DEC-150 (`backup-jobs-in-net` block, 2026-12-18): the host-port bypass found by DA review
(DA-backup-net-docker-1, live-proven) is now closed fully, not just narrowed.** The earlier
version of `backup-store` ALSO published a `127.0.0.1`-only host port because
`push.sh`/`drill.sh`/`init_bucket.sh` ran as plain HOST scripts. Live-proven on Docker
Desktop/WSL2 (this project's dev platform): `host.docker.internal` is proxied by vpnkit to the
Windows host's network stack, which reached that port from **any container on the host, with
or without `extra_hosts`/`--add-host` — no opt-in required** (confirmed with three throwaway
probe containers on the plain default `bridge` network, unrelated to this compose project,
every one got a `403`). The user decided (DEC-150 = option 1, 2026-12-18 08:43) to close this
fully rather than accept it, add a firewall rule, or use another loopback alias. Fix: there is
now **no host port at all**. `push.sh`/`drill.sh`/`init_bucket.sh` (same cron/Task Scheduler
entry points, unchanged names/paths) now reach `backup-store` only through a one-shot
`objlock-job` container on `backup-net` (`docker compose -f deploy/backup/compose.backup.yml
run --rm objlock-job <init-bucket|push|drill> ...`, see each script's own diff and the "Docker
mode" commands below) — nothing on the host needs to resolve or dial `backup-store` directly
any more. `objlock-job` is pinned to the same base image/digest as `backend/Dockerfile.jobs`'s
slim `jobs` image (X1); `scripts/backup/local/s3_objlock.py` is pure stdlib, bind-mounted
read-only, so there is no second image to build or maintain.

**Verified live (`backend/tests/test_compose_dev.py::
test_backup_store_has_no_host_port_and_host_docker_internal_cannot_reach_it_live`):** with
`backup-store` up and running, a container that EXPLICITLY opts in
(`--add-host host.docker.internal:host-gateway`, the worst case, so this also covers a
native-Linux host where Docker Desktop's automatic vpnkit proxying does not exist) gets a
connection refusal from `http://host.docker.internal:8333/`, not a reply — the bypass that used
to get a `403` now cannot connect at all. **Verified end to end
(`test_objlock_job_push_and_drill_work_end_to_end_via_compose_run`):** `init-bucket` → `push` →
`drill`, each a one-shot `docker compose run --rm objlock-job ...`, still complete the full WORM
lifecycle (create a locked bucket, upload an object, drill confirms the lock and the retention)
with no host port involved. S3 auth (`16a-s3-auth`) and the DEC-146 bucket-policy Deny remain
as defence in depth regardless.

### Docker mode

```
# 16a-s3-auth fix round 1: TWO identities -- the write pair (push.sh/drill.sh) and a separate
# admin pair (init_bucket.sh only).
BACKUP_OBJLOCK_ACCESS_KEY_ID=... BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... \
  BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID=... BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY=... \
  docker compose -f deploy/backup/compose.backup.yml up -d backup-store   # once
BACKUP_OBJLOCK_ENDPOINT=http://backup-store:8333 BACKUP_OBJLOCK_BUCKET=secrag-backups \
  BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID=... BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY=... \
  scripts/backup/local/init_bucket.sh                                   # once, ADMIN identity,
                                                                          # also applies the Deny
                                                                          # policy above

# periodic (cron / Task Scheduler, DEBT-022) -- WRITE identity only:
BACKUP_OBJLOCK_ENDPOINT=http://backup-store:8333 BACKUP_OBJLOCK_ACCESS_KEY_ID=... \
  BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... scripts/backup/local/push.sh
    # backup.sh --file runs on the host as before; the upload itself now runs as a one-shot
    # `docker compose run --rm objlock-job push ...` container on backup-net (DEC-150)
DRILL_ADMIN_URL=postgresql://<superuser>@127.0.0.1:<port>/postgres \
  BACKUP_OBJLOCK_ENDPOINT=http://backup-store:8333 BACKUP_OBJLOCK_ACCESS_KEY_ID=... \
  BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... scripts/backup/local/drill.sh
    # backup_drill.sh (unchanged, host) + the Object Lock proof (objlock-job drill) +
    # a check of the REAL newest backups/secrag-<ts>.dump.age
    # object (objlock-job check-latest-backup): age < 26h, non-zero size, still locked,
    # starts with the age encryption header -- neither of the first two steps looks at a
    # real backup at all
```

**Step 1/3's own throwaway server, in cron mode.** `drill.sh`'s first step
(`scripts/db/backup_drill.sh`) needs a superuser connection (`DRILL_ADMIN_URL`) to a **scratch**
Postgres server it is allowed to create and drop whole throwaway `secrag_drill_*` databases on --
never the production database, and never port 5432. In the gate, that server is the gate's own
disposable Postgres container, started and torn down for every run. A scheduled cron/Task
Scheduler entry has no such throwaway container running for it by default: an operator wiring up
the periodic drill must point `DRILL_ADMIN_URL` at a server set aside for this purpose (a small,
separately provisioned Postgres instance/container reachable only from loopback, or a disposable
one started just before the drill and stopped after) -- not the production database, which this
script would otherwise create and drop test databases on. This is a deployment responsibility
`drill.sh` cannot discharge on its own; it is documented here rather than solved by this fix (no
such throwaway-server provisioning exists yet for either Docker or Kubernetes cron mode).

**Three bugs in this Docker-mode signal chain meant backups could stop with no alert at all (fixed 2026-12-23).**

- **H1** — `metrics.sh` wrote the metric with label `job="push"`/`job="drill"`. `job`/`instance`
  are RESERVED target labels; Prometheus's default `honor_labels: false` renamed the scraped
  `job` to `exported_job` and set `job` to the scrape target's own name
  (`secrag-backup-node-exporter`), so every rule selecting `{job="push"}` matched nothing —
  confirmed by reading `prometheus.yml`'s scrape config. Fixed by renaming the label to
  `backup_job` everywhere (the metric, the rules, this doc) — never with `honor_labels: true`,
  which would let any textfile overwrite the real target labels for every metric on that
  scrape, not just this one.
- **H2** — `compose.backup.yml`'s `backup-store` service required all four keys
  (`${VAR:?message}`) at Compose's OWN file-wide interpolation step, which runs before Compose
  even looks at which service was asked for — so `docker compose run objlock-job ...`
  (push.sh/drill.sh, write pair only) aborted on the missing admin pair, and `init_bucket.sh`
  (admin pair only) aborted the other way round. Fixed: `backup-store`'s `environment:` now
  lists bare names (no `${...}` sigil, so Compose only forwards whatever the host has); the
  "all four keys are required" check moved into the service's own startup shell, which only
  runs when `backup-store` itself starts.
- **M5** — the Docker-mode erasure purge loop (`rag_app.erasure loop`, the `purger` compose
  service) had no signal besides its own log lines. It now writes the same textfile metric
  push.sh/drill.sh write (`backup_job="purge"`), matched by `backup.yml`'s
  `secrag-purge-docker` group.
- **M4**'s `RestoreDrillNeverSucceeded` rule (Kubernetes-only; see the alerting table below)
  arms itself by setting `for:` to the SAME duration as its lookback window, rather than a
  separate "how old is this install" signal — self-reported limitation: a Prometheus restart
  mid-window resets that `for:` timer, so a freshly-restarted Prometheus pod next to an
  already-failing CronJob can delay firing by up to one more full period.

**Migration note (DEC-150):** an existing install that set
`BACKUP_OBJLOCK_ENDPOINT=http://127.0.0.1:8333` for this local target must change it to
`http://backup-store:8333` (the Compose DNS name) — the host port no longer exists, so
`127.0.0.1` no longer resolves to anything from inside `objlock-job`. An endpoint pointing at a
real external S3-compatible service (NAS/cloud) is unaffected: it was never `127.0.0.1` and
still works unchanged, since `backup-net` keeps normal outbound egress.

`deploy/backup/compose.backup.yml`'s `backup-store` service runs the same pinned SeaweedFS
digest **on the same Docker host** by default — this protects against accidental/malicious
deletion of a backup file, **not** against losing the whole host (disk failure, host
compromise). A real production install should point `BACKUP_OBJLOCK_ENDPOINT`/`BUCKET` at a
genuinely separate host or disk (NAS, a second machine, a cloud S3 bucket with Object Lock) —
the mechanism works against any S3-compatible endpoint, the bundled container only exists so a
single-server install has something to point at on day one.

**Fix round 1 (follow-up review of the fixes above).**

- The Kubernetes-only "never succeeded" watchdog rule fired permanently on Docker: its series
  is always absent there (Docker never runs kube-state-metrics at all), so `absent_over_time`
  over the lookback window was trivially true from the first Prometheus start and fired 8 days
  later on every Docker install, not only on a CronJob that truly never ran. Every "never
  succeeded" rule now also requires the specific exporter it depends on to be confirmed up
  (`and on() (up{job="..."} == 1)`), so it stays silent on a target that never runs that
  exporter at all; two Docker-side equivalents (push, purge) were added on the same pattern,
  covering the case where the exporter itself is up but the metric write is silently failing
  (see the next point).
- The textfile-collector directory `metrics.sh`/the purger write into was never pre-created: an
  untracked directory gets created root-owned by the Docker daemon on the first `docker compose
  up`, which then silently blocks the purger (a non-root container) from ever writing its
  metric — with no series ever appearing and no log line explaining why. The directory is now
  tracked (a `.gitkeep`, so it gets the checkout's own ownership), and every write failure in
  `metrics.sh` and the purger's own writer now prints a WARNING to stderr instead of returning
  silently; the two new watchdog rules above are what makes this alertable even when nothing is
  logged by hand.
- The purger's own metric writer only caught the directory-level `OSError`: a malformed
  existing line (no trailing value) or a non-UTF-8 existing file raised past that `except` and
  crashed the whole purger process (a real crash loop under `restart: unless-stopped`, not just
  a missed metric). It now treats an unparseable existing file as "no prior values" and keeps
  writing atomically.
- `check-latest-backup` confirmed the real backup is locked at all, but not that it is locked
  for at least as long as the install's configured retention — a bucket whose default retention
  was lowered after a backup was written would still look locked, just for less time than
  expected. An optional `--expected-retention-days` (same opt-in convention as `drill`'s own
  flag) now parses the real `RetainUntilDate` and compares it against the backup's own
  timestamp, with a 1h tolerance for clock skew/upload lag.
- `list_prefix` read only the first page of `ListObjectsV2` results. Past 1,000 objects under a
  prefix (S3's own default page size), the newest backup could sit on a later page and never be
  seen, reporting a false "no recent backup" even though one exists. It now follows
  `NextContinuationToken` until the listing is complete.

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
`seaweedfs-credentials` Secret (fix round 2: `init-bucket` itself now uses
`seaweedfs-admin-credentials` instead — see below), against a disposable test bucket (never
`secrag-backups`, the real Barman Cloud target) — real in-cluster parity evidence without
needing the real image.

**16a-s3-auth fix round 2 (2026-12-17): CreateBucket needs the admin identity, and the real
bucket does not survive a SeaweedFS pod restart.** Fix round 1 split the single identity into
write/admin ones but left two call sites still using the write identity for `CreateBucket`,
which SeaweedFS refuses it (403 AccessDenied): `step_k8s-backup-objlock`'s own `init-bucket`
call (now fixed to use `seaweedfs-admin-credentials`), and — more seriously — CNPG's Barman
Cloud client itself, once a real `seal-seaweedfs-identities.sh` run restarted the SeaweedFS pod
and its `emptyDir` storage lost every bucket including `secrag-backups`. The second one left a
real primary switchover stuck 30+ minutes retrying `barman-cloud-wal-archive` with the same
`403 AccessDenied` on `CreateBucket`. Since `backup-objlock-init` cannot run as a real in-cluster
Job yet (same `jobs`-image boundary as the paragraph above), fix round 2 added
`k8s_ensure_backup_bucket()` to `scripts/gate.sh`, called at the top of `step_k8s-chaos`, which
runs the admin identity against `secrag-backups` with the same arguments that Job already
hard-codes — idempotent, so it is a no-op once that Job exists and runs for real. Verified live:
this healed the already-stuck cluster from `1/2 ready` to `Cluster in healthy state` `2/2` in
~50s; `gate.sh --k8s` then PASSed both `k8s-chaos` and `k8s-backup-objlock`.

**k8s-tooling-fix, fix round 3 (2026-12-17): the bucket-ensure step moved into
`scripts/k8s/deploy-local.sh` itself, closing the "only a gate run re-creates it" residual.**
Fix round 2 left an explicit residual: `secrag-backups` was only re-created when `gate.sh --k8s`
happened to run (or an operator ran the same command by hand) — a real bring-up on its own
still left CNPG's Barman Cloud client stuck after a SeaweedFS restart. `k8s_ensure_backup_bucket()`
moved from `scripts/gate.sh` into `scripts/k8s/deploy-local.sh` (`stage_backup_bucket`, a new
ordering stage between `APPLY_FOUNDATION` and `APPLY_CNPG`, `EXIT_BACKUP_BUCKET_FAILED=8` on
failure) so **every** real bring-up re-creates the bucket idempotently — this is also the one
place the logic now lives (removes the duplication DA-16a-s3-auth-r2-1 flagged).
`step_k8s-chaos` no longer calls it separately; it relies on the `deploy-local.sh` call it
already makes. See the ADR's "Fix round 3" section for the full write-up, including the
residual risk still NOT closed (a SeaweedFS restart with no bring-up in between still needs the
same `jobs`-image-dependent structural fix as 16a-k8s-prep/16-D).

Wiring `objlock-init-job.yaml` into `scripts/k8s/deploy-local.sh`'s apply-and-wait ordering
(it must complete before CNPG's first `ScheduledBackup` run) is left for whoever lands the real
`jobs` image, since the Job cannot actually run until then.

## Signals for alerting (16a-alerting matches on these)

| Signal | Target | Metric / check | Notes |
|---|---|---|---|
| Backup failed | Kubernetes | `cnpg_collector_last_failed_backup_timestamp` (CNPG's own exporter, port 9187) rising, or `cnpg_collector_last_available_backup_timestamp` not advancing | Already scraped, verified live on this cluster — no new code |
| Drill overdue | Kubernetes | `time() - kube_cronjob_status_last_successful_time{namespace="secrag",cronjob="backup-objlock-drill"} > <period>` | `kube-state-metrics` already runs in this cluster |
| Drill never succeeded (install past its first period) | Kubernetes | `absent_over_time(kube_cronjob_status_last_successful_time{...}[8d])`, `for: 8d` | The watchdog rule: the rule above is silent forever if the metric never exists at all (true today — the `jobs:placeholder` image boundary); `for:` equal to the lookback window is the arming (see the fix note below the Docker table) |
| Drill failed | Kubernetes | `kube_cronjob_status_last_schedule_time{...,cronjob="backup-objlock-drill"} > kube_cronjob_status_last_successful_time{...}`, `for: 2h` | The drill-failed rule: was `kube_job_status_failed{job_name=~"...-.*"} > 0`, which stayed CRITICAL for weeks after one bad run (a failed Job object survives `failedJobsHistoryLimit: 3` newer failures) — the CronJob's own schedule-vs-success timestamps self-clear the moment the next run succeeds. Still also fires on a retention drift (`s3_objlock.py drill --expected-retention-days`, 16a-backup-iam) |
| A backup-signal exporter is down | Both | `up{job=~"secrag-backup-node-exporter\|kube-state-metrics\|cnpg"} == 0`, `for: 15m` | The watchdog rule: every rule above is also silent when the exporter producing its series is simply unreachable, not only on a fresh install; this is the direct check |
| Erasure purge overdue (24h GDPR promise) | Kubernetes | `time() - kube_cronjob_status_last_successful_time{namespace="secrag",cronjob="purge"} > 7200` | The purge alert: no rule referred to `cronjob="purge"` before; `rag_app/purger.py`'s own `PURGE_DEADLINE_HOURS` promise had no alerting counterpart |
| Backup push failed/overdue | Docker | `secrag_backup_last_failure_timestamp_seconds{backup_job="push"}` / `secrag_backup_last_success_timestamp_seconds{backup_job="push"}` | **DEC-145 = A (2026-12-16, block gaps-ops), X12 parity:** `push.sh` now writes a node-exporter textfile-collector metric on every run (atomic write, `scripts/backup/local/metrics.sh`); scraped by the new `node-exporter` compose service (`deploy/prometheus/alerts/backup.yml`'s `secrag-backup-docker` group: `SecragBackupPushFailed`/`SecragBackupPushTooOld`). The label fix: the label is `backup_job`, not `job` — see the fix note below |
| Drill failed/overdue (incl. a retention drift) | Docker | `secrag_backup_last_failure_timestamp_seconds{backup_job="drill"}` / `secrag_backup_last_success_timestamp_seconds{backup_job="drill"}` | Same mechanism, written by `drill.sh` (`SecragBackupDrillFailed`/`SecragBackupDrillOverdue`); `drill.sh` also runs `s3_objlock.py drill --expected-retention-days` (16a-backup-iam, DEC-146 option C) and `check-latest-backup` against the real `backups/` prefix; the `backup-drill: PASS (object lock verified)` log line and the script's own exit code remain the signal for anyone reading logs by hand, unchanged |
| Erasure purge failed/overdue | Docker | `secrag_backup_last_failure_timestamp_seconds{backup_job="purge"}` / `secrag_backup_last_success_timestamp_seconds{backup_job="purge"}` | The purge alert: written by `rag_app.erasure loop` (the `purger` compose service) on every pass, same mechanism as push/drill |

**DEC-145 = A implementation note:** the metric file lives in `./deploy/prometheus/textfile-collector`
(not tracked in git; the directory and the `.prom` files in it are created on demand by
`metrics.sh`'s own `mkdir -p` — a `.gitignore` entry for this throwaway runtime directory is
recommended as a follow-up, see the block's own report), mounted **read-only** into the
`node-exporter` service — no host-wide mount, no other collector enabled
(`--collector.disable-defaults --collector.textfile` only). A metrics-write failure never fails
the backup/drill itself (best-effort). The purge alert: the SAME directory is also
mounted **writable** (no `:ro`) into the `purger` compose service only (`BACKUP_METRICS_DIR`),
so `rag_app.erasure loop` can write its own `secrag_backup_purge.prom` there — every other
service still only ever reads it.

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
