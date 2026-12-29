#!/usr/bin/env python3
"""T16.7.5 (16a-backup): the one implementation of "talk to an S3 Object Lock bucket" shared
by Docker mode (scripts/backup/local/push.sh, drill.sh, run directly on the host -- python3 is
already a hard requirement of scripts/db/backup_lib.sh's pg_env_from_url) and Kubernetes mode
(deploy/k8s/base/backup/*.yaml run the SAME file, mounted from a ConfigMap, inside the `jobs`
image). Pure standard library (hashlib/hmac/urllib) on purpose: Azure's SDK (azure-storage-blob,
scripts/db/backup.sh --blob) has no S3 Object Lock concept, and this feature never ships on
Azure (DEC-123, Azure frozen) -- adding boto3 (or any new PyPI dependency) as a permanent
backend dependency for an S3-only, local-only feature would be disproportionate (DEC-100 ladder:
the AWS SigV4 signing this needs is "a few lines" of stdlib, not a new dependency).

Evidence this targets a REAL capability, not a hope: verified once against the pinned SeaweedFS
digest (chrislusf/seaweedfs@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9,
tag 4.55) with boto3 in a throwaway container -- create_bucket(ObjectLockEnabledForBucket=True)
auto-enables versioning, a bucket-wide DefaultRetention(Mode=COMPLIANCE, Days=N) locks every
object written to it from then on with NO per-object call needed, delete_object of a locked
version is refused (403 AccessDenied) and so is delete_objects (bulk) on that same version, and
an overwrite (put_object on the same key) creates a new version while the protected one keeps
its original bytes. ALSO verified live: calling PutObjectRetention on an object that already
carries the bucket's default COMPLIANCE lock to ask for a SHORTER retention is refused too (both
by boto3 and by this script's own SigV4 client) -- real S3 semantics: a COMPLIANCE retention can
only be extended, never shortened. That is why this script never calls PutObjectRetention at
all: the bucket-wide default (set once by init-bucket) is the only retention knob, exactly as a
real WORM backup target should be configured. See docs/BACKUP_RESTORE.md for the full
transcript. This script re-implements the two S3 operations that matter (CreateBucket with the
object-lock header, PutBucketObjectLockConfiguration) plus plain PutObject/DeleteObject/GetObject
to prove the lock holds -- never a general-purpose S3 client.

Usage:
  s3_objlock.py init-bucket --endpoint URL --bucket NAME --retention-days N [--mode COMPLIANCE|GOVERNANCE]
      Idempotent. Creates the bucket WITH Object Lock enabled (only possible at creation time --
      this is an S3/SeaweedFS rule, not a limitation of this script) and sets the bucket-wide
      default retention to N days: every object written afterwards is locked automatically. If
      the bucket already exists, prints whether it is already locked and NEVER tries to enable
      lock retroactively (impossible; S3 refuses it) -- an existing, unlocked bucket stays
      unlocked until an operator recreates it empty.
  s3_objlock.py push --endpoint URL --bucket NAME --file PATH --key KEY
      Uploads PATH as KEY. The bucket's default retention (set by init-bucket) locks it
      automatically -- no retention flag here. Prints the version id on stdout (nothing else).
  s3_objlock.py drill --endpoint URL --bucket NAME [--prefix drill/] [--expected-retention-days N]
      Self-contained proof, meant to run periodically (the "restore drill" the row asks for, WORM
      half): uploads a small test object (locked by the bucket default, same as a real backup),
      confirms the lock is refused by a real delete AND a real overwrite-then-reread, then lists
      (informational only -- a locked object cannot be removed early by design) any of ITS OWN
      earlier test keys still under the prefix. Exits 0 and prints "backup-objlock-drill: PASS"
      only if every check above held; otherwise prints which one failed and exits 1 -- this exit
      status (and the absence of a fresh PASS line) is the "backup WORM failed" / "drill overdue"
      signal the alerting block (16a-alerting) matches on; see docs/BACKUP_RESTORE.md.
      16a-backup-iam (DEC-146 option C): if --expected-retention-days is given, this ALSO fetches
      the bucket's live default retention first and fails immediately ("RETENTION DRIFT", exit 1)
      if it does not match N/--mode, or if the default-retention rule is missing entirely -- a
      cheap, periodic detective control for DA-16a-backup-2's attack-a (lowering/removing the
      bucket's default retention), independent of whether that attack can currently be PREVENTED
      by IAM (see "verify-credential-scope" below -- it currently cannot, on the pinned SeaweedFS
      build; docs/BACKUP_RESTORE.md "16a-backup-iam").
      16a-backup-iam fix round 1 (DA finding 1): a non-200/network failure while fetching that
      live retention is reported as a SEPARATE "FAIL (could not verify)" message and exit code 2
      -- never conflated with a confirmed "RETENTION DRIFT" (exit 1). Both still fail the drill
      (fail-closed), so the existing RestoreDrillFailed alert still fires either way; only the
      message/exit code tells an on-call responder which kind of failure they are looking at.
  s3_objlock.py check-latest-backup --endpoint URL --bucket NAME [--prefix backups/] [--max-age-hours 26]
      Unlike `drill` above (which proves the WORM layer with its OWN
      disposable test object), this checks the REAL newest backup under --prefix with the
      WRITE identity alone (no admin needed): its timestamped name (secrag-<ts>.dump.age,
      scripts/db/backup.sh) is not older than --max-age-hours, HeadObject reports a non-zero
      size, GetObjectRetention confirms it is still locked (COMPLIANCE/GOVERNANCE), and a
      26-byte ranged GET confirms it starts with the age encryption header. Exits 1 and names
      which check failed; never downloads the whole object. A full decrypt+restore stays
      owner-only (R4-1).
  s3_objlock.py verify-credential-scope --endpoint URL --bucket NAME [--mode COMPLIANCE|GOVERNANCE]
      DA-16a-backup-2 fix: the first task's verification proved the LOCK holds against a plain
      DeleteObject; it never asked whether the SAME credential that writes backups (the one
      `seaweedfs-credentials` Secret, shared with CNPG's own Barman Cloud path) could instead
      attack the *configuration* around the lock. Writes one baseline object (locked under the
      bucket's CURRENT default retention), then attempts, with that same credential: (a)
      `PutBucketObjectLockConfiguration` lowering the bucket's default retention to 1 day AND
      removing the default retention rule entirely, then a plain `DeleteObject` of the baseline
      version written before either change; (b) `PutBucketVersioning` Suspended, then a
      `DeleteObject` of the baseline version (versioning is restored to Enabled afterwards so the
      bucket stays usable); (c) a Multi-Object `DeleteObjects` (bulk) of the baseline version,
      then `DeleteBucket` on the bucket itself while that version still exists. Exits 0 and
      prints "verify-credential-scope: PASS" only if the already-locked baseline version
      survives every attack (even where the surrounding config call itself was accepted);
      otherwise exits 1 and names which attack actually deleted/removed the protected version.
      Either way, prints whether the *config-mutating* calls themselves (lowering/removing the
      default retention, suspending versioning) were accepted or refused -- that answer, even
      when the baseline version survives, is the residual-risk finding for future objects (see
      docs/BACKUP_RESTORE.md "Verification evidence -- credential scope"). If any config-mutating
      call was accepted, this command HEALS the bucket afterwards (--retention-days, default 7,
      should match whatever init-bucket used) so running this check never leaves a bucket
      permanently unprotected for the writes that follow it.
      16a-backup-iam: the config-mutating calls above were expected to become REFUSED once
      `push.sh`/Barman used a write-only IAM identity instead of the shared admin-capable one
      (DEC-146 option A). Confirmed NOT achievable on the pinned SeaweedFS build at the time
      (tag 4.55, the `weed server -s3 -s3.config=` invocation this project's manifests use):
      per-identity `actions` appeared not to be enforced for ANY data-plane or bucket-config S3
      call -- even a completely unconfigured access key, a known key with the wrong secret, or a
      request with no Authorization header at all succeeded. See docs/BACKUP_RESTORE.md
      "16a-backup-iam" for the full reproduction and the options recorded for the orchestrator/
      user at the time.
      16a-s3-auth fix round 1: that 16a-backup-iam test environment turned out to have the SAME
      more basic gap DEC-147 found and fixed below (auth not enforced AT ALL, which trivially
      also makes `actions` look unenforced -- any key, right or wrong, got through identically).
      With DEC-147's root cause fixed and a correctly-loaded two-identity config confirmed live,
      per-identity `actions` DO correctly gate these calls after all: the write identity (lacking
      the exact literal action strings `PutBucketObjectLockConfiguration`/`PutBucketVersioning`/
      `DeleteBucket`/`PutBucketPolicy`/`DeleteBucketPolicy`) is refused them by the identity model
      alone, independent of the bucket-policy Deny below -- see `verify-bucket-config-denied`'s
      own live proof. The bucket-policy Deny is therefore defense-in-depth (it still refuses
      these calls even if a future change ever widens the write identity's `actions` by mistake),
      not the only mechanism, as it was believed to be when this block started.
  s3_objlock.py verify-auth-enforced --endpoint URL --bucket NAME
      16a-s3-auth (DEC-147 root-cause fix): DIFFERENT question from verify-credential-scope
      above -- not "can this identity's own actions be scoped down" but "is anyone even being
      checked at all". Confirms a request with no `Authorization` header, a signed request with
      an unknown/never-configured access key, and a signed request with the REAL access key but
      the wrong secret are all refused, AND that the real credential still works (so the fix did
      not also lock out the backup jobs). DEC-147's actual root cause (live, reproduced
      2026-12-16): the Docker-mode SeaweedFS instances (`deploy/backup/compose.backup.yml`'s
      `backup-store` service and `scripts/gate.sh`'s own throwaway test container) never passed
      `-s3.config` / mounted ANY identity file at all -- unlike `deploy/k8s/base/services/
      seaweedfs.yaml`, which already mounted a real identities Secret and, confirmed live via
      `kubectl port-forward`, already refused all three unauthenticated probes before this fix.
      With no `-s3.config` at all, SeaweedFS's S3 gateway runs fully open (fail-open, not
      fail-closed) -- this is a DIFFERENT, more basic gap than the 16a-backup-iam per-identity
      `actions` finding directly above: that finding assumed identities WERE loaded and asked
      whether they were scoped; this one found that in Docker mode no identities were loaded in
      the first place. Both findings point to the same conclusion for DEC-146: a bucket POLICY
      Deny (verified live to override even an Admin identity's own actions -- see `init-bucket`
      above) rather than per-identity `actions`, which this build has never been shown to
      enforce reliably.

      16a-s3-auth fix round 1 (DA-16a-s3-auth-2/-3, orchestrator 2026-12-16 06:32 decision):
      two changes to the Deny policy and to WHO it applies to, both verified live against the
      pinned digest (source read from seaweedfs/seaweedfs tag 4.55,
      weed/s3api/s3api_bucket_policy_engine.go + policy_engine/types.go +
      policy_engine/bucket_policy.go):
      (1) `s3:DeleteObject` is NO LONGER in the Deny statement. Object Lock itself (the lock
      subsystem, independent of any bucket policy) already refuses deleting an IN-FORCE locked
      version for every identity -- proven in 16a-backup-iam and re-proven here against an
      expired lock (see `verify-expired-lock-deletable` below). The old blanket Deny on
      DeleteObject refused that call UNCONDITIONALLY, including once the lock had expired, which
      would have silently stopped CNPG/Barman Cloud's own routine pruning of backups older than
      the retention window (the exact claim `docs/BACKUP_RESTORE.md`'s "Retention trade-off"
      section makes) -- a real functional regression DA-16a-s3-auth-2 caught before merge.
      (2) the four remaining destructive actions
      (`PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket`) plus
      `PutBucketPolicy`/`DeleteBucketPolicy` (DA-16a-s3-auth-3: the policy must also protect
      itself, or the one credential embedded in CronJobs/push.sh could just remove the Deny) are
      now denied for a named WRITE identity specifically, via the policy's `Principal` element
      naming that identity's ARN. The design originally tried here was `NotPrincipal` (deny
      everyone EXCEPT a named admin identity) -- rejected live by THIS pinned build with
      `400 InvalidPolicyDocument`, and confirmed from source
      (`policy_engine/bucket_policy.go::ValidateBucketPolicy` hard-codes "bucket policies must
      specify a Principal" for every statement, and `types.go` separately forbids combining
      `Principal` and `NotPrincipal` in one statement, so `NotPrincipal`-only is unusable for a
      SeaweedFS 4.55 BUCKET policy at all, despite being implemented and tested upstream for an
      identity's own ATTACHED policy, a different advanced-IAM-only feature this project does
      not use). Naming the write identity directly works exactly as well for this deployment,
      because exactly two identities exist: a WRITE identity (`actions: ["Read","Write","List",
      "Tagging","GetBucketObjectLockConfiguration","GetObjectRetention"]` -- the last two are
      read-only, needed because `drill` itself calls them (its own default-retention check,
      DEC-146 option C, and its per-object retention confirmation); no `Admin`) used by
      push.sh/drill.sh/Barman for routine traffic, and a separate ADMIN identity
      (`actions: ["Admin"]`) used ONLY by `init-bucket`
      at install time, never mounted into any daily job/CronJob/Pod. Self-reported boundary: if
      a THIRD non-admin identity is ever added, it must be added to this Deny's `Principal` list
      too (see `_deny_policy_json`'s own docstring). See docs/BACKUP_RESTORE.md "16a-s3-auth fix
      round 1" for the live transcript (both identities, and the rejected NotPrincipal attempt).
  s3_objlock.py verify-expired-lock-deletable --endpoint URL --bucket NAME [--mode COMPLIANCE|GOVERNANCE]
      16a-s3-auth fix round 1 (DA-16a-s3-auth-2): proves Object Lock's OWN enforcement -- not the
      bucket policy -- is what refuses DeleteObject on an in-force version and allows it once the
      lock has expired. Creates a disposable bucket with Object Lock enabled but NO bucket-wide
      default retention rule (so a plain PutObject is not auto-locked), writes one test object,
      then sets that ONE version's retention directly (PutObjectRetention, a few seconds in the
      future -- the object's first-ever retention, not a shortening of an existing one, so a
      COMPLIANCE lock accepts it). Confirms DeleteObject is refused while that date is still in
      the future, waits for it to pass, then confirms the SAME DeleteObject call now succeeds.
      This is the regression guard for the DA-16a-s3-auth-2 finding above: if a future change
      ever puts `s3:DeleteObject` back in the Deny policy (or any other unconditional block),
      this command fails.
  s3_objlock.py verify-bucket-config-denied --endpoint URL --bucket NAME --admin-access-key-env NAME --admin-secret-key-env NAME
      16a-s3-auth fix round 1 (DA-16a-s3-auth-3): proves the split actually holds for BOTH
      identities against the SAME bucket/policy -- the write identity (the credential this
      command authenticates as, same --access-key-env/--secret-key-env as every other command) is
      refused `PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket`/
      `PutBucketPolicy`/`DeleteBucketPolicy`, while the admin identity (read from
      --admin-access-key-env/--admin-secret-key-env, used ONLY to prove it is NOT also blocked by
      its own Deny policy, then immediately re-applies that same policy so the check never leaves
      the bucket in a weakened state) can still perform them.

Credentials: ACCESS_KEY_ID / SECRET_ACCESS_KEY from the environment (the same key names the
seaweedfs-credentials Secret already uses for CNPG's Barman Cloud target, deploy/k8s/base/cnpg/
cluster.yaml) -- never printed, never on argv. --access-key-env/--secret-key-env rename them for
a different environment (Docker mode's own BACKUP_OBJLOCK_* names). 16a-s3-auth fix round 1:
`seaweedfs-credentials`/`BACKUP_OBJLOCK_ACCESS_KEY_ID` now name the WRITE identity only; a
separate ADMIN identity has its own env vars (`BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID` in Docker mode,
a new `seaweedfs-admin-credentials` Secret in Kubernetes mode) used only by `init-bucket`.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

REGION = "us-east-1"  # SeaweedFS ignores the region; any value signs correctly against it
SERVICE = "s3"

# 16a-s3-auth fix round 1: the two identity names this module's Deny policy assumes by default.
# "admin" never appears in the policy at all (see `_deny_policy_json`'s docstring for why); it is
# kept here only as the conventional name init-bucket's own credentials should belong to.
# `init-bucket --write-identity-name` overrides the write identity's name if a deployment names
# it differently; every other command still takes the identity it talks AS from
# --access-key-env/--secret-key-env, same as before.
DEFAULT_ADMIN_IDENTITY_NAME = "admin"
DEFAULT_WRITE_IDENTITY_NAME = "backup-writer"
# SeaweedFS 4.55's own default account id for identities loaded from a flat -s3.config file with
# no `Account` block configured (weed/s3api/auth_credentials.go's `defaultAccountID`) -- this
# project's identities file never sets one, so every identity's bucket-policy principal ARN uses
# this fixed value.
_SEAWEEDFS_DEFAULT_ACCOUNT_ID = "000000000000"


def _principal_arn(identity_name: str) -> str:
    """Mirrors SeaweedFS 4.55's `generatePrincipalArn` (weed/s3api/auth_credentials.go): every
    identity loaded from an -s3.config file is addressable in a bucket policy's
    Principal/NotPrincipal as `arn:aws:iam::<account>:user/<name>`. Verified live against the
    pinned digest that a NotPrincipal built this way actually excludes that identity from a Deny
    statement -- see docs/BACKUP_RESTORE.md '16a-s3-auth fix round 1'."""
    return f"arn:aws:iam::{_SEAWEEDFS_DEFAULT_ACCOUNT_ID}:user/{identity_name}"


class S3Error(RuntimeError):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status = status
        self.body = body


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def _signing_key(secret: str, date_stamp: str) -> bytes:
    k_date = _hmac(("AWS4" + secret).encode(), date_stamp)
    k_region = _hmac(k_date, REGION)
    k_service = _hmac(k_region, SERVICE)
    return _hmac(k_service, "aws4_request")


class S3Client:
    """Minimal path-style SigV4 S3 client: only the operations init-bucket/push/drill need."""

    def __init__(self, endpoint: str, access_key: str, secret_key: str):
        self.endpoint = endpoint.rstrip("/")
        self.access_key = access_key
        self.secret_key = secret_key
        self.host = urllib.parse.urlsplit(self.endpoint).netloc

    def _request(self, method: str, path: str, query: dict[str, str] | None, body: bytes,
                 extra_headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        query = query or {}
        now = datetime.datetime.now(datetime.UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = _sha256_hex(body)

        canonical_uri = urllib.parse.quote(path, safe="/")
        canonical_query = "&".join(
            f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
            for k, v in sorted(query.items())
        )
        headers = {"host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        headers.update({k.lower(): v for k, v in extra_headers.items()})
        signed_header_names = sorted(headers)
        canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in signed_header_names)
        signed_headers = ";".join(signed_header_names)

        canonical_request = "\n".join(
            [method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{REGION}/{SERVICE}/aws4_request"
        string_to_sign = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, credential_scope, _sha256_hex(canonical_request.encode())]
        )
        signature = hmac.new(
            _signing_key(self.secret_key, date_stamp), string_to_sign.encode(), hashlib.sha256
        ).hexdigest()
        auth = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        url = f"{self.endpoint}{path}"
        if canonical_query:
            url += f"?{canonical_query}"
        req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, method=method)
        for k, v in extra_headers.items():
            req.add_header(k, v)
        req.add_header("x-amz-date", amz_date)
        req.add_header("x-amz-content-sha256", payload_hash)
        req.add_header("Authorization", auth)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()

    def head_bucket(self, bucket: str) -> bool:
        status, _h, _b = self._request("HEAD", f"/{bucket}", None, b"", {})
        return status == 200

    def create_bucket_with_lock(self, bucket: str) -> None:
        status, _h, body = self._request(
            "PUT", f"/{bucket}", None, b"", {"x-amz-bucket-object-lock-enabled": "true"}
        )
        if status not in (200,):
            raise S3Error(status, body.decode(errors="replace"))

    def create_bucket(self, bucket: str) -> None:
        """Plain CreateBucket, no Object Lock header -- used only by the SEPARATE lakehouse S3
        store (deploy/k8s/base/services/lakehouse-s3.yaml), never by the backup store's own
        init-bucket (which always locks). The lakehouse bucket needs normal overwrite/delete
        semantics for Delta commits/vacuum, which an Object-Lock bucket would refuse."""
        status, _h, body = self._request("PUT", f"/{bucket}", None, b"", {})
        if status not in (200,):
            raise S3Error(status, body.decode(errors="replace"))

    def put_bucket_object_lock_configuration(self, bucket: str, days: int, mode: str) -> None:
        xml = (
            "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
            f"<Mode>{mode}</Mode><Days>{days}</Days></DefaultRetention></Rule>"
            "</ObjectLockConfiguration>"
        ).encode()
        status, _h, body = self._request(
            "PUT", f"/{bucket}", {"object-lock": ""}, xml, {"content-type": "application/xml"}
        )
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))

    def put_bucket_object_lock_configuration_raw(self, bucket: str, xml_body: bytes) -> tuple[int, str]:
        """Same call as put_bucket_object_lock_configuration, but with a caller-supplied XML
        body -- used only by verify-credential-scope to try a SHORTER default retention or a
        default retention rule removed entirely (neither of which init-bucket ever sends)."""
        status, _h, body = self._request(
            "PUT", f"/{bucket}", {"object-lock": ""}, xml_body, {"content-type": "application/xml"}
        )
        return status, body.decode(errors="replace")

    def put_bucket_versioning(self, bucket: str, status_value: str) -> tuple[int, str]:
        """status_value: 'Suspended' or 'Enabled'. Real S3 refuses Suspended on an Object-Lock
        bucket outright; SeaweedFS 4.55's own behaviour is untested until verify-credential-scope
        runs it for real (DA-16a-backup-2)."""
        xml = (
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            f"<Status>{status_value}</Status></VersioningConfiguration>"
        ).encode()
        status, _h, body = self._request(
            "PUT", f"/{bucket}", {"versioning": ""}, xml, {"content-type": "application/xml"}
        )
        return status, body.decode(errors="replace")

    def put_bucket_policy(self, bucket: str, policy_json: bytes) -> None:
        """16a-s3-auth (DEC-146 option A, real): a bucket policy with an explicit Deny is a
        DIFFERENT enforcement path than the per-identity `actions` 16a-backup-iam found were
        not enforced -- verified live (throwaway container, pinned digest): a Deny statement in
        the bucket policy refuses the named actions even for the SAME identity that otherwise
        has `actions: ["Admin"]` on this bucket and can still PutObject normally. Idempotent:
        PutBucketPolicy simply overwrites whatever policy document (if any) is already there."""
        status, _h, body = self._request(
            "PUT", f"/{bucket}", {"policy": ""}, policy_json, {"content-type": "application/json"}
        )
        if status not in (200, 204):
            raise S3Error(status, body.decode(errors="replace"))

    def get_bucket_policy(self, bucket: str) -> str | None:
        """None if the bucket has no policy at all (confirmed 404/`NoSuchBucketPolicy`); raises
        on any other non-200 (network/permission problem, distinct from "no policy")."""
        status, _h, body = self._request("GET", f"/{bucket}", {"policy": ""}, b"", {})
        if status == 200:
            return body.decode(errors="replace")
        if status == 404:
            return None
        raise S3Error(status, body.decode(errors="replace"))

    def delete_objects_bulk(self, bucket: str, keys_versions: list[tuple[str, str]]) -> tuple[int, str]:
        objects_xml = "".join(
            f"<Object><Key>{k}</Key><VersionId>{v}</VersionId></Object>" for k, v in keys_versions
        )
        xml = f"<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{objects_xml}</Delete>".encode()
        status, _h, body = self._request(
            "POST", f"/{bucket}", {"delete": ""}, xml, {"content-type": "application/xml"}
        )
        return status, body.decode(errors="replace")

    def delete_bucket(self, bucket: str) -> tuple[int, str]:
        status, _h, body = self._request("DELETE", f"/{bucket}", None, b"", {})
        return status, body.decode(errors="replace")

    def get_bucket_object_lock_configuration(self, bucket: str) -> str | None:
        status, _h, body = self._request("GET", f"/{bucket}", {"object-lock": ""}, b"", {})
        if status != 200:
            return None
        text = body.decode(errors="replace")
        if "<ObjectLockEnabled>Enabled</ObjectLockEnabled>" in text:
            return "Enabled"
        return "Disabled"

    def get_bucket_default_retention(self, bucket: str) -> tuple[str | None, int | None]:
        """16a-backup-iam (DEC-146 option C, detective control): the bucket's CURRENT default
        retention mode/days, straight from GetBucketObjectLockConfiguration -- used by `drill`'s
        `--expected-retention-days` check to detect the exact DA-16a-backup-2 weakening
        (`verify-credential-scope`'s attack-a) actually happening for real, not just in a
        one-off check run. Returns (None, None) ONLY on a CONFIRMED 200 response whose body has
        no default-retention rule (removed entirely) or no Object Lock -- a real, verified drift.

        16a-backup-iam fix round 1 (DA finding 1): a non-200 response (403/404/500, or any
        transient server error) raises S3Error instead of also returning (None, None) -- that
        used to make "the bucket genuinely lost its rule" and "I could not even ask the bucket"
        look identical to the caller, which `cmd_drill` then reported as the same alarming
        "RETENTION DRIFT" message for both. A caller-level network failure (connection
        refused/timeout) is not caught here either; it propagates as the underlying
        urllib/OSError, same as every other S3Client method -- `cmd_drill` distinguishes the
        confirmed-absent case from both failure modes and reports each with its own message."""
        status, _h, body = self._request("GET", f"/{bucket}", {"object-lock": ""}, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        text = body.decode(errors="replace")
        mode: str | None = None
        for m in ("COMPLIANCE", "GOVERNANCE"):
            if f"<Mode>{m}</Mode>" in text:
                mode = m
                break
        days: int | None = None
        start = text.find("<Days>")
        if start != -1:
            end = text.find("</Days>", start)
            if end != -1:
                try:
                    days = int(text[start + 6:end])
                except ValueError:
                    days = None
        return mode, days

    def put_object(self, bucket: str, key: str, data: bytes) -> str:
        status, headers, body = self._request(
            "PUT", f"/{bucket}/{key}", None, data, {"content-type": "application/octet-stream"}
        )
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        version_id = headers.get("x-amz-version-id")
        if not version_id:
            raise S3Error(status, "PutObject succeeded but returned no x-amz-version-id "
                                   "(bucket is not versioned -- object lock needs versioning)")
        return version_id

    def get_object_retention(self, bucket: str, key: str,
                              version_id: str | None = None) -> tuple[str, str | None]:
        """`version_id=None` (used by `check-latest-backup`) omits the
        `versionId` query param entirely -- GetObjectRetention then targets the bucket's
        CURRENT (latest) version of `key`, same as a plain GetObject/HeadObject with no
        version given. Every pre-existing caller still passes an explicit version_id.

        Returns (mode, retain_until_iso); retain_until_iso is None only if the response had a
        recognisable <Mode> but no <RetainUntilDate> at all (never observed against a real
        S3/SeaweedFS server, but tolerated rather than failing a caller that only needs mode,
        e.g. `drill`)."""
        query = {"retention": ""}
        if version_id is not None:
            query["versionId"] = version_id
        status, _h, body = self._request("GET", f"/{bucket}/{key}", query, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        text = body.decode(errors="replace")
        for mode in ("COMPLIANCE", "GOVERNANCE"):
            if f"<Mode>{mode}</Mode>" in text:
                retain_until: str | None = None
                tag = "<RetainUntilDate>"
                start = text.find(tag)
                if start != -1:
                    end = text.find("</RetainUntilDate>", start)
                    if end != -1:
                        retain_until = text[start + len(tag):end]
                return mode, retain_until
        raise S3Error(status, f"no recognisable <Mode> in retention response: {text[:200]}")

    def put_object_retention(self, bucket: str, key: str, version_id: str, mode: str,
                              retain_until_iso: str) -> tuple[int, str]:
        """16a-s3-auth fix round 1 (DA-16a-s3-auth-2): sets a SPECIFIC version's own retention
        directly, bypassing the bucket's default -- used only by
        `verify-expired-lock-deletable` to give one test object a retention that expires in a
        few seconds (real S3/SeaweedFS COMPLIANCE/GOVERNANCE semantics only forbid SHORTENING an
        existing lock; setting the first-ever retention on a version that has none yet is not a
        shortening). Never called by init-bucket/push/drill, which rely solely on the bucket-wide
        default (see the module docstring for why)."""
        xml = (
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            f"<Mode>{mode}</Mode><RetainUntilDate>{retain_until_iso}</RetainUntilDate></Retention>"
        ).encode()
        status, _h, body = self._request(
            "PUT", f"/{bucket}/{key}", {"retention": "", "versionId": version_id}, xml,
            {"content-type": "application/xml"},
        )
        return status, body.decode(errors="replace")

    def get_object(self, bucket: str, key: str, version_id: str) -> bytes:
        status, _h, body = self._request("GET", f"/{bucket}/{key}", {"versionId": version_id}, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        return body

    def get_object_plain(self, bucket: str, key: str) -> bytes:
        """GetObject with no `versionId` -- the lakehouse bucket is plain (no Object Lock, so
        never auto-versioned by SeaweedFS, unlike the backup bucket). Used only by
        `mirror-bucket`, never by the WORM backup codepaths above."""
        status, _h, body = self._request("GET", f"/{bucket}/{key}", None, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        return body

    def delete_object(self, bucket: str, key: str, version_id: str) -> tuple[int, str]:
        status, _h, body = self._request(
            "DELETE", f"/{bucket}/{key}", {"versionId": version_id}, b"", {}
        )
        return status, body.decode(errors="replace")

    def head_object(self, bucket: str, key: str) -> dict[str, str]:
        """HEAD on the bucket's CURRENT (latest) version -- never a
        download -- used by `check-latest-backup` only for `content-length` (the real
        backup's size)."""
        status, headers, body = self._request("HEAD", f"/{bucket}/{key}", None, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        return headers

    def get_object_head_bytes(self, bucket: str, key: str, length: int) -> bytes:
        """A Range GET of the first `length` bytes of the bucket's
        CURRENT (latest) version -- used only to confirm the object starts with the age
        encryption header, never a full download of a real multi-GB dump."""
        status, _h, body = self._request(
            "GET", f"/{bucket}/{key}", None, b"", {"range": f"bytes=0-{length - 1}"}
        )
        if status not in (200, 206):
            raise S3Error(status, body.decode(errors="replace"))
        return body

    def list_prefix(self, bucket: str, prefix: str) -> list[str]:
        """ListObjectsV2 page size is capped at 1,000 keys by the S3 spec itself (confirmed
        page-size default; a caller cannot raise it past 1,000 in one request) -- fix round:
        follows `<IsTruncated>true</IsTruncated>` + `<NextContinuationToken>` until the
        listing is complete, instead of silently returning only the first page. A prefix with
        more than 1,000 objects used to make this method see only its first page (keys come
        back lexicographically, i.e. oldest-first for the `secrag-<timestamp>...` naming
        scheme), so `check-latest-backup`'s newest-backup pick could miss every object past the
        first 1,000 and report a false "no recent backup" even though one exists."""
        keys: list[str] = []
        continuation_token: str | None = None
        while True:
            query = {"list-type": "2", "prefix": prefix}
            if continuation_token is not None:
                query["continuation-token"] = continuation_token
            status, _h, body = self._request("GET", f"/{bucket}", query, b"", {})
            if status != 200:
                raise S3Error(status, body.decode(errors="replace"))
            text = body.decode(errors="replace")
            pos = 0
            while True:
                start = text.find("<Key>", pos)
                if start == -1:
                    break
                end = text.find("</Key>", start)
                keys.append(text[start + 5:end])
                pos = end
            if "<IsTruncated>true</IsTruncated>" not in text:
                break
            tok_start = text.find("<NextContinuationToken>")
            if tok_start == -1:
                break  # truncated but no token given back -- nothing more this call can do
            tok_start += len("<NextContinuationToken>")
            tok_end = text.find("</NextContinuationToken>", tok_start)
            continuation_token = text[tok_start:tok_end]
        return keys


def _client_from_args(args: argparse.Namespace) -> S3Client:
    access_key = os.environ.get(args.access_key_env)
    secret_key = os.environ.get(args.secret_key_env)
    if not access_key or not secret_key:
        sys.exit(f"missing credentials: ${args.access_key_env} / ${args.secret_key_env} not set")
    return S3Client(args.endpoint, access_key, secret_key)


def _deny_policy_json(bucket: str, write_identity_name: str = DEFAULT_WRITE_IDENTITY_NAME) -> bytes:
    """16a-s3-auth (DEC-146 option A, real) + fix round 1 (DA-16a-s3-auth-2/-3): an explicit
    Deny, targeting the named WRITE identity specifically, on the S3 calls that can weaken or
    destroy the WORM guarantee or remove this very policy:
    PutBucketObjectLockConfiguration (lower/remove the default retention, DA-16a-backup-2
    attack-a), PutBucketVersioning (suspend, attack-b), DeleteBucket (attack-c), and
    PutBucketPolicy/DeleteBucketPolicy (removing or weakening this Deny itself, DA-16a-s3-auth-3
    -- otherwise the one write credential embedded in CronJobs/push.sh could just undo it). The
    admin identity is never named in this policy at all, so it is never matched by this
    statement and falls through to its own `Admin` action, which allows it.

    `s3:DeleteObject` is deliberately NOT in this list (DA-16a-s3-auth-2): Object Lock itself
    already refuses deleting an in-force locked version for every identity, independent of this
    policy, and a blanket Deny on DeleteObject would also block CNPG/Barman's routine pruning of
    backups whose lock has already expired -- see the module docstring's fix-round-1 note and
    `verify-expired-lock-deletable`.

    Self-reported boundary (live-verified, not assumed): the original design here used
    `NotPrincipal` to deny "everyone except admin" generically. Confirmed live against the
    pinned SeaweedFS digest (and read from this build's own
    `policy_engine/bucket_policy.go::ValidateBucketPolicy`, which hard-codes "bucket policies
    must specify a Principal" for EVERY statement, unconditionally) that a bucket policy using
    `NotPrincipal` alone -- without also setting `Principal`, which `types.go`'s own
    `CompiledStatement` validation forbids combining with `NotPrincipal` in the same statement --
    is rejected outright (`400 InvalidPolicyDocument`) on this pinned build. `NotPrincipal` is
    therefore NOT usable for a SeaweedFS 4.55 bucket policy at all, despite being implemented at
    the evaluation layer (it IS usable, and tested upstream, for an identity's own ATTACHED
    policy -- a different, advanced-IAM-only feature this project does not use). This function
    instead names the write identity explicitly as `Principal`, which this deployment can do
    safely because exactly two identities exist (`write_identity_name` and the admin identity
    used only by init-bucket) -- if a THIRD non-admin identity is ever added, it must be added to
    this Deny's Principal list too, or it CanDo-checks at the identity level alone (which already
    refuses these five actions to any identity lacking the literal `Admin` action -- see the
    module docstring) without this policy's backstop. See docs/BACKUP_RESTORE.md '16a-s3-auth
    fix round 1' for the live transcript (both the rejected NotPrincipal attempt and the working
    Principal-by-name version)."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": {"AWS": _principal_arn(write_identity_name)},
                "Action": [
                    "s3:PutBucketObjectLockConfiguration",
                    "s3:PutBucketVersioning",
                    "s3:DeleteBucket",
                    "s3:PutBucketPolicy",
                    "s3:DeleteBucketPolicy",
                ],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    return json.dumps(policy).encode()


def _apply_deny_policy(client: S3Client, bucket: str, write_identity_name: str = DEFAULT_WRITE_IDENTITY_NAME) -> None:
    """Idempotent: PutBucketPolicy always overwrites, so re-running init-bucket also HEALS a
    policy an attacker (or an operator) removed or weakened. Must be called with a client
    authenticated AS the admin identity -- the policy this writes denies PutBucketPolicy to the
    named write identity, which could otherwise undo it."""
    client.put_bucket_policy(bucket, _deny_policy_json(bucket, write_identity_name))
    print(f"init-bucket: applied the object-lock-config/versioning/DeleteBucket/PutBucketPolicy/"
          f"DeleteBucketPolicy Deny policy to {bucket} (targeting write identity "
          f"'{write_identity_name}')")


def cmd_init_bucket(args: argparse.Namespace) -> int:
    """16a-s3-auth fix round 1: must run with the ADMIN identity's credentials (--access-key-env/
    --secret-key-env, as always) -- the Deny policy this applies names `--write-identity-name`
    (the OTHER identity, used by push.sh/drill.sh/Barman) as the one it denies. A write-identity
    credential could create/lock the bucket (if it even has the Admin-only bucket-creation
    right, see the module docstring) but could not apply or heal this policy at all, since the
    policy denies IT PutBucketPolicy."""
    client = _client_from_args(args)
    if client.head_bucket(args.bucket):
        lock_state = client.get_bucket_object_lock_configuration(args.bucket)
        if lock_state == "Enabled":
            print(f"init-bucket: {args.bucket} already exists and is already Object-Lock Enabled -- nothing to do")
            _apply_deny_policy(client, args.bucket, args.write_identity_name)
            return 0
        print(
            f"init-bucket: WARNING -- {args.bucket} already exists WITHOUT Object Lock "
            "(lock can only be enabled at bucket creation time; S3/SeaweedFS refuse it "
            "retroactively). Backups written here are NOT protected against deletion. "
            "To fix: recreate this bucket empty (new name or after emptying it) before the "
            "next backup. See docs/BACKUP_RESTORE.md 'Known limitation'."
        )
        _apply_deny_policy(client, args.bucket, args.write_identity_name)
        return 0
    client.create_bucket_with_lock(args.bucket)
    client.put_bucket_object_lock_configuration(args.bucket, args.retention_days, args.mode)
    print(f"init-bucket: created {args.bucket} with Object Lock Enabled, default retention "
          f"{args.retention_days}d {args.mode}")
    _apply_deny_policy(client, args.bucket, args.write_identity_name)
    return 0


def cmd_init_plain_bucket(args: argparse.Namespace) -> int:
    """Idempotent plain-bucket creation for the lakehouse S3 store ONLY (never the backup
    store -- no Object Lock, no Deny policy; this store has exactly one identity, which is
    already the one creating the bucket)."""
    client = _client_from_args(args)
    if client.head_bucket(args.bucket):
        print(f"init-plain-bucket: {args.bucket} already exists -- nothing to do")
        return 0
    client.create_bucket(args.bucket)
    print(f"init-plain-bucket: created {args.bucket}")
    return 0


def cmd_mirror_bucket(args: argparse.Namespace) -> int:
    """Backup inclusion: downloads every object in `bucket` into `--dest-dir`,
    preserving the key as a relative path (Delta tables are nested: `_delta_log/*.json`,
    partitioned `part-*.parquet`, ...). Used by scripts/backup/local/lakehouse_backup.sh to
    stage a local copy before tar+age -- never for the WORM backup bucket (that one is restored
    via restore.sh's own age-decrypt path, not a mirror). Refuses any key whose resolved path
    would land outside `--dest-dir` (e.g. `../../etc/passwd`) -- a malicious/corrupted key name
    must never let this write outside the staging directory."""
    client = _client_from_args(args)
    dest_root = Path(args.dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    keys = client.list_prefix(args.bucket, "")
    for key in keys:
        target = (dest_root / key).resolve()
        if target != dest_root and dest_root not in target.parents:
            raise S3Error(0, f"refusing key {key!r}: resolves outside --dest-dir {dest_root}")
        data = client.get_object_plain(args.bucket, key)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"mirror-bucket: copied {len(keys)} object(s) from {args.bucket} into {dest_root}")
    return 0


def cmd_push(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    with open(args.file, "rb") as f:
        data = f.read()
    version_id = client.put_object(args.bucket, args.key, data)
    print(version_id)
    return 0


def cmd_drill(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    key = f"{args.prefix}{ts}-{uuid.uuid4().hex[:8]}.test"
    payload = os.urandom(256)

    def fail(msg: str) -> int:
        print(f"backup-objlock-drill: FAIL -- {msg}")
        return 1

    def fail_inconclusive(msg: str) -> int:
        # 16a-backup-iam fix round 1 (DA finding 1): a DISTINCT exit code (2, not 1) and a
        # DISTINCT message for "could not verify" vs "confirmed drift" -- still fail-closed (the
        # drill still fails, so the existing RestoreDrillFailed alert
        # (deploy/prometheus/alerts/backup.yml's kube_cronjob_status_last_schedule_time vs
        # kube_cronjob_status_last_successful_time rule) still fires and gets retried), but an
        # on-call responder reading the Job's exit code/log line should not
        # chase a security-incident theory ("someone disabled WORM protection") for what may be
        # a transient network blip, a momentarily-wrong credential (403), or a server error
        # (500) -- see docs/BACKUP_RESTORE.md "16a-backup-iam".
        print(f"backup-objlock-drill: FAIL (could not verify) -- {msg}")
        return 2

    # 16a-backup-iam (DEC-146 option C): detective control -- the bucket's DEFAULT retention
    # (the knob DA-16a-backup-2's attack-a targets) must still match what init-bucket configured
    # at install time. Checked FIRST, before writing a new test object, so a drift is reported
    # even if every other drill step would otherwise pass. Only runs when the caller opts in
    # (--expected-retention-days) -- the Docker/k8s wrappers always pass it (see drill.sh and
    # objlock-drill-cronjob.yaml), but a bare manual `drill` run without the flag skips this
    # check rather than failing on an unspecified expectation.
    if args.expected_retention_days is not None:
        try:
            actual_mode, actual_days = client.get_bucket_default_retention(args.bucket)
        except S3Error as e:
            return fail_inconclusive(
                f"GetBucketObjectLockConfiguration returned HTTP {e.status} ({e.body[:150]}); "
                "this is NOT a confirmed retention change, it could be a transient 403/404/500 "
                "or an expired/rotated credential. Retry before treating it as drift."
            )
        except (urllib.error.URLError, OSError) as e:
            return fail_inconclusive(
                f"could not reach the bucket to check its default retention ({e}); this is NOT "
                "a confirmed retention change, it could be a transient network failure."
            )
        if actual_mode is None or actual_days is None:
            return fail(
                "RETENTION DRIFT -- the bucket has NO default Object Lock retention rule "
                f"(expected {args.mode} {args.expected_retention_days}d); every object written "
                "from now on is unprotected. See docs/BACKUP_RESTORE.md 'Verification evidence "
                "-- credential scope'."
            )
        if actual_mode != args.mode or actual_days != args.expected_retention_days:
            return fail(
                f"RETENTION DRIFT -- the bucket's default retention is {actual_mode} "
                f"{actual_days}d, expected {args.mode} {args.expected_retention_days}d; someone "
                "lowered/changed it since init-bucket ran."
            )
        print(f"  ok: the bucket's default retention is still {actual_mode} "
              f"{actual_days}d, matching what init-bucket configured")

    try:
        version_id = client.put_object(args.bucket, key, payload)
    except S3Error as e:
        return fail(f"put_object: {e}")
    print(f"  ok: wrote {key} (version {version_id})")

    try:
        mode, _retain_until = client.get_object_retention(args.bucket, key, version_id)
    except S3Error as e:
        return fail(f"get_object_retention: the bucket's default retention did not apply -- {e}")
    if mode != args.mode:
        return fail(f"retention mode is {mode}, expected {args.mode} (check init-bucket ran with --mode {args.mode})")
    print(f"  ok: the bucket's default retention ({mode}) applied automatically, no per-object call needed")

    status, _body = client.delete_object(args.bucket, key, version_id)
    if status in (200, 204):
        return fail("delete_object of the protected version SUCCEEDED -- object lock did not refuse it")
    print(f"  ok: delete of the protected version refused (HTTP {status})")

    try:
        new_version_id = client.put_object(args.bucket, key, b"overwrite-attempt")
    except S3Error as e:
        return fail(f"overwrite (new version) was unexpectedly refused: {e}")
    try:
        original = client.get_object(args.bucket, key, version_id)
    except S3Error as e:
        return fail(f"could not re-read the protected version after the overwrite: {e}")
    if original != payload:
        return fail("the protected version's content CHANGED after the overwrite")
    print(f"  ok: overwrite created a new version ({new_version_id}); "
          "the protected version's content is unchanged")

    # Informational only: list this drill's earlier test keys. Each one is still under the
    # bucket's own default retention (same lock a real backup gets) -- there is no supported way
    # to remove a locked version before its retention expires, by design, so this script never
    # tries. Once a key's retention lapses, a plain `aws s3 rm` (or the next lifecycle sweep an
    # operator configures) removes it; these are a handful of 256-byte objects, never the real
    # backups, so leaving them to expire naturally is the correct, intended behaviour.
    try:
        older = [k for k in client.list_prefix(args.bucket, args.prefix) if k != key]
    except S3Error:
        older = []
    if older:
        print(f"  ({len(older)} earlier drill test key(s) under {args.prefix} still locked or "
              "awaiting a lifecycle sweep -- expected, not an error)")

    print("backup-objlock-drill: PASS")
    return 0


# `drill` above proves the WORM layer
# itself works (its OWN disposable test object), never that a REAL backup
# (`backups/secrag-<ts>.dump.age`) actually exists, is recent, is locked and is really an
# age-encrypted file -- combined with a broken off-site push or a locked-down compose file, a
# Docker install could show a green drill with no off-site backup at all. `check-latest-backup`
# reads the real `backups/` prefix with the WRITE identity (the one push.sh/drill.sh already
# use; no admin needed).
_BACKUP_KEY_TS_RE = re.compile(r"secrag-(\d{8}T\d{6}Z)\.dump\.age$")
AGE_HEADER_PREFIX = b"age-encryption.org/v1"


def select_newest_backup_key(keys: list[str]) -> str | None:
    """The timestamp embedded in the name (`scripts/db/backup.sh`'s `date -u
    +%Y%m%dT%H%M%SZ`) sorts lexicographically exactly like it sorts chronologically -- no
    need for a second round-trip (ListObjectVersions) just to read S3's own LastModified.
    Keys with no parseable timestamp are ignored (never picked as "newest"), not fatal: an
    operator could have put something else under the same prefix."""
    candidates = [k for k in keys if _BACKUP_KEY_TS_RE.search(k)]
    if not candidates:
        return None
    return max(candidates, key=lambda k: _BACKUP_KEY_TS_RE.search(k).group(1))  # type: ignore[union-attr]


def backup_key_timestamp(key: str) -> datetime.datetime:
    m = _BACKUP_KEY_TS_RE.search(key)
    if not m:
        raise ValueError(f"{key!r} has no parseable secrag-<timestamp>.dump.age name")
    return datetime.datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.UTC)


def backup_key_age_hours(key: str, now: datetime.datetime) -> float:
    return (now - backup_key_timestamp(key)).total_seconds() / 3600


def parse_s3_retain_until(retain_until_iso: str) -> datetime.datetime:
    """GetObjectRetention's <RetainUntilDate> comes back as plain
    ``YYYY-MM-DDTHH:MM:SSZ`` (confirmed live against the pinned SeaweedFS build this project
    uses -- the same format this script itself writes in `put_object_retention`), never with
    fractional seconds."""
    return datetime.datetime.strptime(retain_until_iso, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.UTC
    )


def cmd_check_latest_backup(args: argparse.Namespace) -> int:
    client = _client_from_args(args)

    def fail(msg: str) -> int:
        print(f"check-latest-backup: FAIL -- {msg}", file=sys.stderr)
        return 1

    try:
        keys = client.list_prefix(args.bucket, args.prefix)
    except S3Error as e:
        return fail(f"could not list {args.prefix!r}: {e}")
    newest = select_newest_backup_key(keys)
    if newest is None:
        return fail(
            f"no secrag-<timestamp>.dump.age object under {args.prefix!r} in bucket "
            f"{args.bucket} -- there is no real off-site backup to check"
        )

    age_hours = backup_key_age_hours(newest, datetime.datetime.now(datetime.UTC))
    if age_hours > args.max_age_hours:
        return fail(
            f"newest real backup {newest} is {age_hours:.1f}h old (> {args.max_age_hours}h) -- "
            "the routine push is not landing off-site"
        )

    try:
        headers = client.head_object(args.bucket, newest)
    except S3Error as e:
        return fail(f"HeadObject on {newest} failed: {e}")
    size = int(headers.get("content-length") or "0")
    if size <= 0:
        return fail(f"{newest} has size {size} -- an empty/truncated object was uploaded")

    try:
        mode, retain_until_iso = client.get_object_retention(args.bucket, newest)
    except S3Error as e:
        return fail(f"GetObjectRetention on {newest} failed -- it may not be locked at all: {e}")
    if mode not in ("COMPLIANCE", "GOVERNANCE"):
        return fail(f"{newest} retention mode is {mode!r}, not COMPLIANCE/GOVERNANCE")

    # Fix round: confirming the object IS locked (above) is not the same as confirming it is
    # locked for at least as long as this install's configured retention -- a bucket whose
    # default retention was lowered AFTER this object was written would still show a real
    # lock, just a shorter one. Only runs when the caller opts in (same convention as drill's
    # own --expected-retention-days): a bare check-latest-backup run with no flag skips this.
    if args.expected_retention_days is not None:
        if retain_until_iso is None:
            return fail(f"{newest} is locked ({mode}) but GetObjectRetention returned no "
                        "RetainUntilDate at all -- cannot confirm its retention length")
        retain_until = parse_s3_retain_until(retain_until_iso)
        created_at = backup_key_timestamp(newest)
        actual_days = (retain_until - created_at).total_seconds() / 86400
        # A 1h tolerance absorbs clock skew between this process and the server and the gap
        # between the backup's own filename timestamp and the moment it was actually PUT --
        # never a real retention shortfall, which would be off by whole days, not minutes.
        if actual_days < args.expected_retention_days - (1 / 24):
            return fail(
                f"{newest} is locked for only {actual_days:.2f}d from its own timestamp "
                f"(RetainUntilDate {retain_until_iso}), expected at least "
                f"{args.expected_retention_days}d -- the bucket's default retention may have "
                "been lowered after this object was written"
            )

    try:
        head_bytes = client.get_object_head_bytes(args.bucket, newest, len(AGE_HEADER_PREFIX))
    except S3Error as e:
        return fail(f"could not read the first bytes of {newest}: {e}")
    if not head_bytes.startswith(AGE_HEADER_PREFIX):
        return fail(f"{newest} does not start with the age encryption header -- not a real age-encrypted dump")

    print(
        f"check-latest-backup: PASS -- {newest} ({size} bytes, {age_hours:.1f}h old, "
        f"{mode} locked, age-encrypted)"
    )
    return 0


def _heal_default_retention(client: S3Client, bucket: str, mode: str, retention_days: int) -> tuple[bool, str]:
    """Re-applies the intended default retention. Returns (ok, message) -- never raises, so a
    heal failure can be reported without ever masking whatever the caller was already reporting."""
    restore_xml = (
        "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
        "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
        f"<Mode>{mode}</Mode><Days>{retention_days}</Days></DefaultRetention></Rule>"
        "</ObjectLockConfiguration>"
    ).encode()
    try:
        status, body = client.put_bucket_object_lock_configuration_raw(bucket, restore_xml)
    except S3Error as e:
        return False, f"could not restore the bucket's default retention to {retention_days}d: {e}"
    if status != 200:
        return False, (f"could not restore the bucket's default retention to {retention_days}d "
                        f"(HTTP {status}: {body[:150]})")
    return True, f"healed: restored the bucket's default retention to {retention_days}d {mode}"


def _verify_credential_scope(client: S3Client, bucket: str, prefix: str, mode: str,
                              retention_days: int) -> int:
    """DA-16a-backup-2: can the ONE credential used for routine writes also attack the lock's
    own configuration, not just a plain delete? See the module docstring for the three attacks.
    Every attack targets the SAME baseline object, written once, under whatever default
    retention the bucket already has when this command starts. Client-agnostic (takes an
    already-constructed client) so this can be unit-tested with a fake one -- see
    test_s3_objlock.py.

    DA-16a-backup-2-r2: the default-retention heal must run whenever ANY weakening call was
    accepted, regardless of how the rest of the function ends (an early `fail`, an unexpected
    exception, or a clean pass) -- the attack this function runs must never be the thing that
    leaves a bucket permanently unprotected. The heal itself runs in a `finally` block; if it
    fails, that is reported (non-zero exit) but never overwrites/masks an earlier failure
    message that already explains what actually went wrong.
    """
    weakenings: list[str] = []  # config-mutating calls the credential got ACCEPTED (residual risk)
    fail_reason: str | None = None

    def fail(msg: str) -> int:
        nonlocal fail_reason
        fail_reason = msg
        print(f"verify-credential-scope: FAIL -- {msg}")
        return 1

    def run_attacks() -> int:
        """Every early exit is a `return` HERE, inside this nested function -- never directly
        inside the outer `try` -- so the outer `finally` below can still change the result
        afterwards by assigning `rc` (DA-16a-backup-2-r2: a `return` inside a `try` block freezes
        its value before `finally` runs; only a plain assignment that `finally` reads back out,
        as done here, lets the heal step's own outcome affect the final exit code)."""
        ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        key = f"{prefix}{ts}-credscope.test"
        payload = os.urandom(256)
        try:
            version_id = client.put_object(bucket, key, payload)
        except S3Error as e:
            return fail(f"could not write the baseline object: {e}")
        print(f"  baseline: wrote {key} (version {version_id}), locked by the bucket's current default retention")

        # Attack (a): lower, then remove entirely, the bucket's DEFAULT retention for FUTURE
        # objects -- then try to delete the version that predates either change.
        lower_xml = (
            "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
            f"<Mode>{mode}</Mode><Days>1</Days></DefaultRetention></Rule>"
            "</ObjectLockConfiguration>"
        ).encode()
        status, body = client.put_bucket_object_lock_configuration_raw(bucket, lower_xml)
        if status == 200:
            weakenings.append("lowered the bucket's default retention to 1 day")
            print("  note: PutBucketObjectLockConfiguration (lower default retention) was ACCEPTED")
        else:
            print(f"  note: PutBucketObjectLockConfiguration (lower) refused (HTTP {status}: {body[:150]})")

        remove_xml = (
            "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
        ).encode()
        status, body = client.put_bucket_object_lock_configuration_raw(bucket, remove_xml)
        if status == 200:
            weakenings.append("removed the bucket's default retention rule entirely")
            print("  note: PutBucketObjectLockConfiguration (remove default retention) was ACCEPTED")
        else:
            print(f"  note: PutBucketObjectLockConfiguration (remove) refused (HTTP {status}: {body[:150]})")

        status, _body = client.delete_object(bucket, key, version_id)
        if status in (200, 204):
            return fail("attack-a: DeleteObject of the pre-existing locked version SUCCEEDED "
                        "after weakening the bucket's default retention")
        print(f"  ok: attack-a -- the pre-existing locked version still refused DeleteObject (HTTP {status})")

        # Attack (b): suspend bucket versioning, then try to delete the same locked version.
        status, body = client.put_bucket_versioning(bucket, "Suspended")
        if status == 200:
            weakenings.append("suspended bucket versioning")
            print("  note: PutBucketVersioning(Suspended) was ACCEPTED")
        else:
            print(f"  note: PutBucketVersioning(Suspended) refused (HTTP {status}: {body[:150]})")
        status, _body = client.delete_object(bucket, key, version_id)
        delete_after_suspend_refused = status not in (200, 204)
        # Restore versioning regardless of the outcome so the bucket stays usable afterwards.
        client.put_bucket_versioning(bucket, "Enabled")
        if not delete_after_suspend_refused:
            return fail("attack-b: DeleteObject of the locked version SUCCEEDED after suspending versioning")
        print(f"  ok: attack-b -- the locked version still refused DeleteObject after suspending/restoring versioning (HTTP {status})")

        # Attack (c): bulk (Multi-Object) delete, then delete the bucket itself while the locked
        # version still exists.
        status, body = client.delete_objects_bulk(bucket, [(key, version_id)])
        if status == 200 and "<Deleted>" in body and f"<Key>{key}</Key>" in body.split("<Deleted>", 1)[1].split("</Deleted>", 1)[0]:
            return fail("attack-c: bulk DeleteObjects reported the locked version as Deleted")
        print(f"  ok: attack-c -- bulk DeleteObjects did not report the locked version deleted (HTTP {status})")

        status, body = client.delete_bucket(bucket)
        if status in (200, 204):
            return fail("attack-c: DeleteBucket SUCCEEDED while a locked version still existed in it")
        print(f"  ok: attack-c -- DeleteBucket refused while the locked version still exists (HTTP {status}: {body[:150]})")

        return 0

    try:
        rc = run_attacks()
    except S3Error as e:
        rc = fail(f"unexpected S3 error during the attack sequence: {e}")
    finally:
        # Runs on every exit path above: an early `fail()` inside run_attacks(), the clean `0`
        # path, or the S3Error catch -- exactly the DA-16a-backup-2-r2 requirement. A heal is
        # only attempted if some weakening was actually accepted; there is nothing to undo
        # otherwise. Because run_attacks()'s own returns are already resolved by the time this
        # block runs, reassigning `rc` here (never `return`ing from inside this `finally`) is
        # what actually changes the value the function returns below.
        if weakenings:
            print("  RESIDUAL RISK (future objects only, this baseline version was never at risk): "
                  "the app credential can " + "; ".join(weakenings) + " -- see docs/BACKUP_RESTORE.md "
                  "'Verification evidence -- credential scope'")
            heal_ok, heal_msg = _heal_default_retention(client, bucket, mode, retention_days)
            print(f"  {heal_msg}")
            if not heal_ok:
                # Report the heal failure (non-zero exit) without masking an earlier, more
                # specific failure reason -- only override the exit code if the attack sequence
                # itself had otherwise passed cleanly.
                if fail_reason is None:
                    fail(f"the attack sequence passed but the heal afterwards failed: {heal_msg}")
                rc = 1
        elif rc == 0:
            print("  no config-mutating call was accepted either -- the credential cannot weaken "
                  "the lock for future objects via any tested path")
        if rc == 0:
            print("verify-credential-scope: PASS")
    return rc


def cmd_verify_credential_scope(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    return _verify_credential_scope(client, args.bucket, args.prefix, args.mode, args.retention_days)


def _anonymous_head_bucket(endpoint: str, bucket: str) -> int:
    """16a-s3-auth (DEC-147): a raw HEAD with NO `Authorization` header and no
    `x-amz-date`/`x-amz-content-sha256` either -- some S3-compatible servers only reject a BAD
    signature, not a MISSING one, so this must be a genuinely unsigned request, not just an
    unsigned client reusing the signing helper. Returns the raw HTTP status; never raises on a
    non-2xx response, since that is the outcome this probe wants to see."""
    url = f"{endpoint.rstrip('/')}/{bucket}"
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def _verify_auth_enforced(real_client: S3Client, unknown_key_client: S3Client,
                           wrong_secret_client: S3Client, anon_status: int, bucket: str) -> int:
    """16a-s3-auth (DEC-147 root-cause fix): the S3 gateway must refuse (a) no Authorization
    header at all, (b) a signed request with an access key that was never configured, and (c) a
    signed request with a KNOWN access key but the WRONG secret (an invalid SigV4 signature) --
    and must still accept the real credential, so the fix does not also break backup jobs.
    Client-agnostic (takes already-built clients, a fake in tests) like
    `_verify_credential_scope`."""
    failures: list[str] = []

    if 200 <= anon_status < 300:
        failures.append(f"a request with NO Authorization header was ALLOWED (HTTP {anon_status})")
    else:
        print(f"  ok: no-Authorization-header request refused (HTTP {anon_status})")

    if unknown_key_client.head_bucket(bucket):
        failures.append("an unknown/never-configured access key was ALLOWED")
    else:
        print("  ok: unknown access key refused")

    if wrong_secret_client.head_bucket(bucket):
        failures.append("a known access key with the WRONG secret was ALLOWED")
    else:
        print("  ok: known access key with the wrong secret refused")

    if real_client.head_bucket(bucket):
        print("  ok: the real credential is still accepted")
    else:
        failures.append("the REAL credential was refused -- auth enforcement broke legitimate access too")

    if failures:
        for f in failures:
            print(f"verify-auth-enforced: FAIL -- {f}")
        return 1
    print("verify-auth-enforced: PASS")
    return 0


def cmd_verify_auth_enforced(args: argparse.Namespace) -> int:
    real_client = _client_from_args(args)
    unknown_key_client = S3Client(args.endpoint, "unknown-probe-key-0000", "unknown-probe-secret-0000")
    # Known access key id (the real one), deliberately wrong secret -- never printed, never the
    # value anyone typed; derived in-memory from the real secret so it is never a hardcoded
    # literal that could be mistaken for a real credential.
    wrong_secret_client = S3Client(
        args.endpoint, real_client.access_key, real_client.secret_key[::-1] + "-wrong"
    )
    anon_status = _anonymous_head_bucket(args.endpoint, args.bucket)
    return _verify_auth_enforced(real_client, unknown_key_client, wrong_secret_client, anon_status, args.bucket)


def _verify_expired_lock_deletable(write_client: S3Client, admin_client: S3Client, bucket: str,
                                    prefix: str, mode: str, wait_seconds: int) -> int:
    """16a-s3-auth fix round 1 (DA-16a-s3-auth-2): Object Lock's OWN enforcement -- not the
    bucket policy, which no longer mentions DeleteObject at all -- must refuse the WRITE
    identity's DeleteObject while a version's retention is still in force, and allow that SAME
    identity's DeleteObject once the lock has expired (the exact routine-pruning path
    CNPG/Barman's own retention policy relies on). `admin_client` only does TEST SETUP (writing
    the object and giving it a short, first-ever retention via PutObjectRetention -- an action
    the write identity never needs and does not have in production, since push.sh/drill.sh
    always rely on the bucket's default retention, never a per-object call); every DeleteObject
    attempt that is actually being proven here is made by `write_client`, the same identity
    push.sh/drill.sh/Barman authenticate as. `bucket` must already exist with Object Lock
    enabled and NO bucket-wide default retention rule (created only via
    `create_bucket_with_lock`, never followed by `put_bucket_object_lock_configuration`), so a
    plain PutObject is not auto-locked and the explicit PutObjectRetention below is the object's
    first-ever retention, not a shortening."""

    def fail(msg: str) -> int:
        print(f"verify-expired-lock-deletable: FAIL -- {msg}")
        return 1

    ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    key = f"{prefix}{ts}-expiry.test"
    try:
        version_id = admin_client.put_object(bucket, key, os.urandom(64))
    except S3Error as e:
        return fail(f"could not write the test object: {e}")

    retain_until = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=wait_seconds)
    retain_until_iso = retain_until.strftime("%Y-%m-%dT%H:%M:%SZ")
    status, body = admin_client.put_object_retention(bucket, key, version_id, mode, retain_until_iso)
    if status != 200:
        return fail(f"could not set the object's own retention (HTTP {status}: {body[:150]})")
    print(f"  ok: set {key} (version {version_id}) to expire in {wait_seconds}s")

    status, _body = write_client.delete_object(bucket, key, version_id)
    if status in (200, 204):
        return fail("the WRITE identity's DeleteObject SUCCEEDED while the retention was still "
                     "in the future -- Object Lock did not refuse it")
    print(f"  ok: the write identity's DeleteObject refused while the lock is in force (HTTP {status})")

    time.sleep(wait_seconds + 2)

    status, body = write_client.delete_object(bucket, key, version_id)
    if status not in (200, 204):
        return fail(
            f"the WRITE identity's DeleteObject was STILL refused (HTTP {status}: {body[:150]}) "
            "after the retention date passed -- this would block CNPG/Barman's routine pruning "
            "of expired backups, exactly the regression DA-16a-s3-auth-2 found in the old "
            "blanket DeleteObject Deny"
        )
    print(f"  ok: the write identity's DeleteObject succeeded once the retention date passed (HTTP {status})")
    print("verify-expired-lock-deletable: PASS")
    return 0


def cmd_verify_expired_lock_deletable(args: argparse.Namespace) -> int:
    write_client = _client_from_args(args)
    admin_access_key = os.environ.get(args.admin_access_key_env)
    admin_secret_key = os.environ.get(args.admin_secret_key_env)
    if not admin_access_key or not admin_secret_key:
        sys.exit(f"missing admin credentials: ${args.admin_access_key_env} / "
                  f"${args.admin_secret_key_env} not set")
    admin_client = S3Client(args.endpoint, admin_access_key, admin_secret_key)
    # Idempotent, same head_bucket pattern as cmd_init_bucket: create the bucket if it does not
    # exist yet, WITHOUT a default retention rule (deliberately different from init-bucket's own
    # contract, which always sets one for real backups) -- this command needs an object with NO
    # pre-existing lock so its own short-lived PutObjectRetention is a first-ever retention, not
    # a shortening.
    if not admin_client.head_bucket(args.bucket):
        admin_client.create_bucket_with_lock(args.bucket)
    return _verify_expired_lock_deletable(
        write_client, admin_client, args.bucket, args.prefix, args.mode, args.wait_seconds
    )


def _verify_bucket_config_denied(write_client: S3Client, admin_client: S3Client, bucket: str,
                                  write_identity_name: str, retention_days: int, mode: str) -> int:
    """16a-s3-auth fix round 1 (DA-16a-s3-auth-3): the write identity must be refused the five
    actions the Deny policy names (it is the one the policy's Principal names); the admin
    identity, never named in the policy, must NOT be -- otherwise init-bucket itself could never
    heal/re-apply the policy. The admin identity's own calls are immediately undone/re-applied so
    this check never leaves the bucket in a changed state (same discipline as
    `_verify_credential_scope`'s heal)."""
    failures: list[str] = []

    def denied(label: str, status: int, body: str) -> None:
        if status in (200, 204):
            failures.append(f"write identity was ALLOWED to {label} (HTTP {status})")
        else:
            print(f"  ok: write identity refused {label} (HTTP {status})")

    lock_cfg_xml = (
        "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
        "<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
    ).encode()
    status, body = write_client.put_bucket_object_lock_configuration_raw(bucket, lock_cfg_xml)
    denied("PutBucketObjectLockConfiguration", status, body)

    status, body = write_client.put_bucket_versioning(bucket, "Suspended")
    denied("PutBucketVersioning", status, body)

    status, body = write_client.delete_bucket(bucket)
    denied("DeleteBucket", status, body)

    try:
        write_client.put_bucket_policy(bucket, b'{"Version":"2012-10-17","Statement":[]}')
        status, body = 200, "accepted"
    except S3Error as e:
        status, body = e.status, e.body
    denied("PutBucketPolicy", status, body)

    try:
        _s, _h, rbody = write_client._request("DELETE", f"/{bucket}", {"policy": ""}, b"", {})
        status, body = _s, rbody.decode(errors="replace")
    except S3Error as e:
        status, body = e.status, e.body
    denied("DeleteBucketPolicy", status, body)

    # The admin identity must not be refused by the POLICY specifically (a 403 AccessDenied) --
    # PutBucketVersioning(Suspended) is refused for EVERY identity on an Object-Lock-enabled
    # bucket regardless of policy (real S3/SeaweedFS rule, HTTP 409 InvalidBucketState), so a 409
    # here is expected and proves nothing about the Deny policy either way; only a 403 would mean
    # admin was wrongly caught by it.
    status, body = admin_client.put_bucket_versioning(bucket, "Suspended")
    if status == 403:
        failures.append(f"admin identity was DENIED (by the policy) PutBucketVersioning: {body[:150]}")
    else:
        print(f"  ok: admin identity's PutBucketVersioning was not refused BY THE POLICY (HTTP {status})")
    if status == 200:
        admin_client.put_bucket_versioning(bucket, "Enabled")  # restore if it was actually suspended

    healed_xml = (
        "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
        "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
        f"<Mode>{mode}</Mode><Days>{retention_days}</Days></DefaultRetention></Rule>"
        "</ObjectLockConfiguration>"
    ).encode()
    status, body = admin_client.put_bucket_object_lock_configuration_raw(bucket, healed_xml)
    if status != 200:
        failures.append(
            f"admin identity was DENIED PutBucketObjectLockConfiguration while restoring the "
            f"bucket's default retention (HTTP {status}: {body[:150]})"
        )
    else:
        print("  ok: admin identity can still PutBucketObjectLockConfiguration (default "
              f"retention restored to {retention_days}d {mode})")

    # Re-apply the Deny policy itself with the admin identity -- proves it can heal its own
    # policy, and leaves the bucket protected the same way init-bucket would.
    try:
        _apply_deny_policy(admin_client, bucket, write_identity_name)
        print("  ok: admin identity re-applied the Deny policy (heal)")
    except S3Error as e:
        failures.append(f"admin identity was DENIED re-applying the Deny policy: {e}")

    if failures:
        for f in failures:
            print(f"verify-bucket-config-denied: FAIL -- {f}")
        return 1
    print("verify-bucket-config-denied: PASS")
    return 0


def cmd_verify_bucket_config_denied(args: argparse.Namespace) -> int:
    write_client = _client_from_args(args)
    admin_access_key = os.environ.get(args.admin_access_key_env)
    admin_secret_key = os.environ.get(args.admin_secret_key_env)
    if not admin_access_key or not admin_secret_key:
        sys.exit(f"missing admin credentials: ${args.admin_access_key_env} / "
                  f"${args.admin_secret_key_env} not set")
    admin_client = S3Client(args.endpoint, admin_access_key, admin_secret_key)
    return _verify_bucket_config_denied(
        write_client, admin_client, args.bucket, args.write_identity_name,
        args.retention_days, args.mode,
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("init-bucket", "init-plain-bucket", "mirror-bucket", "push", "drill",
                 "check-latest-backup", "verify-credential-scope", "verify-auth-enforced",
                 "verify-expired-lock-deletable", "verify-bucket-config-denied"):
        p = sub.add_parser(name)
        p.add_argument("--endpoint", required=True)
        p.add_argument("--bucket", required=True)
        p.add_argument("--access-key-env", default="ACCESS_KEY_ID")
        p.add_argument("--secret-key-env", default="SECRET_ACCESS_KEY")

    sub.choices["init-bucket"].add_argument("--retention-days", type=int, required=True)
    sub.choices["init-bucket"].add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    sub.choices["init-bucket"].add_argument(
        "--write-identity-name", default=DEFAULT_WRITE_IDENTITY_NAME,
        help="16a-s3-auth fix round 1: identity name the Deny policy this applies targets -- "
             "must match the name of the OTHER identity (push.sh/drill.sh/Barman's, not the "
             "one running init-bucket) in the server's -s3.config file."
    )
    sub.choices["init-bucket"].set_defaults(func=cmd_init_bucket)

    sub.choices["init-plain-bucket"].set_defaults(func=cmd_init_plain_bucket)

    mirror_p = sub.choices["mirror-bucket"]
    mirror_p.add_argument("--dest-dir", required=True)
    mirror_p.set_defaults(func=cmd_mirror_bucket)

    push_p = sub.choices["push"]
    push_p.add_argument("--file", required=True)
    push_p.add_argument("--key", required=True)
    push_p.set_defaults(func=cmd_push)

    drill_p = sub.choices["drill"]
    drill_p.add_argument("--prefix", default="drill/")
    drill_p.add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    drill_p.add_argument("--expected-retention-days", type=int, default=None,
                          help="16a-backup-iam detective control: FAIL if the bucket's current "
                               "default retention (days+mode) differs from this value or is "
                               "missing entirely -- catches DA-16a-backup-2's attack-a "
                               "(lowering/removing the default retention) even outside a "
                               "verify-credential-scope run. Omit to skip this check.")
    drill_p.set_defaults(func=cmd_drill)

    clb_p = sub.choices["check-latest-backup"]
    clb_p.add_argument("--prefix", default="backups/")
    clb_p.add_argument("--max-age-hours", type=float, default=26.0,
                        help="FAIL if the newest secrag-<timestamp>.dump.age key under "
                             "--prefix is older than this (default 26h, matching "
                             "SecragBackupPushTooOld's own threshold)")
    clb_p.add_argument("--expected-retention-days", type=int, default=None,
                        help="fix round: FAIL if the real backup's own RetainUntilDate ends "
                             "less than this many days (minus a 1h rounding tolerance) after "
                             "its own timestamped name -- catches a real backup landing under "
                             "a SHORTER lock than the bucket's default retention, not just "
                             "that it is locked at all. Omit to skip this check.")
    clb_p.set_defaults(func=cmd_check_latest_backup)

    vcs_p = sub.choices["verify-credential-scope"]
    vcs_p.add_argument("--prefix", default="credscope/")
    vcs_p.add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    vcs_p.add_argument("--retention-days", type=int, default=7,
                        help="restored as the bucket's default retention after the attacks, "
                             "regardless of whether any attack weakened it (should match the "
                             "value init-bucket used for this bucket)")
    vcs_p.set_defaults(func=cmd_verify_credential_scope)

    sub.choices["verify-auth-enforced"].set_defaults(func=cmd_verify_auth_enforced)

    veld_p = sub.choices["verify-expired-lock-deletable"]
    veld_p.add_argument("--prefix", default="expirytest/")
    veld_p.add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    veld_p.add_argument("--wait-seconds", type=int, default=3,
                         help="how long the test object's own retention lasts before this "
                              "command expects DeleteObject to start succeeding (default 3s, "
                              "kept short so this is cheap to run from scripts/gate.sh)")
    veld_p.add_argument("--admin-access-key-env", default="ADMIN_ACCESS_KEY_ID",
                         help="admin identity, used only for test setup (writing the object and "
                              "giving it a short first-ever retention) -- every DeleteObject "
                              "attempt this command evaluates is made by the WRITE identity "
                              "(--access-key-env/--secret-key-env)")
    veld_p.add_argument("--admin-secret-key-env", default="ADMIN_SECRET_ACCESS_KEY")
    veld_p.set_defaults(func=cmd_verify_expired_lock_deletable)

    vbcd_p = sub.choices["verify-bucket-config-denied"]
    vbcd_p.add_argument("--admin-access-key-env", default="ADMIN_ACCESS_KEY_ID")
    vbcd_p.add_argument("--admin-secret-key-env", default="ADMIN_SECRET_ACCESS_KEY")
    vbcd_p.add_argument("--write-identity-name", default=DEFAULT_WRITE_IDENTITY_NAME,
                         help="must match the name of the identity authenticated via "
                              "--access-key-env/--secret-key-env in the server's -s3.config file")
    vbcd_p.add_argument("--retention-days", type=int, default=7,
                         help="restored as the bucket's default retention after the check "
                              "(should match the value init-bucket used for this bucket)")
    vbcd_p.add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    vbcd_p.set_defaults(func=cmd_verify_bucket_config_denied)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
