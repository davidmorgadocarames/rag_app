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
  s3_objlock.py drill --endpoint URL --bucket NAME [--prefix drill/]
      Self-contained proof, meant to run periodically (the "restore drill" the row asks for, WORM
      half): uploads a small test object (locked by the bucket default, same as a real backup),
      confirms the lock is refused by a real delete AND a real overwrite-then-reread, then lists
      (informational only -- a locked object cannot be removed early by design) any of ITS OWN
      earlier test keys still under the prefix. Exits 0 and prints "backup-objlock-drill: PASS"
      only if every check above held; otherwise prints which one failed and exits 1 -- this exit
      status (and the absence of a fresh PASS line) is the "backup WORM failed" / "drill overdue"
      signal the alerting block (16a-alerting) matches on; see docs/BACKUP_RESTORE.md.

Credentials: ACCESS_KEY_ID / SECRET_ACCESS_KEY from the environment (the same key names the
seaweedfs-credentials Secret already uses for CNPG's Barman Cloud target, deploy/k8s/base/cnpg/
cluster.yaml) -- never printed, never on argv. --access-key-env/--secret-key-env rename them for
a different environment (Docker mode's own BACKUP_OBJLOCK_* names).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

REGION = "us-east-1"  # SeaweedFS ignores the region; any value signs correctly against it
SERVICE = "s3"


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

    def get_bucket_object_lock_configuration(self, bucket: str) -> str | None:
        status, _h, body = self._request("GET", f"/{bucket}", {"object-lock": ""}, b"", {})
        if status != 200:
            return None
        text = body.decode(errors="replace")
        if "<ObjectLockEnabled>Enabled</ObjectLockEnabled>" in text:
            return "Enabled"
        return "Disabled"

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

    def get_object_retention(self, bucket: str, key: str, version_id: str) -> str:
        status, _h, body = self._request(
            "GET", f"/{bucket}/{key}", {"retention": "", "versionId": version_id}, b"", {}
        )
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        text = body.decode(errors="replace")
        for mode in ("COMPLIANCE", "GOVERNANCE"):
            if f"<Mode>{mode}</Mode>" in text:
                return mode
        raise S3Error(status, f"no recognisable <Mode> in retention response: {text[:200]}")

    def get_object(self, bucket: str, key: str, version_id: str) -> bytes:
        status, _h, body = self._request("GET", f"/{bucket}/{key}", {"versionId": version_id}, b"", {})
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        return body

    def delete_object(self, bucket: str, key: str, version_id: str) -> tuple[int, str]:
        status, _h, body = self._request(
            "DELETE", f"/{bucket}/{key}", {"versionId": version_id}, b"", {}
        )
        return status, body.decode(errors="replace")

    def list_prefix(self, bucket: str, prefix: str) -> list[str]:
        status, _h, body = self._request(
            "GET", f"/{bucket}", {"list-type": "2", "prefix": prefix}, b"", {}
        )
        if status != 200:
            raise S3Error(status, body.decode(errors="replace"))
        text = body.decode(errors="replace")
        keys = []
        pos = 0
        while True:
            start = text.find("<Key>", pos)
            if start == -1:
                break
            end = text.find("</Key>", start)
            keys.append(text[start + 5:end])
            pos = end
        return keys


def _client_from_args(args: argparse.Namespace) -> S3Client:
    access_key = os.environ.get(args.access_key_env)
    secret_key = os.environ.get(args.secret_key_env)
    if not access_key or not secret_key:
        sys.exit(f"missing credentials: ${args.access_key_env} / ${args.secret_key_env} not set")
    return S3Client(args.endpoint, access_key, secret_key)


def cmd_init_bucket(args: argparse.Namespace) -> int:
    client = _client_from_args(args)
    if client.head_bucket(args.bucket):
        lock_state = client.get_bucket_object_lock_configuration(args.bucket)
        if lock_state == "Enabled":
            print(f"init-bucket: {args.bucket} already exists and is already Object-Lock Enabled -- nothing to do")
            return 0
        print(
            f"init-bucket: WARNING -- {args.bucket} already exists WITHOUT Object Lock "
            "(lock can only be enabled at bucket creation time; S3/SeaweedFS refuse it "
            "retroactively). Backups written here are NOT protected against deletion. "
            "To fix: recreate this bucket empty (new name or after emptying it) before the "
            "next backup. See docs/BACKUP_RESTORE.md 'Known limitation'."
        )
        return 0
    client.create_bucket_with_lock(args.bucket)
    client.put_bucket_object_lock_configuration(args.bucket, args.retention_days, args.mode)
    print(f"init-bucket: created {args.bucket} with Object Lock Enabled, default retention "
          f"{args.retention_days}d {args.mode}")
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

    try:
        version_id = client.put_object(args.bucket, key, payload)
    except S3Error as e:
        return fail(f"put_object: {e}")
    print(f"  ok: wrote {key} (version {version_id})")

    try:
        mode = client.get_object_retention(args.bucket, key, version_id)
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


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("init-bucket", "push", "drill"):
        p = sub.add_parser(name)
        p.add_argument("--endpoint", required=True)
        p.add_argument("--bucket", required=True)
        p.add_argument("--access-key-env", default="ACCESS_KEY_ID")
        p.add_argument("--secret-key-env", default="SECRET_ACCESS_KEY")

    sub.choices["init-bucket"].add_argument("--retention-days", type=int, required=True)
    sub.choices["init-bucket"].add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    sub.choices["init-bucket"].set_defaults(func=cmd_init_bucket)

    push_p = sub.choices["push"]
    push_p.add_argument("--file", required=True)
    push_p.add_argument("--key", required=True)
    push_p.set_defaults(func=cmd_push)

    drill_p = sub.choices["drill"]
    drill_p.add_argument("--prefix", default="drill/")
    drill_p.add_argument("--mode", choices=["COMPLIANCE", "GOVERNANCE"], default="COMPLIANCE")
    drill_p.set_defaults(func=cmd_drill)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
