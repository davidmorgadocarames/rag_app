#!/usr/bin/env python3
"""DA-16a-backup-2-r2: unit tests proving `_verify_credential_scope`'s default-retention heal
runs unconditionally whenever a weakening config call was accepted -- on an early `fail` return,
on an unexpected exception, and on a clean pass -- and that a heal failure is reported (non-zero
exit) without overwriting/masking a more specific failure reason that already fired. Pure
stdlib `unittest` + a fake S3 client: no network, no Docker, no real SeaweedFS. This complements,
never replaces, the real end-to-end proof `scripts/gate.sh`'s `backup-drill` /
`k8s-backup-objlock` steps already run against real servers (see docs/BACKUP_RESTORE.md
"Verification evidence -- credential scope").

16a-s3-auth: also covers `_verify_auth_enforced` (DEC-147, the no-identity-config root cause
fix) and the DEC-146 option A bucket-policy Deny (`_deny_policy_json`/`put_bucket_policy`/
`get_bucket_policy`) -- same pure-stdlib, no-network discipline; the real end-to-end proof
(anonymous/unknown-key/wrong-secret refused, a Deny policy overriding the identity's own Admin
actions) was run live against throwaway/compose SeaweedFS containers, see
docs/BACKUP_RESTORE.md "16a-s3-auth".

Run directly: python3 scripts/backup/local/test_s3_objlock.py
"""
from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import s3_objlock  # noqa: E402


class FakeS3Client:
    """Records every call in order; a test configures exactly which S3 call returns what (or
    raises), independent of any real network or server. Mirrors the subset of S3Client's
    interface `_verify_credential_scope` actually calls."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        # Attack-time PutBucketObjectLockConfiguration calls, in order: lower, then remove.
        self.lock_config_responses: list[tuple[int, str]] = [(200, "ok"), (200, "ok")]
        self.heal_response: tuple[int, str] = (200, "ok")
        self.delete_object_responses: list[object] = [(403, "refused")]  # or an Exception instance
        self.versioning_suspend_response: tuple[int, str] = (409, "refused")
        self.bulk_delete_response: tuple[int, str] = (200, "<DeleteResult/>")
        self.delete_bucket_response: tuple[int, str] = (409, "refused")

    def put_object(self, bucket: str, key: str, data: bytes) -> str:
        self.calls.append(("put_object", bucket, key))
        return "version-1"

    def put_bucket_object_lock_configuration_raw(self, bucket: str, xml_body: bytes) -> tuple[int, str]:
        self.calls.append(("put_bucket_object_lock_configuration_raw", xml_body))
        # The only two calls to this method made DURING the attack (before any delete/versioning
        # call) are the lower-retention and remove-retention attempts; every later call is the
        # heal at the end.
        prior = [c for c in self.calls[:-1] if c[0] == "put_bucket_object_lock_configuration_raw"]
        if len(prior) < len(self.lock_config_responses) and not any(
            c[0] in ("delete_object", "put_bucket_versioning", "delete_objects_bulk", "delete_bucket")
            for c in self.calls
        ):
            return self.lock_config_responses[len(prior)]
        return self.heal_response

    def put_bucket_versioning(self, bucket: str, status_value: str) -> tuple[int, str]:
        self.calls.append(("put_bucket_versioning", status_value))
        if status_value == "Suspended":
            return self.versioning_suspend_response
        return (200, "ok")  # restoring to Enabled always succeeds in this fake

    def delete_object(self, bucket: str, key: str, version_id: str) -> tuple[int, str]:
        self.calls.append(("delete_object", key, version_id))
        response = self.delete_object_responses.pop(0) if self.delete_object_responses else (403, "refused")
        if isinstance(response, BaseException):
            raise response
        return response

    def delete_objects_bulk(self, bucket: str, keys_versions: list[tuple[str, str]]) -> tuple[int, str]:
        self.calls.append(("delete_objects_bulk", tuple(keys_versions)))
        return self.bulk_delete_response

    def delete_bucket(self, bucket: str) -> tuple[int, str]:
        self.calls.append(("delete_bucket",))
        return self.delete_bucket_response

    def config_calls(self) -> list[tuple]:
        return [c for c in self.calls if c[0] == "put_bucket_object_lock_configuration_raw"]


class VerifyCredentialScopeHealTest(unittest.TestCase):
    def _run(self, client: FakeS3Client) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = s3_objlock._verify_credential_scope(client, "bucket", "credscope/", "COMPLIANCE", 7)
        return rc, buf.getvalue()

    def test_heal_runs_on_clean_pass(self) -> None:
        client = FakeS3Client()
        client.delete_object_responses = [(403, "refused"), (403, "refused")]
        rc, _out = self._run(client)
        self.assertEqual(rc, 0)
        config_calls = client.config_calls()
        self.assertEqual(len(config_calls), 3)  # lower, remove, heal
        self.assertIn(b"<Days>7</Days>", config_calls[-1][1])

    def test_heal_runs_on_early_attack_a_failure(self) -> None:
        """The DA-16a-backup-2-r2 scenario: the config-weakening calls are accepted (so there IS
        something to heal), but DeleteObject on the already-locked version then unexpectedly
        SUCCEEDS -- attack-a fails and returns early, well before attack-b/c ever run. The heal
        must still run, and the function must still report failure."""
        client = FakeS3Client()
        client.delete_object_responses = [(204, "deleted!")]  # attack-a's delete "succeeds" -- a real breach
        rc, out = self._run(client)
        self.assertEqual(rc, 1)
        config_calls = client.config_calls()
        self.assertEqual(len(config_calls), 3, "the heal call must run even on this early-fail path")
        self.assertIn(b"<Days>7</Days>", config_calls[-1][1])
        self.assertIn("attack-a: DeleteObject", out)  # the original reason is still printed
        self.assertIn("healed:", out)  # and the heal ran too
        # attack-b/c never ran -- the function returned right after attack-a's failure.
        self.assertNotIn("put_bucket_versioning", [c[0] for c in client.calls])
        self.assertNotIn("delete_bucket", [c[0] for c in client.calls])

    def test_heal_runs_on_unexpected_exception(self) -> None:
        """Same guarantee, but the attack sequence raises instead of returning a bad status."""
        client = FakeS3Client()
        client.delete_object_responses = [s3_objlock.S3Error(500, "server exploded")]
        rc, out = self._run(client)
        self.assertEqual(rc, 1)
        config_calls = client.config_calls()
        self.assertEqual(len(config_calls), 3, "the heal call must run even after an exception")
        self.assertIn("unexpected S3 error", out)
        self.assertIn("healed:", out)

    def test_heal_failure_is_reported_without_masking_original_reason(self) -> None:
        client = FakeS3Client()
        client.delete_object_responses = [(204, "deleted!")]  # attack-a fails first
        client.heal_response = (500, "heal also broke")
        rc, out = self._run(client)
        self.assertEqual(rc, 1, "a heal failure must never flip the exit code back to 0")
        # The ORIGINAL reason (attack-a's breach) must still be the first/primary FAIL message,
        # not overwritten by the heal's own failure.
        self.assertIn("attack-a: DeleteObject", out)
        self.assertIn("could not restore the bucket's default retention", out)

    def test_heal_failure_alone_still_fails_a_clean_attack_pass(self) -> None:
        """If every attack is refused (no breach) but the heal itself fails afterwards, the run
        must still be reported as FAIL -- healing is part of the contract, not an afterthought."""
        client = FakeS3Client()
        client.delete_object_responses = [(403, "refused"), (403, "refused")]
        client.heal_response = (500, "heal also broke")
        rc, out = self._run(client)
        self.assertEqual(rc, 1)
        self.assertIn("the attack sequence passed but the heal afterwards failed", out)

    def test_heal_skipped_when_nothing_was_weakened(self) -> None:
        client = FakeS3Client()
        client.lock_config_responses = [(409, "refused"), (409, "refused")]  # nothing accepted
        client.delete_object_responses = [(403, "refused"), (403, "refused")]
        rc, _out = self._run(client)
        self.assertEqual(rc, 0)
        config_calls = client.config_calls()
        self.assertEqual(len(config_calls), 2, "no heal call when nothing was weakened")


class GetBucketDefaultRetentionTest(unittest.TestCase):
    """16a-backup-iam (DEC-146 option C): pure XML-parsing unit test for the new
    get_bucket_default_retention helper -- no network, a FakeClient that only overrides
    _request with a canned GetBucketObjectLockConfiguration response body."""

    def _client_with_response(self, status: int, body: str) -> s3_objlock.S3Client:
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        client._request = lambda *a, **kw: (status, {}, body.encode())  # type: ignore[method-assign]
        return client

    def test_parses_mode_and_days(self) -> None:
        body = (
            '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
            "<Mode>COMPLIANCE</Mode><Days>7</Days></DefaultRetention></Rule>"
            "</ObjectLockConfiguration>"
        )
        mode, days = self._client_with_response(200, body).get_bucket_default_retention("b")
        self.assertEqual((mode, days), ("COMPLIANCE", 7))

    def test_no_default_rule_returns_none_none(self) -> None:
        body = (
            '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
        )
        mode, days = self._client_with_response(200, body).get_bucket_default_retention("b")
        self.assertEqual((mode, days), (None, None))

    def test_non_200_raises_s3_error(self) -> None:
        # 16a-backup-iam fix round 1 (DA finding 1): a non-200 response (403/404/500) must NOT
        # be reported the same way as a confirmed-absent rule -- it raises, so the caller
        # (cmd_drill) can tell "could not verify" apart from "confirmed drift".
        client = self._client_with_response(403, "AccessDenied")
        with self.assertRaises(s3_objlock.S3Error) as ctx:
            client.get_bucket_default_retention("b")
        self.assertEqual(ctx.exception.status, 403)


class GetObjectRetentionParsingTest(unittest.TestCase):
    """Fix round: pure XML-parsing unit test for `get_object_retention`'s own
    `<RetainUntilDate>` extraction, using the EXACT response shape confirmed live against the
    pinned SeaweedFS build (`<Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-24T02:23:08Z
    </RetainUntilDate>`) -- an earlier version of this slicing was off by one character and
    silently dropped the year's leading digit (caught by the live end-to-end test, not by a
    mocked-return-value test, hence this one against the real XML string)."""

    def _client_with_response(self, body: str) -> s3_objlock.S3Client:
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        client._request = lambda *a, **kw: (200, {}, body.encode())  # type: ignore[method-assign]
        return client

    def test_parses_the_real_seaweedfs_response_shape(self) -> None:
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-24T02:23:08Z</RetainUntilDate>"
            "</Retention>"
        )
        mode, retain_until = self._client_with_response(body).get_object_retention("b", "k")
        self.assertEqual(mode, "COMPLIANCE")
        self.assertEqual(retain_until, "2026-12-24T02:23:08Z")

    def test_governance_mode_and_no_retain_until_date(self) -> None:
        body = (
            '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Mode>GOVERNANCE</Mode></Retention>"
        )
        mode, retain_until = self._client_with_response(body).get_object_retention("b", "k")
        self.assertEqual(mode, "GOVERNANCE")
        self.assertIsNone(retain_until)


class DrillRetentionDriftTest(unittest.TestCase):
    """16a-backup-iam (DEC-146 option C): cmd_drill's --expected-retention-days check must FAIL
    the whole drill (before even writing a test object) the moment the bucket's live default
    retention differs from what the caller expects -- this is the detective control for
    DA-16a-backup-2's attack-a (lowering/removing the default retention), proven here without a
    real server."""

    class _Args:
        def __init__(self, expected_retention_days):
            self.endpoint = "http://example.invalid"
            self.bucket = "b"
            self.access_key_env = "FAKE_AK"
            self.secret_key_env = "FAKE_SK"
            self.prefix = "drill/"
            self.mode = "COMPLIANCE"
            self.expected_retention_days = expected_retention_days

    def setUp(self) -> None:
        os.environ["FAKE_AK"] = "ak"
        os.environ["FAKE_SK"] = "sk"

    def _run_with_fake_retention(self, mode, days, expected_days):
        args = self._Args(expected_days)
        client = s3_objlock._client_from_args(args)
        client.get_bucket_default_retention = lambda bucket: (mode, days)  # type: ignore[method-assign]
        # Everything AFTER the retention-drift check is irrelevant to these tests (it needs a
        # real server); stop deterministically right there instead of hitting the network.
        client.put_object = lambda *a, **kw: (_ for _ in ()).throw(  # type: ignore[method-assign]
            s3_objlock.S3Error(599, "stopped-after-retention-check (test stub)")
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), unittest.mock.patch.object(
            s3_objlock, "_client_from_args", return_value=client
        ):
            rc = s3_objlock.cmd_drill(args)
        return rc, buf.getvalue()

    def test_matching_retention_passes_the_check(self) -> None:
        rc, out = self._run_with_fake_retention("COMPLIANCE", 7, 7)
        self.assertNotIn("RETENTION DRIFT", out)
        self.assertIn("still", out)
        # the stub above makes the drill fail right after, on the (irrelevant here) put_object
        # call -- proves the retention check itself did not block a matching value.
        self.assertEqual(rc, 1)
        self.assertIn("stopped-after-retention-check", out)

    def test_lowered_days_is_reported_as_drift_and_fails_immediately(self) -> None:
        rc, out = self._run_with_fake_retention("COMPLIANCE", 1, 7)
        self.assertEqual(rc, 1)
        self.assertIn("RETENTION DRIFT", out)
        self.assertIn("is COMPLIANCE 1d, expected COMPLIANCE 7d", out)

    def test_removed_default_rule_is_reported_as_drift(self) -> None:
        rc, out = self._run_with_fake_retention(None, None, 7)
        self.assertEqual(rc, 1)
        self.assertIn("RETENTION DRIFT", out)
        self.assertIn("NO default Object Lock retention rule", out)

    def test_no_expectation_skips_the_check_entirely(self) -> None:
        rc, out = self._run_with_fake_retention("COMPLIANCE", 1, None)
        self.assertNotIn("RETENTION DRIFT", out)
        self.assertEqual(rc, 1)
        self.assertIn("stopped-after-retention-check", out)

    def _run_with_retention_check_raising(self, exc: BaseException, expected_days: int = 7):
        args = self._Args(expected_days)
        client = s3_objlock._client_from_args(args)
        client.get_bucket_default_retention = lambda bucket: (_ for _ in ()).throw(exc)  # type: ignore[method-assign]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), unittest.mock.patch.object(
            s3_objlock, "_client_from_args", return_value=client
        ):
            rc = s3_objlock.cmd_drill(args)
        return rc, buf.getvalue()

    def test_non_200_while_checking_retention_is_inconclusive_not_drift(self) -> None:
        # 16a-backup-iam fix round 1 (DA finding 1): a 403/404/500 fetching the live default
        # retention must get its OWN message/exit code -- never "RETENTION DRIFT" (which would
        # read as a confirmed security incident). Same `cmd_drill` code path runs identically on
        # Docker (drill.sh) and Kubernetes (objlock-drill-cronjob.yaml) -- X12 parity, one test.
        rc, out = self._run_with_retention_check_raising(s3_objlock.S3Error(403, "AccessDenied"))
        self.assertNotIn("RETENTION DRIFT", out)
        self.assertIn("FAIL (could not verify)", out)
        self.assertIn("HTTP 403", out)
        self.assertEqual(rc, 2)

    def test_network_error_while_checking_retention_is_inconclusive_not_drift(self) -> None:
        rc, out = self._run_with_retention_check_raising(TimeoutError("timed out"))
        self.assertNotIn("RETENTION DRIFT", out)
        self.assertIn("FAIL (could not verify)", out)
        self.assertEqual(rc, 2)


class ListPrefixPaginationTest(unittest.TestCase):
    """Fix round: `list_prefix` must follow ListObjectsV2 pagination
    (`IsTruncated`/`NextContinuationToken`), not just read the first page -- past 1,000
    objects under a prefix, the newest backup could sit on a later page and never be seen."""

    def _client_with_pages(self, pages: list[str]) -> s3_objlock.S3Client:
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        calls: list[dict] = []

        def fake_request(method, path, query, body, headers):
            calls.append(dict(query or {}))
            return 200, {}, pages[len(calls) - 1].encode()

        client._request = fake_request  # type: ignore[method-assign]
        client._test_calls = calls  # type: ignore[attr-defined]
        return client

    def test_single_page_not_truncated(self) -> None:
        body = (
            "<ListBucketResult><Contents><Key>backups/a</Key></Contents>"
            "<IsTruncated>false</IsTruncated></ListBucketResult>"
        )
        client = self._client_with_pages([body])
        self.assertEqual(client.list_prefix("b", "backups/"), ["backups/a"])
        self.assertEqual(len(client._test_calls), 1)  # type: ignore[attr-defined]

    def test_follows_next_continuation_token_across_pages(self) -> None:
        page1 = (
            "<ListBucketResult><Contents><Key>backups/a</Key></Contents>"
            "<IsTruncated>true</IsTruncated>"
            "<NextContinuationToken>TOKEN-1</NextContinuationToken></ListBucketResult>"
        )
        page2 = (
            "<ListBucketResult><Contents><Key>backups/b</Key></Contents>"
            "<IsTruncated>false</IsTruncated></ListBucketResult>"
        )
        client = self._client_with_pages([page1, page2])
        self.assertEqual(client.list_prefix("b", "backups/"), ["backups/a", "backups/b"])
        self.assertEqual(client._test_calls[1]["continuation-token"], "TOKEN-1")  # type: ignore[attr-defined]

    def test_truncated_with_no_token_stops_instead_of_looping_forever(self) -> None:
        page1 = (
            "<ListBucketResult><Contents><Key>backups/a</Key></Contents>"
            "<IsTruncated>true</IsTruncated></ListBucketResult>"
        )
        client = self._client_with_pages([page1])
        self.assertEqual(client.list_prefix("b", "backups/"), ["backups/a"])


class CheckLatestBackupRetentionDaysTest(unittest.TestCase):
    """Fix round: `check-latest-backup --expected-retention-days` must FAIL when the real
    backup's own RetainUntilDate ends sooner than the configured retention counted from its
    own filename timestamp -- confirming only that it is locked AT ALL (the pre-fix check)
    would miss a bucket default retention lowered after that backup was written."""

    class _Args:
        def __init__(self, expected_retention_days):
            self.endpoint = "http://example.invalid"
            self.bucket = "b"
            self.access_key_env = "FAKE_CLB_AK"
            self.secret_key_env = "FAKE_CLB_SK"
            self.prefix = "backups/"
            self.max_age_hours = 26.0
            self.expected_retention_days = expected_retention_days

    def setUp(self) -> None:
        os.environ["FAKE_CLB_AK"] = "ak"
        os.environ["FAKE_CLB_SK"] = "sk"

    @staticmethod
    def _key_ts() -> str:
        # One hour old: well inside the default 26h max-age check, which this test class is
        # not about -- a fixed past timestamp would otherwise age out and fail there first.
        return (datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=1)).strftime(
            "%Y%m%dT%H%M%SZ"
        )

    def _run(self, *, key_ts: str, retain_until_iso, expected_days=7, mode="COMPLIANCE"):
        args = self._Args(expected_days)
        client = s3_objlock._client_from_args(args)
        key = f"backups/secrag-{key_ts}.dump.age"
        client.list_prefix = lambda bucket, prefix: [key]  # type: ignore[method-assign]
        client.head_object = lambda bucket, k: {"content-length": "123"}  # type: ignore[method-assign]
        client.get_object_retention = lambda bucket, k: (mode, retain_until_iso)  # type: ignore[method-assign]
        client.get_object_head_bytes = lambda bucket, k, length: s3_objlock.AGE_HEADER_PREFIX  # type: ignore[method-assign]
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err), \
                unittest.mock.patch.object(s3_objlock, "_client_from_args", return_value=client):
            rc = s3_objlock.cmd_check_latest_backup(args)
        return rc, buf.getvalue(), err.getvalue()

    def test_retention_matching_the_expectation_passes(self) -> None:
        key_ts = self._key_ts()
        created = datetime.datetime.strptime(key_ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.UTC)
        retain_until = (created + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rc, out, err = self._run(key_ts=key_ts, retain_until_iso=retain_until, expected_days=7)
        self.assertEqual(rc, 0, err)
        self.assertIn("PASS", out)
        self.assertEqual(err, "")

    def test_shorter_retention_than_expected_fails(self) -> None:
        key_ts = self._key_ts()
        created = datetime.datetime.strptime(key_ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.UTC)
        retain_until = (created + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rc, _out, err = self._run(key_ts=key_ts, retain_until_iso=retain_until, expected_days=7)
        self.assertEqual(rc, 1)
        self.assertIn("locked for only", err)

    def test_missing_retain_until_date_fails(self) -> None:
        rc, _out, err = self._run(key_ts=self._key_ts(), retain_until_iso=None, expected_days=7)
        self.assertEqual(rc, 1)
        self.assertIn("no RetainUntilDate", err)

    def test_no_expectation_skips_the_check_entirely(self) -> None:
        rc, out, err = self._run(key_ts=self._key_ts(), retain_until_iso=None, expected_days=None)
        self.assertEqual(rc, 0, err)
        self.assertIn("PASS", out)


class _FakeHeadBucketClient:
    """Minimal fake: only `head_bucket` matters to `_verify_auth_enforced`."""

    def __init__(self, allowed: bool) -> None:
        self.allowed = allowed

    def head_bucket(self, bucket: str) -> bool:
        return self.allowed


class VerifyAuthEnforcedTest(unittest.TestCase):
    """16a-s3-auth (DEC-147): `_verify_auth_enforced` is client-agnostic (takes already-built
    clients, same convention as `_verify_credential_scope`) so this can be proven without any
    network/Docker -- the real HTTP-level proof (anon/unknown-key/wrong-secret all refused by a
    real SeaweedFS, the real credential still accepted) was run live, see
    docs/BACKUP_RESTORE.md "16a-s3-auth"."""

    def _run(self, anon_status: int, unknown_allowed: bool, wrong_allowed: bool, real_allowed: bool):
        real = _FakeHeadBucketClient(real_allowed)
        unknown = _FakeHeadBucketClient(unknown_allowed)
        wrong = _FakeHeadBucketClient(wrong_allowed)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = s3_objlock._verify_auth_enforced(real, unknown, wrong, anon_status, "bucket")
        return rc, buf.getvalue()

    def test_everything_refused_and_real_credential_works_passes(self) -> None:
        rc, out = self._run(anon_status=403, unknown_allowed=False, wrong_allowed=False, real_allowed=True)
        self.assertEqual(rc, 0)
        self.assertIn("verify-auth-enforced: PASS", out)

    def test_anonymous_access_allowed_fails(self) -> None:
        rc, out = self._run(anon_status=200, unknown_allowed=False, wrong_allowed=False, real_allowed=True)
        self.assertEqual(rc, 1)
        self.assertIn("NO Authorization header was ALLOWED", out)

    def test_unknown_access_key_allowed_fails(self) -> None:
        rc, out = self._run(anon_status=403, unknown_allowed=True, wrong_allowed=False, real_allowed=True)
        self.assertEqual(rc, 1)
        self.assertIn("unknown/never-configured access key was ALLOWED", out)

    def test_wrong_secret_allowed_fails(self) -> None:
        rc, out = self._run(anon_status=403, unknown_allowed=False, wrong_allowed=True, real_allowed=True)
        self.assertEqual(rc, 1)
        self.assertIn("WRONG secret was ALLOWED", out)

    def test_real_credential_refused_fails(self) -> None:
        """The fix must not also lock out legitimate backup jobs."""
        rc, out = self._run(anon_status=403, unknown_allowed=False, wrong_allowed=False, real_allowed=False)
        self.assertEqual(rc, 1)
        self.assertIn("REAL credential was refused", out)

    def test_every_failure_is_reported_at_once(self) -> None:
        """If everything is broken, every reason is printed -- not just the first one found."""
        rc, out = self._run(anon_status=200, unknown_allowed=True, wrong_allowed=True, real_allowed=False)
        self.assertEqual(rc, 1)
        self.assertIn("NO Authorization header was ALLOWED", out)
        self.assertIn("unknown/never-configured access key was ALLOWED", out)
        self.assertIn("WRONG secret was ALLOWED", out)
        self.assertIn("REAL credential was refused", out)


class DenyPolicyTest(unittest.TestCase):
    """16a-s3-auth (DEC-146 option A, real) + fix round 1 (DA-16a-s3-auth-2/-3): the Deny policy
    document itself, and that `init-bucket` applies it on every branch (new bucket,
    already-locked, already-unlocked) so re-running it also heals a removed/weakened policy."""

    def test_deny_policy_json_shape(self) -> None:
        policy = json.loads(s3_objlock._deny_policy_json("my-bucket", "backup-writer"))
        self.assertEqual(policy["Version"], "2012-10-17")
        statement = policy["Statement"][0]
        self.assertEqual(statement["Effect"], "Deny")
        # DA-16a-s3-auth-2: s3:DeleteObject must NOT be denied -- Object Lock itself refuses an
        # in-force delete; a blanket Deny here would also block routine pruning of EXPIRED
        # backups (see verify-expired-lock-deletable / VerifyExpiredLockDeletableTest below).
        self.assertNotIn("s3:DeleteObject", statement["Action"])
        # DA-16a-s3-auth-3: the policy must also protect itself (PutBucketPolicy/
        # DeleteBucketPolicy), or the one write credential could remove the Deny.
        self.assertEqual(
            set(statement["Action"]),
            {
                "s3:PutBucketObjectLockConfiguration",
                "s3:PutBucketVersioning",
                "s3:DeleteBucket",
                "s3:PutBucketPolicy",
                "s3:DeleteBucketPolicy",
            },
        )
        self.assertEqual(
            set(statement["Resource"]),
            {"arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket/*"},
        )
        # Targets the WRITE identity by name (Principal), not the old blanket "*" -- NotPrincipal
        # was tried and rejected live by this pinned build (400 InvalidPolicyDocument, see the
        # module docstring); "Principal": "*" would also have denied the admin identity.
        self.assertEqual(statement["Principal"], {"AWS": "arn:aws:iam::000000000000:user/backup-writer"})
        self.assertNotIn("NotPrincipal", statement)

    def test_deny_policy_json_default_write_identity_name(self) -> None:
        policy = json.loads(s3_objlock._deny_policy_json("my-bucket"))
        self.assertEqual(
            policy["Statement"][0]["Principal"],
            {"AWS": f"arn:aws:iam::000000000000:user/{s3_objlock.DEFAULT_WRITE_IDENTITY_NAME}"},
        )

    def test_apply_deny_policy_calls_put_bucket_policy(self) -> None:
        calls: list[tuple] = []

        class _FakeClient:
            def put_bucket_policy(self, bucket: str, policy_json: bytes) -> None:
                calls.append((bucket, policy_json))

        s3_objlock._apply_deny_policy(_FakeClient(), "my-bucket", "backup-writer")  # type: ignore[arg-type]
        self.assertEqual(len(calls), 1)
        bucket, policy_json = calls[0]
        self.assertEqual(bucket, "my-bucket")
        self.assertEqual(json.loads(policy_json)["Statement"][0]["Effect"], "Deny")

    def _init_bucket_args(self) -> "TestS3InitBucketArgs":
        os.environ["FAKE_AK2"] = "ak"
        os.environ["FAKE_SK2"] = "sk"
        return TestS3InitBucketArgs()

    def test_init_bucket_applies_deny_policy_on_every_branch(self) -> None:
        """Covers all three cmd_init_bucket branches: newly created, already-locked, and
        already-unlocked -- the Deny policy must be (re)applied on every one of them."""
        for lock_state, head_bucket_exists in (
            (None, False),       # bucket does not exist yet -> created fresh
            ("Enabled", True),   # already exists, already locked
            ("Disabled", True),  # already exists, NOT locked (warning path)
        ):
            with self.subTest(lock_state=lock_state, exists=head_bucket_exists):
                args = self._init_bucket_args()
                client = s3_objlock._client_from_args(args)
                client.head_bucket = lambda b, e=head_bucket_exists: e  # type: ignore[method-assign]
                client.get_bucket_object_lock_configuration = (  # type: ignore[method-assign]
                    lambda b, s=lock_state: s
                )
                client.create_bucket_with_lock = lambda b: None  # type: ignore[method-assign]
                client.put_bucket_object_lock_configuration = lambda b, d, m: None  # type: ignore[method-assign]
                policy_calls: list[tuple] = []
                client.put_bucket_policy = lambda b, p: policy_calls.append((b, p))  # type: ignore[method-assign]
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), unittest.mock.patch.object(
                    s3_objlock, "_client_from_args", return_value=client
                ):
                    rc = s3_objlock.cmd_init_bucket(args)
                self.assertEqual(rc, 0)
                self.assertEqual(len(policy_calls), 1, "the Deny policy must be applied exactly once")


class TestS3InitBucketArgs:
    def __init__(self) -> None:
        self.endpoint = "http://example.invalid"
        self.bucket = "b"
        self.access_key_env = "FAKE_AK2"
        self.secret_key_env = "FAKE_SK2"
        self.retention_days = 7
        self.mode = "COMPLIANCE"
        self.write_identity_name = "backup-writer"


class PutGetBucketPolicyTest(unittest.TestCase):
    """S3Client.put_bucket_policy/get_bucket_policy status handling, no network (same
    `_request`-stubbing convention as GetBucketDefaultRetentionTest)."""

    def _client_with_response(self, status: int, body: str):
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        client._request = lambda *a, **kw: (status, {}, body.encode())  # type: ignore[method-assign]
        return client

    def test_put_bucket_policy_raises_on_failure(self) -> None:
        client = self._client_with_response(403, "AccessDenied")
        with self.assertRaises(s3_objlock.S3Error):
            client.put_bucket_policy("b", b"{}")

    def test_put_bucket_policy_accepts_200_and_204(self) -> None:
        self._client_with_response(200, "").put_bucket_policy("b", b"{}")
        self._client_with_response(204, "").put_bucket_policy("b", b"{}")

    def test_get_bucket_policy_returns_none_when_absent(self) -> None:
        client = self._client_with_response(404, "NoSuchBucketPolicy")
        self.assertIsNone(client.get_bucket_policy("b"))

    def test_get_bucket_policy_returns_body_when_present(self) -> None:
        client = self._client_with_response(200, '{"Version":"2012-10-17"}')
        self.assertEqual(client.get_bucket_policy("b"), '{"Version":"2012-10-17"}')

    def test_get_bucket_policy_raises_on_other_errors(self) -> None:
        client = self._client_with_response(500, "boom")
        with self.assertRaises(s3_objlock.S3Error):
            client.get_bucket_policy("b")


class _FakeExpiredLockAdminClient:
    """Test-setup-only fake: write_object + put_object_retention, same subset
    `_verify_expired_lock_deletable` actually calls on its admin client."""

    def __init__(self, put_object_retention_status: int = 200, put_object_raises: bool = False):
        self.put_object_retention_status = put_object_retention_status
        self.put_object_raises = put_object_raises

    def put_object(self, bucket: str, key: str, data: bytes) -> str:
        if self.put_object_raises:
            raise s3_objlock.S3Error(500, "could not write")
        return "admin-version-1"

    def put_object_retention(self, bucket: str, key: str, version_id: str, mode: str,
                              retain_until_iso: str) -> tuple[int, str]:
        return self.put_object_retention_status, "ok" if self.put_object_retention_status == 200 else "denied"


class _FakeExpiredLockWriteClient:
    """Test-subject fake: only `delete_object` matters -- the one call
    `_verify_expired_lock_deletable` actually evaluates."""

    def __init__(self, delete_responses: list[tuple[int, str]]):
        self.delete_responses = list(delete_responses)

    def delete_object(self, bucket: str, key: str, version_id: str) -> tuple[int, str]:
        return self.delete_responses.pop(0)


class VerifyExpiredLockDeletableTest(unittest.TestCase):
    """16a-s3-auth fix round 1 (DA-16a-s3-auth-2): no network, no real wait -- `time.sleep` is
    patched to a no-op so this proves the DECISION LOGIC (refused while in force, allowed once
    expired) instantly. The real timed proof against a throwaway SeaweedFS container is
    documented in docs/BACKUP_RESTORE.md '16a-s3-auth fix round 1'."""

    def _run(self, write_client, admin_client):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), unittest.mock.patch.object(s3_objlock.time, "sleep"):
            rc = s3_objlock._verify_expired_lock_deletable(
                write_client, admin_client, "bucket", "expirytest/", "COMPLIANCE", 1
            )
        return rc, buf.getvalue()

    def test_refused_then_allowed_passes(self) -> None:
        write_client = _FakeExpiredLockWriteClient([(403, "refused"), (204, "deleted")])
        rc, out = self._run(write_client, _FakeExpiredLockAdminClient())
        self.assertEqual(rc, 0)
        self.assertIn("verify-expired-lock-deletable: PASS", out)

    def test_delete_succeeding_while_in_force_fails(self) -> None:
        write_client = _FakeExpiredLockWriteClient([(204, "deleted!")])
        rc, out = self._run(write_client, _FakeExpiredLockAdminClient())
        self.assertEqual(rc, 1)
        self.assertIn("SUCCEEDED while the retention was still in the future", out)

    def test_still_refused_after_expiry_fails(self) -> None:
        write_client = _FakeExpiredLockWriteClient([(403, "refused"), (403, "still refused")])
        rc, out = self._run(write_client, _FakeExpiredLockAdminClient())
        self.assertEqual(rc, 1)
        self.assertIn("STILL refused", out)
        self.assertIn("DA-16a-s3-auth-2", out)

    def test_setup_put_object_retention_failure_fails(self) -> None:
        write_client = _FakeExpiredLockWriteClient([])
        admin_client = _FakeExpiredLockAdminClient(put_object_retention_status=403)
        rc, out = self._run(write_client, admin_client)
        self.assertEqual(rc, 1)
        self.assertIn("could not set the object's own retention", out)

    def test_setup_put_object_failure_fails(self) -> None:
        write_client = _FakeExpiredLockWriteClient([])
        admin_client = _FakeExpiredLockAdminClient(put_object_raises=True)
        rc, out = self._run(write_client, admin_client)
        self.assertEqual(rc, 1)
        self.assertIn("could not write the test object", out)


class _FakeBucketConfigWriteClient:
    """Every bucket-config call denied (403) by default -- the correct/expected outcome for the
    write identity."""

    def __init__(self, **overrides):
        self.responses = {
            "lock_cfg": (403, "denied"),
            "versioning": (403, "denied"),
            "delete_bucket": (403, "denied"),
            "put_policy": s3_objlock.S3Error(403, "denied"),
            "delete_policy": (403, "denied"),
        }
        self.responses.update(overrides)

    def put_bucket_object_lock_configuration_raw(self, bucket, xml_body):
        return self.responses["lock_cfg"]

    def put_bucket_versioning(self, bucket, status_value):
        return self.responses["versioning"]

    def delete_bucket(self, bucket):
        return self.responses["delete_bucket"]

    def put_bucket_policy(self, bucket, policy_json):
        r = self.responses["put_policy"]
        if isinstance(r, BaseException):
            raise r

    def _request(self, method, path, query, body, headers):
        status, msg = self.responses["delete_policy"]
        return status, {}, msg.encode()


class _FakeBucketConfigAdminClient:
    """Every bucket-config call allowed (200) by default -- the correct/expected outcome for the
    admin identity (never named in the Deny policy)."""

    def __init__(self, **overrides):
        self.responses = {"versioning": (200, "ok"), "lock_cfg": (200, "ok")}
        self.responses.update(overrides)
        self.policy_calls: list[tuple] = []

    def put_bucket_versioning(self, bucket, status_value):
        return self.responses["versioning"]

    def put_bucket_object_lock_configuration_raw(self, bucket, xml_body):
        return self.responses["lock_cfg"]

    def put_bucket_policy(self, bucket, policy_json):
        self.policy_calls.append((bucket, policy_json))


class VerifyBucketConfigDeniedTest(unittest.TestCase):
    """16a-s3-auth fix round 1 (DA-16a-s3-auth-3): no network -- proves the decision logic (write
    identity denied, admin identity allowed and heals) against fake clients. The real live proof
    (both identities against the same bucket/policy) is in docs/BACKUP_RESTORE.md '16a-s3-auth
    fix round 1'."""

    def _run(self, write_client, admin_client):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = s3_objlock._verify_bucket_config_denied(
                write_client, admin_client, "bucket", "backup-writer", 7, "COMPLIANCE"
            )
        return rc, buf.getvalue()

    def test_write_denied_admin_allowed_passes(self) -> None:
        admin_client = _FakeBucketConfigAdminClient()
        rc, out = self._run(_FakeBucketConfigWriteClient(), admin_client)
        self.assertEqual(rc, 0)
        self.assertIn("verify-bucket-config-denied: PASS", out)
        self.assertEqual(len(admin_client.policy_calls), 1, "admin must re-apply (heal) the Deny policy")

    def test_write_allowed_on_one_action_fails(self) -> None:
        write_client = _FakeBucketConfigWriteClient(versioning=(200, "ok"))
        rc, out = self._run(write_client, _FakeBucketConfigAdminClient())
        self.assertEqual(rc, 1)
        self.assertIn("write identity was ALLOWED to PutBucketVersioning", out)

    def test_admin_denied_lock_config_fails(self) -> None:
        admin_client = _FakeBucketConfigAdminClient(lock_cfg=(403, "denied"))
        rc, out = self._run(_FakeBucketConfigWriteClient(), admin_client)
        self.assertEqual(rc, 1)
        self.assertIn("admin identity was DENIED PutBucketObjectLockConfiguration", out)

    def test_admin_denied_by_policy_on_versioning_fails(self) -> None:
        # A 409 (InvalidBucketState, object-lock buckets refuse Suspended for EVERYONE) must NOT
        # be treated as a policy denial; only a 403 should fail this check.
        admin_client = _FakeBucketConfigAdminClient(versioning=(409, "InvalidBucketState"))
        rc, out = self._run(_FakeBucketConfigWriteClient(), admin_client)
        self.assertEqual(rc, 0)
        self.assertIn("not refused BY THE POLICY (HTTP 409)", out)

    def test_admin_denied_versioning_by_policy_fails(self) -> None:
        admin_client = _FakeBucketConfigAdminClient(versioning=(403, "denied"))
        rc, out = self._run(_FakeBucketConfigWriteClient(), admin_client)
        self.assertEqual(rc, 1)
        self.assertIn("admin identity was DENIED (by the policy) PutBucketVersioning", out)


class _FakePlainBucketClient:
    """The lakehouse store's bucket has no Object Lock and no Deny policy -- a much
    smaller surface than the backup store's init-bucket. Records whether create_bucket (plain,
    no lock header) was called."""

    def __init__(self, *, exists: bool = False) -> None:
        self.exists = exists
        self.create_bucket_calls: list[str] = []

    def head_bucket(self, bucket: str) -> bool:
        return self.exists

    def create_bucket(self, bucket: str) -> None:
        self.create_bucket_calls.append(bucket)


class CmdInitPlainBucketTests(unittest.TestCase):
    """cmd_init_plain_bucket: idempotent plain CreateBucket for the lakehouse S3
    store, never the backup store's Object-Lock path."""

    def _run(self, client: _FakePlainBucketClient) -> tuple[int, str]:
        args = unittest.mock.Mock(bucket="lakehouse")
        buf = io.StringIO()
        with unittest.mock.patch.object(s3_objlock, "_client_from_args", return_value=client), \
             contextlib.redirect_stdout(buf):
            rc = s3_objlock.cmd_init_plain_bucket(args)
        return rc, buf.getvalue()

    def test_creates_bucket_when_absent(self) -> None:
        client = _FakePlainBucketClient(exists=False)
        rc, out = self._run(client)
        self.assertEqual(rc, 0)
        self.assertEqual(client.create_bucket_calls, ["lakehouse"])
        self.assertIn("created lakehouse", out)

    def test_idempotent_when_bucket_already_exists(self) -> None:
        client = _FakePlainBucketClient(exists=True)
        rc, out = self._run(client)
        self.assertEqual(rc, 0)
        self.assertEqual(client.create_bucket_calls, [], "must not re-create an existing bucket")
        self.assertIn("already exists", out)


class S3ClientCreateBucketPlainTests(unittest.TestCase):
    """S3Client.create_bucket sends no Object-Lock header -- the one behavioural difference
    from create_bucket_with_lock (the backup store's own method, untouched)."""

    def test_sends_no_object_lock_header(self) -> None:
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        captured: dict = {}

        def fake_request(method, path, query, body, extra_headers):
            captured["method"] = method
            captured["path"] = path
            captured["extra_headers"] = extra_headers
            return 200, {}, b""

        with unittest.mock.patch.object(client, "_request", side_effect=fake_request):
            client.create_bucket("lakehouse")
        self.assertEqual(captured["method"], "PUT")
        self.assertEqual(captured["path"], "/lakehouse")
        self.assertNotIn("x-amz-bucket-object-lock-enabled", captured["extra_headers"])

    def test_raises_on_non_200(self) -> None:
        client = s3_objlock.S3Client("http://example.invalid", "ak", "sk")
        with unittest.mock.patch.object(client, "_request", return_value=(403, {}, b"denied")):
            with self.assertRaises(s3_objlock.S3Error):
                client.create_bucket("lakehouse")


class _FakeMirrorClient:
    """Serves a tiny fixed set of keys/bytes -- no network, no real SeaweedFS."""

    def __init__(self, objects: dict[str, bytes]) -> None:
        self._objects = objects

    def list_prefix(self, bucket: str, prefix: str) -> list[str]:
        return list(self._objects)

    def get_object_plain(self, bucket: str, key: str) -> bytes:
        return self._objects[key]


class CmdMirrorBucketTests(unittest.TestCase):
    """cmd_mirror_bucket (backup inclusion): downloads every object into --dest-dir."""

    def test_copies_every_object_by_key(self) -> None:
        import tempfile

        objects = {"bronze_cwe.parquet": b"parquet-bytes", "_delta_log/0.json": b"{}"}
        with tempfile.TemporaryDirectory() as dest:
            args = unittest.mock.Mock(bucket="lakehouse", dest_dir=f"{dest}/staging")
            client = _FakeMirrorClient(objects)
            buf = io.StringIO()
            with unittest.mock.patch.object(s3_objlock, "_client_from_args", return_value=client), \
                 contextlib.redirect_stdout(buf):
                rc = s3_objlock.cmd_mirror_bucket(args)
            self.assertEqual(rc, 0)
            staged = Path(dest) / "staging"
            self.assertEqual((staged / "bronze_cwe.parquet").read_bytes(), b"parquet-bytes")
            self.assertEqual((staged / "_delta_log" / "0.json").read_bytes(), b"{}")
            self.assertIn("copied 2 object(s)", buf.getvalue())

    def test_refuses_a_key_that_escapes_dest_dir(self) -> None:
        import tempfile

        objects = {"../../etc/passwd": b"nope"}
        with tempfile.TemporaryDirectory() as dest:
            staging = f"{dest}/staging"
            args = unittest.mock.Mock(bucket="lakehouse", dest_dir=staging)
            client = _FakeMirrorClient(objects)
            with unittest.mock.patch.object(s3_objlock, "_client_from_args", return_value=client):
                with self.assertRaises(s3_objlock.S3Error):
                    s3_objlock.cmd_mirror_bucket(args)
            self.assertFalse((Path(dest) / "etc" / "passwd").exists())


if __name__ == "__main__":
    unittest.main()
