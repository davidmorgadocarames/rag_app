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
    """16a-s3-auth (DEC-146 option A, real): the Deny policy document itself, and that
    `init-bucket` applies it on every branch (new bucket, already-locked, already-unlocked) so
    re-running it also heals a removed/weakened policy."""

    def test_deny_policy_json_shape(self) -> None:
        policy = json.loads(s3_objlock._deny_policy_json("my-bucket"))
        self.assertEqual(policy["Version"], "2012-10-17")
        statement = policy["Statement"][0]
        self.assertEqual(statement["Effect"], "Deny")
        self.assertEqual(
            set(statement["Action"]),
            {
                "s3:DeleteObject",
                "s3:PutBucketObjectLockConfiguration",
                "s3:PutBucketVersioning",
                "s3:DeleteBucket",
            },
        )
        self.assertEqual(
            set(statement["Resource"]),
            {"arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket/*"},
        )

    def test_apply_deny_policy_calls_put_bucket_policy(self) -> None:
        calls: list[tuple] = []

        class _FakeClient:
            def put_bucket_policy(self, bucket: str, policy_json: bytes) -> None:
                calls.append((bucket, policy_json))

        s3_objlock._apply_deny_policy(_FakeClient(), "my-bucket")  # type: ignore[arg-type]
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


if __name__ == "__main__":
    unittest.main()
