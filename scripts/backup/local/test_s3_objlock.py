#!/usr/bin/env python3
"""DA-16a-backup-2-r2: unit tests proving `_verify_credential_scope`'s default-retention heal
runs unconditionally whenever a weakening config call was accepted -- on an early `fail` return,
on an unexpected exception, and on a clean pass -- and that a heal failure is reported (non-zero
exit) without overwriting/masking a more specific failure reason that already fired. Pure
stdlib `unittest` + a fake S3 client: no network, no Docker, no real SeaweedFS. This complements,
never replaces, the real end-to-end proof `scripts/gate.sh`'s `backup-drill` /
`k8s-backup-objlock` steps already run against real servers (see docs/BACKUP_RESTORE.md
"Verification evidence -- credential scope").

Run directly: python3 scripts/backup/local/test_s3_objlock.py
"""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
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


if __name__ == "__main__":
    unittest.main()
