import os
import runpy
import shutil
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
OPENSSL = shutil.which("openssl")


@unittest.skipUnless(OPENSSL, "OpenSSL is required for synthetic certificates")
class SeaweedFSStageRenewal(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        self.state = root / "state"
        self.tls = root / "tls"
        self.state.mkdir(mode=0o700)
        self.tls.mkdir()
        script = runpy.run_path(str(ROOT / "scripts/stage-seaweedfs-cert-renewal.py"))
        self.stage = script["stage"]
        self.env = self.stage.__globals__
        self.held = script["Held"]
        self.reader = runpy.run_path(str(ROOT / "scripts/read-certificate-expiry.py"))
        self.env["OPENSSL"] = OPENSSL
        self.runtime = {"containerId": "1" * 64, "imageId": "sha256:" + "2" * 64}
        self.env["binding"] = lambda _: self.runtime
        if os.name == "nt":
            # Use real issuance and files. POSIX locking and durability stay
            # covered only when this fixture runs on Linux.
            self.env["locked_state"] = lambda _: nullcontext()
            self.env["sync_path"] = lambda *_: None
        with patch.dict(self.env, CA_DAYS=2, LEAF_DAYS=1):
            self.env["issue"](self.tls, None)

    def run_stage(self):
        return self.stage(self.tls, self.state, self.reader)

    def test_rollover_stages_privately_and_deduplicates_before_approval(self):
        original = (self.tls / "server.pem").read_bytes()
        first, code = self.run_stage()
        self.assertEqual((first["status"], code), ("PENDING_APPROVAL", 1))
        self.assertTrue(first["caRotation"])
        self.assertNotEqual(first["current"]["ca"]["sha256"], first["candidate"]["ca"]["sha256"])
        self.assertEqual((self.tls / "server.pem").read_bytes(), original)
        with patch.dict(self.env, issue=lambda *_: self.fail("duplicate issuance")):
            second, _ = self.run_stage()
        self.assertEqual(first["candidateSha256"], second["candidateSha256"])
        self.runtime = {**self.runtime, "containerId": "3" * 64}
        with self.assertRaisesRegex(self.held, "STAGED_CANDIDATE_RECONCILIATION_REQUIRED"):
            self.run_stage()

    def test_renew_only_leaf_when_the_selected_ca_has_enough_life(self):
        first, _ = self.run_stage()
        issuer = self.state / first["candidateId"]
        with patch.dict(self.env, LEAF_DAYS=1):
            self.env["issue"](self.tls, issuer)
        next_report, code = self.run_stage()
        self.assertEqual(code, 1)
        self.assertFalse(next_report["caRotation"])
        self.assertEqual(next_report["current"]["ca"]["sha256"], next_report["candidate"]["ca"]["sha256"])
        self.assertNotEqual(next_report["current"]["server"]["sha256"], next_report["candidate"]["server"]["sha256"])
        self.assertFalse((self.state / next_report["candidateId"] / "ca.key").exists())

    def test_interruption_preserves_partial_and_stops_before_reissue(self):
        def held(*_):
            raise self.held("FIXTURE_ISSUER_FAILURE")

        with patch.dict(self.env, issue=held):
            with self.assertRaisesRegex(self.held, "FIXTURE_ISSUER_FAILURE"):
                self.run_stage()
        self.assertEqual(len(list(self.state.glob(".pending-*"))), 1)
        with self.assertRaisesRegex(self.held, "PRIVATE_STAGING_INTERRUPTED"):
            self.run_stage()

    def test_expired_current_pair_can_still_stage_a_successor(self):
        after_expiry = time.time() + 3 * self.env["DAY"]
        with patch.object(time, "time", return_value=after_expiry):
            report, code = self.run_stage()
        self.assertEqual(code, 1)
        self.assertEqual(report["current"]["ca"]["status"], "EXPIRED")
        self.assertEqual(report["current"]["server"]["status"], "EXPIRED")
        self.assertTrue(report["caRotation"])


if __name__ == "__main__":
    unittest.main()
