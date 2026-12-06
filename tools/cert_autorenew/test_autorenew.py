import os
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import certs
import java_tls
import main
import probes
import site_profile as site
from common import Held


NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
OPENSSL = shutil.which("openssl")


def observation(leaf, ca):
    return "a" * 64, NOW + timedelta(days=leaf), NOW + timedelta(days=ca)


class ProbeCompilerTest(unittest.TestCase):
    def test_compiles_only_in_the_attested_client_image_and_checks_java_8_header(self):
        row = dict(image="sha256:" + "a" * 64, uid=10003, java="/opt/java/openjdk/bin/java")
        probe = b"source"
        java8 = bytes.fromhex("cafebabe00000034") + b"class"
        java21 = bytes.fromhex("cafebabe00000041") + b"class"
        with TemporaryDirectory() as tmp:
            code = Path(tmp)
            profile = code / "site.json"
            (code / "TlsProbe.java").write_bytes(probe)
            with patch.multiple(site, create=True, CLIENTS=[row], configure=Mock(), inspect=Mock()), \
                    patch.object(java_tls, "docker", side_effect=[Mock(stdout=java21), Mock(stdout=java8)]) as docker:
                with self.assertRaisesRegex(Held, "PROBE_JAVA_8_BYTECODE_REQUIRED"):
                    java_tls.compile_probe(profile, code)
                self.assertFalse((code / "TlsProbe.class").exists())
                java_tls.compile_probe(profile, code)
                site.configure.assert_called_with(profile)
                site.inspect.assert_called_with(row)
            self.assertEqual((code / "TlsProbe.class").read_bytes(), java8)
            command = docker.call_args.args
            self.assertEqual(command[:2], ("PROBE_COMPILATION", "run"))
            self.assertIn(row["image"], command)
            self.assertIn("--network=none", command)
            self.assertIn("--pull=never", command)
            self.assertIn("--rm", command)
            self.assertIn("--release 8", command[-3])
            self.assertEqual(command[-1], "/opt/java/openjdk/bin/javac")
            self.assertEqual(docker.call_args.kwargs["data"], probe)


class RenewalTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name).resolve()
        self.pending = self.work / "pending.json"
        self.site = Mock()
        self.site.configure.return_value = "profile"
        self.site.bind_containers.return_value = {"seaweedfs": "id"}
        self.site.LEAF_THRESHOLD, self.site.CA_THRESHOLD = 10, 60
        self.site.WORK = self.work
        self.report = Mock()
        self.result = {}
        self.enterContext(patch.multiple(main, site=self.site, utc_now=lambda: NOW))

    def run_cycle(self, check=False, previous=None):
        return main.run_cycle(self.report, self.result, Path("site.json"), self.pending,
                              previous, check)

    def test_thresholds_use_served_leaf_and_independently_trigger_ca_rotation(self):
        for leaf, ca, expected in ((11, 61, (False, False)), (10, 61, (True, False)),
                                   (11, 60, (True, True)), (10, 60, (True, True))):
            with self.subTest(leaf=leaf, ca=ca):
                self.assertEqual(main.due(observation(leaf, ca), NOW, 10, 60), expected)

    def test_above_threshold_only_reads_served_certificate(self):
        with patch.multiple(main, served=Mock(return_value=observation(11, 61)),
                            preflight=Mock(), change=Mock(), prepare=Mock()):
            self.assertIsNone(self.run_cycle())
            main.preflight.assert_not_called()
            main.prepare.assert_not_called()
            main.change.assert_not_called()
        self.assertEqual(self.result["status"], "OK")

    def test_check_runs_client_acceptance_without_rotating_under_threshold(self):
        with patch.multiple(main, served=Mock(return_value=observation(1, 30)),
                            preflight=Mock(), prepare=Mock(), change=Mock()):
            self.assertIsNone(self.run_cycle(check=True))
            main.preflight.assert_called_once()
            main.prepare.assert_not_called()
            main.change.assert_not_called()
        self.assertFalse(self.pending.exists())

    def test_pending_marker_precedes_mutation_and_is_left_on_failed_return(self):
        selected = observation(10, 61)
        state = {"previous": main.metadata(*selected), "next": {"leafSha256": "other"}}
        marker = Mock()

        def mutate(_ctx, window, files, backup):
            self.assertEqual(files, state)
            self.assertEqual(backup, window / "backup")
            self.assertEqual(marker.call_args.args,
                             (self.pending, dict(runId=window.name, profileSha256="profile",
                                                 containers={"seaweedfs": "id"}, files=state), 0o600))
            return "ROLLBACK_FAILED", "RESTORE_PROBE_FAILED"

        with patch.multiple(main, served=Mock(return_value=selected), preflight=Mock(return_value=state),
                            prepare=Mock(), backups=lambda window, _files: window / "backup",
                            atomic_json=marker, change=mutate):
            self.assertIsNone(self.run_cycle())
            self.assertIs(main.prepare.call_args.args[-1], False)
        self.assertEqual((self.result["status"], self.result["served"]), ("ERRORE", None))

    def test_pending_return_runs_before_served_lookup_and_uses_recorded_identity(self):
        state = {"previous": main.metadata(*observation(10, 61))}
        tx = dict(runId="rotation-abcd1234", profileSha256="profile",
                  containers={"seaweedfs": "recorded"}, files=state)
        window = self.work / tx["runId"]
        with patch.multiple(main, read_json=Mock(return_value=tx), private_dir=Mock(),
                            served=Mock(), restore=Mock(return_value=None)):
            self.assertEqual(self.run_cycle(), window)
            main.served.assert_not_called()
            main.restore.assert_called_once_with(self.report, window, state, window / "backup")
            self.site.bind_containers.assert_called_once_with(tx["containers"])
        self.assertEqual((self.result["status"], self.result["served"]), ("RITORNO", state["previous"]))

    def test_terminal_receipt_finishes_marker_cleanup_without_second_rotation(self):
        tx = dict(runId="rotation-abcd1234", profileSha256="profile")
        previous = dict(runId=tx["runId"], status="RINNOVATO")
        with patch.multiple(main, read_json=Mock(return_value=tx), private_dir=Mock(),
                            served=Mock(), restore=Mock()):
            self.assertEqual(self.run_cycle(previous=previous), self.work / tx["runId"])
            main.served.assert_not_called()
            main.restore.assert_not_called()
        self.assertEqual(self.result, previous)

    def test_served_expiry_comes_from_peer_pem(self):
        ca, leaf = self.work / "ca.pem", self.work / "server.pem"
        issuer = b"-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----\n"
        ca.write_bytes(issuer)
        leaf.write_bytes(b"file")
        date = Mock(side_effect=[(NOW, NOW + timedelta(days=4)), (NOW, NOW + timedelta(days=100))])
        with patch.multiple(site, create=True, TARGETS={"ca.pem": (ca, 1), "server.pem": (leaf, 1)},
                            CLIENTS=[{}]), \
                patch.multiple(probes, route=Mock(return_value=(123, "peer", {})),
                               peer_certificate=Mock(return_value=b"wire"), dates=date,
                               fingerprint=Mock(return_value="a" * 64)):
            self.assertEqual(probes.served(), observation(4, 100))
        self.assertEqual([call.args[0] for call in date.call_args_list], [b"wire", issuer])


@unittest.skipUnless(OPENSSL, "requires OpenSSL")
class IssuanceTest(unittest.TestCase):
    def test_reuses_ca_for_leaf_only_and_rolls_ca_with_a_new_key(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            first, second, third = (root / part for part in ("first", "second", "third"))
            for path in (first, second, third):
                path.mkdir()
            targets = {name: (first / name, 0) for name in ("ca.pem", "issuer.key")}

            def openssl(_label, *args, data=b""):
                return subprocess.run((OPENSSL, *args), input=data, capture_output=True,
                                      check=True, timeout=30, env=dict(os.environ, LC_ALL="C"))

            with patch.multiple(site, create=True, TARGETS=targets, HOST="storage-fixture",
                                CA_NAME="Fixture CA", LEAF_DAYS=30, CA_DAYS=365), \
                    patch.object(certs, "ssl", openssl):
                certs.prepare_pair(first, True)
                certs.prepare_pair(second, False)
                certs.prepare_pair(third, True)
            self.assertEqual((first / "ca.pem").read_bytes(), (second / "ca.pem").read_bytes())
            self.assertFalse((second / "issuer.key").exists())
            self.assertNotEqual((first / "server.pem").read_bytes(), (second / "server.pem").read_bytes())
            self.assertNotEqual((first / "ca.pem").read_bytes(), (third / "ca.pem").read_bytes())
