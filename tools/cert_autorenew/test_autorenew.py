import hashlib
import json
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


class ProbeBytecodeTest(unittest.TestCase):
    def setUp(self):
        self.code = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.bytecode = self.code / "TlsProbe.class"
        self.payload = bytes.fromhex("cafebabe00000034") + b"class fixture"
        self.bytecode.write_bytes(self.payload)

    def test_verify_requires_the_pinned_bytes_without_running_a_container(self):
        with patch.object(java_tls, "TLS_PROBE_SHA256", hashlib.sha256(self.payload).hexdigest()), \
                patch.object(java_tls, "docker") as docker:
            self.assertEqual(java_tls.verify_probe(self.code), self.payload)
            self.bytecode.write_bytes(self.payload + b"tampered")
            with self.assertRaisesRegex(Held, "PROBE_SHA256_MISMATCH"):
                java_tls.verify_probe(self.code)
            self.bytecode.unlink()
            with self.assertRaises(FileNotFoundError):
                java_tls.verify_probe(self.code)
            docker.assert_not_called()

    def test_verify_requires_class_magic_and_java_8_even_with_matching_hash(self):
        for header in ("deadbeef00000034", "cafebabe00000041"):
            with self.subTest(header=header):
                payload = bytes.fromhex(header) + self.payload[8:]
                self.bytecode.write_bytes(payload)
                with patch.object(java_tls, "TLS_PROBE_SHA256", hashlib.sha256(payload).hexdigest()), \
                        self.assertRaisesRegex(Held, "PROBE_JAVA_8_BYTECODE_REQUIRED"):
                    java_tls.verify_probe(self.code)

    def test_peer_passes_verified_bytecode_to_client_java(self):
        row = dict(cid="client", java="/opt/java/openjdk/bin/java", trust="/stage/client.p12")
        config, store = {}, self.code / "client.p12"
        proc = self.code / "123"
        tmp = proc / "root/tmp"
        tmp.mkdir(parents=True)

        def execute(*args, **kwargs):
            classpath = args[6]
            self.assertTrue(classpath.startswith("/tmp/ouf-jsse-"))
            self.assertEqual((tmp / Path(classpath).name / "TlsProbe.class").read_bytes(), self.payload)
            self.assertEqual(args, ("JSSE_HANDSHAKE", "exec", row["cid"], row["java"], "-XX:-UsePerfData",
                                    "-cp", classpath, "TlsProbe", "9", row["trust"], "PKCS12",
                                    "storage", "8333", "192.0.2.1"))
            return subprocess.CompletedProcess(args, 0, stdout=b"leaf-hash\n")

        with patch.multiple(site, create=True, HERE=self.code, HOST="storage", PORT=8333), \
                patch.object(java_tls, "TLS_PROBE_SHA256", hashlib.sha256(self.payload).hexdigest()), \
                patch.object(java_tls, "java_process", return_value=(proc, "9")), \
                patch.object(java_tls, "mounted") as mounted, \
                patch.object(java_tls, "docker", side_effect=execute) as docker:
            self.assertEqual(java_tls.java_peer(row, config, "192.0.2.1", store), "leaf-hash")
            mounted.assert_called_once_with(proc.name, row["trust"], store)
            docker.assert_called_once()
        self.assertEqual(list(tmp.iterdir()), [])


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

    def test_retirement_keeps_marker_until_all_issuer_links_are_gone(self):
        marker = self.work/"overlap.json"
        record = dict(runId="rotation-abcd1234", done={})
        window = self.work/record["runId"]
        (window/"backup").mkdir(parents=True)
        for directory in (window, window/"backup"):
            (directory/"issuer.key").write_bytes(b"fixture")
        (window/"ca.pem").write_bytes(b"ca")
        marker.write_text(json.dumps(record))
        self.site.CLIENTS = []
        self.site.TARGETS = {"ca.pem":(window/"ca.pem",0)}
        with patch.multiple(main, preflight=Mock(), served=Mock(), private_dir=Mock(), sync_dir=Mock(),
                            atomic_json=lambda path, data, mode:path.write_text(json.dumps(data))):
            with patch.object(main.shutil, "rmtree", side_effect=OSError), self.assertRaises(OSError):
                main.retire(self.report, marker, record, {}, observation(20, 200))
            self.assertTrue(marker.exists())
            self.assertTrue(json.loads(marker.read_bytes())["cleanup"])
            self.site.bind_containers.return_value = {"seaweedfs":"id"}
            record.update(profileSha256="profile", containers={"seaweedfs":"id"}, until=NOW.timestamp())
            marker.write_text(json.dumps(record))
            main.served.return_value = observation(20, 200)
            self.run_cycle()
            self.assertFalse(window.exists())
            self.assertFalse(marker.exists())

    def test_repeat_authority_runs_acceptance_not_issue(self):
        marker = dict(runId="rotation-abcd1234", profileSha256="profile",
                      containers={"seaweedfs": "id"}, until=NOW.timestamp()+100)
        (self.work/"overlap.json").write_text(json.dumps(marker))
        (self.work/"timing").write_text(json.dumps(dict(force=True, renewCA=True,
             attempt="repeat", days=30, advance=10)))
        with patch.dict(os.environ, CREDENTIALS_DIRECTORY=str(self.work)), \
                patch.multiple(main, served=Mock(return_value=observation(20, 200)),
                               preflight=Mock(), prepare=Mock(side_effect=AssertionError)):
            self.assertIsNone(self.run_cycle())
            main.preflight.assert_called_once()
            self.assertEqual(self.result["caPhase"], "overlap")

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

    def test_no_retirement_before_overlap_or_when_peer_fails(self):
        selected = observation(20, 200)
        marker = self.work/"overlap.json"
        marker.touch()
        overlap = dict(runId="rotation-abcd1234", containers={"seaweedfs":"id"},
                       profileSha256="profile", until=NOW.timestamp()+1)
        with patch.multiple(main, served=Mock(return_value=selected), retire=Mock(), preflight=Mock(),
                            read_json=lambda path: overlap if path == marker else None):
            self.run_cycle()
            main.retire.assert_not_called()
            overlap["until"] = NOW.timestamp()
            main.preflight.side_effect = Held("UNAVAILABLE")
            with self.assertRaises(Held):
                self.run_cycle()
            main.retire.assert_not_called()
            main.preflight.side_effect = None
            self.run_cycle()
            main.retire.assert_called_once()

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
    def test_remember_rotation(self):
        old = dict(status="RITORNO", completedAt=NOW.isoformat())
        main.remember_renewal(None, old)
        with patch.object(main, "read_json", return_value=old):
            result = dict(status="OK")
            main.remember_renewal(None, result)
        self.assertEqual(result["lastRenewal"], "RITORNO")
        self.assertEqual(result["renewalAt"], NOW.isoformat())

    @unittest.skipUnless(os.name == "posix", "Linux issuer and directory fsync")
    def test_internal_stage(self):
        import issue
        from types import SimpleNamespace
        from tools.site_profile import renew
        with TemporaryDirectory() as work:
            root = Path(work)
            authority = SimpleNamespace(P256=True, HOST="test", LEAF_DAYS=90, CA_DAYS=365,
                                        TARGETS={"issuer.key": (None,)}, CA_NAME="Fixture")
            certs.prepare_pair(root, True, profile=authority)
            pin = issue.sha(root / "ca.pem")
            cfg = dict(files={"ca.pem": pin}, access=dict(privateHost="private.example", exchangeHost="api.example",
                       m8Host="batch.example", warningDays=30), modules=dict(mcp=dict(container="mcp")))
            for role in ("gateway", "m8", "mcp", "authorization"):
                state = root / role
                state.mkdir()
                args = (state, root, pin, "a"*64, role, *renew.names(cfg, role))
                first = (state, root, pin, "initial", role, *renew.names(cfg, role))
                uri = "spiffe://test/ouf/" + role
                issue.stage(*first, uri=uri)
                certs.lifetime(state / "initial/server.pem", 90)
                with self.assertRaises(Held):
                    issue.stage(*args, uri=uri, days=120)
                target = state / ("a"*64)
                for cut in (1, 2):
                    with patch.object(issue, "sync_dir", side_effect=[None]*(cut-1)+[InterruptedError()]), \
                            self.assertRaises(InterruptedError):
                        issue.stage(*args, uri=uri)
                    self.assertEqual(target.exists(), cut == 2)
                with patch.object(certs, "prepare_pair", side_effect=AssertionError):
                    certs.lifetime(target / "server.pem", 90)
                    self.assertEqual(issue.stage(*args, uri=uri), certs.fingerprint((target / "server.pem").read_bytes()))
                    with self.assertRaises(Held):
                        issue.stage(*args[:5], "other.example", uri=uri)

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
