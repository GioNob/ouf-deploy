"""Offline rotation with real temporary X.509 pairs and no listener."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

import deposit as d


class Deposit(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        work = self.home/"work"
        work.mkdir()
        self.pending = self.home/"pending.json"
        clients = [dict(label=k) for k in ("onboarding", "udp")]
        targets = {name:(self.home/name, 0) for name in
                   ("issuer.key", "ca.pem", "server.pem", "server.key", "udp.p12", "onboarding.p12")}
        self.enterContext(patch.multiple(d.site, create=True, WORK=work, TARGETS=targets, CLIENTS=clients,
                                        SERVER=dict(label="server"), HOST="storage.lab", CA_NAME="Fixture",
                                        CA_DAYS=365, LEAF_DAYS=30, CA_THRESHOLD=90, LEAF_THRESHOLD=10))
        def openssl(label, *args, data=b""):
            return subprocess.run([shutil.which("openssl"), *args], input=data, capture_output=True, check=True)
        self.enterContext(patch.object(d.certs, "ssl", openssl))
        self.live_quorum = d.ack.quorum
        self.quorum = self.enterContext(patch.object(d.ack, "quorum"))
        self.enterContext(patch.multiple(d, sync_dir=Mock(), private_dir=Mock(),
                          atomic_json=lambda path,obj,mode:path.write_text(json.dumps(obj))))
        self.enterContext(patch.multiple(d.rotation, sync_dir=Mock(),
                          frame=lambda p,u,m:[p.stat().st_ino, p.stat().st_size]))
        for name in ("chown", "fchown", "fchmod"):
            self.enterContext(patch.object(os, name, create=True))
        if os.name == "nt":
            self.enterContext(patch.object(os, "fsync"))
        self.enterContext(patch.object(d.site, "inspect", side_effect=AssertionError))
        self.enterContext(patch.object(d.stores, "reconcile", side_effect=lambda *a:a[3].encode()))
        for client in clients:
            (self.home/(client["label"]+".p12")).write_bytes(b"old")
        d.certs.prepare_pair(self.home, True)
        self.timing = dict(renewCA=True, force=True, retryMinutes=[1,2], authority=dict(overlapDays=31))

    def advance(self):
        result = {}
        d.cycle(Mock(), result, "profile", self.pending, self.timing)
        return result

    def test_storage_observes_both_jvms_and_checks_tls_and_s3(self):
        self.quorum.side_effect = self.live_quorum
        d.site.SERVER.update(destination="/storage", tlsDir="tls", cid="server")
        for client in d.site.CLIENTS:
            client.update(cid=client["label"], trust="/storage/store")
        with patch.object(d.site, "inspect", return_value=(10, {}, {})), \
                patch.object(d.common, "docker"), patch.object(d.ack, "epoch", return_value=1), \
                patch.object(d.change, "java_pids", return_value=[42]) as java, \
                patch.object(d.change, "restart_container", return_value=None) as restart, \
                patch.object(d.probes, "wait_listener", return_value=True), \
                patch.object(d.probes, "tls", return_value=None) as tls, \
                patch.object(d.probes, "get", return_value=None) as get:
            self.assertEqual(self.advance()["caPhase"], d.m.HOLD)
            for check in (get, tls):
                self.assertEqual({call.args[1]["label"] for call in check.call_args_list}, {"udp","onboarding"})
            self.assertTrue(all(call.args[4] is True for call in tls.call_args_list))
            java.return_value = [42, 43]
            with patch.object(d.common, "overlap_time", return_value=float("inf")), self.assertRaises(d.ack.Reload):
                self.advance()
            self.assertTrue(restart.called)
            self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")

    def test_ordinary_interrupted_before_first_issue_promotes_expired_ca(self):
        from datetime import timedelta
        self.timing.update(renewCA=False)
        with patch.object(d, "prepare", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.advance()
        self.assertNotIn("issuer", d.read_json(self.pending))
        end = d.observed()[2]
        with patch.object(d, "utc_now", return_value=end+timedelta(seconds=1)), \
                patch.object(d, "prepare", side_effect=KeyboardInterrupt) as prepare, \
                self.assertRaises(KeyboardInterrupt):
            self.advance()
        self.assertTrue(prepare.call_args.args[1])
        self.assertTrue(d.read_json(self.pending)["authority"])

    def test_power_loss_after_seal_then_refresh_needs_live_ack(self):
        from datetime import timedelta
        with patch.object(d.ack, "confirm"):
            self.advance()
        with patch.object(d.common, "overlap_time", return_value=float("inf")), \
                patch.object(d.ack, "confirm"), patch.object(d.stores, "reconcile", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.advance()
        self.assertEqual(d.read_json(self.pending)["phase"], d.m.REMOVE)
        def probe(role, *args, **kw):
            if role == "storage":
                raise d.flow.MissingAck
        with patch.object(d, "utc_now", return_value=d.utc_now()+timedelta(days=31)), \
                patch.object(d.ack, "confirm", side_effect=probe), self.assertRaises(d.flow.MissingAck):
            self.advance()
        self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")

    def test_changed_process_during_final_s3_checks_keeps_both_anchors(self):
        with patch.object(d.ack, "confirm"):
            self.advance()
            self.quorum.side_effect = d.flow.MissingAck
            with patch.object(d.common, "overlap_time", return_value=float("inf")), \
                    self.assertRaises(d.flow.MissingAck):
                self.advance()
        self.assertEqual(set(self.quorum.call_args.args[0]), {"storage", "udp", "onboarding"})
        self.assertEqual(d.read_json(self.pending)["phase"], d.m.PROVE)
        self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")

    def test_stopped_client_does_not_block_server_renewal(self):
        old = d.observed()[0]
        from datetime import timedelta
        self.enterContext(patch.object(d, "utc_now", return_value=d.utc_now()+timedelta(days=21)))
        def probe(role, *args, **kw):
            if role == "udp":
                raise d.flow.MissingAck
        with patch.object(d.ack, "confirm", side_effect=probe), self.assertRaises(d.flow.MissingAck):
            self.advance()
        tx = d.read_json(self.pending)
        self.assertEqual(tx["phase"], d.m.DUAL)
        self.assertTrue(tx["interim"]["done"])
        self.assertNotEqual(d.observed()[0], old)
        self.assertNotEqual(d.observed()[0], tx["next"])
        d.certs.verify(self.home/"ca.pem", self.home/"server.pem")
        self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")

    def test_delivery_offline_no_retirement_without_all_acks(self):
        before = d.observed()[0]
        def probe(role, *args, **kwargs):
            if role == "storage":
                raise d.flow.MissingAck
        with patch.object(d.ack, "confirm", side_effect=probe), self.assertRaises(d.flow.MissingAck):
            self.advance()
        after = d.observed()[0]
        self.assertNotEqual(before, after)
        self.assertEqual(d.read_json(self.pending)["phase"], d.m.ACK)
        self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")
        with patch.object(d.ack, "confirm"):
            self.assertEqual(self.advance()["caPhase"], d.m.HOLD)
        with patch.object(d.common, "overlap_time", return_value=float("inf")):
            with patch.object(d.ack, "confirm", side_effect=[None, None, d.flow.MissingAck()]), \
                    self.assertRaises(d.flow.MissingAck):
                self.advance()
            self.assertEqual((self.home/"onboarding.p12").read_bytes(), b"dual")
            original_cleanup = shutil.rmtree
            def interrupted(path, *args, **kwargs):
                if Path(path).parent == d.site.WORK:
                    raise OSError
                return original_cleanup(path, *args, **kwargs)
            with patch.object(d.ack, "confirm"), patch.object(d.shutil, "rmtree", side_effect=interrupted), \
                    self.assertRaises(OSError):
                self.advance()
            self.assertEqual(d.read_json(self.pending)["phase"], d.m.DONE)
            with patch.object(d.ack, "confirm", side_effect=AssertionError), patch.object(d, "prepare", side_effect=AssertionError):
                self.assertEqual(self.advance()["caPhase"], d.m.DONE)
        self.assertEqual((self.home/"udp.p12").read_bytes(), b"new")
        self.assertEqual(d.observed()[0], after)
        self.assertEqual(list(d.site.WORK.iterdir()), [])

    def test_ordinary_receipt_after_lost_reply_keeps_issuer(self):
        original = (self.home/"ca.pem").read_bytes()
        self.timing["renewCA"] = False
        with patch.object(d.ack, "confirm", side_effect=d.flow.MissingAck), self.assertRaises(d.flow.MissingAck):
            self.advance()
        tx = d.read_json(self.pending)
        self.assertEqual(tx["phase"], d.m.ACK)
        self.assertFalse((d.site.WORK/tx["runId"]/"backup/issuer.key").exists())
        with patch.object(d.ack, "confirm"), patch.object(d, "prepare", side_effect=AssertionError):
            self.assertEqual(self.advance()["status"], "RINNOVATO")
        self.assertEqual((self.home/"ca.pem").read_bytes(), original)
