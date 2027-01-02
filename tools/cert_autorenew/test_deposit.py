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
import main as job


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

    def test_retirement_lost_process_restores_dual_and_reproves(self):
        self.quorum.side_effect = self.live_quorum
        d.site.SERVER.update(destination="/storage", tlsDir="tls", cid="server")
        for client in d.site.CLIENTS:
            client.update(cid=client["label"], trust="/storage/store")
        stores = [self.home/(c["label"]+".p12") for c in d.site.CLIENTS]
        votes = []
        def epoch(raw, cid, files):
            # The UDP JVM changes between the two observations of verify-single.
            if cid == "udp" and stores[1].read_bytes() == b"new":
                votes.append(cid)
                return len(votes)
            return 1
        with patch.object(d.site, "inspect", return_value=(10, {}, {})), \
                patch.object(d.common, "docker"), patch.object(d.ack, "epoch", side_effect=epoch) as observe, \
                patch.object(d.change, "java_pids", return_value=[42]), \
                patch.object(d.probes, "wait_listener", return_value=True), \
                patch.object(d.probes, "tls", return_value=None), patch.object(d.probes, "get", return_value=None), \
                patch.object(d.common, "overlap_time", return_value=float("inf")):
            self.assertEqual(self.advance()["caPhase"], d.m.HOLD)
            leaf = d.observed()[0]
            with self.assertRaises(d.flow.MissingAck) as error:
                self.advance()
            self.assertEqual([p.read_bytes() for p in stores], [b"dual"]*2)
            self.assertEqual(d.common.storage_reason(error.exception), "STORAGE_VERIFY_SINGLE_UDP_PROCESS")
            self.assertTrue(d.read_json(self.pending)["sealed"])
            observe.side_effect = None
            observe.return_value = 1
            self.assertEqual(self.advance()["caPhase"], d.m.DONE)
            self.assertEqual(d.observed()[0], leaf)
            self.assertEqual([p.read_bytes() for p in stores], [b"new"]*2)

    def test_partial_removal_preserves_current_site_anchor(self):
        with patch.object(d.ack, "confirm"), patch.object(d.common, "overlap_time", return_value=float("inf")):
            self.advance()
            stores = [self.home/(c["label"]+".p12") for c in d.site.CLIENTS]
            for path in stores:
                path.write_bytes(b"site-new dual")
            offline = False
            def edit(store, old, new, mode, extra):
                nonlocal offline
                if mode == "new" and store == stores[1]:
                    offline = True
                if offline:
                    raise OSError("private command")
                return store.read_bytes().split()[0]+b" "+mode.encode()
            with patch.object(d.stores, "reconcile", side_effect=edit), self.assertRaises(OSError):
                self.advance()
            self.assertEqual([p.read_bytes() for p in stores], [b"site-new dual"]*2)

    def test_owner_receipt_identifies_missing_epoch_without_exception_text(self):
        import sys
        from contextlib import nullcontext
        with patch.object(d.ack, "confirm"):
            self.advance()
        timing = dict(self.timing, days=30, advance=10, authority=dict(days=365, advance=90, overlapDays=31),
                      attempt="a"*64, sitePin="b"*64)
        (self.home/"timing").write_text(json.dumps(timing))
        def epoch(row):
            raise FileNotFoundError("private process path")
        with patch.object(d.site, "configure", return_value="profile"), patch.object(d.site, "inspect", epoch), \
                patch.object(d.common, "overlap_time", return_value=float("inf")), \
                patch.multiple(job, STATE=self.home, locked=lambda path:nullcontext(), atomic_json=d.atomic_json,
                               journal=Mock()), patch.object(sys, "argv", ["main.py"]), \
                patch.object(job.signal, "signal"), patch.object(os, "umask"), \
                patch.object(os, "geteuid", create=True, return_value=0), \
                patch.dict(os.environ, CREDENTIALS_DIRECTORY=str(self.home)):
            self.assertEqual(job.main(), 2)
        receipt = job.read_json(self.home/"status.json")
        self.assertEqual(receipt["attempt"], timing["attempt"])
        self.assertEqual(receipt["status"], "ERRORE")
        self.assertEqual(receipt["reason"], "STORAGE_PROVE_STORAGE_PROCESS")
        self.assertNotIn("private", json.dumps(receipt))
        self.assertEqual(d.read_json(self.pending)["phase"], d.m.PROVE)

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
            for probe, code in ((tls, "CLIENT_JSSE"), (get, "CLIENT_S3_GET")):
                probe.return_value = "private detail"
                with patch.object(d.common, "overlap_time", return_value=float("inf")), \
                        self.assertRaises(d.common.Held) as error:
                    self.advance()
                self.assertEqual(d.common.storage_reason(error.exception), "STORAGE_PROVE_ONBOARDING_"+code)
                probe.return_value = None
            java.return_value = [42, 43]
            with patch.object(d.common, "overlap_time", return_value=float("inf")), self.assertRaises(d.ack.Reload):
                self.advance()
            self.assertTrue(restart.called)
            self.assertEqual((self.home/"udp.p12").read_bytes(), b"dual")

    def test_interrupted_single_reloads_dual_before_fresh_quorum(self):
        stores = [self.home/(c["label"]+".p12") for c in d.site.CLIENTS]
        with patch.object(d.ack, "confirm"), patch.object(d.common, "overlap_time", return_value=float("inf")):
            self.advance()
            def interrupted(*args):
                if all(p.read_bytes() == b"new" for p in stores):
                    raise KeyboardInterrupt
            with patch.object(d.ack, "confirm", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
                self.advance()
            self.assertEqual(d.read_json(self.pending)["phase"], d.m.SINGLE)
            self.quorum.side_effect = d.flow.MissingAck
            with self.assertRaises(d.flow.MissingAck):
                self.advance()
            self.assertEqual(d.read_json(self.pending)["phase"], d.m.PROVE)
            self.assertEqual([p.read_bytes() for p in stores], [b"dual"]*2)
            self.quorum.side_effect = None
            self.assertEqual(self.advance()["caPhase"], d.m.DONE)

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
