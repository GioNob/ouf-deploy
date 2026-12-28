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
