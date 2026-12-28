"""Offline D-222. Only the issuer test invokes OpenSSL, on disposable test keys."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.cert_autorenew import adapters, authority as ca, manager, settings


class PowerLoss(BaseException):
    pass


class Authority(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.pin = ca.digest(b"old")
        self.table = dict(inventory=dict(root=str(self.home), caSha256=self.pin),
                          rows=dict(ca=dict(adapter="authority", days=365, advance=120, overlapDays=91),
                                    mcp=dict(adapter="internal", authority="ca", certificate="mcp"),
                                    udp=dict(adapter="internal", authority="ca", certificate="udp")))
        self.config = settings.resolve(self.table["rows"], None)
        self.actions = []
        self.end = 100*ca.DAY
        (self.home/"ca.pem").write_bytes(b"old")

    def test_intervals(self):
        obj = dict(schema="ouf.certificate-settings.v1", author="test", date="2026-01-01T00:00:00Z",
                   defaults={}, rows={})
        for override in (dict(days=90), dict(advance=91), dict(overlapDays=90),
                         dict(overlapDays=True), dict(overlapDays=120)):
            with self.assertRaises(ValueError):
                settings.resolve(self.table["rows"], dict(obj, rows=dict(ca=override)))
        data = dict(days=500, advance=200, overlapDays=135)
        actual = settings.resolve(self.table["rows"], dict(obj, rows=dict(ca=data)))
        self.assertEqual(actual["ca"], self.config["ca"] | data)
        self.assertGreater(ca.deadline(0, 91, self.end), self.end)

    def test_semantic_application_must_confirm_before_retirement(self):
        self.table["rows"]["semantic"] = dict(adapter="internal", authority="ca", certificate="semantic")
        self.simulate()
        self.cycle()
        until = self.state()["until"]
        def deploy(folder, role, mode):
            if mode == "application":
                raise TimeoutError
            self.actions.append((role, mode))
        self.trust.side_effect = deploy
        self.assertEqual(self.cycle(until), 75)
        self.assertNotIn(("root", "new"), self.actions)
        self.assertNotIn("finish", self.actions)
        self.trust.side_effect = None
        self.assertEqual(self.cycle(self.state()["retry"]), 0)

    def test_short_ca_cannot_cover_existing_leaves(self):
        self.simulate()
        self.config["ca"].update(days=32, advance=16, overlapDays=15)
        self.end = 90*ca.DAY
        self.assertEqual(ca.begin(self.table, self.home, {}, self.config, 0, True), {"due": True})
        self.assertFalse((self.home/"previous.pem").exists())

    def test_resume_removal_with_stale_file_bind(self):
        self.simulate()
        self.cycle()
        until = self.state()["until"]
        stale = False
        def deploy(folder, service, mode):
            nonlocal stale
            if service == "root" and mode == "new" and not stale and not self.actions.count("cut"):
                stale = True
                self.actions.append("cut")
                raise PowerLoss
            if service == "mcp":
                stale = False
        def check(*args):
            if stale:
                raise OSError("old mount")
        self.trust.side_effect = deploy
        self.proof.side_effect = check
        with self.assertRaises(PowerLoss):
            self.cycle(until)
        self.assertEqual(self.cycle(until+1), 0)
        self.assertFalse(stale)
        self.assertIn("finish", self.actions)

    def test_waiting_for_trust_keeps_old_signer_available(self):
        self.simulate()
        self.end = 20*ca.DAY
        def dates(path, **kw):
            days = {"ca.pem":115, "successor.pem":365}.get(path.name, 90 if (path.name,"leaf") in self.actions else 20)
            return iter([days*ca.DAY])
        self.enterContext(patch.object(ca.expiry, "dates", dates))
        self.trust.side_effect = [None, None, OSError(), None]
        with patch.object(manager, "validate"), patch.dict(manager.ADAPTERS, internal=adapters.Internal):
            self.assertEqual(manager.cycle(self.table, self.home, now=0), 75)
        self.assertEqual(self.state()["resume"], ca.TRUST)
        self.assertIn(("mcp", "leaf"), self.actions)
        self.assertEqual(self.state()["latest"], 90*ca.DAY)
        state = json.loads((self.home/"giornale.json").read_bytes())["items"]["mcp"]
        self.assertEqual(state["signer"], self.pin)
        self.assertNotIn("activate", self.actions)

    def test_waiting_cannot_shorten_a_still_valid_leaf_on_each_tick(self):
        self.simulate()
        self.end = 19*ca.DAY
        self.trust.side_effect = OSError
        with patch.object(manager, "validate"), patch.dict(manager.ADAPTERS, internal=adapters.Internal):
            self.assertEqual(manager.cycle(self.table, self.home, now=0), 75)
        self.assertNotIn(("mcp", "leaf"), self.actions)

    def test_blocked_trust_does_not_starve_storage(self):
        self.table["rows"].update(storage=dict(adapter="storage", days=90, advance=30))
        self.simulate()
        self.trust.side_effect = OSError
        with patch.object(manager, "validate"), patch.dict(manager.ADAPTERS, storage=adapters.Internal):
            self.assertEqual(manager.cycle(self.table, self.home, now=0), 75)
        self.assertIn(("storage", "leaf"), self.actions)
        self.assertEqual(self.state()["resume"], ca.TRUST)

    def test_waiting_issuer_does_not_block_another_due_leaf(self):
        self.simulate()
        self.cycle()
        log = json.loads((self.home/"giornale.json").read_bytes())
        tx = log["items"]["ca"]
        tx.update(phase=ca.ISSUE, completed={}, child=dict(role="mcp", phase=manager.WAIT, retry=900))
        log["items"].pop("udp")
        adapters.save(self.home/"giornale.json", log)
        self.actions.clear()
        self.end = 20*ca.DAY
        def maintain(state, adapter, checkpoint, *args, **kwargs):
            if state["role"] == "udp":
                self.assertEqual(state["signer"], tx["new"])
                self.assertTrue(state["rollover"])
                state.update(phase=manager.DONE, result="RINNOVATO")
                checkpoint()
        with patch.object(manager, "validate"), patch.dict(manager.ADAPTERS, internal=adapters.Internal), \
                patch.object(manager, "transition", side_effect=maintain):
            self.assertEqual(manager.cycle(self.table, self.home, now=1), 75)
        self.assertIn("udp", self.state()["completed"])
        self.assertEqual(self.state()["child"]["role"], "mcp")
        self.assertEqual(self.state()["phase"], ca.ISSUE)

    def test_ordinary_issue_does_not_replace_ca_rollback(self):
        row = dict(files=[dict(path=name, uid=1) for name in ("server.pem", "server.key")])
        def paths(**kw):
            return adapters.Internal(self.home, "mcp", row, {}, dict(attempt="a", **kw)).old
        self.assertTrue(set(paths()).isdisjoint(paths(rollover=True)))

    def test_repeated_ca_request_accepts_verified_overlap(self):
        tx = dict(attempt="same", renewCA=True, started=0)
        receipt = dict(attempt="same", status="OK", caRenewed=False, caPhase="overlap",
                       completedAt="2026-01-01T00:00:00Z")
        adapter = adapters.Delegate(self.home, "storage", dict(adapter="storage"),
                                    dict(storageRoot=str(self.home)), tx)
        with patch.object(ca.expiry, "fresh", return_value=receipt):
            adapter.verify()
            receipt.pop("caPhase")
            with self.assertRaises(OSError):
                adapter.verify()

    def test_application_challenge_rejects_plain_readiness(self):
        from tools.cert_autorenew import runtime
        with patch.object(runtime.socket, "create_connection"), patch.object(runtime.http.client, "HTTPResponse") as http:
            ctx = http.return_value
            response = ctx.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"status":"UP"}'
            ctx.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = b"leaf"
            expected = dict(challenge="abc", iam="a", gateway="b")
            def probe():
                return runtime.exchange(ctx, ("fixture", 0), "semantic", "semantic",
                                        "/actuator/health/readiness", expected)
            with self.assertRaises(ValueError):
                probe()
            response.headers.get_all.side_effect = lambda name: [expected[name[8:]]]
            self.assertEqual(probe(), ca.digest(b"leaf"))

    def test_gateway_leaf_does_not_restart_public_and_mcp_reloads(self):
        from tools.cert_autorenew import runtime
        table = dict(inventory=dict(docker=dict(gateway={}, public={}, mcp=dict(command=[]))),
                     rows=dict(gateway={}))
        with patch.object(runtime, "inspect", side_effect=lambda t, r: (r, 1, None, {})), \
                patch.object(runtime, "docker") as command, patch.object(runtime, "ready"), \
                patch.object(runtime, "update_apisix"), patch.object(runtime, "restart_module") as restart:
            runtime.reload_service(table, "gateway")
            runtime.reload_service(table, "mcp")
            self.assertFalse(any("public" in call.args for call in command.call_args_list))
            restart.assert_not_called()

    def test_rehearsal_uses_timer_and_checks_all_owners(self):
        source = (Path(__file__).parent/"integration/prova_generale.py").read_text("utf8")
        block = source.split("def rotate_authority(")[1].split("def fail_once")[0]
        self.assertNotIn("authority.advance(", block)
        self.assertNotIn("certificate_command(", block)
        for marker in ("ouf-certificati.timer", "storage", "r3-provider"):
            self.assertIn(marker, block)

    def simulate(self):
        def dates(path, **kw):
            return iter([365*ca.DAY if path.name == "successor.pem" else self.end])
        def key(folder, tx, action):
            self.actions.append(action)
            if action == "create":
                (folder/"successor.pem").write_bytes(b"new")
        def trust(folder, role, mode):
            self.actions.append((role, mode))
        def leaf(tx, adapter, checkpoint, *args, **kwargs):
            self.actions.append((tx["role"], "leaf"))
            tx.update(phase=manager.DONE, result="RINNOVATO")
            checkpoint()
        self.enterContext(patch.object(ca.expiry, "dates", dates))
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        self.enterContext(patch.object(ca, "custody", side_effect=key))
        self.trust = self.enterContext(patch.object(ca, "trust", side_effect=trust))
        self.proof = self.enterContext(patch.object(ca, "proof"))
        self.enterContext(patch.object(manager, "transition", side_effect=leaf))
        self.enterContext(patch.object(adapters, "Internal"))

    def cycle(self, now=0):
        return manager.cycle(self.table, self.home, "ca", now=now)

    def state(self):
        return json.loads((self.home/"giornale.json").read_bytes())["items"]["ca"]

    def test_stopped_then_stale_then_restarted(self):
        self.simulate()
        self.trust.side_effect = [None, OSError()]
        self.assertEqual(self.cycle(), 75)
        self.assertEqual(self.state()["cursor"], 1)
        self.assertEqual(self.cycle(899), 75)
        self.assertEqual(self.trust.call_count, 3)
        self.trust.side_effect = lambda _, role, mode: self.actions.append((role, mode))
        self.proof.side_effect = ValueError()
        self.assertEqual(self.cycle(900), 75)
        self.assertNotIn("activate", self.actions)
        self.proof.side_effect = None
        self.assertEqual(self.cycle(2700), 75)
        tx = self.state()
        self.assertEqual(tx["phase"], ca.HOLD)
        self.assertEqual(self.actions[-3:], ["activate", ("mcp","leaf"), ("udp","leaf")])
        self.assertEqual(self.cycle(tx["until"]-1), 75)
        self.proof.side_effect = [None, OSError()]
        self.assertEqual(self.cycle(tx["until"]), 75)
        self.assertNotIn(("root", "new"), self.actions)
        self.proof.side_effect = None
        self.assertEqual(self.cycle(self.state()["retry"]), 0)
        self.assertEqual(self.actions[-1], "finish")
        self.assertEqual(self.state()["result"], "RINNOVATO")

    def test_no_return_after_retirement_intent(self):
        self.simulate()
        self.cycle()
        tx = self.state()
        self.trust.side_effect = OSError()
        self.assertEqual(self.cycle(tx["until"]), 75)
        self.assertEqual(self.state()["resume"], ca.REMOVE)
        self.assertNotIn("finish", self.actions)
        with self.assertRaises(ValueError):
            manager.cycle(self.table, self.home, "ca", returning=True, now=tx["until"])
        self.assertNotIn("revert", self.actions)

    def test_return_during_overlap(self):
        self.simulate()
        self.cycle()
        self.assertEqual(manager.cycle(self.table, self.home, "ca", returning=True, now=1), 0)
        self.assertEqual(self.state()["result"], "RITORNO")
        self.assertEqual(self.actions[-1], "revert")
        self.assertNotIn("finish", self.actions)

    def test_restart_at_every_boundary(self):
        self.simulate()
        save = manager.save
        cut = set()
        def checkpoint(path, log):
            save(path, log)
            tx = log["items"]["ca"]
            key = tx["phase"], tx["cursor"], len(tx["completed"])
            if key not in cut and tx["phase"] != manager.DONE:
                cut.add(key)
                raise PowerLoss
        with patch.object(manager, "save", checkpoint):
            for _ in range(40):
                try:
                    if self.cycle(self.end+1 if hasattr(self,"held") else 0) == 0:
                        break
                    self.held = True
                except PowerLoss:
                    continue
        self.assertEqual(self.state()["phase"], manager.DONE)
        self.assertEqual(self.actions.count("create"), 1)
        self.assertEqual(self.actions.count("finish"), 1)
        self.assertEqual(self.actions.count(("mcp", "leaf")), 1)
        self.assertLess(self.actions.index(("udp", "dual")), self.actions.index("activate"))

    def local_issuer(self):
        import sys
        self.enterContext(patch.object(sys, "path", sys.path.copy()))
        from tools.cert_autorenew import custody
        def openssl(label, *args, data=b""):
            return subprocess.run([shutil.which("openssl"), *args], input=data, capture_output=True, check=True)
        self.enterContext(patch.object(custody.certs, "ssl", openssl))
        if os.name == "nt":
            self.enterContext(patch.object(custody, "sync_dir"))
            self.enterContext(patch.object(custody, "commit"))
        if os.name == "nt" or os.getuid():
            self.enterContext(patch.object(custody, "private_dir"))
            self.enterContext(patch.object(custody, "check_permissions"))
        return custody

    def test_real_ca_custody_and_replay(self):
        custody = self.local_issuer()
        private = self.home/"private"
        private.mkdir(mode=0o700)
        key = custody.certs.create_authority(private, "Fixture", 365)
        key.chmod(0o600)
        old = self.home/"previous.pem"
        old.write_bytes((private/"ca.pem").read_bytes())
        job = dict(attempt="a"*64, old=ca.digest(old.read_bytes()), days=365)
        for action in ("create", "activate", "finish"):
            for _ in range(2):
                custody.execute(key, self.home, dict(job, action=action))
                if action == "create":
                    new = self.home/"successor.pem"
                    job["new"] = ca.digest(new.read_bytes())
                    self.assertNotEqual(job["new"], job["old"])
                    from tools.semantic_provider_r3 import renewable_tls
                    signature = custody.certs.ssl("continuity", "dgst", "-sha256", "-sign", key,
                                        data=b"ouf.r3.ca.v1\n"+job["new"].encode()).stdout
                    link = dict(prior=old.read_bytes().decode(), next=job["new"], signature=signature.hex())
                    data = dict(phase="dual", current=new.read_bytes().decode(), links=[link])
                    verify = lambda: renewable_tls.continuity(job["old"], data, shutil.which("openssl"))
                    self.assertEqual(verify(), (old.read_bytes(), old.read_bytes(), new.read_bytes()))
                    link["signature"] = bytes(len(signature)).hex()
                    with self.assertRaises(ValueError):
                        verify()
                if action == "activate":
                    self.assertEqual(len(list(private.rglob("old.key"))), 1)
        custody.certs.check_key(new, key)
        self.assertEqual(list(private.rglob("*.key")), [key])


    def test_real_return_after_ordinary_renewal_and_lost_ack(self):
        self.rollover_fixture(rollback=True)

    def test_real_rollover_and_next_ordinary_issue(self):
        self.rollover_fixture(rollback=False)

    def rollover_fixture(self, rollback):
        import time
        custody = self.local_issuer()
        from tools.cert_autorenew import identity, issue
        self.enterContext(patch.object(issue, "sync_dir"))
        if os.name == "nt":
            self.enterContext(patch.object(os, "fsync"))
            self.enterContext(patch.object(adapters, "guard"))
        if os.name == "nt" or os.getuid():
            self.enterContext(patch.object(os, "fchown", create=True))
        private = self.home/"private"
        private.mkdir(mode=0o700)
        key = custody.certs.create_authority(private, "Original", 110)
        key.chmod(0o600)
        chain = self.home/"ca.pem"
        chain.write_bytes((private/"ca.pem").read_bytes())
        pin = ca.digest(chain.read_bytes())
        self.table["inventory"]["caSha256"] = pin
        uri = "spiffe://test/ouf/mcp"
        issue.stage(self.home, private, pin, "initial", "mcp", "mcp.example", uri=uri)
        paths = [self.home/"initial"/n for n in ("server.pem","server.key")]
        for path in paths:
            path.chmod(0o600)
        self.table["rows"].pop("udp")
        row = self.table["rows"]["mcp"]
        row.update(certificate=str(paths[0]), chain=str(chain), uri=uri, names=["mcp.example"],
                   usage=["server", "client"], reload="ouf-tls@mcp.service", verify="gateway",
                   files=[dict(path=str(p), uid=p.stat().st_uid) for p in paths])
        init = adapters.Internal.__init__
        def local(obj, *args):
            init(obj, *args)
            obj.new = [self.home/obj.tx["attempt"]/p.name for p in paths]
        def run(*cmd, **kwargs):
            if cmd[0] == "probe":
                return json.dumps(dict(client="gateway", role="mcp", challenge=cmd[-1], ok=True,
                                       leafSha256=identity.fingerprint(paths[0])))
            if cmd[-1] == "ouf-autorita.service":
                custody.execute(key, self.home, json.loads((self.home/"custody.job").read_bytes()))
            elif cmd[-1] == "ouf-certificati@mcp.service":
                job = json.loads((self.home/"mcp.job").read_bytes())
                signer = self.home/"successor.pem" if "signer" in job else chain
                (private/"ca.pem").write_bytes(signer.read_bytes())
                issue.stage(self.home, private, job.get("signer", job["ca"]), job["attempt"],
                            "mcp", "mcp.example", uri=uri)
            elif cmd[-1] == "ouf-fiducia.service":
                job = json.loads((self.home/"trust.job").read_bytes())
                if job["role"] == "root":
                    new = (self.home/"successor.pem").read_bytes()
                    old = (self.home/"previous.pem").read_bytes()
                    chain.write_bytes(dict(dual=old.rstrip()+b"\n"+new, new=new, old=old)[job["mode"]])
            else:
                self.assertEqual(cmd[-1], "ouf-tls@mcp.service")
        self.enterContext(patch.object(adapters.Internal, "__init__", local))
        self.enterContext(patch.object(adapters.Internal, "probe_path", return_value="probe"))
        self.enterContext(patch.object(adapters, "run", run))
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        now = time.time()
        self.assertEqual(manager.cycle(self.table, self.home, now=now), 75)
        tx = self.state()
        self.assertEqual(tx["phase"], ca.HOLD)
        self.assertEqual(ca.digest(chain.read_bytes()), tx["dual"])
        self.assertEqual(identity.validate(dict(row, chain=self.home/"successor.pem"), *paths),
                         tx["completed"]["mcp"]["new"])
        with self.assertRaises(subprocess.CalledProcessError):
            identity.validate(dict(row, chain=self.home/"previous.pem"), *paths)
        if rollback:
            persist = manager.save
            def interrupted(path, log):
                persist(path, log)
                item = log["items"]["mcp"]
                if item["phase"] == manager.DONE and not item.get("rollover"):
                    raise PowerLoss
            with patch.object(manager, "save", interrupted), self.assertRaises(PowerLoss):
                manager.cycle(self.table, self.home, "mcp", now=now+1)
            self.assertEqual(manager.cycle(self.table, self.home, "ca", returning=True, now=now+2), 0)
            self.assertEqual(self.state()["result"], "RITORNO")
            self.assertEqual(ca.digest(chain.read_bytes()), pin)
            self.assertEqual(identity.validate(row, *paths), tx["completed"]["mcp"]["old"])
            return
        self.assertEqual(self.cycle(tx["until"]), 0)
        self.assertEqual(ca.digest(chain.read_bytes()), tx["new"])
        self.assertEqual(manager.cycle(self.table, self.home, "mcp", now=tx["until"]+1), 0)
        self.assertNotEqual(identity.validate(row, *paths), tx["completed"]["mcp"]["new"])
