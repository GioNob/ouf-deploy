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
    def test_waiting_dual_renews_other_leaf_with_previous_issuer(self):
        self.simulate()
        def trust(folder, role, mode):
            if role == "mcp" and mode == "stage":
                raise ca.flow.MissingAck
        self.trust.side_effect = trust
        self.cycle()
        self.assertEqual(self.state()["phase"], ca.DUAL)
        with patch.object(manager, "transition", side_effect=self.renew) as renewal:
            manager.cycle(self.table, self.home, "udp", now=1)
            renewal.assert_called_once()
            self.assertEqual(renewal.call_args.args[0]["signer"], self.pin)
        self.assertEqual(self.state()["phase"], ca.DUAL)

    def test_clock_correction_releases_real_wait(self):
        self.simulate()
        self.trust.side_effect = OSError
        self.cycle(50*ca.DAY)
        self.trust.side_effect = None
        self.cycle(1)
        self.cycle(2)
        self.assertEqual(self.state()["phase"], ca.HOLD)
        self.assertLess(self.state()["until"], 101*ca.DAY)

    def test_dual_replies_cannot_be_collected_across_reboots(self):
        self.simulate()
        absent = "udp"
        def trust(folder, role, mode):
            if mode == "stage" and role == absent:
                raise ca.flow.MissingAck
        self.trust.side_effect = trust
        self.cycle()
        absent = "mcp"
        self.cycle(self.state()["retry"])
        self.assertEqual(self.state()["phase"], ca.DUAL)
        self.target.publish.assert_not_called()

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

    def mount_fixture(self):
        from tools.module_release import frame_spec, install_operation, public_output
        from tools.platform_restart import identity
        from tools.site_profile import d213
        from scripts.a5 import sito_freddo as cold
        root = self.home
        binds = []
        pins = {"ca.pem":self.pin, "truststore":ca.digest(b"old")}
        (root/"truststore").write_bytes(b"old")
        site = dict(root=str(root), files=pins, iamHost="iam", iamPort=443, realm="site",
                    domain="lab", gatewayPort=443, audience="app")
        d213.application(site, "semantic", dict(port=8443), root, binds)
        for b in binds:
            Path(b["source"]).touch(exist_ok=True)
        section = dict(binds=binds, bindRoots=[str(root)], user="1000", failedName="failed")
        profile = dict(module="semantic", generation={}, install=section, journal=str(root), networks={})
        key = root/"fingerprint"
        key.touch(mode=0o600)
        key.write_bytes(b"k"*32)
        policy = dict(modules=dict(semantic=profile), fingerprintKeyFile=str(key))
        # Substitute only the Linux descriptor walk. Hash and check the actual files.
        from unittest.mock import Mock
        fs = Mock(O_DIRECTORY=0, O_NOFOLLOW=0, O_RDONLY=os.O_RDONLY, O_NONBLOCK=0,
                  fstat=os.fstat, read=os.read, close=os.close)
        fs.open.side_effect = lambda name, *a, **k: os.open(root/name if name != "/" else key, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        if os.name != "posix":
            def unix(info):
                return Mock(wraps=info, **{"st_"+k:getattr(info,"st_"+k) for k in ("dev","ino","uid","gid","ctime_ns","nlink")},
                            st_mode=info.st_mode & ~0o022)
            fs.fstat = lambda fd: unix(os.fstat(fd))
            original = Path.lstat
            self.enterContext(patch.object(Path, "lstat", lambda p: unix(original(p))))
        self.enterContext(patch.object(frame_spec, "os", fs))
        self.enterContext(patch.object(frame_spec, "path", lambda name: Path("/"+Path(name).name)))
        self.enterContext(patch.object(frame_spec, "bind_shape", return_value={"ReadOnly":True}))
        self.enterContext(patch.object(frame_spec, "bind_owners", return_value={root.stat().st_uid}))
        self.enterContext(patch.object(identity, "EXECUTOR", root))
        self.enterContext(patch.object(identity, "custody"))
        self.enterContext(patch.object(identity, "TLS_STATE", root, create=True))
        with public_output.scope(profile, key_path=key):
            public_output.begin(profile, {}, {})
            facts = [install_operation.public_pin(b, frame_spec.bind_facts(b, [], profile=profile)[1]) for b in binds]
            plan = dict(operation="module-install", module="semantic", **public_output.run_fields(),
                        profileSha256=public_output.binding("profile", profile),
                        preconditions=dict(bindCustody=facts, networks={}))
        stamp = identity.digest(plan)
        (root/stamp).mkdir()
        adapters.save(root/stamp/"plan.json", plan)
        (root/"state").mkdir()
        adapters.save(root/"state/module-semantic.installed", dict(planSha256=stamp))
        mounts = [dict(Source=b["source"], Destination=b["target"], Type="bind", RW=False) for b in binds]
        def boot():
            identity.history.install_materials(profile, plan, stamp, "cid", mounts, {}, physical=identity.installed_mounts)
        boot()
        cold.module_mounts(policy, [root])
        self.table["inventory"]["generation"] = "test"
        adapters.save(root/"machine.json", dict(generation="test", files=pins, root=str(root)))
        adapters.save(root/"tls.json", self.table)
        (root/"journal").mkdir()
        adapters.save(root/"journal/servizi.json", dict(done=dict(certificati=ca.digest((root/"tls.json").read_bytes()))))
        return boot, policy

    def test_interrupted_mounts(self):
        from itertools import product
        from tools.cert_autorenew import trust, model
        from tools.platform_restart import identity
        from scripts.a5 import sito_freddo as cold
        root = self.home
        old, new, fresh = [b"-----BEGIN CERTIFICATE-----\n"+v+b"\n-----END CERTIFICATE-----\n"
                           for v in (b"YQ==", b"Yg==", b"Yw==")]
        self.pin = self.table["inventory"]["caSha256"] = ca.digest(old)
        (root/"ca.pem").write_bytes(old)
        boot, policy = self.mount_fixture()
        folder = root/"ouf-test-tls"
        folder.mkdir()
        (folder/"previous.pem").write_bytes(old)
        (folder/(ca.digest(new)+".pem")).write_bytes(new)
        dual = old+new
        tx = dict(role="ca", binding=ca.binding(self.table), old=self.pin, new=ca.digest(new), dual=ca.digest(dual))
        prior = dict(role="ca", binding=tx["binding"], old=self.pin, expired=[tx["new"]], priorPins=[tx["dual"]])
        next_tx = dict(prior, new=ca.digest(fresh), dual=ca.digest(dual+fresh))
        entries = self.enterContext(patch.object(trust, "store_entries"))
        for phase, state, start, end in (
                (ca.TRUST, tx, old, dual), (ca.REMOVE, tx, dual, new), (ca.UNDO, tx, dual, old),
                (model.REPLACE, tx, dual, new), (ca.CREATE, prior, dual, new), (ca.PRODUCE, next_tx, dual, new),
                (ca.TRUST, next_tx, dual, dual+fresh)):
            (folder/"successor.pem").write_bytes(fresh if state is next_tx else new)
            log = dict(items=dict(ca=dict(state, phase=phase, sealed=phase in (ca.REMOVE, model.REPLACE))))
            if start != old:
                log["caSha256"] = ca.digest(start)
            adapters.save(folder/"giornale.json", log)
            for pem, store in product((start, end), repeat=2):
                with self.subTest(phase=phase, pem=len(pem), store=len(store)):
                    for name, raw in (("ca.pem", pem), ("truststore", store)):
                        mode = (root/name).stat().st_mode
                        adapters.atomic(root/name, raw)
                        (root/name).chmod(mode)  # As trust.replace does.
                    entries.return_value = {ca.digest(k) for raw,k in ((old,b"a"),(new,b"b"),(fresh,b"c")) if raw in store}
                    boot()
                    cold.module_mounts(policy, [root])
                    entries.return_value.add(ca.digest(b"extra"))
                    with self.assertRaises(identity.Held):
                        boot()
            with self.assertRaises(TimeoutError):
                trust.transition(self.table, log, ca.digest(start))
            outside = next(raw for raw in (old, new, fresh) if raw not in (start, end))
            entries.return_value = {ca.digest({old:b"a", new:b"b", fresh:b"c"}[outside])}
            with self.assertRaises(identity.Held):
                boot()
            (root/"ca.pem").write_bytes(outside)
            with self.assertRaises(identity.Held):
                boot()
        (root/"ca.pem").write_bytes(dual)
        entries.return_value = {ca.digest(b"a"), ca.digest(b"b")}
        for field in ("old", "new", "dual", "binding", "priorPins", "expired"):
            log["items"]["ca"] = dict(next_tx, phase=ca.TRUST, **{field:"0"*64})
            adapters.save(folder/"giornale.json", log)
            with self.assertRaises(identity.Held):
                boot()

    def test_rotated_install_mounts(self):
        from tools.cert_autorenew import trust
        from tools.platform_restart import identity
        from scripts.a5 import sito_freddo as cold
        root = self.home
        boot, policy = self.mount_fixture()
        self.simulate()
        create = ca.custody.side_effect
        new = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
        def issue(folder, tx, action):
            create(folder, tx, action)
            if action == "create":
                (folder/"successor.pem").write_bytes(new)
        ca.custody.side_effect = issue
        self.enterContext(patch.object(trust, "update_store", lambda store, *a: trust.replace(store, b"updated")))
        if os.name != "posix":
            self.enterContext(patch.object(os, "fchmod", create=True))
        def deploy(folder, role, mode):
            if role == "root" and mode in ("dual", "new"):
                trust.deploy(self.table, folder, self.state(), dict(role=role, mode=mode))
        self.trust.side_effect = deploy
        self.cycle()
        self.assertEqual(self.cycle(self.state()["until"]), 0)
        entries = self.enterContext(patch.object(trust, "store_entries", return_value={ca.digest(b"a")}))
        journal = root/"ouf-test-tls/giornale.json"
        journal.parent.mkdir()
        with self.assertRaises((identity.history.Held, identity.Held)):
            boot()
        (root/"giornale.json").replace(journal)
        with self.subTest("boot"):
            boot()
        with self.subTest("copy"):
            cold.module_mounts(policy, [root])
        with self.subTest("restore"):
            machine = root/"machine-id"
            machine.write_bytes(b"destination")
            binding = ["a"*64, ca.digest(machine.read_bytes()), []]
            records = cold.module_mounts(policy, [root], destination=binding)
            self.enterContext(patch.object(identity, "MACHINE", machine))
            self.enterContext(patch.object(identity, "RESTORE", root/"restore.json"))
            adapters.save(identity.RESTORE, dict(binding=binding, mounts=records, done=["mounts"]))
            boot()
            cold.module_mounts(policy, [root])
        log = identity.read(journal)
        adapters.save(journal, dict(log, caSha256=self.pin))
        with self.assertRaises(identity.Held):
            boot()
        adapters.save(journal, log)
        entries.return_value.add("extra")
        with self.assertRaises((identity.history.Held, identity.Held)):
            boot()
        entries.return_value.remove("extra")
        (root/"semantic.properties").write_bytes(b"other")
        with self.assertRaises((identity.history.Held, identity.Held)):
            boot()

    def test_peer_already_switched_can_renew_while_other_ack_is_missing(self):
        self.simulate()
        self.target.verify.side_effect = [ca.flow.MissingAck(), None]
        self.cycle()
        self.assertEqual(self.state()["phase"], ca.ACK)
        log = json.loads((self.home/"giornale.json").read_bytes())
        log["items"]["ca"]["completed"]["udp"]["new"] = "due"
        adapters.save(self.home/"giornale.json", log)
        self.target.publish.reset_mock()
        self.target.refresh_expired.side_effect = [True]
        self.target.verify.side_effect = [ca.flow.MissingAck(), None]
        self.cycle(self.state()["retry"])
        self.assertEqual(self.state()["phase"], ca.ACK)
        self.target.publish.assert_called_once_with(False)
        self.assertEqual(self.state()["passed"], ["udp"])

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

    def test_semantic_local_ack_must_confirm_before_retirement(self):
        self.table["rows"]["semantic"] = dict(adapter="internal", authority="ca", certificate="semantic")
        self.simulate()
        self.cycle()
        until = self.state()["until"]
        def prove(folder, table, role, *args):
            if role == "semantic":
                raise TimeoutError
        self.proof.side_effect = prove
        self.assertEqual(self.cycle(until), 75)
        self.assertNotIn(("root", "new"), self.actions)
        self.assertNotIn("finish", self.actions)
        self.proof.side_effect = None
        self.assertEqual(self.cycle(self.state()["retry"]), 0)

    def test_individual_proofs_do_not_authorize_retirement_without_snapshot(self):
        self.simulate()
        self.cycle()
        def missing(folder, role, mode):
            if mode == "quorum":
                raise ca.flow.MissingAck
            self.actions.append((role, mode))
        self.trust.side_effect = missing
        self.cycle(self.state()["until"])
        self.assertEqual(self.proof.call_count, 2)
        self.assertEqual(self.state()["phase"], ca.PROVE)
        self.assertNotIn(("root", "new"), self.actions)
        self.assertNotIn("finish", self.actions)

    def test_long_outage_does_not_read_old_leaves_before_creation(self):
        self.simulate()
        self.end = -ca.DAY
        self.assertEqual(self.cycle(), 75)
        self.assertEqual(self.state()["phase"], ca.HOLD)
        self.assertFalse(self.proof.called)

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

    def test_waiting_for_trust_keeps_all_candidates_staged(self):
        self.simulate()
        self.trust.side_effect = [None, OSError(), None]
        self.assertEqual(self.cycle(), 75)
        state = self.state()
        self.assertEqual(state["phase"], ca.TRUST)
        self.assertEqual(state["passed"], ["root", "udp"])
        self.assertIn("mcp", state["waiting"])
        for role in ("mcp", "udp"):
            self.assertIn((role, "leaf"), self.actions)
            self.assertEqual(state["completed"][role]["signer"], state["new"])

    def test_blocked_trust_does_not_starve_storage(self):
        self.table["inventory"]["storageRoot"] = str(self.home)
        self.table["rows"].update(storage=dict(adapter="storage", days=90, advance=30))
        self.simulate()
        self.trust.side_effect = OSError
        with patch.object(manager, "transition", side_effect=self.renew):
            self.assertEqual(manager.cycle(self.table, self.home, now=0), 75)
        self.assertIn(("storage", "leaf"), self.actions)
        self.assertEqual(self.state()["phase"], ca.TRUST)

    def test_waiting_issuer_does_not_block_another_due_leaf(self):
        self.simulate()
        self.target.issue.side_effect = [OSError(), None, None]
        self.assertEqual(self.cycle(), 75)
        self.assertEqual(self.state()["passed"], ["udp"])
        self.assertEqual(self.state()["phase"], ca.PRODUCE)
        self.assertEqual(self.cycle(900), 75)
        self.assertEqual(self.state()["phase"], ca.HOLD)
        self.assertEqual(self.target.issue.call_count, 3)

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

    def test_plain_readiness_does_not_prove_semantic_trust(self):
        from tools.cert_autorenew import runtime, ack
        table = dict(inventory=dict(docker={}))
        with patch.object(runtime, "sample", side_effect=ack.Reload), \
                patch.object(runtime, "restart_service", side_effect=OSError), \
                patch.object(runtime, "ready", return_value="leaf") as ready:
            with self.assertRaises(OSError):
                runtime.reload_service(table, "semantic")
            ready.assert_not_called()

    def test_gateway_without_upstream_and_already_loaded_mcp_need_no_restart(self):
        from tools.cert_autorenew import runtime
        table = dict(inventory=dict(docker=dict(gateway={}, public={}, mcp=dict(command=[]))),
                     rows=dict(gateway={}))
        with patch.object(runtime, "prepare_clients"), \
                patch.object(runtime, "inspect", side_effect=lambda t, r, **kw: (r, 1, None, {})) as inspect, \
                patch.object(runtime, "docker") as command, patch.object(runtime, "ready"), \
                patch.object(runtime, "publish_listener") as publish, patch.object(runtime, "update_apisix"), \
                patch.object(runtime, "sample", return_value=1), \
                patch.object(runtime, "restart_module") as restart:
            runtime.reload_service(table, "gateway")
            runtime.reload_service(table, "mcp")
            publish.assert_called_once_with(table)
            inspect.assert_called_once_with(table, "public", allow_stopped=True)
            command.assert_not_called()
            restart.assert_not_called()

    def test_rehearsal_uses_timer_and_checks_all_owners(self):
        source = (Path(__file__).parent/"integration/prova_generale.py").read_text("utf8")
        block = source.split("def rotate_authority(")[1].split("def measure(")[0]
        self.assertNotIn("authority.advance(", block)
        self.assertNotIn("certificate_command(", block)
        self.assertIn("ouf-certificati.timer", block)
        self.assertIn("owners = delegates(rows)", block)
        self.assertIn("for k in owners", block)
        self.assertIn("verified_delegates(root, table)", block)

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
        self.renew = leaf
        self.enterContext(patch.object(ca.expiry, "dates", dates))
        self.enterContext(patch.object(ca, "future", return_value=False))
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        self.enterContext(patch.object(ca, "custody", side_effect=key))
        self.trust = self.enterContext(patch.object(ca, "trust", side_effect=trust))
        self.proof = self.enterContext(patch.object(ca, "proof"))
        from unittest.mock import Mock
        self.target = Mock()
        self.enterContext(patch.object(adapters, "Internal"))
        self.target.refresh_expired.return_value = False
        def factory(folder, role, row, inv, child):
            from unittest.mock import Mock
            obj = Mock(wraps=self.target)
            def issue():
                self.actions.append((role,"leaf"))
                self.target.issue()
            obj.issue = issue
            obj.refresh_expired = self.target.refresh_expired
            return obj
        adapters.Internal.side_effect = factory
        self.enterContext(patch.dict(manager.ADAPTERS, internal=adapters.Internal))

    def cycle(self, now=0):
        return manager.cycle(self.table, self.home, "ca", now=now)

    def state(self):
        return json.loads((self.home/"giornale.json").read_bytes())["items"]["ca"]

    def test_stopped_then_stale_then_restarted(self):
        self.simulate()
        self.trust.side_effect = [None, OSError(), None]
        self.assertEqual(self.cycle(), 75)
        self.assertEqual(self.state()["waiting"]["mcp"]["since"], 0)
        self.assertEqual(self.cycle(899), 75)
        self.assertEqual(self.trust.call_count, 3)
        self.trust.side_effect = lambda _, role, mode: self.actions.append((role, mode))
        self.target.verify.side_effect = [OSError(), None, None, None]
        self.assertEqual(self.cycle(900), 75)
        self.assertEqual(self.state()["phase"], ca.ACK)
        self.assertEqual(self.state()["passed"], ["udp"])
        self.assertEqual(self.cycle(2700), 75)
        tx = self.state()
        self.assertEqual(tx["phase"], ca.HOLD, (tx.get("reason"), tx.get("waiting")))
        self.assertEqual(self.target.verify.call_count, 4)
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
        def fail_removal(folder, role, mode):
            if mode == "new":
                raise OSError
        self.trust.side_effect = fail_removal
        self.assertEqual(self.cycle(tx["until"]), 75)
        self.assertEqual(self.state()["phase"], ca.REMOVE)
        self.assertNotIn("finish", self.actions)
        with self.assertRaises(ValueError):
            manager.cycle(self.table, self.home, "ca", returning=True, now=tx["until"])
        self.assertNotIn("revert", self.actions)

    def test_spent_successor_is_replaced_before_any_retirement(self):
        self.simulate()
        self.cycle()
        tx = self.state()
        future = tx["end"]+1
        def issue(folder, state, action):
            self.actions.append(action)
            if action == "create":
                (folder/"successor.pem").write_bytes(b"fresh")
        with patch.object(ca, "custody", issue), patch.object(ca.expiry, "dates",
                  side_effect=lambda *a, **k: iter([future+365*ca.DAY])):
            self.assertEqual(self.cycle(future), 75)
        resumed = self.state()
        self.assertEqual(resumed["phase"], ca.HOLD)
        self.assertEqual(resumed["expired"], [tx["new"]])
        self.assertTrue(resumed["forwardOnly"])
        self.assertNotEqual(resumed["new"], tx["new"])
        self.assertNotIn("finish", self.actions)
        self.assertIn(b"new", ca.bundle(self.home, resumed))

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
            key = tx["phase"], tuple(tx.get("passed", ())), len(tx["completed"])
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
        self.assertLess(self.actions.index(("udp", "leaf")), self.actions.index(("udp", "dual")))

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

    def test_slow_ca_issue_after_scheduler_sample(self):
        # OpenSSL signs at wall time. Force notBefore past the next two
        # scheduler samples without sleeping or changing certificate validity.
        self.rollover_fixture(rollback=True, scheduler_lag=10)

    def test_real_rollover_and_next_ordinary_issue(self):
        self.rollover_fixture(rollback=False)

    def rollover_fixture(self, rollback, scheduler_lag=0):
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
                if job["role"] == "root" and job["mode"] != "quorum":
                    new = (self.home/"successor.pem").read_bytes()
                    old = (self.home/"previous.pem").read_bytes()
                    chain.write_bytes(dict(dual=old.rstrip()+b"\n"+new, new=new, old=old)[job["mode"]])
            else:
                self.assertEqual(cmd[-1], "ouf-tls@mcp.service")
        self.enterContext(patch.object(adapters.Internal, "__init__", local))
        self.enterContext(patch.object(adapters.Internal, "probe_path", return_value="probe"))
        self.enterContext(patch.object(adapters, "run", run))
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        now = time.time() - scheduler_lag
        self.assertEqual(manager.cycle(self.table, self.home, now=now), 75)
        tx = self.state()
        self.assertEqual(tx["phase"], ca.HOLD, tx.get("waiting"))
        if scheduler_lag:
            self.assertTrue(identity.future(self.home/"successor.pem", now+2))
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
        with patch.object(ca.common, "overlap_time", return_value=tx["until"]):
            self.assertEqual(self.cycle(now+2), 0)
        self.assertEqual(ca.digest(chain.read_bytes()), tx["new"])
        self.assertEqual(manager.cycle(self.table, self.home, "mcp", now=now+3), 0)
        self.assertNotEqual(identity.validate(row, *paths), tx["completed"]["mcp"]["new"])
