"""Custode reale, mandato e giornale A2. Solo host e runtime sono simulati."""
import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.a5 import local_a2, rilascia, services
from tools.module_release import aggiorna

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools/privileged_executor"))
import mandate
import module_operation as executor
import module_receipt
import store
from module_release import contract, history, operation


class Cut(BaseException):
    pass


class Release(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root/"state"
        self.state.mkdir()
        self.work = self.root/"materiali"
        self.work.mkdir(mode=0o700)
        self.log = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.log))
        self.enterContext(contextlib.redirect_stderr(self.log))
        for owner, name in ((store, "sync_dir"), (operation, "sync_dir"),
                            (local_a2.m, "checked_file"), (local_a2.m, "private_directory")):
            self.enterContext(patch.object(owner, name))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda p, **kw: Path(p)))
        self.enterContext(patch.object(module_receipt, "trusted", side_effect=lambda p, **kw: Path(p)))
        self.enterContext(patch.object(module_receipt, "OPENSSL", shutil.which("openssl")))
        self.enterContext(patch.object(module_receipt, "local_binding", side_effect=lambda b, *a: b))
        self.docker = self.enterContext(patch.object(operation, "Docker"))
        self.enterContext(patch.object(mandate, "github_reader", side_effect=AssertionError))
        self.host = Mock(local=True, errors=[], waits=[], root=self.root, live=self.root,
                         c=dict(custodian="anna"), r=dict(custode="anna", ambiente="produzione"),
                         plan="a"*64)
        self.enterContext(patch.object(services, "Host", return_value=self.host))
        self.enterContext(patch.object(services, "private"))
        self.enterContext(patch.object(services, "steps", return_value=("runner","catalogo")))
        self.enterContext(patch.object(local_a2, "locked", side_effect=lambda: contextlib.nullcontext(
            (self.cfg, self.state))))
        self.enterContext(patch.object(rilascia, "root", return_value=True))

    def prepare(self, name="udp", pending=False):
        self.name = name
        key, public = self.root/"key", self.root/"public"
        self.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        self.openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
        import hashlib
        signer = dict(privateKey=str(key), publicKey=dict(path=str(public),
                      sha256=hashlib.sha256(public.read_bytes()).hexdigest()))
        if name == "mcp":
            from test_module_release_mcp import Release as Mcp
            case = Mcp()
            self.addCleanup(case.doCleanups)
            case.setUp()
            self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: Path(path)))
            p, rt = case.p, case.rt
            state = operation.postgres.observed_state(case.db)
            p["migration"].update(mode="dedicated", command=["/usr/local/bin/ouf-mcp", "migrate"],
                                  migrations=[dict(version=v, checksum=c) for v,c,_ in state["history"]],
                                  targetSchemaSha256=contract.digest(state["schema"]))
            p["migration"]["database"]["version"] = 0
            self.enterContext(patch.object(operation.postgres, "admission",
                                           side_effect=lambda *a: contextlib.nullcontext(lambda: None)))
            def worker(profile, engine, directory, receipt):
                proof = {k:receipt[k] for k in ("cid","planSha256","frameSha256")}
                store.save(directory/"maintenance.proof", dict(proof, status="SUCCEEDED"))
            self.enterContext(patch.object(executor, "maintenance_proof", worker))
        else:
            from test_module_release_java import fixture
            from module_release import flyway
            run = subprocess.run
            p, rt, rows, history = self.enterContext(fixture(name))
            sql = subprocess.run
            self.enterContext(patch.object(subprocess, "run", side_effect=lambda cmd, **kw:
                              (run if cmd[0] == module_receipt.OPENSSL else sql)(cmd, **kw)))
            self.enterContext(patch.object(flyway, "inventory", return_value=rows))
            if not pending:
                history.extend(rows[1:])
            p["readiness"]["path"] = "/actuator/health/readiness"
        self.rt = rt
        self.docker.return_value = rt
        self.host.root = Path(p["inbox"]).parent
        ci = p["ci"]
        self.old, self.new = p["oldImage"], ci["imageId"]
        p["readiness"]["functionsPath"] = None
        installed = dict(p, schema="ouf.module-install.v1", ci=dict(ci, imageId=self.old, zipSha256="a"*64),
                         generation=dict(role=name), install=dict(user="10005:10005"),
                         resilience=dict(restart=False, memory=None))
        for field in ("oldImage","retainedName","failedName","fingerprintKeyFile"):
            installed.pop(field, None)
        fingerprint = self.root/"fingerprint"
        fingerprint.touch(mode=0o600)
        fingerprint.write_bytes(b"k"*32)
        base = dict(commit="c"*40, modules={name:installed}, d213Gateway={}, fingerprintKeyFile=str(fingerprint))
        store.save(self.root/"a2.json", base)
        self.host.state = dict(plan=self.host.plan, pending=None,
                               done=dict(runner="locale", catalogo=contract.digest(base)))
        self.cfg = aggiorna.prepare(base, name, ci, signer)
        rt.p = contract.ordinary_release(self.cfg, name)
        self.tx = Path(p["journal"])
        with patch.object(aggiorna,"release_signer",return_value=(signer,signer)), \
                patch("tools.platform_restart.profile.sync_dir"):
            verified = dict(module=name, ci=ci, facts=contract.package(rt.p))
            aggiorna.generate(base, verified, None, self.work)
        self.signature = self.work/"richiesta-firma.ed25519"
        self.openssl("pkeyutl", "-sign", "-rawin", "-inkey", key,
                     "-in", self.work/"richiesta-firma.json", "-out", self.signature)
        for method in ("plan","apply","migrate"):
            setattr(self, method, self.enterContext(patch.object(operation, method, wraps=getattr(operation, method))))

    def openssl(self, *args):
        subprocess.run([module_receipt.OPENSSL, *args], capture_output=True, check=True)

    def call(self, status):
        self.assertEqual(rilascia.main([str(self.work)]), status, self.log.getvalue())
        if status == 75:
            directory, = (p for p in self.state.iterdir() if p.is_dir())
            self.pin = store.read(directory/"plan")["planSha256"]
            if (directory/"apply.result").exists():
                self.second = store.read(directory/"apply.result")["migrationSha256"]

    def approve(self, phase, pin):
        (self.work/("rilascio-"+phase+".sha256")).write_text(pin+"\n")

    def gate(self):
        self.prepare()
        self.call(75)
        for value in (self.name, self.old, self.new, "spring-flyway", "AVAILABLE", self.pin):
            self.assertIn(value, self.log.getvalue())
        self.approve("apply", self.pin)
        self.call(75)
        self.migrate.assert_not_called()
        self.assertIn(self.second, self.log.getvalue())
        self.approve("migrate", self.second)

    def test_flyway_resume_between_phases_and_lost_reply(self):
        self.gate()
        self.call(0)
        self.call(0)
        tip = store.read(self.state/"module-udp.ready")
        self.assertEqual(tip["phase"], "migrate")
        self.assertEqual(store.read(self.state/tip["run"]/"approvals"), ["apply","migrate"])
        self.plan.assert_called_once()
        self.apply.assert_called_once()
        self.migrate.assert_called_once()
        (self.tx/self.pin/"receipt.ed25519").write_bytes(b"x"*64)
        self.call(2)

    def test_mcp_no_migration_after_cut_on_approval(self):
        self.prepare("mcp")
        self.call(75)
        self.approve("apply", self.pin)
        original = store.consume_approval
        def cut(*args):
            original(*args)
            raise Cut
        with patch.object(store, "consume_approval", cut), self.assertRaises(Cut):
            self.call(0)
        self.call(0)
        self.assertEqual(store.read(self.state/"module-mcp.ready")["phase"], "apply")
        self.apply.assert_called_once()
        self.migrate.assert_not_called()

    def test_cut_after_native_ready_before_a2_result(self):
        self.gate()
        def cut(path, *args, **kwargs):
            if path.name == "migrate.result":
                raise Cut
            store.save(path, *args, **kwargs)
        with patch.object(executor, "save", cut), self.assertRaises(Cut):
            self.call(0)
        self.call(0)
        self.migrate.assert_called_once()

    def test_cut_after_review_before_migration(self):
        self.gate()
        self.migrate.side_effect = Cut
        with self.assertRaises(Cut):
            self.call(0)
        self.migrate.side_effect = None
        self.call(0)
        self.assertTrue(self.migrate.call_args.kwargs["recover"])
        self.apply.assert_called_once()

    def test_cut_before_pointer(self):
        self.gate()
        def cut(path, *args, **kwargs):
            if path.name == "module-udp.ready":
                raise Cut
            store.save(path, *args, **kwargs)
        with patch.object(executor, "save", cut), self.assertRaises(Cut):
            self.call(0)
        self.call(0)
        self.migrate.assert_called_once()

    def test_cut_after_gated_before_result(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        def cut(path, *args, **kwargs):
            if path.name == "apply.result":
                raise Cut
            store.save(path, *args, **kwargs)
        with patch.object(executor, "save", cut), self.assertRaises(Cut):
            self.call(75)
        self.call(75)
        self.approve("migrate", self.second)
        self.call(0)
        self.apply.assert_called_once()

    def test_refusal_before_the_service_does_not_lock_the_next_release(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        profile, lock = self.rt.p, self.tx/"udp.lock"
        with patch.object(self.rt, "load", side_effect=contract.Held("LOADED_IMAGE_CHANGED")), \
                patch.object(operation.reviewed, "unlock", side_effect=Cut), self.assertRaises(Cut):
            self.call(2)
        # Even a cut between the receipt and the unlock leaves a lock that the next plan removes.
        self.assertTrue(lock.exists())
        operation.reviewed.retire_untouched(profile)
        self.assertFalse(lock.exists())
        found = executor.reconcile_history(self.state, profile, "udp")
        self.assertEqual((found.problems, found.states[self.pin]), ([], history.CLEAN))
        self.assertNotIn("stop:1", self.rt.events)

    def test_a_touched_service_keeps_the_lock(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        with patch.object(self.rt, "stop", side_effect=Cut), self.assertRaises(Cut):
            self.call(2)
        operation.reviewed.retire_untouched(self.rt.p)
        self.assertTrue((self.tx/"udp.lock").exists())

    def test_native_cuts(self):
        self.prepare()
        self.call(75)
        directory, = self.state.iterdir()
        pin = store.read(directory/"plan")["planSha256"]
        self.approve("apply", pin)
        rt = self.docker.return_value
        def interrupt(owner, method):
            original = getattr(owner, method)
            def cut(*args, **kw):
                original(*args, **kw)
                raise Cut
            with patch.object(owner, method, cut), self.assertRaises(Cut, msg=method):
                self.call(75)
        interrupt(operation.reviewed, "acquire")
        for method in ("stop", "disconnect", "rename", "create", "start"):
            interrupt(rt, method)
        self.call(75)
        self.approve("migrate", store.read(directory/"apply.result")["migrationSha256"])
        interrupt(rt, "signal")
        interrupt(operation.reviewed, "publish_result")
        self.call(0)
        for event in ("stop:1", "create", "gate:2", "signal:2"):
            self.assertEqual(rt.events.count(event), 1)

    def test_pending_ddl_rejected_by_ordinary_release(self):
        self.prepare(pending=True)
        self.call(75)
        self.approve("apply", self.pin)
        self.call(2)
        self.migrate.assert_not_called()
        self.assertNotIn("signal:2", self.rt.events)

    def test_changed_zip_after_plan(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        (self.tx/(self.rt.p["ci"]["zipSha256"]+".zip")).write_bytes(b"changed")
        self.call(2)
        self.apply.assert_not_called()

    def test_changed_migration_vote(self):
        self.gate()
        self.approve("migrate", self.pin)
        self.call(2)
        self.migrate.assert_not_called()

    def test_other_vote(self):
        self.prepare()
        self.call(75)
        self.approve("apply", "0"*64)
        self.call(2)
        local_a2.m.checked_file.assert_called_with(self.work/"rilascio-apply.sha256", mode=0o600)
        self.apply.assert_not_called()

    def test_rollback_is_terminal(self):
        self.gate()
        from test_module_release import OLD
        self.rt.fault = "readiness"
        self.call(2)
        self.call(2)
        self.assertIn("ROLLED_BACK", self.log.getvalue())
        self.assertEqual(self.rt.inspect(self.rt.p["container"])["Id"], OLD)
        self.assertFalse((self.state/"module-udp.ready").exists())
        self.migrate.assert_called_once()

    def test_cut_during_automatic_return(self):
        from test_module_release import OLD
        self.gate()
        self.rt.fault = "readiness"
        original = self.rt.start
        def cut(cid):
            original(cid)
            if cid == OLD:
                raise Cut
        with patch.object(self.rt, "start", cut), self.assertRaises(Cut):
            self.call(0)
        self.call(2)
        self.assertIn("ROLLED_BACK", self.log.getvalue())
        receipt = store.read(self.tx/self.pin/"receipt.json")
        self.assertEqual(receipt["migrationSha256"], self.second)
        self.assertEqual(self.rt.events.count("gate:1"), 1)
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_runner_and_unsigned_denied_before_plan(self):
        self.prepare()
        self.host.local = False
        self.call(2)
        self.host.local = True
        self.signature.unlink()
        self.call(2)
        self.signature.write_bytes(b"x"*64)
        self.call(2)
        self.plan.assert_not_called()

    def test_retry_does_not_consume_again(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        self.apply.side_effect = [dict(status="RETRY", planSha256=self.pin, waiting=True,
                                       reason="PREDECESSOR_NOT_READY")]
        self.call(75)
        self.apply.side_effect = None
        self.call(75)
        self.approve("migrate", self.second)
        self.call(0)

    def test_changed_material(self):
        self.prepare()
        self.call(75)
        self.approve("apply", self.pin)
        (self.work/"candidato.json").write_text("{}")
        self.call(2)
        self.apply.assert_not_called()
