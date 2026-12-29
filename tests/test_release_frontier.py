"""Synthetic A2 journals shared by the four release consumers. No daemon."""
import unittest

import test_accendi_spegni as power_tests
from tools.platform_restart import identity
from tools.platform_restart.profile import Held, canonical


def save(path, value):
    path.write_bytes(canonical(value))


class ReleaseFrontier(unittest.TestCase):
    def prepare(self, module="udp"):
        fixture = self.power = power_tests.PowerTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.module = module
        self.name = "demo-" + module
        self.docker = fixture.docker
        row = self.docker.rows["demo-mcp" if module == "mcp" else "demo-udp"]
        self.row = dict(row, name=self.name)
        self.docker.rows = {self.name: self.row}
        self.root = fixture.executor
        self.state = self.root / "state"
        self.pointer = self.state / f"module-{module}.ready"
        self.docker.cfg = dict(dockerSocket="/fixture")
        fixture.modules[module].update(self.docker.cfg)
        save(self.root / "profile.json", dict(modules=fixture.modules))
        self.gate = dict(entrypoint=row["entry"], identity=dict(module=module, source="module-release",
                         executorRoot=str(self.root), journalRoot=str(self.root / module)))
        self.docker.release_launch = lambda cid: dict(Id=cid, Name="/" + self.name, Image=self.row["image"],
                Config=dict(Entrypoint=self.row["entry"], Cmd=self.row["cmd"]))
        self.base = "a"*64
        self.index = 0
        self.assertIn("OK", fixture.run_cycle("photo"))

    def dispatch(self, status="READY", *, base=None):
        self.index += 1
        # Deliberately descending run IDs. A failed candidate is never the next baseline.
        run = self.state / str(500 - self.index)
        run.mkdir()
        old_image = "sha256:" + "1"*64 if self.base == "a"*64 else self.row["image"]
        old = dict(self.docker.release_launch(base or self.base), Image=old_image,
                   Path="/bin/sh", Args=self.row["entry"][1:] + self.row["cmd"], HostConfig={},
                   State=dict(StartedAt="fixture", Pid=11), RestartCount=0, Mounts=[], NetworkSettings={"Networks": {}})
        image = self.row["image"]
        plan = dict(module=self.module, operation="module-release", oldCid=old["Id"], oldImage=old["Image"],
                    oldFrameSha256=identity.snapshot(old), ci=dict(imageId=image, build=self.index),
                    requestSha256=identity.digest(identity.request(old, image)))
        source = identity.digest(plan)
        req = dict(module=self.module, operation="module-release", run=run.name, phase="apply", digest=source)
        save(run / "plan.review", dict(request=dict(req, phase="plan"), review="d"*64))
        save(run / "approvals", ["apply"])
        save(run / "plan", dict(plan=plan, planSha256=source))
        if status == "UNUSED":
            return
        save(run / "apply.review", dict(request=req, review="b"*64))
        tx = self.root / self.module / source
        tx.mkdir()
        cid = f"{100 + self.index:064x}"
        save(tx / "plan.json", plan)
        save(tx / "baseline.private.json", old)
        save(tx / "stop-intent.json", dict(cid=old["Id"]))
        save(tx / "create-intent.json", dict(requestSha256=plan["requestSha256"]))
        save(tx / "created.json", dict(cid=cid))
        result = dict(operation="module-release", status=status, planSha256=source,
                      predecessorCid=old["Id"], successorCid=cid)
        if status == "READY":
            result.update(readiness="UP", successorFrameSha256="b"*64)
            save(self.pointer, dict(run=run.name, phase="apply", planSha256=source))
            self.base = cid
        elif status == "HELD":
            result.update(reason="PRIVATE_FIXTURE", rollback="ROLLED_BACK",
                          predecessorReadiness="UP", restoredCid=old["Id"])
            save(tx / "rollback-intent.json", dict(cid=old["Id"]))
        else:
            result.update(migrationSha256="c"*64)
        save(tx / ("stage.json" if status == "GATED" else "receipt.json"), result)
        save(run / "apply.result", result)
        return tx

    def serve(self):
        self.row["cid"] = self.base
        # Simulate the last good photograph before a power loss.
        self.assertIn("OK", self.power.run_cycle("photo"))

    def verify_paths(self, blocked=None, *, first=False, running=False):
        fixture = self.power
        before = (fixture.directory / "stato.json").read_bytes()
        def verify_message(message):
            self.assertIn("RELEASE_TRANSACTION_OPEN", message)
            self.assertIn(self.module, message)
            self.assertIn(blocked, message)
            self.assertRegex(message, "attendere|verificare|riconciliare|completare")
            self.assertNotIn("PRIVATE_FIXTURE", message)
            self.assertNotIn("ARGUMENT_PRIVATO", message)

        with self.subTest(path="resolve"):
            context = {}
            if first:
                # An idle module is not a signed source for a dynamic launch.
                with self.assertRaisesRegex(Held, "MODULE_RELEASE_HISTORY_UNPROVEN"):
                    identity.resolve(self.gate, self.name, self.row, self.docker, context)
            elif blocked:
                with self.assertRaises(identity.OpenTransaction) as caught:
                    identity.resolve(self.gate, self.name, self.row, self.docker, context)
                verify_message(str(caught.exception))
            else:
                result = identity.resolve(self.gate, self.name, self.row, self.docker, context)
                self.assertEqual(result["command"], self.row["cmd"])
        for action in ("photo", "stop"):
            for dry in (True, False):
                with self.subTest(path=action, dry=dry):
                    if blocked:
                        with self.assertRaises(Held) as caught:
                            fixture.run_cycle(action, dry=dry)
                        verify_message(str(caught.exception))
                        self.assertEqual((fixture.directory / "stato.json").read_bytes(), before)
                        fixture.system.change.assert_not_called()
                        self.assertEqual(self.docker.events, [])
                    else:
                        self.assertIn("PROVA" if dry else "OK", fixture.run_cycle(action, dry=dry))
        fixture.boot = "after-crash"
        if not running:
            self.row.update(running=False, status="exited", pid=0)
        self.docker.events.clear()
        with self.subTest(path="start --prova"):
            if blocked:
                with self.assertRaises(Held) as caught:
                    fixture.run_cycle("start", dry=True)
                verify_message(str(caught.exception))
            else:
                self.assertIn("PROVA", fixture.run_cycle("start", dry=True))
            self.assertEqual(self.docker.events, [])
        with self.subTest(path="start"):
            message = fixture.run_cycle("start")
            if blocked:
                verify_message(message)
                self.assertEqual(self.docker.events, [])
            else:
                self.assertIn("OK", message)
                self.assertEqual(self.docker.events, [("start", self.name), ("USR1", self.name)])

    def test_histories(self):
        for module, count, failed in (("mcp", 18, 1), ("onboarding", 20, 18), ("udp", 9, 8),
                                      ("ingestion", 4, None)):
            with self.subTest(module=module):
                self.prepare(module)
                for i in range(1, count+1):
                    if module == "ingestion" and i == 2:
                        self.dispatch("UNUSED")
                    self.dispatch("HELD" if i == failed else "READY")
                self.row["cid"] = self.base
                self.verify_paths()

    def early(self, tx, *, run=True):
        """The shape written before the journal kept every plan (first releases, November 2026)."""
        (tx / "plan.json").unlink()
        receipt = identity.read(tx / "receipt.json")
        receipt.pop("successorFrameSha256", None)
        save(tx / "receipt.json", receipt)
        folder, = (run for run in self.state.iterdir() if (run / "plan").is_file()
                   and identity.read(run / "plan")["planSha256"] == tx.name)
        save(folder / "apply.result", receipt)
        if not run:
            for path in folder.iterdir():
                path.unlink()

    def test_early_releases_are_closed_by_their_receipt(self):
        for run in (True, False):
            with self.subTest(run=run):
                self.prepare("onboarding")
                self.early(self.dispatch(), run=run)
                self.early(self.dispatch("HELD"))
                self.early(self.dispatch(), run=run)
                self.dispatch()
                self.dispatch()
                self.row["cid"] = self.base
                self.verify_paths()

    def test_early_release_cannot_be_the_served_one(self):
        self.prepare("onboarding")
        self.dispatch()
        self.early(self.dispatch())
        self.row["cid"] = self.base
        with self.assertRaisesRegex(Held, "RELEASE_(TRANSACTION_OPEN|JOURNAL_UNVERIFIED)"):
            self.power.run_cycle("photo", dry=True)

    def test_early_release_without_outcome_stays_open(self):
        self.prepare("onboarding")
        tx = self.dispatch()
        self.dispatch()
        self.serve()
        self.early(tx, run=False)
        (tx / "receipt.json").unlink()
        with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN.*" + tx.name[:12]):
            self.power.run_cycle("photo", dry=True)

    def test_past_edge_must_agree_with_its_receipt(self):
        self.prepare()
        tx = self.dispatch()
        self.dispatch()
        self.serve()
        receipt = identity.read(tx / "receipt.json")
        save(tx / "receipt.json", dict(receipt, predecessorCid="d"*64))
        with self.assertRaises(Held):
            self.power.run_cycle("photo", dry=True)

    def test_latest_held(self):
        self.prepare()
        self.dispatch()
        self.serve()
        tx = self.dispatch("HELD")
        self.verify_paths(tx.name[:12])

    def test_disconnected_held_is_not_proven_superseded(self):
        self.prepare()
        self.dispatch()
        self.serve()
        tx = self.dispatch("HELD", base="e"*64)
        self.verify_paths(tx.name[:12])

    def test_gated_before_migration(self):
        self.prepare()
        self.dispatch()
        self.serve()
        tx = self.dispatch("GATED")
        self.verify_paths("migrazione")
        # A2 normally retains this lock while it waits for migration approval.
        self.row.update(running=True, status="running", pid=14)
        lock = self.root / self.module / "udp.lock"
        lock.mkdir()
        save(lock / "owner.json", dict(planSha256=tx.name))
        self.verify_paths("migrazione")

    def test_return_cannot_cover_held_on_restored_generation(self):
        self.prepare()
        self.dispatch()
        self.serve()
        tx = self.dispatch()
        self.return_to_base(tx, True)
        self.base = self.row["cid"]
        failed = self.dispatch("HELD")
        self.verify_paths(failed.name[:12])

    def test_foreign_gate(self):
        self.prepare()
        self.dispatch()
        self.serve()
        self.row["opened"] = False
        self.verify_paths("cancello", running=True)

    def test_module_lock(self):
        self.prepare()
        lock = self.root / self.module / "udp.lock"
        lock.mkdir()
        save(lock / "owner.json", dict(planSha256="c"*64))
        self.verify_paths("c"*12)

    def test_executor_lock(self):
        self.prepare()
        self.power.locks.side_effect = identity.OpenTransaction("executor-lock")
        self.verify_paths("occupato")

    def test_return_review_before_intent(self):
        self.prepare()
        tx = self.dispatch()
        self.serve()
        self.return_to_base(tx, False, intent=False)
        self.verify_paths("run 7")

    def test_unpublished_successor(self):
        self.prepare()
        self.dispatch()
        self.serve()
        prior = self.pointer.read_bytes()
        self.dispatch()
        self.pointer.write_bytes(prior)
        self.verify_paths("puntatore READY")

    def test_stale_pointer(self):
        self.prepare()
        tx = self.dispatch()
        self.verify_paths(tx.name[:12])

    def test_first_release(self):
        self.prepare()
        self.verify_paths(first=True)

    def return_to_base(self, tx, complete, *, intent=True):
        run = self.state / "7"
        run.mkdir()
        req = dict(module=self.module, operation="module-release", phase="rollback", run="7", digest=tx.name)
        save(run / "approvals", ["rollback"])
        save(run / "rollback.review", dict(request=req, review="f"*64))
        if intent:
            save(tx / "return-intent.json", dict(planSha256=tx.name, cid=self.base))
        if complete:
            result = dict(status="ROLLED_BACK", planSha256=tx.name, predecessorReadiness="UP",
                          restoredCid=self.row["cid"])
            save(run / "rollback.result", result)
            save(tx / "return-receipt.json", result)

    def test_return(self):
        for complete in (False, True):
            with self.subTest(complete=complete):
                self.prepare()
                self.dispatch()
                self.serve()
                tx = self.dispatch()
                self.return_to_base(tx, complete)
                self.verify_paths(None if complete else "ritorno")
