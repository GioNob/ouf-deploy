"""D-239. Local executor evidence, no service or network."""
import hashlib
import io
import runpy
import tarfile
import json
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import test_release_frontier as fixture
from tools.platform_restart import identity, power
from tools.module_release import history


class Decisions(unittest.TestCase):
    prepare = fixture.ReleaseFrontier.prepare
    dispatch = fixture.ReleaseFrontier.dispatch
    serve = fixture.ReleaseFrontier.serve
    verify_paths = fixture.ReleaseFrontier.verify_paths
    return_to_base = fixture.ReleaseFrontier.return_to_base

    def setUp(self):
        self.prepare()

    def classify(self, **kw):
        return history.classify(self.state, self.root / self.module, self.module, identity.read, **kw)

    def test_old_missing_review_and_old_receipt_shape(self):
        first = self.dispatch()
        (self.state / "499/apply.review").unlink()
        old = self.dispatch()
        result = identity.read(old / "receipt.json")
        del result["successorFrameSha256"]
        for path in (old / "receipt.json", self.state / "498/apply.result"):
            fixture.save(path, result)
        self.dispatch()
        self.row["cid"] = self.base
        self.verify_paths()
        self.assertTrue({first.name, old.name} <= set(self.classify().warnings))

    def test_previous_format_may_omit_but_not_contradict_identity(self):
        old = self.dispatch()
        self.dispatch()
        self.serve()
        fixture.save(old / "receipt.json", dict(status="READY", planSha256=old.name))
        history_view = self.classify()
        self.assertIn(old.name, history_view.warnings)
        self.assertFalse(history_view.problems)
        fixture.save(old / "receipt.json", dict(status="READY", planSha256=old.name, successorCid=self.base))
        with self.assertRaises(identity.Held):
            self.power.run_cycle("photo")

    def test_old_gap_does_not_cover_live_effect_or_unknown_branch(self):
        old = self.dispatch()
        (old / "plan.json").unlink()
        self.dispatch()
        self.serve()
        current = self.dispatch("HELD")
        fixture.save(current / "superseded.json", dict(status="SUPERSEDED", by=old.name))
        self.verify_paths(current.name[:12])

    def test_signature_is_checked_even_if_length_matches(self):
        tx = self.dispatch()
        self.serve()
        self.power.modules["udp"]["receiptSigning"] = dict(publicKey={})
        fixture.save(self.root / "profile.json", dict(modules=self.power.modules))
        (tx / "receipt.ed25519").write_bytes(bytes(64))
        with patch.object(identity, "verify_signature", side_effect=identity.Held("MODULE_RECEIPT_SIGNATURE_INVALID")) as verify:
            with self.assertRaises(identity.Held):
                self.power.run_cycle("stop")
            verify.assert_called_once()
            out = io.StringIO()
            with redirect_stdout(out), patch.object(sys, "argv", ["ouf-rilasci", "--json"]):
                self.assertEqual(power.main("releases"), 1)
            self.assertIn("Firma", out.getvalue())

    def test_broken_head_never_degrades_to_warning(self):
        self.dispatch()
        self.dispatch()
        self.serve()
        (self.state / "498/approvals").unlink()
        with self.assertRaises(identity.Held):
            self.power.run_cycle("stop")
        self.assertFalse(self.docker.events)

    def test_no_effect_requires_positive_proof(self):
        self.dispatch()
        tx = self.dispatch("HELD")
        for marker in ("stop-intent", "create-intent", "created", "rollback-intent"):
            (tx / (marker + ".json")).unlink()
        result = dict(operation="module-release", status="HELD", reason="ARTIFACT_CHANGED",
                      planSha256=tx.name, predecessorCid=self.base)
        fixture.save(tx / "receipt.json", result)
        fixture.save(self.state / "498/apply.result", result)
        self.assertEqual(self.classify().states[tx.name], "fallito senza effetti")
        for marker in ("stop-intent", "release-signal", "unknown-effect"):
            path = tx / (marker + ".json")
            fixture.save(path, dict(cid=self.base))
            self.assertEqual(self.classify().states[tx.name], "da guardare")
            path.unlink()

    def test_closure_is_additive_and_recoverable(self):
        a, b = self.dispatch("HELD"), self.dispatch("HELD")
        ready = self.dispatch()
        self.dispatch()
        receipts = [(d / "receipt.json").read_bytes() for d in (a, b, ready)]
        results = self.classify()
        self.assertFalse((a / "superseded.json").exists())
        self.assertEqual(results.states[a.name], "superato")
        calls = []
        def write(path, data):
            if calls:
                raise KeyboardInterrupt
            calls.append(path)
            fixture.save(path, data)
        with self.assertRaises(KeyboardInterrupt):
            results.close(write)
        self.classify().close(fixture.save)
        self.classify().close(lambda *_: self.fail("duplicate write"))
        for tx in (a, b):
            doc = identity.read(tx / "superseded.json")
            self.assertEqual(doc["supersededBy"], ready.name)
            self.assertEqual(doc["planSha256"], tx.name)
        self.assertEqual(receipts, [(d / "receipt.json").read_bytes() for d in (a, b, ready)])

    def test_old_unfinished_migration_is_not_a_failed_attempt(self):
        self.dispatch()
        self.serve()
        self.dispatch("GATED", base="a"*64)
        self.verify_paths("migrazione")

    def test_power_delivery_includes_read_only_command_and_dependencies(self):
        delivery = runpy.run_path("scripts/build-ouf-power.py")["delivery"]
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as stream:
            stream.addfile(tarfile.TarInfo("fixture"))
        runbook = f'C={"a"*40}\n  fetch fixture {hashlib.sha256(b"").hexdigest()}\n'
        with patch("pathlib.Path.read_text", return_value=runbook), \
                patch("subprocess.check_output", return_value=archive.getvalue()):
            files = dict(delivery())
        self.assertIn(b'main("releases")', files["scripts/ouf-rilasci"])
        for name in ("platform_restart/register", "module_release/history", "module_release/messages"):
            self.assertTrue(files["tools/" + name + ".py"])

    def test_return_has_its_own_clock(self):
        from tools.platform_restart import register
        self.dispatch()
        self.serve()
        tx = self.dispatch()
        self.return_to_base(tx, True)
        path = tx/"return-receipt.json"
        restored = dict(identity.read(path), eventAt="2026-03-04T13:14:15+00:00")
        for target in (path, self.state/"7/rollback.result"):
            fixture.save(target, restored)
        current = next(r["inUso"] for r in register.collect()["moduli"] if r["modulo"] == self.module)
        self.assertEqual(current["da"], restored["eventAt"])

    def test_receipt_time_survives_copy(self):
        import os
        from tools.platform_restart import register
        tx = self.dispatch()
        self.row["cid"] = self.base
        self.serve()
        def current():
            return next(r["inUso"] for r in register.collect()["moduli"] if r["modulo"] == self.module)

        path = tx/"receipt.json"
        self.assertEqual(current()["da"], register.UNAVAILABLE)
        result = dict(identity.read(path), eventAt="2026-01-03T12:15:27Z")
        for target in (path, self.state/"499/apply.result"):
            fixture.save(target, result)
        os.utime(path, (1, 1))
        self.assertEqual(current()["da"], "2026-01-03T12:15:27+00:00")
        os.utime(path, (1000000, 1000000))
        self.assertEqual(current()["da"], "2026-01-03T12:15:27+00:00")

    def test_register_never_exports_free_text(self):
        self.dispatch("HELD")
        self.dispatch()
        self.row["cid"] = self.base
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for flags in ([], ["--json"]):
            out = io.StringIO()
            with redirect_stdout(out), patch.object(sys, "argv", ["ouf-rilasci", *flags]):
                self.assertEqual(power.main("releases"), 0)
            value = out.getvalue()
            if flags:
                self.assertIn("moduli", json.loads(value))
            for expected in ("udp", "498", "superato", "riuscito"):
                self.assertIn(expected, value)
            for private in ("PRIVATE_FIXTURE", "ARGUMENT_PRIVATO", str(self.root), "baseline.private"):
                self.assertNotIn(private, value)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_install_approval_without_dispatch_and_interrupted_return(self):
        self.power.modules["udp"].update(install={})
        fixture.save(self.root / "profile.json", dict(modules=self.power.modules))
        self.pointer = self.state / "module-udp.installed"
        run = self.state / "12"
        run.mkdir()
        prior = dict(module="udp", operation="module-install", ci=dict(imageId="sha256:" + "1"*64))
        previous = self.root / "udp" / identity.digest(prior)
        previous.mkdir()
        parked = dict(status="ROLLED_BACK", cid="e"*64, planSha256=previous.name)
        for key, data in {"plan": prior, "failure": dict(reason="READINESS_NOT_UP"),
                          "created": dict(cid=parked["cid"]), "parked": parked}.items():
            fixture.save(previous / (key + ".json"), data)
        self.assertEqual(self.classify().states[previous.name], "tornato indietro")
        plan = dict(module="udp", operation="module-install", ci=dict(imageId=self.row["image"]),
                    preconditions=dict(previousIsolations=[identity.digest(parked)]))
        source = identity.digest(plan)
        req = dict(module="udp", operation="module-install", phase="apply", digest=source, run="12")
        fixture.save(run / "plan.review", dict(request=dict(req, phase="plan")))
        fixture.save(run / "approvals", ["apply"])
        self.assertIn("OK", self.power.run_cycle("photo"))
        fixture.save(run / "apply.review", dict(request=req, review="b"*64))
        fixture.save(run / "plan", dict(status="PLANNED", planSha256=source, plan=plan))
        tx = self.root / "udp" / source
        tx.mkdir()
        cid = self.row["cid"]
        receipt = dict(operation="module-install", planSha256=source, status="READY",
                       cid=cid, imageId=self.row["image"], frameSha256="f"*64)
        for key, data in {"plan": plan, "receipt": receipt, "created": dict(cid=cid),
                          "generation": dict(cid=cid, generation="f"*64),
                          "signal": dict(cid=cid, generation="f"*64)}.items():
            fixture.save(tx / (key + ".json"), data)
        fixture.save(run / "apply.result", receipt)
        with self.assertRaises(identity.Held):
            self.power.run_cycle("photo")
        fixture.save(self.pointer, dict(run=run.name, phase="apply", planSha256=source))
        self.assertIn("OK", self.power.run_cycle("photo"))
        result = self.classify()
        self.assertEqual(result.closed_by[previous.name], source)
        result.close(fixture.save)
        self.assertEqual(identity.read(previous / "superseded.json")["supersededBy"], source)
        fixture.save(tx / "park-intent.json", {})
        with self.assertRaises(identity.Held):
            self.power.run_cycle("photo")
        rollback = self.state / "13"
        rollback.mkdir()
        returned = dict(status="ROLLED_BACK", cid=cid, planSha256=source)
        fixture.save(rollback / "approvals", ["rollback"])
        fixture.save(rollback / "rollback.review", dict(request=dict(req, phase="rollback", run="13"),
                                                      review="e"*64))
        fixture.save(rollback / "rollback.result", returned)
        fixture.save(tx / "parked.json", returned)
        result = self.classify()
        self.assertEqual(result.states[source], "tornato indietro")
        self.assertIsNone(result.active)
        self.assertFalse(result.problems)
        with self.assertRaises(identity.Held):
            self.power.run_cycle("photo")

    def test_foreign_effect_cannot_use_an_old_base(self):
        failed = self.dispatch("HELD")
        self.dispatch()
        result = identity.read(failed / "receipt.json")
        result["successorCid"] = self.base
        fixture.save(failed / "receipt.json", result)
        self.assertTrue(self.classify().problems)

    def test_old_approval_damage_cannot_hide_active_review(self):
        self.dispatch()
        self.dispatch()
        self.serve()
        (self.state / "499/apply.review").write_bytes(b"{")
        self.assertTrue(self.classify().warnings)
        (self.state / "498/apply.review").write_bytes(b"{")
        with self.assertRaises(identity.Held):
            self.power.run_cycle("photo")

    def test_gate_requires_exact_restart_witness(self):
        from tools.platform_restart.controller import Controller
        self.dispatch()
        self.serve()
        self.row["opened"] = False
        step = dict(containerName=self.name, observation=self.row, release={"planSha256": self.pointer_plan()})
        ctrl = Controller(dict(levels=[], receipts=str(self.state)), "f"*64, self.docker)
        ctrl.gates = {self.name: dict(entrypoint=self.row["entry"], command=self.row["cmd"], imageId=self.row["image"])}
        path, binding = ctrl.gate_intent(step)
        def resolve():
            return identity.resolve(self.gate, self.name, self.row, self.docker, {},
                                    resume=lambda launch, gen: ctrl.owns_start(step, launch, gen))
        with self.assertRaises(identity.OpenTransaction):
            resolve()
        fixture.save(path, dict(binding, previousStartedAt="before", phase="starting"))
        self.assertEqual(resolve()["command"], self.row["cmd"])
        fixture.save(path, dict(binding, previousStartedAt="before", phase="sent"))
        with self.assertRaises(identity.OpenTransaction):
            resolve()

    def pointer_plan(self):
        return identity.read(self.pointer)["planSha256"]

    def test_publisher_repairs_after_crash_before_closure(self):
        import test_module_release  # executor's local import paths
        import module_operation as executor
        failed = self.dispatch("HELD")
        self.dispatch()
        profile = self.power.modules["udp"]
        with patch.object(executor, "read", identity.read), patch.object(executor, "save", fixture.save):
            executor.close_history(self.state, profile, "udp", self.pointer_plan(), self.base)
            executor.reconcile_history(self.state, profile, "udp", cid=self.base)
            self.assertTrue((failed / "superseded.json").is_file())
            self.dispatch("HELD")
            with self.assertRaisesRegex(Exception, "RELEASE_TRANSACTION_OPEN"):
                executor.reconcile_history(self.state, profile, "udp", cid=self.base)

    def test_broken_old_document_has_an_independent_copy(self):
        first = self.dispatch()
        self.dispatch()
        self.serve()
        (first / "receipt.json").write_bytes(b"{")
        self.assertIn(first.name, self.classify().warnings)
        self.verify_paths()

    def test_run_bound_reviewer_is_not_inferred_from_eligibility(self):
        from tools.platform_restart import register
        self.dispatch()
        policy = dict(reviewerIds=[19, 42], environmentId=3)
        path = self.state / "499/apply.review"
        self.assertEqual(register.approval(policy, self.state, "499"), register.UNAVAILABLE)
        record = identity.read(path)
        record["review"] = identity.digest(dict(mandate=record["request"], environmentId=3,
                                                 approvalIndex=1, reviewerIds=[42]))
        fixture.save(path, record)
        self.assertEqual(register.approval(policy, self.state, "499"), "GitHub #42")

    def test_missing_current_receipt_cannot_use_dispatch_copy(self):
        last = self.dispatch()
        self.serve()
        (last / "receipt.json").unlink()
        self.assertTrue(self.classify().problems)

    def test_interrupted_second_apply_cannot_borrow_old_publication(self):
        self.dispatch()
        self.serve()
        run = self.state / "18"
        run.mkdir()
        original = self.state / "499"
        review = identity.read(original / "apply.review")
        review["request"]["run"] = run.name
        fixture.save(run / "apply.review", review)
        for key in ("approvals", "plan"):
            fixture.save(run / key, identity.read(original / key))
        self.assertTrue(self.classify().problems)

    def test_approval_without_lock_or_plan_directory_had_no_effect(self):
        self.dispatch()
        self.serve()
        before = self.classify()
        run, plan = self.state / "18", dict(self.classify().plans[self.pointer_plan()], extra="new")
        run.mkdir()
        source = identity.digest(plan)
        request = dict(identity.read(self.state / "499/apply.review")["request"], run="18", digest=source)
        fixture.save(run / "plan", dict(status="PLANNED", planSha256=source, plan=plan))
        fixture.save(run / "apply.review", dict(request=request, review="b"*64))
        after = self.classify()
        self.assertFalse(after.problems)
        self.assertEqual((after.clean_runs["18"], after.active), ("INTERRUPTED_BEFORE_EFFECT", before.active))
        # Anything recorded past that point needs its journal.
        for name in ("apply.result", "apply.retry", "migrate.review"):
            with self.subTest(name):
                fixture.save(run / name, dict(status="RETRY", planSha256=source))
                self.assertTrue(self.classify().problems)
                (run / name).unlink()
        (self.root / self.module / source).mkdir()
        self.assertTrue(self.classify().problems)
