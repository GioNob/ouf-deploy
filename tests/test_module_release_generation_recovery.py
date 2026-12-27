"""Reconcile durable generation facts across executor runs."""
import ast
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import test_module_release as fixture
from test_module_release_generation import OLD, NEW, generations, interruption, flyway, operation
from tools.module_release import recovery, return_operation


class Recovery(unittest.TestCase):
    def setUp(self):
        self.p, self.rt, *_ = self.enterContext(generations())
        self.stamp = operation.plan(self.p, self.rt)["planSha256"]
        self.root = Path(self.p["journal"]) / self.stamp

    def stage(self):
        result = operation.apply(self.p, self.stamp, self.rt)
        self.assertEqual(result["status"], "GATED", result)
        return result["migrationSha256"]

    def resume(self):
        return recovery.resume(self.p, self.rt, recovery.proposal(self.p, self.rt))

    def exited(self):
        with patch.object(self.rt, "start", side_effect=interruption(self.rt.start, "after")), self.assertRaises(KeyboardInterrupt):
            self.stage()
        self.rt.stop(NEW)
        self.assertFalse((self.root / "candidate-epoch.json").exists())

    def test_lock_before_baseline(self):
        with patch.object(operation, "execute", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.stage()
        self.assertEqual(self.resume()["status"], "GATED")

    def test_transient_restore(self):
        self.stage()
        with patch.object(flyway, "observe", side_effect=TimeoutError):
            result = return_operation.run(self.p, self.stamp, self.rt)
        self.assertEqual(result["status"], "RETRY", result)
        self.assertEqual(self.resume()["status"], "ROLLED_BACK")

    def test_create_becomes_visible_during_wait(self):
        create = self.rt.create
        pending = []
        def lost(*args):
            pending.append(args)
            raise TimeoutError
        def complete():
            if pending:
                create(*pending.pop())
        with patch.object(self.rt, "create", side_effect=lost) as send, patch.object(self.rt, "pause", complete):
            self.stage()
        self.assertEqual(send.call_count, 1)
        self.assertEqual(self.rt.events.count("create"), 1)

    def test_exit_resume(self):
        self.exited()
        result = self.resume()
        self.assertEqual(result.get("rollback", result["status"]), "ROLLED_BACK", result)
        self.assertTrue(self.rt.docs[OLD]["State"]["Running"])

    def test_exit_rollback(self):
        self.exited()
        result = return_operation.run(self.p, self.stamp, self.rt)
        self.assertEqual(result["status"], "ROLLED_BACK", result)

    def test_exit_requires_proof(self):
        self.exited()
        for marker in ("start-intent.json", "create-proof.json", "created.json"):
            path = self.root / marker
            data = path.read_bytes()
            path.unlink()
            self.assertEqual(return_operation.run(self.p, self.stamp, self.rt)["status"], "HELD")
            path.write_bytes(data)
        self.rt.docs[NEW]["RestartCount"] = 1
        self.assertEqual(return_operation.run(self.p, self.stamp, self.rt)["status"], "HELD")

    def test_unlock_io(self):
        approval = self.stage()
        with patch.object(operation.reviewed, "unlock", side_effect=OSError):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result, operation.read(self.root, "receipt.json"))
        self.assertEqual(result, self.resume())
        self.assertFalse(operation.reviewed.lock_path(self.p).exists())

    def test_transient_history(self):
        approval = self.stage()
        observe = flyway.observe.side_effect
        failed = set()
        def flaky(*args, predecessor=False, **kwargs):
            if predecessor not in failed:
                failed.add(predecessor)
                raise subprocess.TimeoutExpired("psql", 12)
            return observe(*args, predecessor=predecessor, **kwargs)
        with patch.object(flyway, "observe", side_effect=flaky):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertEqual(failed, {True, False})

    def test_history_still_committing(self):
        approval = self.stage()
        observe = flyway.observe.side_effect
        seen = []
        def committing(*args, **kwargs):
            result = observe(*args, **kwargs)
            if not kwargs.get("predecessor"):
                seen.append(1)
                if len(seen) == 1:
                    return dict(result, history=result["history"][:-1])
            return result
        with patch.object(flyway, "observe", side_effect=committing):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertEqual(len(seen), 2)
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_unavailable_after_signal(self):
        approval = self.stage()
        observe = flyway.observe.side_effect
        def unavailable(*args, **kwargs):
            if not kwargs.get("predecessor"):
                raise operation.Held("FLYWAY_READ_FAILED")
            return observe(*args, **kwargs)
        with patch.object(flyway, "observe", side_effect=unavailable):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "RETRY", result)
        self.assertEqual(self.resume()["status"], "READY")
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_exhausted_history(self):
        approval = self.stage()
        with patch.object(flyway, "observe", side_effect=TimeoutError) as read:
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "RETRY", result)
        self.assertEqual(read.call_count, self.p["readiness"]["attempts"])
        self.assertFalse((self.root / "migration-failure.json").exists())
        self.assertEqual(self.resume()["status"], "READY")
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)

    def test_lost_signal_reply(self):
        approval = self.stage()
        send = self.rt.signal
        def lost(cid):
            send(cid)
            if cid == NEW:
                raise TimeoutError
        with patch.object(self.rt, "signal", side_effect=lost):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)
        self.assertEqual(operation.read(self.root, "release-signal-sent.json"),
                         operation.read(self.root, "release-signal.json"))

    def test_interrupted_send_never_targets_an_admitted_process(self):
        approval = self.stage()
        with patch.object(self.rt, "signal", side_effect=interruption(self.rt.signal, "after")), \
                self.assertRaises(KeyboardInterrupt):
            operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertTrue((self.root / "release-signal.json").exists())
        self.assertFalse((self.root / "release-signal-sent.json").exists())
        with patch.object(self.rt, "signal", side_effect=AssertionError("second USR1")):
            with patch.object(self.rt, "probe", return_value=(None, b"")):
                self.assertEqual(self.resume()["status"], "RETRY")
            self.assertEqual(self.resume()["status"], "READY")
        self.assertTrue((self.root / "release-signal-sent.json").exists())
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)

    def test_function_wait_preserves_candidate(self):
        self.p["readiness"]["functionsPath"] = "/actuator/health/functions"
        self.stamp = operation.plan(self.p, self.rt)["planSha256"]
        self.root = Path(self.p["journal"]) / self.stamp
        approval = self.stage()

        def probe(doc, path=None):
            if path == "/actuator/health/functions":
                return 200, b'{"status":"WAITING","detail":"private.example"}'
            return 200, b'{"status":"UP"}'
        with patch.object(self.rt, "probe", side_effect=probe):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result["status"], "RETRY", result)
        self.assertFalse((self.root / "receipt.json").exists())
        with patch.object(self.rt, "probe", return_value=(200, b'{"status":"UP"}')):
            self.assertEqual(self.resume()["status"], "READY")
        receipt = (self.root / "receipt.json").read_bytes()
        up = (200, b'{"status":"UP"}')
        for bad in ((503, b"private.example"), (200, b"private.example"), (None, b"")):
            with patch.object(self.rt, "probe", side_effect=[up, bad]*2):
                result = operation.apply(self.p, self.stamp, self.rt)
                self.assertEqual(result["status"], "RETRY", result)
                self.assertNotIn("private.example", str(result))
                self.assertEqual((self.root / "receipt.json").read_bytes(), receipt)
        with patch.object(self.rt, "probe", side_effect=[up, up]):
            self.assertEqual(operation.apply(self.p, self.stamp, self.rt)["status"], "READY")
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)
        for file in self.root.glob("*.json"):
            self.assertNotIn(b"private.example", file.read_bytes())

    def test_onboarding_cannot_skip_functions(self):
        from tools.module_release.profile_options import validate_profile_options, UnsupportedOption
        profile = dict(self.p, module="onboarding")
        with self.assertRaises(UnsupportedOption):
            validate_profile_options(profile)
        profile["readiness"]["functionsPath"] = "/actuator/health/functions"
        validate_profile_options(profile)

    def test_missing_functions_declaration(self):
        self.p["readiness"].pop("functionsPath", None)
        self.assertEqual(operation.plan(self.p, self.rt)["status"], "HELD")

    def test_dead_gate_is_definitive(self):
        approval = self.stage()
        prepare = operation.reviewed.prepared_signal

        def vanished(rt, checked):
            if checked()["Id"] == NEW:
                rt.stop(NEW)
                raise ProcessLookupError
            return prepare(rt, checked)

        with patch.object(operation.reviewed, "prepared_signal", vanished):
            result = operation.migrate(self.p, self.stamp, approval, self.rt)
        self.assertEqual(result.get("rollback"), "ROLLED_BACK", result)
        self.assertFalse((self.root / "release-signal.json").exists())
        self.assertNotIn("spring-flyway", self.rt.events)

    def test_bounded_integration(self):
        source = Path(__file__).parent / "integration/test_postgres_generation.py"
        for node in ast.walk(ast.parse(source.read_bytes())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "waitpid":
                    self.assertIn("WNOHANG", ast.unparse(node.args[1]))
                if ast.unparse(node.func) in ("subprocess.run", "subprocess.check_output"):
                    self.assertIn("timeout", {kw.arg for kw in node.keywords})


class Executor(unittest.TestCase):
    def setUp(self):
        import module_operation as executor
        self.executor = executor
        self.p, self.rt, *_ = self.enterContext(generations())
        # A2 loads the installed package under its own import name.
        op = executor.operation
        for module, name in ((op.flyway, "observe"), (op.flyway, "inventory"),
                             (op.postgres, "generation_facts"), (op.postgres, "application_identity")):
            source = operation.flyway if module is op.flyway else operation.postgres
            self.enterContext(patch.object(module, name, getattr(source, name)))
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.p, case.rt, case.root = self.p, self.rt, Path(self.p["journal"])
        self.root = case.root
        self.call, self.req = case.governed_dispatch()
        self.stamp = self.call(0)["digest"]
        self.req.update(phase="apply", digest=self.stamp)
        self.approval = self.call(1)["digest"]
        self.req.update(phase="migrate", digest=self.approval)

    def recover(self):
        self.req.update(phase="plan", run="2")
        self.req["digest"] = self.executor.intent(self.req)
        self.req.update(phase="apply", digest=self.call(0)["digest"])
        result = self.call(1)
        self.assertEqual(result["status"], "READY", result)
        self.assertEqual(operation.read(self.root / "2", "approvals"), ["apply"])
        self.assertEqual(operation.read(self.root / self.stamp, "receipt.json")["releaseRun"], "1")
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)
        self.rollback()

    def rollback(self):
        self.req.update(phase="rollback", run="3", digest=self.stamp)
        self.assertEqual(self.call(1)["status"], "ROLLED_BACK")

    def test_retry_rejects_changed_approval(self):
        with patch.object(self.executor.operation.flyway, "observe", side_effect=TimeoutError):
            self.assertEqual(self.call(2)["status"], "RETRY")
        with self.assertRaises(self.executor.Held):
            self.call(3)
        self.req["digest"] = "b"*64
        with self.assertRaises(self.executor.Held):
            self.call(2)
        self.assertNotIn("spring-flyway", self.rt.events)

    def test_retry_recovery_apply(self):
        with patch("module_release.generation.launch", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        self.req.update(phase="plan", run="2")
        self.req["digest"] = self.executor.intent(self.req)
        self.req.update(phase="apply", digest=self.call(0)["digest"])
        observe = self.executor.operation.flyway.observe
        def unavailable(*args, **kwargs):
            if not kwargs.get("predecessor"):
                raise TimeoutError
            return observe(*args, **kwargs)
        with patch.object(self.executor.operation.flyway, "observe", side_effect=unavailable):
            result = self.call(1)
            self.assertEqual(result["status"], "RETRY", result)
            self.assertEqual(result["digest"], self.req["digest"])
        self.assertEqual(self.call(1)["status"], "READY")
        self.assertEqual(operation.read(self.root / "2", "approvals"), ["apply"])
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)

    def test_retry_rollback_same_review(self):
        self.assertEqual(self.call(2)["status"], "READY")
        self.req.update(phase="rollback", run="3", digest=self.stamp)
        with patch.object(self.executor.operation.flyway, "observe", side_effect=TimeoutError):
            self.assertEqual(self.call(1)["status"], "RETRY")
        self.assertEqual(self.call(1)["status"], "ROLLED_BACK")
        self.assertEqual(operation.read(self.root / "3", "approvals"), ["rollback"])

    def test_retry_same_review(self):
        with patch.object(self.executor.operation.flyway, "observe", side_effect=TimeoutError):
            for _ in range(2):
                result = self.call(2)
                self.assertEqual(result["status"], "RETRY")
                self.assertEqual(result["digest"], self.approval)
        self.assertEqual(self.call(2)["status"], "READY")
        self.assertEqual(operation.read(self.root / "1", "approvals"), ["apply", "migrate"])
        self.assertEqual(self.rt.events.count("spring-flyway"), 1)
        with self.assertRaises(self.executor.Held):
            self.call(2)

    def test_resume_after_retry(self):
        with patch.object(self.executor.operation.flyway, "observe", side_effect=TimeoutError):
            self.assertEqual(self.call(2)["status"], "RETRY")
        self.recover()

    def test_return_during_resume(self):
        with patch("module_release.generation.launch", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        with patch.object(self.rt, "stop", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.rollback()
        self.req.update(phase="plan", run="4")
        self.req["digest"] = self.executor.intent(self.req)
        self.req.update(phase="apply", digest=self.call(0)["digest"])
        self.assertEqual(self.call(1)["status"], "ROLLED_BACK")

    def test_consumed(self):
        with patch("module_release.generation.launch", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        self.recover()

    def test_before_review_file(self):
        with patch.object(self.executor, "save", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        self.recover()

    def test_tampered_claim(self):
        with patch("module_release.generation.launch", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        claim = self.root / ("module-migrate-" + self.approval)
        claim.write_bytes(b"{}")
        with self.assertRaises(self.executor.Held):
            self.recover()
        self.assertNotIn("spring-flyway", self.rt.events)

    def test_after_ledger_claim(self):
        import store
        save = store.save
        def cut(path, *args, **kwargs):
            if path.name == "approvals":
                raise KeyboardInterrupt
            save(path, *args, **kwargs)
        with patch.object(store, "save", cut), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        self.assertEqual(operation.read(self.root / "1", "approvals"), ["apply"])
        self.recover()

    def test_publication_interrupted(self):
        save = self.executor.save
        def cut(path, *args, **kwargs):
            if path.name == "migrate.result":
                raise KeyboardInterrupt
            save(path, *args, **kwargs)
        with patch.object(self.executor, "save", cut), self.assertRaises(KeyboardInterrupt):
            self.call(2)
        self.recover()

    def test_unlock_io_after_publication(self):
        with patch.object(self.executor.operation.reviewed, "unlock", side_effect=OSError):
            self.assertEqual(self.call(2)["status"], "READY")
        result = self.executor.read(self.root / "1/migrate.result")
        self.assertEqual(result, self.executor.read(self.root / self.stamp / "receipt.json"))
        self.assertTrue((self.root / self.stamp / "unlock-failure.json").is_file())
        self.rollback()

    def test_old_unlock_failure(self):
        self.assertEqual(self.call(2)["status"], "READY")
        path = self.root / "1" / "migrate.result"
        receipt = self.executor.read(path)
        failure = dict(receipt, status="HELD", reason="RELEASE_IO_OR_INPUT_ERROR/OSError")
        self.executor.save(path, failure, replace=True)
        self.rollback()
        self.assertEqual(self.executor.read(path), receipt)
        self.assertEqual(self.executor.read(self.root / "1/migrate.unlock-failure"), failure)
