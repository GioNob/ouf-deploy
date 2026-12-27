"""Reviewed return invariants, custody and publication."""
from multiprocessing import Pool
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import test_module_release as fixture
from tools.module_release import dossier, frame, frame_spec, operation as op, recovery, return_operation, reviewed
from module_release_return_cases import Crash, ReturnCases, interrupted, run_child


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_reviewed_signal_preflight_retries_before_claim(self):
        for staged in (False, True):
            with self.subTest(staged=staged):
                rt, plan = self.case()
                p = rt.p
                if staged:
                    p["migration"]["mode"] = "spring-flyway"
                    plan = op.plan(p, rt)["plan"]
                stamp = op.digest(plan)
                root = Path(p["journal"]) / stamp
                action = lambda: op.apply(p, stamp, rt)
                if staged:
                    approval = op.apply(p, stamp, rt, defer_migration=True)["migrationSha256"]
                    action = lambda: op.migrate(p, stamp, approval, rt)
                signal = reviewed.signal

                def timeout(engine, checked, **kwargs):
                    with patch.object(engine, "inspect", side_effect=TimeoutError):
                        signal(engine, checked, **kwargs)

                with patch.object(reviewed, "signal", timeout):
                    self.assertEqual(action()["status"], "RETRY")
                    self.assertFalse((root / "release-signal.json").exists())
                    self.assertFalse((root / "rollback-intent.json").exists())
                    self.assertFalse((root / "receipt.json").exists())
                result = recovery.resume(p, rt, recovery.proposal(p, rt))
                if staged:
                    self.assertEqual(result["status"], "GATED", result)
                    result = op.migrate(p, stamp, approval, rt, recover=True)
                self.assertEqual(result["status"], "READY", result)
                self.assertEqual(rt.events.count("signal:2"), 1)

    def test_DEP_58Q_04_same_image_and_simple_opt_in(self):
        for delta in (False, True):
            rt, plan = self.case(delta=delta)
            if delta:
                rt.docs[fixture.OLD]["Image"] = rt.p["oldImage"] = rt.p["ci"]["imageId"]
                plan = op.plan(rt.p, rt)["plan"]
            ready = op.apply(rt.p, op.digest(plan), rt)
            self.assertEqual(ready["status"], "READY", ready)
            if delta:
                self.assertIn("LISTEN_ADDRESS=[::1]:8080", rt.inspect(fixture.NEW)["Config"]["Env"])
                self.assertEqual(ready["configDeltaSha256"], plan["configDeltaSha256"])
            self.oracle(rt, plan, return_operation.run(rt.p, op.digest(plan), rt))

    def test_DEP_58QB_02_unbound_spring_recovery_before_generation(self):
        rt, _ = self.case()
        rt.p["migration"]["mode"] = "spring-flyway"
        plan = op.plan(rt.p, rt)["plan"]
        result, rt = interrupted(rt, plan, "apply", "start-generation.json", False)
        self.assertEqual(result, "crash")
        resumed = recovery.resume(rt.p, rt, recovery.proposal(rt.p, rt))
        self.assertEqual(resumed["rollback"], "ROLLED_BACK", resumed)
        self.oracle(rt, plan, op.read(Path(rt.p["journal"]) / op.digest(plan), "return-receipt.json"))

    def test_DEP_58QB_05_foreign_restart_before_restore_generation(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        result, rt = interrupted(rt, plan, "return", "restore-generation.json", False)
        self.assertEqual(result, "crash")
        rt.stop(fixture.OLD)
        rt.start(fixture.OLD)
        before = list(rt.events)
        denied = return_operation.run(rt.p, stamp, rt)
        self.assertEqual((denied["status"], denied["reason"]), ("HELD", "RESTORE_GENERATION_CHANGED"))
        self.assertEqual(rt.events, before)
        directory = Path(rt.p["journal"]) / stamp
        self.assertFalse((directory / "restore-generation.json").exists())
        self.assertFalse((directory / "return-receipt.json").exists())

    def test_DEP_58QD_04_return_fences_staged_run_and_uncertain_spring(self):
        for mode in ("dedicated", "spring-flyway"):
            for cut in ("return-intent.json", "release-signal.json"):
                with self.subTest(mode=mode, cut=cut):
                    rt, _ = self.case()
                    rt.p["migration"]["mode"] = mode
                    if mode == "dedicated":
                        fixture.dedicated_profile(rt.p)
                    plan = op.plan(rt.p, rt)["plan"]
                    stamp = op.digest(plan)
                    stage = op.apply(rt.p, stamp, rt, defer_migration=True)
                    self.assertEqual(stage["status"], "GATED")
                    if cut == "return-intent.json":
                        self.assertEqual(interrupted(rt, plan, "return", cut, True)[0], "crash")
                        events = list(rt.events)
                        with self.assertRaisesRegex(op.Held, "REVIEWED_RETURN_REQUIRED"):
                            op.migrate(rt.p, stamp, stage["migrationSha256"], rt)
                        self.assertEqual(rt.events, events)
                    else:
                        with patch.object(rt, "signal", side_effect=Crash), self.assertRaises(Crash):
                            op.migrate(rt.p, stamp, stage["migrationSha256"], rt)
                    self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))

    def test_DEP_58QD_05_unbound_dedicated_returns_across_migration(self):
        for cut in ("start-generation.json", "migration-intent.json", "migration-complete.json"):
            for after in (False, True):
                with self.subTest(cut=cut, after=after):
                    rt, _ = self.case()
                    fixture.dedicated_profile(rt.p)
                    plan = op.plan(rt.p, rt)["plan"]
                    stamp = op.digest(plan)
                    if cut == "start-generation.json":
                        self.assertEqual(interrupted(rt, plan, "apply", cut, after)[0], "crash")
                    else:
                        stage = op.apply(rt.p, stamp, rt, defer_migration=True)
                        record = op.record
                        def interrupt(directory, name, data):
                            if name == cut and not after:
                                raise Crash()
                            record(directory, name, data)
                            if name == cut:
                                raise Crash()
                        with patch.object(op, "record", interrupt), self.assertRaises(Crash):
                            op.migrate(rt.p, stamp, stage["migrationSha256"], rt)
                    self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))

    def test_DEP_58QD_06_missing_rollback_intent_after_io_failure(self):
        rt, plan = self.case()
        rt.fault = "readiness"
        original = op.record
        def record(root, name, data):
            if name == "rollback-intent.json":
                raise OSError("unavailable")
            original(root, name, data)
        with patch.object(op, "record", record):
            failure = op.apply(rt.p, op.digest(plan), rt)
        self.assertEqual((failure["status"], failure["rollback"]), ("HELD", "HELD"))
        self.oracle(rt, plan, return_operation.run(rt.p, op.digest(plan), rt))

    def test_DEP_58QD_07_digest_owner_survives_interruption_before_apply_review(self):
        import mandate
        import module_operation
        for private in (False, True):
            with self.subTest(private=private):
                case = self.governed_case()
                if not private:
                    case.p.pop("configDelta")
                    case.p["readyReturn"] = True
                else:
                    case.p["migration"]["options"] = {"DB_PASSWORD": "fixture"}
                call, req = case.governed_dispatch()
                stamp = call(0)["digest"]
                req.update(phase="apply", digest=stamp)
                with patch.object(module_operation, "save", side_effect=Crash), self.assertRaises(Crash):
                    call(1)
                req.update(phase="plan", run="2")
                req["digest"] = mandate.intent(req)
                # A fresh plan binds its private inputs to run 2. Replay the actual consumed approval from run 1.
                self.assertEqual(call(0)["digest"] == stamp, not private)
                req.update(phase="apply", digest=stamp)
                events = list(case.rt.events)
                reason = "APPROVED_PLAN_DRIFT" if private else "PLAN_ALREADY_CONSUMED"
                with self.assertRaisesRegex(mandate.Held, reason):
                    call(1)
                self.assertEqual(events, case.rt.events)
                self.assertEqual(op.read(case.root / "2", "approvals"), [])
                req.update(phase="rollback", run="3")
                self.assertEqual(call(1)["status"], "ROLLED_BACK")
                directory = case.root / stamp
                self.oracle(case.rt, op.read(directory, "plan.json"), op.read(directory, "return-receipt.json"))

    def test_DEP_58QD_08_foreign_restart_before_candidate_epoch(self):
        rt, plan = self.case()
        self.assertEqual(interrupted(rt, plan, "apply", "candidate-epoch.json", False)[0], "crash")
        rt.stop(fixture.NEW)
        rt.start(fixture.NEW)
        events = list(rt.events)
        held = return_operation.run(rt.p, op.digest(plan), rt)
        self.assertEqual((held["status"], held["reason"]), ("HELD", "START_GENERATION_CHANGED"))
        self.assertEqual(rt.events, events)
        self.assertFalse((Path(rt.p["journal"]) / op.digest(plan) / "return-intent.json").exists())

    def test_DEP_58QE_03_generation_at_stop(self):
        for inside_stop in (False, True):
            for already_exited in (False, True):
                with self.subTest(inside_stop=inside_stop, already_exited=already_exited):
                    rt, plan = self.case()
                    stamp = op.digest(plan)
                    self.assertEqual(interrupted(rt, plan, "apply", "candidate-epoch.json", False)[0], "crash")
                    stop, confirm = rt.stop, op.confirm
                    def foreign_restart():
                        stop(fixture.NEW)
                        rt.start(fixture.NEW)
                        if already_exited:
                            stop(fixture.NEW)
                    def at_stop(cid):
                        if inside_stop:
                            foreign_restart()
                        stop(cid)
                    def after_proof(root, name, value):
                        confirm(root, name, value)
                        if not inside_stop and name == "park-epoch.json":
                            foreign_restart()
                    with patch.object(rt, "stop", side_effect=at_stop) as requested, patch.object(op, "confirm", after_proof):
                        held = return_operation.run(rt.p, stamp, rt)
                    self.assertEqual((held["status"], held["reason"]), ("HELD", "START_GENERATION_CHANGED"))
                    self.assertEqual(requested.call_count, int(inside_stop))
                    self.assertFalse(rt.inspect(fixture.OLD)["State"]["Running"])
                    self.assertFalse((Path(rt.p["journal"]) / stamp / "return-receipt.json").exists())

    def test_DEP_58QE_04_ready_create_intent_redundant(self):
        for after_park in (False, True):
            with self.subTest(after_park=after_park):
                rt, plan = self.case()
                stamp = op.digest(plan)
                root = Path(rt.p["journal"]) / stamp
                self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
                if after_park:
                    self.assertEqual(interrupted(rt, plan, "return", "new-rename", True)[0], "crash")
                    (root / "created.json").unlink()
                (root / "create-intent.json").unlink()
                self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))
                (root / "created.json").unlink()
                self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))

        rt, plan = self.case()
        stamp = op.digest(plan)
        root = Path(rt.p["journal"]) / stamp
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        (root / "create-intent.json").unlink()
        (root / "created.json").write_text(json.dumps({"cid": fixture.OLD}))
        events = list(rt.events)
        held = return_operation.run(rt.p, stamp, rt)
        self.assertEqual(held["status"], "HELD")
        self.assertEqual(events, rt.events)

    def test_DEP_58QD_09_http_change_and_terminal_retry(self):
        rt, _ = self.case()
        rt.p["readiness"]["acceptStatus"] = [200, 204]
        plan = op.plan(rt.p, rt)["plan"]
        stamp = op.digest(plan)
        ready = op.apply(rt.p, stamp, rt)
        self.assertEqual(ready["readyHttp"], 200)
        with patch.object(rt, "probe", return_value=(204, b'{"status":"UP"}')):
            returned = return_operation.run(rt.p, stamp, rt)
            self.oracle(rt, plan, returned)
            self.assertEqual(returned["predecessorReadyHttp"], 204)
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))

    def test_DEP_58QD_10_review_owner_before_run_ledger(self):
        import store
        case = self.governed_case()
        call, req = case.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        save = store.save
        def cut(path, value, **kwargs):
            if path.name == "approvals":
                raise Crash()
            save(path, value, **kwargs)
        with patch.object(store, "save", cut), self.assertRaises(Crash):
            call(1)
        self.assertEqual(op.read(case.root / "1", "approvals"), [])
        req.update(run="2", phase="rollback")
        self.assertEqual(call(1)["status"], "ROLLED_BACK")
        self.assertNotIn("stop:" + fixture.OLD[0], case.rt.events)

    def test_DEP_58QD_11_compatible_schema_and_stopped_ready_candidate(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        root = Path(rt.p["journal"]) / stamp
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        rt.stop(fixture.NEW)
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))
        for mode, claim in (("dedicated", "migration-intent.json"), ("spring-flyway", "release-signal.json")):
            with self.subTest(mode=mode):
                profile = {"migration": {"mode": mode, "rollbackCompatible": False}}
                directory = root / mode
                directory.mkdir()
                reviewed.return_compatible(profile, directory)
                op.record(directory, claim, {})
                with self.assertRaisesRegex(op.Held, "MIGRATION_ROLLBACK_BLOCKED"):
                    reviewed.return_compatible(profile, directory)

    def test_DEP_58QD_12_epoch_and_receipt_prove_candidate_without_redundant_intents(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        directory = Path(rt.p["journal"]) / stamp
        for name in ("stop-intent.json", "start-intent.json", "release-signal.json", "start-generation.json"):
            (directory / name).unlink()
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))

    def test_bound_none_refuses_changed_database_before_stop(self):
        self.check_database_return(missing=False)

    def test_bound_none_refuses_missing_database_baseline_before_stop(self):
        self.check_database_return(missing=True)

    def test_DEP_58QD_13_bound_dedicated_keeps_compatible_committed_schema(self):
        import test_module_release_mcp as mcp
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.dedicated()
        net = next(iter(case.p["networks"]))
        case.p["configDelta"] = {"aliases": {net: ["reviewed-db-client"]}}
        stamp = case.planned()["digest"]
        gated = case.call("apply", stamp)
        self.assertEqual(case.call("migrate", gated["digest"])["status"], "READY")
        self.assertEqual(case.call("rollback", stamp, run="2")["status"], "ROLLED_BACK")
        self.assertEqual(case.db["history"][-1][0], 15)
        self.assertEqual(case.rt.inspect(case.p["container"])["Id"], fixture.OLD)

    def test_DEP_58QD_14_return_after_republication_of_ready(self):
        import mandate
        import module_operation
        for mode in ("none", "dedicated"):
            with self.subTest(mode=mode):
                case = self.governed_case()
                if mode == "dedicated":
                    fixture.dedicated_profile(case.p)
                call, req = case.governed_dispatch()
                stamp = call(0)["digest"]
                req.update(phase="apply", digest=stamp)
                count = 1
                if mode == "dedicated":
                    req.update(phase="migrate", digest=call(1)["digest"])
                    count = 2
                with patch.object(module_operation.operation.reviewed, "unlock", side_effect=Crash), self.assertRaises(Crash):
                    call(count)
                req.update(run="2", phase="plan")
                req["digest"] = mandate.intent(req)
                proposal = call(0)
                req.update(phase="apply", digest=proposal["digest"])
                self.assertEqual(call(1)["status"], "READY")
                req.update(run="3", phase="rollback", digest=stamp)
                self.assertEqual(call(1)["status"], "ROLLED_BACK")
                directory = case.root / stamp
                self.oracle(case.rt, op.read(directory, "plan.json"), op.read(directory, "return-receipt.json"))

    def test_DEP_58QD_15_return_after_uncertain_spring_signal(self):
        rt, _ = self.case()
        rt.p["migration"]["mode"] = "spring-flyway"
        plan = op.plan(rt.p, rt)["plan"]
        stamp = op.digest(plan)
        gated = op.apply(rt.p, stamp, rt, defer_migration=True)
        rt.fault = "lost_signal"
        failed = op.migrate(rt.p, stamp, gated["migrationSha256"], rt)
        self.assertEqual(failed["reason"], "FLYWAY_OUTCOME_UNCONFIRMED")
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))
        self.assertEqual(rt.events.count("signal:" + fixture.NEW[0]), 1)

    def test_DEP_58QD_16_consumed_migration_digest_has_one_run(self):
        import mandate
        import module_operation
        case = self.governed_case()
        fixture.dedicated_profile(case.p)
        call, req = case.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        stage = call(1)["digest"]
        req.update(phase="migrate", digest=stage)
        with patch.object(module_operation, "save", side_effect=Crash), self.assertRaises(Crash):
            call(2)
        req.update(run="2", phase="plan")
        req["digest"] = mandate.intent(req)
        recovery_stamp = call(0)["digest"]
        req.update(phase="apply", digest=recovery_stamp)
        self.assertEqual(call(1)["digest"], stage)
        req.update(phase="migrate", digest=stage)
        with self.assertRaisesRegex(mandate.Held, "PLAN_ALREADY_CONSUMED"):
            call(2)
        self.assertNotIn("migrate", case.rt.events)
        req.update(run="3", phase="rollback", digest=stamp)
        self.assertEqual(call(1)["status"], "ROLLED_BACK")

    def test_DEP_58QB_03_ready_with_unlock_io_failure(self):
        import mandate
        import module_operation
        case = self.governed_case()
        call, req = case.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        with patch.object(module_operation.operation.reviewed, "unlock", side_effect=OSError), self.assertRaises(mandate.Held):
            call(1)
        receipt = op.read(case.root / stamp, "receipt.json")
        failure = op.read(case.root / "1", "apply.result")
        self.assertEqual((receipt["status"], failure["status"]), ("READY", "HELD"))
        req.update(phase="rollback", run="2")
        self.assertEqual(call(1)["status"], "ROLLED_BACK")
        directory = case.root / stamp
        self.oracle(case.rt, op.read(directory, "plan.json"), op.read(directory, "return-receipt.json"))
        self.assertEqual(op.read(case.root / "1", "apply.result"), receipt)
        self.assertEqual(op.read(case.root / "1", "apply.unlock-failure"), failure)

    def test_DEP_58QB_04_recovery_review_consumed_before_apply_review(self):
        import mandate
        import module_operation
        case = self.governed_case()
        call, req = case.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        with patch.object(case.rt, "signal", side_effect=Crash), self.assertRaises(Crash):
            call(1)
        req.update(phase="plan", run="2")
        req["digest"] = mandate.intent(req)
        recovery_stamp = call(0)["digest"]
        req.update(phase="apply", digest=recovery_stamp)
        with patch.object(module_operation, "save", side_effect=Crash), self.assertRaises(Crash):
            call(1)
        self.assertEqual(op.read(case.root / "2", "approvals"), ["apply"])
        self.assertFalse((case.root / "2/apply.review").exists())
        req.update(phase="rollback", run="3", digest=stamp)
        self.assertEqual(call(1)["status"], "ROLLED_BACK")
        directory = case.root / stamp
        self.oracle(case.rt, op.read(directory, "plan.json"), op.read(directory, "return-receipt.json"))

    def test_DEP_58Q_05_stopped_candidate_and_lost_restore_start(self):
        with Pool(1) as retry, Pool(1) as finish:
            for point in ("new-start", "start-generation.json"):
                for started in (False, True):
                    rt, plan = self.case()
                    _, rt = interrupted(rt, plan, "apply", point, True)
                    rt.stop(fixture.NEW)
                    result, rt = run_child(retry, interrupted, rt, plan, "return", "old-start", started)
                    if point == "new-start":
                        # An exit before any epoch was observed is indistinguishable from a foreign stop/start/exit.
                        self.assertEqual((result["status"], result["reason"]), ("HELD", "START_GENERATION_UNCONFIRMED"))
                        continue
                    self.assertEqual(result, "crash", result)
                    result, rt = run_child(finish, interrupted, rt, plan, "return", None, False)
                    self.oracle(rt, plan, result)
                    self.assertEqual(rt.events.count("gate:" + fixture.OLD[0]), 1)

    def test_DEP_58Q_06_recycle_cut(self):
        with Pool(1) as retry, Pool(1) as finish:
            for point in ("restore-recycle.json", "old-stop", "recycled-restore-start.json",
                          "recycled-restore-generation.json", "recycled-restore-signal.json", "old-signal"):
                for side in (False, True):
                    with self.subTest(point=point, side=side):
                        rt, plan = self.case()
                        self.assertEqual(op.apply(rt.p, op.digest(plan), rt)["status"], "READY")
                        result, rt = interrupted(rt, plan, "return", "restore-signal.json", True)
                        self.assertEqual(result, "crash", result)
                        result, rt = run_child(retry, interrupted, rt, plan, "return", point, side)
                        self.assertEqual(result, "crash", result)
                        result, rt = run_child(finish, interrupted, rt, plan, "return", None, False)
                        self.oracle(rt, plan, result)
                        self.assertEqual(rt.events.count("signal:" + fixture.OLD[0]), 1)

    def test_DEP_58Q_20_delayed_delivery_before_recycle_stop(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        _, rt = interrupted(rt, plan, "return", "restore-signal.json", True)
        _, rt = interrupted(rt, plan, "return", "restore-recycle.json", True)
        rt.signal(fixture.OLD)
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))
        self.assertEqual(rt.events.count("gate:" + fixture.OLD[0]), 1)
        self.assertEqual(rt.events.count("signal:" + fixture.OLD[0]), 1)

    def test_DEP_58Q_07_resume_failure_restores_and_preserves_held(self):
        for started in (False, True):
            rt, plan = self.case()
            _, rt = interrupted(rt, plan, "apply", "start-generation.json", True)
            rt.fault = "readiness"
            start = rt.start
            def lost(cid):
                if started:
                    start(cid)
                raise OSError("lost response")
            with patch.object(rt, "start", lost):
                failed = recovery.resume(rt.p, rt, recovery.proposal(rt.p, rt))
            self.assertEqual((failed["status"], failed["rollback"]), ("HELD", "HELD"))
            root = Path(rt.p["journal"]) / op.digest(plan)
            self.assertEqual(failed, op.read(root, "receipt.json"))
            self.oracle(rt, plan, return_operation.run(rt.p, root.name, rt))
            self.assertEqual(failed, op.read(root, "receipt.json"))

    def test_DEP_58Q_14_drift_before_effect(self):
        for fault in ("cid", "generation", "digest", "bind", "endpoint", "owner", "empty-lock", "stale-plan"):
            with self.subTest(fault=fault):
                rt, plan = self.case()
                stamp = op.digest(plan)
                root = Path(rt.p["journal"]) / stamp
                self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
                if fault in ("cid", "digest"):
                    receipt = op.read(root, "receipt.json")
                    receipt["successorCid" if fault == "cid" else "configDeltaSha256"] = "a" * 64
                    (root / "receipt.json").write_text(json.dumps(receipt))
                elif fault == "bind":
                    rt.docs[fixture.NEW]["Mounts"][0]["Destination"] += "-other"
                elif fault == "endpoint":
                    next(iter(rt.docs[fixture.NEW]["NetworkSettings"]["Networks"].values()))["Aliases"].append("other")
                elif fault == "generation":
                    rt.docs[fixture.NEW]["State"]["StartedAt"] = "other"
                elif fault == "stale-plan":
                    stamp = "a" * 64
                else:
                    lock = reviewed.lock_path(rt.p)
                    lock.mkdir()
                    if fault == "owner":
                        op.record(lock, "owner.json", {"planSha256": "b" * 64})
                before = json.dumps(rt.docs)
                events = list(rt.events)
                result = return_operation.run(rt.p, stamp, rt)
                self.assertEqual(result["status"], "HELD", result)
                self.assertEqual(json.dumps(rt.docs), before)
                self.assertEqual(rt.events, events)

    def test_repeated_return_receipt_stops_replan(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        root = Path(rt.p["journal"]) / stamp
        root.mkdir()
        (root / "return-receipt.json").write_bytes(b"{}")
        with patch.object(reviewed, "digest", side_effect=[stamp, stamp]):
            with self.assertRaisesRegex(op.Held, "JOURNAL_HISTORY_CHANGED"):
                reviewed.bind_plan(rt.p, plan, None)

    def test_DEP_58Q_18_pre_stop_replan_and_late_retry(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        _, rt = interrupted(rt, plan, "apply", "baseline.private.json", False)
        self.oracle(rt, plan, return_operation.run(rt.p, stamp, rt))
        new = op.plan(rt.p, rt)
        self.assertNotEqual(new["planSha256"], stamp)
        self.assertEqual(new["status"], "PLANNED", new)
        reviewed.acquire(reviewed.lock_path(rt.p), new["planSha256"], new["plan"])
        before = list(rt.events)
        late = return_operation.run(rt.p, stamp, rt)
        self.assertEqual(late["status"], "HELD")
        self.assertEqual(rt.events, before)
        reviewed.owner(reviewed.lock_path(rt.p), new["planSha256"])

    def test_DEP_58QG_02_multiple_run_cids_hold_before_stop(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        extra = "c" * 64
        rt.docs[extra] = dict(rt.inspect(fixture.NEW), Name="/unexpected", Id=extra)
        before = rt.events.copy()
        result = return_operation.run(rt.p, stamp, rt)
        self.assertEqual(result["reason"], "IMMEDIATE_SUCCESSOR_CHANGED")
        self.assertEqual(before, rt.events)

    def test_DEP_58Q_19_first_park_inspect_drift(self):
        rt, plan = self.case()
        stamp = op.digest(plan)
        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
        result, rt = interrupted(rt, plan, "return", "return-intent.json", True)
        self.assertEqual(result, "crash")
        original = op.park
        def drift(engine, cid, name, networks, **kwargs):
            rt.docs[cid]["State"]["StartedAt"] = "foreign"
            return original(engine, cid, name, networks, **kwargs)
        events = list(rt.events)
        with patch.object(op, "park", drift):
            held = return_operation.run(rt.p, stamp, rt)
        self.assertEqual(held["status"], "HELD")
        self.assertEqual(rt.events, events)
        self.assertTrue(rt.inspect(fixture.NEW)["State"]["Running"])

    def test_DEP_58Q_15_late_create_after_empty_inspect(self):
        cells = sum(self.late_create_loss_row(after) for after in (False, True))
        print(f"D-080 late CREATE: 2 interruption boundaries, {cells} cases", flush=True)

    def test_DEP_58Q_21_ready_published_by_recovery_dispatch(self):
        import mandate
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p.update(readyReturn=True, migration={"mode": "none", "rollbackCompatible": True})
        call, req = case.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        with patch.object(case.rt, "signal", side_effect=Crash), self.assertRaises(Crash):
            call(1)
        # The signal reached PID 1 before the worker died; a recovery apply proves readiness.
        case.rt.signal(fixture.NEW)
        req.update(run="2", phase="plan")
        req["digest"] = mandate.intent(req)
        recovery_stamp = call(0)["digest"]
        req.update(phase="apply", digest=recovery_stamp)
        self.assertEqual(call(1)["status"], "READY")
        req.update(run="3", phase="rollback", digest=stamp)
        self.assertEqual(call(1)["status"], "ROLLED_BACK")
        plan = op.read(case.root / stamp, "plan.json")
        self.oracle(case.rt, plan, op.read(case.root / stamp, "return-receipt.json"))


class DeltaEngine(fixture.Engine):
    def verify_mounted_bind(self, doc, bind):
        if hashlib.sha256(self.mounted[doc["Id"], bind["target"]]).hexdigest() != bind["sha256"]:
            raise op.Held("BIND_DIGEST_CHANGED")

    def create(self, name, request):
        cid = super().create(name, request)
        doc = self.docs[cid]
        for bind in request["HostConfig"].get("Binds") or []:
            source, target, mode = bind.split(":")
            doc["Mounts"].append(dict(Type="bind", Source=source, Destination=target,
                                      Mode=mode, RW=mode != "ro", Propagation="rprivate"))
        return cid


class ConfigDeltaTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        p = self.p = json.loads(fixture.PROFILE.read_bytes())
        p.update(inbox=str(self.root), journal=str(self.root), nsenter=str(self.root / "nsenter"),
                 dockerSocket=str(self.root / "sock"), bindRoots=["/fixture-input"],
                 envAllowlist=["FEATURE", "KEEP", "CREDENTIAL_FILE"], showValues=["FEATURE"])
        p["ci"].update(runId=15, runAttempt=1, artifactId=17)
        p["migration"] = {"mode": "none", "rollbackCompatible": True}
        for i, net in enumerate(p["networks"].values(), 1):
            net["ipv4"] = f"192.0.2.{i}"
        p["readiness"]["attempts"] = 2
        p["oldImage"] = "sha256:" + "a" * 64
        key = Path(self.enterContext(tempfile.TemporaryDirectory())) / ".release-hmac.key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        p["fingerprintKeyFile"] = str(key)
        self.rt = DeltaEngine(p, fixture.artifact(p, self.root))
        self.old = self.rt.inspect(fixture.OLD)
        self.net = next(iter(p["networks"]))
        self.change = {"name": "FEATURE", "before": None, "after": "enabled"}
        self.source_bytes = b"synthetic fixture"
        self.bind = {"source": "/fixture-input/config", "target": "/fixture-config",
                     "mode": "ro", "sha256": hashlib.sha256(self.source_bytes).hexdigest()}
        self.delta = {"env": [self.change, {"name": "KEEP", "before": "fixture", "after": None},
                              {"name": "CREDENTIAL_FILE", "before": None, "after": self.bind["target"]}],
                      "aliases": {self.net: ["fixture-alias"]}, "binds": [self.bind]}

    def install_delta(self):
        self.p["configDelta"] = self.delta
        self.rt.mounted = {(fixture.NEW, self.bind["target"]): self.source_bytes}
        # The Engine and host are synthetic. Exercise the common path/policy grammar
        # and content pin while substituting the POSIX root-owned file reader.
        def fixture_file(entry, roots, *, profile):
            mount = frame_spec.bind_shape(entry, roots, profile)
            if entry["sha256"] != hashlib.sha256(self.source_bytes).hexdigest():
                raise frame_spec.SpecHeld("BIND_DIGEST_CHANGED")
            return mount, {}
        self.enterContext(patch.object(frame_spec, "bind_facts", side_effect=fixture_file))
        self.enterContext(patch.object(dossier, "mounted", side_effect=lambda bind: self.source_bytes))

    def planned(self):
        result = op.plan(self.p, self.rt)
        self.assertEqual(result["status"], "PLANNED", result)
        return result

    def held(self, delta, code):
        self.p["configDelta"] = delta
        result = op.plan(self.p, self.rt)
        self.assertEqual((result["status"], result["reason"]), ("HELD", code))
        self.assertNotIn("load", self.rt.events)

    def assert_restored(self):
        doc = self.rt.inspect(self.p["container"])
        self.assertEqual(doc["Id"], self.old["Id"])
        self.assertTrue(doc["State"]["Running"])
        self.assertEqual(doc["Config"], self.old["Config"])
        self.assertEqual(doc["HostConfig"], self.old["HostConfig"])
        self.assertEqual(doc["Mounts"], self.old["Mounts"])
        frame.check_live_networks(self.old, doc)
        if fixture.NEW in self.rt.docs:
            failed = self.rt.inspect(self.p["failedName"])
            self.assertEqual(failed["Id"], fixture.NEW)
            self.assertFalse(failed["State"]["Running"])
            self.assertFalse(failed["NetworkSettings"]["Networks"])

    def test_DEP_58Q_12_bind_drift_at_gate(self):
        self.install_delta()
        stamp = self.planned()["planSha256"]
        with patch.object(op, "finish_apply", side_effect=Crash), self.assertRaises(Crash):
            op.apply(self.p, stamp, self.rt)
        self.source_bytes += b"changed"
        failure = recovery.resume(self.p, self.rt, recovery.proposal(self.p, self.rt))
        self.assertEqual((failure["reason"], failure["rollback"]), ("BIND_DIGEST_CHANGED", "ROLLED_BACK"))
        self.assertNotIn("signal:" + fixture.NEW[0], self.rt.events)
        self.assert_restored()

    def test_DEP_58QB_07_changed_mount_with_approved_host_replacement(self):
        self.install_delta()
        stamp = self.planned()["planSha256"]
        with patch.object(op, "finish_apply", side_effect=Crash), self.assertRaises(Crash):
            op.apply(self.p, stamp, self.rt)
        self.rt.mounted[fixture.NEW, self.bind["target"]] = b"old mounted inode was modified"
        failure = recovery.resume(self.p, self.rt, recovery.proposal(self.p, self.rt))
        self.assertEqual((failure["reason"], failure["rollback"]), ("BIND_DIGEST_CHANGED", "ROLLED_BACK"))
        self.assertNotIn("signal:" + fixture.NEW[0], self.rt.events)
        self.assertFalse((self.root / stamp / "release-signal.json").exists())
        self.assert_restored()

    @unittest.skipUnless(sys.platform == "linux", "requires procfs process root")
    def test_DEP_58QB_07_proc_root_reads_the_pinned_inode(self):
        source, mounted = self.root / "source", self.root / "mounted"
        source.write_bytes(self.source_bytes)
        os.link(source, mounted)
        bind = dict(self.bind, source=str(source), target=str(mounted))
        doc = {"State": {"Running": True, "Pid": os.getpid()}}
        rt = op.Docker(self.p)
        rt.verify_mounted_bind(doc, bind)
        replacement = self.root / "replacement"
        replacement.write_bytes(self.source_bytes)
        replacement.replace(source)
        mounted.write_bytes(b"changed behind the mount")
        with self.assertRaisesRegex(op.Held, "^BIND_DIGEST_CHANGED$"):
            rt.verify_mounted_bind(doc, bind)

    def test_DEP_58Q_13_combined_create(self):
        self.install_delta()
        plan = self.planned()
        stamp = plan["planSha256"]
        result = op.apply(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "READY", result)
        published = json.dumps([plan, result])
        self.assertNotIn(self.bind["sha256"], published)
        self.assertNotIn(op.digest(self.p["configDelta"]), published)
        doc = self.rt.inspect(fixture.NEW)
        self.assertIn("FEATURE=enabled", doc["Config"]["Env"])
        self.assertNotIn("KEEP=fixture", doc["Config"]["Env"])
        self.assertIn(self.bind["target"], [m["Destination"] for m in doc["Mounts"]])
        self.assertIn("fixture-alias", doc["NetworkSettings"]["Networks"][self.net]["Aliases"])
        self.assertEqual(return_operation.run(self.p, stamp, self.rt)["status"], "ROLLED_BACK")
        self.assert_restored()
