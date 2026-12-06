"""Exercise the protected partial stop and the original run's reconciliation."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate, pipeline, runbooks, store
import test_semantic_provider_r3_operate as r3


class PartialStop(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(pipeline, "r3_window", return_value={"window": "approved"}))
        self.enterContext(patch.object(pipeline, "check_r3_window", return_value=300))
        self.enterContext(patch("semantic_identity_v25.semantic_command", side_effect=self.nft))
        self.origin = store.Journal(self.root / "81000002004").path
        self.cids = {"adapter": "a" * 64, "southbound": "b" * 64}
        self.tables = {role: "ouf_r3_" + role for role in self.cids}
        self.sup = {"statusPath": self.root / "supervisor", "coordinator": {
            "journalPath": str(self.root / "lease"), "nftBinding": {}},
            "semanticIngress": {"commands": {"socket": "/docker.sock"}, "table": self.tables["adapter"]}}
        self.cfg = {"socket": "/docker.sock", "leaseJournal": self.sup["coordinator"]["journalPath"],
                    "roleTables": list(self.tables.values()), "roleCids": list(self.cids.values()),
                    "installRoot": "/r3", "originalProfile": {"containerName": "semantic"}, "queue": {},
                    "retainedName": "retained", "failedName": "failed"}
        self.current = {"authorization": {"sequence": 61, "decision": "OPERATE", "sha256": "1" * 64},
                        "configurationSha256": "2" * 64, "lease": dict(pipeline.PARTIAL_STOP_CLOSED),
                        "supervisor": {"state": "WAITING", "reason": "EPOCH_NOT_LIVE",
                                       "unit": {"ActiveState": "active", "SubState": "running", "NRestarts": 0}},
                        "tables": {role: {"tableName": name, "inet": role == "adapter", "bridge": False}
                                   for role, name in self.tables.items()}, "candidates": {}}
        for role, cid in self.cids.items():
            self.current["candidates"][role] = {"cid": cid, "epoch": {"epoch": 121, "bootId": "boot"},
                                               "docker": {"StartedAt": "time"}}
            self.set_role(role, "STARTED" if role == "adapter" else "FAILED")
        store.save(self.root / "forward-stage", {"run": self.origin.name})
        store.save(self.root / "lease", {**self.current["lease"], "generation": 12})
        store.save(self.root / "supervisor", self.current["supervisor"])
        claim = self.plan_row()
        request = dict(run=self.origin.name, attempt="1", commit="c" * 40, direction="forward",
                       release="next", queue="empty")
        first = {"head": 60, "sequence": 61, "profileSha256": mandate.digest(self.cfg),
                 "intent": mandate.intent(request), "authority": "authority"}
        parent = mandate.digest(first)
        stage = {"parent": parent, "issue": None, "cid": "e" * 64}
        store.save(self.origin / "plan", first)
        store.save(self.origin / "stage", stage)
        store.save(self.root / "forward", {"run": self.origin.name, "plan": parent})
        store.save(self.origin / "create.receipt", {"result": stage["cid"]})
        for phase, stamp in (("apply", parent), ("sign", mandate.digest(stage))):
            store.save(self.origin / (phase + ".review"), {"request": dict(request, phase=phase, digest=stamp)})
        store.save(self.origin / "failure-stop.claim", claim)
        self.stamp = mandate.digest(claim)
        store.save(self.origin / "failure-stop.failure", {"planSha256": self.stamp, "reason": "RENEWAL_TIMEOUT"})
        self.req = dict(run="123", attempt="1", commit="c" * 40, release="next", direction="compensate",
                        queue="empty", failureRun=self.origin.name, claimSha256=self.stamp, phase="plan")
        self.submissions = []
        self.planned = {}
        self.collision_requests = 0
        self.clear_residue = True
        self.enterContext(patch.object(runbooks.Books, "binding", return_value=Path("stop-61")))
        self.book_invoke = self.enterContext(patch.object(runbooks.Books, "invoke", side_effect=self.invoke_book))
        self.wait_renewal = self.enterContext(patch.object(runbooks.Books, "wait_renewal"))

    def set_role(self, role, state):
        row = self.current["candidates"][role]
        live = state == "STARTED"
        row["docker"].update(Running=live, Status="running" if live else "exited", Pid=42 if live else 0)
        row["epoch"].update(state=state, live=live)

    def nft(self, *_):
        return json.dumps({"nftables": [{"table": {"name": row["tableName"]}}
            for row in self.current["tables"].values() if row["inet"] or row["bridge"]]})

    def plan_row(self):
        return dict(status="PLAN_READY", action="stop", planSha256="3" * 64, installRoot=self.cfg["installRoot"],
                    outputDirectory=str(self.root / "native-stop"),
                    observation=copy.deepcopy(self.current), lastObservation=copy.deepcopy(self.current))

    def invoke_book(self, path, argv, env, approved):
        self.assertEqual((path.name, env["AZIONE"]), ("stop-61", "stop"))
        if argv[0] == "apply":
            if self.current != self.planned[approved]:
                row = dict(status="HELD", reason="R3_PLAN_DIGEST_CHANGED", action="stop", doNotRerunApply=False,
                           dockerStopRequests=self.collision_requests)
                return subprocess.CompletedProcess(argv, 1, json.dumps(row).encode())
            self.submissions.append(self.cids["adapter"])
            self.set_role("adapter", "DELETED")
            self.current["tables"]["adapter"].update(inet=False, bridge=False)
            if self.clear_residue:
                self.current["tables"]["southbound"].update(inet=False, bridge=False)
                self.current.pop("failedRoleTables", None)
            row = dict(status=runbooks.SUCCESS["stop"], planSha256=approved, dockerStopRequests=1)
        elif any(v["docker"]["Running"] for v in self.current["candidates"].values()):
            row = self.plan_row()
            row["planSha256"] = mandate.digest({"observation": row["observation"], "home": env["HOME"]})
            self.planned[row["planSha256"]] = row["observation"]
        else:
            row = dict(status="HELD", reason="R3_STOP_NO_RUNNING_CANDIDATE", action="stop",
                       doNotRerunApply=False, dockerStopRequests=0)
        row["lastObservation"] = self.current
        return subprocess.CompletedProcess(argv, int(row["status"] == "HELD"), json.dumps(row).encode())

    def cutover(self, **fields):
        req = {**self.req, **fields}
        req.setdefault("digest", mandate.intent(req))
        cutover = pipeline.Cutover(self.cfg, self.root, req)
        self.enterContext(patch.object(cutover, "current_version", return_value=61))
        self.enterContext(patch.object(cutover, "authority", return_value="authority"))
        self.enterContext(patch.object(cutover, "supervisor", return_value=self.sup))
        self.enterContext(patch.object(cutover.engine, "inspect", side_effect=lambda cid: {
            "Id": cid, "State": self.current["candidates"][next(r for r, c in self.cids.items() if c == cid)]["docker"]}))
        return cutover

    def test_only_live_adapter_stops_and_return_uses_reconciliation(self):
        started = self.cutover()
        plan = started.execute_phase("plan review")
        proof = {"books": [], "unsubmitted": self.stamp, "proof": store.read(self.origin / "failure-stop.failure")}
        self.assertEqual(plan["compensation"], {"run": self.origin.name, "claimSha256": self.stamp, "head": 61,
                                              "epochs": {"adapter": 121, "southbound": 121}, "claim": "failure-stop",
                                              "cids": self.cids, "stopRoles": ["adapter"],
                                              "zeroStop": mandate.digest(proof)})
        self.assertEqual(self.submissions, [])
        returning = self.cutover(direction="return", run="124")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_RECONCILIATION_REQUIRED"):
            returning.partial_stop_return(61)
        result = self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertEqual(result["status"], "RECONCILED")
        self.assertEqual(self.submissions, [self.cids["adapter"]])
        self.wait_renewal.assert_not_called()
        self.assertEqual(store.read(self.root / "lease"), {**pipeline.PARTIAL_STOP_CLOSED, "generation": 12})
        self.assertEqual(mandate.digest(store.read(self.origin / "failure-stop.claim")), self.stamp)
        self.assertFalse((self.origin / "failure-stop.receipt").exists())
        self.assertEqual(returning.partial_stop_return(61), {"failureStopReconciliation": result["digest"]})
        self.current["tables"]["southbound"]["bridge"] = True
        with self.assertRaisesRegex(mandate.Held, "ROLE_TABLES_PRESENT"):
            returning.partial_stop_return(61)

    def test_initial_return_stop_recovers_after_effect_before_receipt(self):
        from interruption_sweep import ProcessLost

        claim = store.read(self.origin / "failure-stop.claim")
        (self.origin / "failure-stop.claim").unlink()
        request = dict(run=self.origin.name, attempt="1", commit="c" * 40, direction="return",
                       release="next", queue="empty")
        first = {"head": 61, "sequence": 62, "stop": claim, "profileSha256": mandate.digest(self.cfg),
                 "intent": mandate.intent(request), "authority": "authority"}
        parent = mandate.digest(first)
        store.save(self.origin / "plan", first, replace=True)
        store.save(self.root / "return", {"run": self.origin.name, "plan": parent})
        store.save(self.origin / "apply.review", {"request": dict(request, phase="apply", digest=parent)}, replace=True)
        store.save(self.origin / "stop.claim", claim)
        store.save(self.origin / "stop-fence", {"planSha256": mandate.digest(claim)})
        plan = self.cutover().execute_phase("plan")
        self.assertEqual(plan["compensation"]["claim"], "stop")
        save = store.save

        def lose_after_stop(path, row, **kw):
            if path.name == "stop-compensation.receipt":
                raise ProcessLost()
            return save(path, row, **kw)

        with patch.object(store, "save", side_effect=lose_after_stop), self.assertRaises(ProcessLost):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("approved")
        self.assertEqual(self.submissions, [self.cids["adapter"]])
        self.assertFalse((self.origin / "stop.reconciliation").exists())
        replacement = self.cutover(run="125").execute_phase("new plan")
        self.assertEqual(self.cutover(run="125", phase="apply", digest=replacement["digest"])
                         .execute_phase("approved")["status"], "RECONCILED")
        self.assertEqual(self.submissions, [self.cids["adapter"]])
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_TRANSACTION_DRIFT"):
            self.cutover(run="126").execute_phase("already reconciled")

    def test_initial_stop_cut_before_submission_proves_zero(self):
        (self.origin / "failure-stop.claim").unlink()
        self.set_role("southbound", "STARTED")
        self.current["lease"] = {"state": "LEASE_READY", "leaseAuthorized": True}
        self.current["supervisor"]["state"] = "ACTIVE"
        claim = {**self.plan_row(), "outputDirectory": str(self.root / "no-native-output")}
        first = store.read(self.origin / "plan")
        first.update(head=61, sequence=62, stop=claim)
        parent = mandate.digest(first)
        apply = store.read(self.origin / "apply.review")
        apply["request"]["digest"] = parent
        store.save(self.origin / "plan", first, replace=True)
        store.save(self.origin / "apply.review", apply, replace=True)
        store.save(self.root / "forward", {"run": self.origin.name, "plan": parent}, replace=True)
        store.save(self.origin / "stop.claim", claim)
        self.req["claimSha256"] = stamp = mandate.digest(claim)
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_ZERO_EFFECT_UNPROVEN"):
            self.cutover(run="125").execute_phase("plan")
        store.save(self.origin / "stop-fence", {"planSha256": stamp})
        planned = self.cutover(run="126").execute_phase("new plan")
        applied = self.cutover(run="126", phase="apply", digest=planned["digest"])
        self.assertEqual(applied.execute_phase("approved")["status"], "STOP_NOT_EXECUTED")
        self.assertTrue(self.cutover(direction="forward", run="127").stop_unattempted(self.origin.name))
        self.assertEqual(self.submissions, [])

    def test_both_running_are_held(self):
        self.set_role("southbound", "STARTED")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_COHORT_DRIFT"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def failed_tables(self):
        self.current["tables"]["adapter"]["bridge"] = True
        self.current["tables"]["southbound"].update(inet=True, bridge=True)
        failed = self.current["candidates"]["southbound"]
        failed["epoch"]["failure"] = "TWO_PHASE_BROKER_DENIED"
        failed["denials"] = [{"epoch": 121, "mode": "prepare", "reason": "COMMON_LOCK_TIMEOUT"}]
        self.current["candidates"]["adapter"]["docker"]["Pid"] = 1229204
        claim = self.plan_row()
        store.save(self.origin / "failure-stop.claim", claim, replace=True)
        self.stamp = self.req["claimSha256"] = mandate.digest(claim)
        store.save(self.origin / "failure-stop.failure", {"planSha256": self.stamp, "reason": "RENEWAL_TIMEOUT"},
                   replace=True)
        self.current["failedRoleTables"] = {"role": "southbound", "driverSha256": "d" * 64,
                                            "structureSha256": "e" * 64, "preexecRecordSha256": "f" * 64,
                                            "normalizationRequired": False}

    def test_runbook_proof_is_preserved_through_approval_and_reconciliation(self):
        operator = r3.FailedRoleStop()
        self.addCleanup(operator.doCleanups)
        operator.setUp()
        before = operator.approved_stop_with_numeric_ifindexes()
        proof = before["failedRoleTables"]
        self.failed_tables()
        self.current["failedRoleTables"] = proof
        planning = self.cutover()
        plan = planning.execute_phase("plan review")
        approved_book = store.read(planning.path / "plan")["book"]
        self.assertEqual(approved_book["observation"]["failedRoleTables"], proof)
        self.assertEqual(plan["compensation"]["stopRoles"], ["adapter"])
        self.assertEqual(plan["compensation"]["failedRoleTables"], proof)
        self.assertEqual(self.submissions, [])
        result = self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        _, argv, _, approved = self.book_invoke.call_args.args
        self.assertEqual(argv, ["apply", approved_book["planSha256"]])
        approved_observation = {**before, "failedRoleTables": self.planned[approved]["failedRoleTables"]}
        observed = operator.observe(operator.args, stop_cleanup=approved_observation)
        self.assertEqual(observed["failedRoleTables"], proof)
        operator.backend.remove.assert_called_once_with()
        self.assertEqual(result["status"], "RECONCILED")
        receipt = store.read(self.origin / "failure-stop.reconciliation")
        self.assertEqual(receipt["scope"]["failedRoleTables"], proof)
        self.assertEqual(self.submissions, [self.cids["adapter"]])
        self.assertTrue(all(not t[f] for t in self.current["tables"].values() for f in ("inet", "bridge")))
        self.wait_renewal.assert_not_called()

    def test_legacy_three_field_proof_is_held(self):
        self.failed_tables()
        proof = self.current["failedRoleTables"]
        del proof["preexecRecordSha256"], proof["normalizationRequired"]
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_COHORT_DRIFT"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def test_wrong_failed_role_proof_fields_are_held(self):
        self.failed_tables()
        proof = self.current["failedRoleTables"]
        for field, value in (("role", "adapter"), ("driverSha256", 1), ("structureSha256", "e" * 63),
                             ("preexecRecordSha256", "z" * 64), ("preexecRecordSha256", None),
                             ("normalizationRequired", 0), ("normalizationRequired", "false"), ("extra", True)):
            with self.subTest(field=field, value=value):
                self.current["failedRoleTables"] = {**proof, field: value}
                with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_COHORT_DRIFT"):
                    self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def test_failed_role_presence_without_r3_proof_is_held(self):
        self.failed_tables()
        self.current.pop("failedRoleTables")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_COHORT_DRIFT"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def test_residual_tables_after_apply_prevent_reconciliation(self):
        self.failed_tables()
        self.clear_residue = False
        plan = self.cutover().execute_phase("plan review")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_READBACK_DRIFT"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())

    def test_both_exited_are_reconciled_without_an_apply_request(self):
        self.set_role("adapter", "DELETED")
        self.current["tables"]["adapter"]["inet"] = False
        store.save(self.origin / "failure-stop-compensation.claim", {"run": "122", "planSha256": "4" * 64})
        plan = self.cutover().execute_phase("plan review")
        self.assertEqual(plan["compensation"]["stopRoles"], [])
        result = self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertEqual(result["status"], "RECONCILED")
        self.assertEqual(self.submissions, [])

    def test_original_claim_mismatch_is_held(self):
        planned = self.cutover().execute_phase("plan review")
        with self.assertRaisesRegex(mandate.Held, "RECOVERY_CLAIM_DRIFT"):
            self.cutover(phase="apply", digest=planned["digest"], claimSha256="0" * 64).execute_phase("review")
        self.assertEqual(self.submissions, [])

    def test_original_claim_byte_change_is_held(self):
        planned = self.cutover().execute_phase("plan review")
        claim = self.origin / "failure-stop.claim"
        store.save_bytes(claim, claim.read_bytes() + b"\n", replace=True)
        with self.assertRaisesRegex(mandate.Held, "RECOVERY_CLAIM_DRIFT"):
            self.cutover(phase="apply", digest=planned["digest"]).execute_phase("review")

    def test_second_role_starting_after_review_blocks_stop(self):
        planned = self.cutover().execute_phase("plan review")
        self.set_role("southbound", "STARTED")
        with self.assertRaisesRegex(mandate.Held, "STOP_REQUIRES_NEW_REVIEW"):
            self.cutover(phase="apply", digest=planned["digest"]).execute_phase("review")
        self.assertEqual(self.submissions, [])
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())

    def test_prior_ambiguous_request_cannot_stop_again(self):
        store.save(self.origin / "failure-stop-compensation.claim", {"run": "122", "planSha256": "4" * 64})
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_OUTCOME_REQUIRES_RECONCILIATION"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def test_original_stop_may_be_pending_at_unchanged_pid(self):
        claim = store.read(self.origin / "failure-stop.claim")
        (self.origin / "failure-stop.failure").unlink()
        Path(claim["outputDirectory"]).mkdir()
        self.assertEqual(self.current["candidates"]["adapter"], claim["observation"]["candidates"]["adapter"])
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_ZERO_EFFECT_UNPROVEN"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])
        self.assertFalse((self.origin / "failure-stop-compensation.claim").exists())

    def test_apply_rechecks_original_stop_outcome(self):
        plan = self.cutover().execute_phase("plan review")
        claim = store.read(self.origin / "failure-stop.claim")
        Path(claim["outputDirectory"]).mkdir()
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_ZERO_EFFECT_UNPROVEN"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertEqual(self.submissions, [])

    def test_apply_requires_live_lease_to_remain_quiesced(self):
        plan = self.cutover().execute_phase("plan review")
        store.save(self.root / "lease", {"state": "LEASE_READY", "leaseAuthorized": True}, replace=True)
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_LEASE_DRIFT"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertEqual(self.submissions, [])
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())
        self.assertFalse((self.origin / "failure-stop-compensation.claim").exists())

    def test_stopped_plan_requires_active_supervisor(self):
        self.set_role("adapter", "DELETED")
        self.current["tables"]["adapter"]["inet"] = False
        self.current["supervisor"]["unit"]["ActiveState"] = "inactive"
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_SUPERVISOR_NOT_RUNNING"):
            self.cutover().execute_phase("plan review")
        self.assertEqual(self.submissions, [])

    def test_stopped_apply_requires_running_supervisor(self):
        self.set_role("adapter", "DELETED")
        self.current["tables"]["adapter"]["inet"] = False
        plan = self.cutover().execute_phase("plan review")
        self.current["supervisor"]["unit"]["SubState"] = "exited"
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_NOOP_DRIFT"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())
        self.assertEqual(self.submissions, [])

    def test_return_plan_rejects_new_epoch_for_either_cid(self):
        plan = self.cutover().execute_phase("plan review")
        self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        returning = self.cutover(direction="return", run="124")
        for role in self.cids:
            with self.subTest(role=role):
                row = self.current["candidates"][role]["epoch"]
                row["epoch"] = 42
                with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_EPOCH_DRIFT"):
                    returning.initial_r3_action(self.sup, 61)
                row["epoch"] = 121

    def test_return_apply_rereads_both_epochs_after_plan(self):
        plan = self.cutover().execute_phase("plan review")
        self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        returning = self.cutover(direction="return", run="124")
        kind, binding = returning.initial_r3_action(self.sup, 61)
        self.assertEqual(kind, "start")
        applying = self.cutover(direction="return", run="124", phase="apply")
        for role in self.cids:
            with self.subTest(role=role):
                row = self.current["candidates"][role]["epoch"]
                row["epoch"] = 42
                with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_EPOCH_DRIFT"):
                    applying.stage_supervisor({"installed": 61, **binding}, 61)
                row["epoch"] = 121

    def test_return_recovery_rechecks_epochs_before_reusing_previous_plan(self):
        plan = self.cutover().execute_phase("plan review")
        result = self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        prior = store.Journal(self.root / "124").path
        previous = {"failureStopReconciliation": result["digest"], "head": 61, "sequence": 39,
                    "profileSha256": mandate.digest(self.cfg), "authority": "authority"}
        store.save(prior / "plan", previous)
        store.save(self.root / "return", {"run": prior.name, "plan": mandate.digest(previous)})
        store.save(self.root / "return-stage", {"run": prior.name})
        returning = self.cutover(direction="return", run="125")
        self.current["candidates"]["adapter"]["epoch"]["epoch"] = 42
        for replan in (returning.restore_plan, returning.resume_gated):
            with self.subTest(replan=replan.__name__):
                with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_EPOCH_DRIFT"):
                    replan(61)

    def test_zero_request_collision_requires_new_review_and_allows_approved_replacement(self):
        plan = self.cutover().execute_phase("plan review")
        stale = self.cutover(run="124").execute_phase("other plan review")
        self.current["supervisor"]["unit"]["NRestarts"] += 1
        with self.assertRaisesRegex(mandate.Held, "STOP_REQUIRES_NEW_REVIEW"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        claim = self.origin / "failure-stop-compensation.claim"
        original = claim.read_bytes()
        self.assertEqual(self.submissions, [])

        replacement = self.cutover(run="125").execute_phase("new plan review")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_COMPENSATION_CLAIM_DRIFT"):
            self.cutover(run="124", phase="apply", digest=stale["digest"]).execute_phase("stale apply review")
        result = self.cutover(run="125", phase="apply", digest=replacement["digest"]).execute_phase("new apply review")
        self.assertEqual(result["status"], "RECONCILED")
        self.assertEqual(self.submissions, [self.cids["adapter"]])
        self.assertEqual(claim.read_bytes(), original)

    def test_collision_with_docker_requests_keeps_claim_blocked(self):
        plan = self.cutover().execute_phase("plan review")
        self.current["supervisor"]["unit"]["NRestarts"] += 1
        self.collision_requests = 1
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_HELD"):
            self.cutover(phase="apply", digest=plan["digest"]).execute_phase("apply review")
        with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_OUTCOME_REQUIRES_RECONCILIATION"):
            self.cutover(run="125").execute_phase("new plan review")

