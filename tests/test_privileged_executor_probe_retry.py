"""Check approval, live fencing and closure with independently chosen run IDs and epochs."""
from copy import deepcopy
from hashlib import sha256
import io
from pathlib import Path
import runpy
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate, pipeline, runbooks, store


class ProbeRetry(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(pipeline, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(pipeline, "allocated_profile", return_value={"containerName": "semantic"}))
        self.enterContext(patch.object(pipeline, "r3_window", return_value={"window": "approved"}))
        self.window = self.enterContext(patch.object(pipeline, "check_r3_window", return_value=300))
        self.origin = store.Journal(self.root / "81000100845").path
        self.sup = {"statusPath": str(self.root / "supervisor"),
                    "coordinator": {"journalPath": str(self.root / "lease")}}
        self.cid = "7" * 64
        self.epoch = {"containerId": self.cid, "bootId": "boot", "startedAt": "time"}
        self.generation = {"cid": self.cid, "pid": 1497900, "startedAt": "time"}
        self.cids = {"adapter": "a" * 64, "southbound": "b" * 64}
        self.authority = "1" * 64
        self.cfg = {"commit": "c" * 40, "socket": "/docker.sock", "queue": {},
                    "retainedName": "retained", "failedName": "failed",
                    "installRoot": str(self.root / "r3"), "roleCids": list(self.cids.values()),
                    "originalProfile": {"containerName": "semantic"},
                    "runbooks": {"probe-74": {"sha256": "f" * 64}},
                    "probe": {"C_R3_INPUTS": "old", "C_R3_INPUTS_SHA256": "old",
                              "C_INSTALLATION_PROFILE": "profile", "C_INSTALLATION_PROFILE_SHA256": "hash"}}
        self.epochs = {"adapter": 141, "southbound": 171}
        self.supervisor_row = {"state": "ACTIVE", "epochs": self.epochs, "authorizationSequence": 74}
        self.state = {"r3": {"authorization": {"sequence": 74, "decision": "OPERATE", "sha256": "2" * 64},
                             "configurationSha256": "3" * 64, "supervisor": self.supervisor_row,
                             "lease": {"state": "LEASE_READY", "leaseAuthorized": True},
                             "candidates": {role: self.candidate(role, cid) for role, cid in self.cids.items()}},
                      "semantic": {"containerId": self.cid, "generation": {"pid": 1497900}}}
        store.save(self.root / "supervisor", self.supervisor_row)
        store.save(self.root / "lease", self.state["r3"]["lease"])
        self.seed_transaction()
        self.apply_mode = "pass"
        self.rows = []
        self.requests = []
        self.proposals = {}
        self.enterContext(patch.object(runbooks.Books, "binding", return_value=Path("probe-74")))
        issued = self.enterContext(patch.object(runbooks, "issued_probe_inputs",
                                   return_value={"C_R3_INPUTS": "inputs", "C_R3_INPUTS_SHA256": "sha"}))
        self.addCleanup(lambda origin=self.origin: self.assertTrue(all(call.args[0] == origin for call in issued.call_args_list)))
        self.enterContext(patch.object(runbooks.Books, "invoke", side_effect=self.invoke))

    def candidate(self, role, cid):
        return {"cid": cid, "epoch": {"epoch": self.epochs[role], "bootId": "boot", "state": "STARTED", "live": True},
                "docker": {"Status": "running", "Running": True, "Pid": self.epochs[role], "StartedAt": "time"}}

    def seed_transaction(self, direction="return"):
        cfg = self.cfg
        put = lambda path, value: store.save(path, value, replace=path.exists())
        return_req = dict(run=self.origin.name, commit="d" * 40, attempt="1",
                          direction=direction, release="next", queue="empty")
        first = {"head": 73, "sequence": 74, "old": self.cid,
                 "authority": self.authority, "profileSha256": mandate.digest({**cfg, "commit": return_req["commit"]}),
                 "intent": mandate.intent(return_req), "source": "8" * 64,
                 "checkpoint": {"start.reconciliation": "4" * 64}}
        auth = Path(cfg["installRoot"]) / "authorization" / "74.json"
        auth.parent.mkdir(parents=True, exist_ok=True)
        payload = {"sequence": 74}
        put(auth, payload)
        issue = {"planSha256": "e" * 64, "payloadSha256": mandate.digest(payload), "payload": payload}
        stage = {"parent": mandate.digest(first), "issue": issue, "profile": cfg["originalProfile"],
                 "cid": self.cid, "epoch": self.epoch, "generation": self.generation}
        put(self.origin / "plan", first)
        put(self.origin / "stage", stage)
        for phase, stamp in (("plan", mandate.intent(return_req)), ("apply", mandate.digest(first)),
                             ("sign", issue["planSha256"])):
            put(self.origin / (phase + ".review"), {"request": dict(return_req, phase=phase, digest=stamp)})
        for way, run, plan in (("forward", "123", {"old": self.cid, "head": 36}),
                                     ("return", "456", {"old": self.cid})):
            path = store.Journal(self.root / run).path
            put(path / "plan", plan)
            put(self.root / way, {"run": run, "plan": mandate.digest(plan)})
        put(self.root / "forward-stage", {"run": self.origin.name if direction == "forward" else "123"})
        if direction == "forward":
            for key in ("return", "return-stage"):
                (self.root / key).unlink(missing_ok=True)
            owner = self.root / "123"
            baseline = {"old": self.cid, "head": 73, "sequence": 74}
            put(owner / "plan", baseline)
            put(self.root / "forward", {"run": "123", "plan": mandate.digest(baseline)})
        else:
            put(self.root / "return-stage", {"run": self.origin.name})
            put(self.root / "456" / "reconnect.receipt", {"result": self.cid})
        put(self.root / "123" / "create.receipt", {"result": self.cid if direction == "forward" else first["source"]})
        parent = mandate.digest(stage)
        put(self.origin / "issue.claim", {"parent": parent, "plan": issue["planSha256"]})
        upgrade = {"parent": parent, "plan": {}}
        put(self.origin / "upgrade.claim", upgrade)
        put(self.origin / "upgrade.receipt", {"planSha256": mandate.digest(upgrade), "result":
            {"versionBefore": 73, "versionAfter": 74, "authorization": {"sha256": issue["payloadSha256"]}}})
        parent = mandate.digest(stage)
        probe = {"parent": parent, "plan": self.probe_plan("historic")}
        start = {"parent": parent, "plan": {"planSha256": "5" * 64}}
        stop = {"planSha256": "6" * 64, "action": "stop", "installRoot": cfg["installRoot"],
                "observation": self.state["r3"], "outputDirectory": str(self.root / "native-stop")}
        self.claim_sha = mandate.digest(probe)
        for op, claim in (("start", start), ("signal", self.generation), ("probe", probe), ("failure-stop", stop)):
            put(self.origin / (op + ".claim"), claim)
        for op, claim, result in (("signal", self.generation, {"sent": 1}),
                                  ("start", start, {"status": runbooks.SUCCESS["start"], "action": "start",
                                                    "planSha256": start["plan"]["planSha256"], "dockerStartRequests": 2,
                                                    "lastObservation": self.state["r3"]})):
            put(self.origin / (op + ".receipt"), {"planSha256": mandate.digest(claim), "result": result})
        self.failure(self.origin, "probe", probe, "RUNBOOK_HELD")
        self.failure(self.origin, "failure-stop", stop, "STOP_REQUIRES_NEW_REVIEW")
        stop_result = {"status": "HELD", "action": "stop", "reason": "R3_PLAN_DIGEST_CHANGED",
                       "doNotRerunApply": False, "lastObservation": self.state["r3"],
                       **dict.fromkeys(pipeline.LIFECYCLE_COUNTERS, 0)}
        for op, book, result in (("probe", probe["plan"], self.provider_unavailable(probe["plan"])),
                                 ("stop", stop, stop_result)):
            put(self.origin / ("book-" + op), {"operation": op, "version": 74, "mode": "apply",
                       "returncode": 1, "approved": book["planSha256"], "result": result})
        put(self.origin / "proof-since", 1733317200)

    def test_retry_probe_holds_after_unrecorded_stop_retry(self):
        claim = store.read(self.origin / "failure-stop.claim")
        out = self.root / "native-stop-retry"
        store.save(self.origin / "failure-stop-retry-1",
                   {**claim, "outputDirectory": str(out), "planSha256": "9" * 64})
        store.save(self.origin / "failure-stop-fence", {"planSha256": mandate.digest(claim)})
        (self.origin / "failure-stop.failure").unlink()
        out.mkdir()
        with self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_STOP_OUTCOME_UNPROVEN"):
            self.run_phase("101")
        self.assertEqual(self.requests, [])
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())

    def test_retry_probe_excludes_the_distinct_initial_stop(self):
        claim = store.read(self.origin / "failure-stop.claim")
        initial = {**claim, "planSha256": "8" * 64, "outputDirectory": str(self.root / "initial-stop")}
        store.save(self.origin / "stop.claim", initial)
        store.save(self.origin / "book-initial-stop",
                   {"operation": "stop", "version": 74, "mode": "apply", "approved": initial["planSha256"],
                    "returncode": 0, "result": {"status": runbooks.SUCCESS["stop"], "dockerStopRequests": 2}})
        self.assertEqual(self.run_phase("101")["status"], "PLANNED")

    @staticmethod
    def failure(directory, op, claim, reason):
        path = directory / (op + ".failure")
        store.save(path, {"planSha256": mandate.digest(claim), "reason": reason}, replace=path.exists())

    def probe_plan(self, run):
        output = str(self.root / ("c-probe-" + run))
        return {"status": "PLAN_READY", "planSha256": mandate.digest(run), "outputDirectory": output,
                "bindings": {"inputs": "inputs", "output_directory": output}, "secretsRead": 0,
                "observation": deepcopy(self.state)}

    @staticmethod
    def provider_unavailable(plan):
        body = b'{"error":"PROVIDER_UNAVAILABLE"}'
        return {"status": "C_PROBE_FAILED", "reason": "C_P2_FAILED", "outputCreated": True,
                "containerLifecycleOperations": 0, "nftWrites": 0,
                "planSha256": plan["planSha256"], "before": plan["observation"],
                "after": deepcopy(plan["observation"]), "r3Unchanged": True,
                "tlsPreflight": {"outcome": "TLS_VERIFIED"},
                "cases": {"P1": {"httpStatus": 200, "passed": True},
                          "P2": {"httpStatus": 502, "passed": False, "outcome": "HTTP",
                                 "bodyLength": len(body), "bodySha256": sha256(body).hexdigest()}}}

    def invoke(self, path, argv, env, approved):
        home = Path(env["HOME"])
        self.assertEqual(path, Path("probe-74"))
        self.assertEqual(env["C_PROBE_STATE"], str(home / ".ouf-c-probe-v74-state"))
        self.assertEqual(env["C_R3_INPUTS"], "inputs")
        self.requests.append((home.name, argv[0]))
        if not approved:
            self.assertNotIn(home, self.proposals, "the native C book reserves one plan per HOME")
            row = self.proposals[home] = self.probe_plan(home.name)
            return SimpleNamespace(returncode=0, stdout=mandate.canonical(row))
        book = self.proposals[home]
        self.assertEqual(approved, book["planSha256"])
        if self.apply_mode != "pass":
            row = self.provider_unavailable(book)
            if self.apply_mode == "other-502":
                row["cases"]["P2"]["bodySha256"] = "0" * 64
            elif self.apply_mode == "r3-changed":
                row["r3Unchanged"] = False
            elif self.apply_mode == "after-drift":
                row["after"] = {"drift": True}
            elif self.apply_mode == "diagnosis-lost":
                row["diagnosisSaved"] = False
            return SimpleNamespace(returncode=1, stdout=mandate.canonical(row))
        row = dict(status="C_PROBE_PASSED", planSha256=approved, before=book["observation"],
                   after=book["observation"], r3Unchanged=True, failedCases=[],
                   containerLifecycleOperations=0, nftWrites=0,
                   cases={case: {"passed": True} for case in pipeline.PROBE_RETRY_CASES})
        return SimpleNamespace(returncode=0, stdout=mandate.canonical(row))

    def request(self, dispatch, stamp=None, **changes):
        req = dict(run=str(dispatch), phase="apply" if stamp else "plan", direction="retry-probe",
                   attempt="1", release="next", queue="empty", commit=self.cfg["commit"],
                   failureRun=self.origin.name, claimSha256=self.claim_sha)
        req.update(changes)
        return dict(req, digest=stamp or mandate.intent(req))

    def inspect(self, cid, *_):
        row = next((row for row in self.state["r3"]["candidates"].values() if row["cid"] == cid), None)
        return {"Id": cid, "State": row["docker"]} if row else None

    def run_phase(self, run, stamp=None, **changes):
        req = self.request(run, stamp, **changes)
        mandate.validate(req, self.cfg)
        cutover = pipeline.Cutover(self.cfg, self.root, req)
        with patch.object(cutover, "current_version", return_value=74), \
                patch.object(cutover, "authority", return_value=self.authority), \
                patch.object(cutover, "supervisor", return_value=self.sup), \
                patch.object(cutover, "observe", return_value=self.epoch), \
                patch.object(cutover, "ready"), patch.object(cutover, "check_verified", return_value=True), \
                patch.object(cutover, "dns_after_start", return_value={}), \
                patch.object(cutover.engine, "inspect", side_effect=self.inspect), \
                patch.object(cutover.queue, "snapshot", return_value=self.rows):
            return cutover.execute("review")

    def test_completion_and_original_receipts(self):
        original_files = {p.name: p.read_bytes() for p in self.origin.iterdir()}
        planned = self.run_phase(400)
        self.assertEqual(self.requests, [("400", "plan")])
        self.assertEqual({p.name: p.read_bytes() for p in self.origin.iterdir()}, original_files)
        with self.assertRaisesRegex(mandate.Held, "APPROVED_PLAN_DRIFT"):
            self.run_phase(400, "9" * 64)
        result = self.run_phase(400, planned["digest"])
        self.assertEqual(result["status"], "RETURN_COMPLETED")
        self.assertEqual(self.requests, [("400", "plan"), ("400", "apply")])
        receipt = store.read(self.origin / "result")
        self.assertEqual(mandate.digest(receipt), result["digest"])
        completion = receipt["probeRetry"]
        for key in ("start.claim", "signal.receipt", "probe.claim"):
            self.assertEqual(completion["checkpoint"][key], mandate.digest(store.read(self.origin / key)))
        stop = store.read(self.origin / "failure-stop.reconciliation")
        self.assertEqual(stop["status"], "STOP_NOT_EXECUTED")
        self.assertEqual(stop["dockerRequests"], 0)
        self.assertEqual(completion["stopReconciliationSha256"], mandate.digest(stop))
        for suffix, key in (("claim", "claimSha256"), ("receipt", "receiptSha256")):
            self.assertEqual(completion[key], mandate.digest(store.read(self.origin / ("probe-retry." + suffix))))
        self.assertFalse((self.root / "return-stage").exists())
        self.assertEqual(store.read(self.root / "last-closed")["run"], self.origin.name)
        self.assertEqual({k: (self.origin / k).read_bytes() for k in original_files}, original_files)
        with self.assertRaisesRegex(mandate.Held, "RECOVERY_OWNER_DRIFT"):
            self.run_phase(401)

    def test_provider_unavailable_allows_a_fresh_approved_attempt(self):
        self.apply_mode = "unavailable"
        for run in (400, 401):
            plan = self.run_phase(run)
            effect = plan["probeRetry"]["effect"]
            with self.assertRaisesRegex(mandate.Held, "C_P2_PROVIDER_UNAVAILABLE"):
                self.run_phase(run, plan["digest"])
            self.assertEqual(store.read(self.origin / (effect + ".claim"))["run"], str(run))
            self.assertEqual(store.read(self.origin / (effect + ".failure"))["reason"], "C_P2_PROVIDER_UNAVAILABLE")
            self.assertFalse((self.origin / "result").exists())
        self.apply_mode = "pass"
        plan = self.run_phase(402)
        self.assertEqual(self.run_phase(402, plan["digest"])["status"], "RETURN_COMPLETED")
        self.assertEqual([run for run, phase in self.requests if phase == "apply"], ["400", "401", "402"])

    def test_other_502_does_not_authorize_another_probe(self):
        self.apply_mode = "other-502"
        plan = self.run_phase(400)
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_HELD"):
            self.run_phase(400, plan["digest"])
        with self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN"):
            self.run_phase(401)
        self.assertEqual([run for run, phase in self.requests if phase == "apply"], ["400"])

    def test_mixed_provider_unavailable_outcomes_keep_the_retry_closed(self):
        for mode in ("r3-changed", "after-drift", "diagnosis-lost"):
            with self.subTest(mode=mode):
                self.setUp()
                self.apply_mode = mode
                plan = self.run_phase(400)
                with self.assertRaisesRegex(mandate.Held, "RUNBOOK_HELD"):
                    self.run_phase(400, plan["digest"])
                with self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN"):
                    self.run_phase(401)

    def test_plan_and_apply_reject_live_drift(self):
        expected = ("PROBE_RETRY_LEASE_DRIFT", "PROBE_RETRY_LEASE_DRIFT",
                    "PROBE_RETRY_SEMANTIC_DRIFT", "QUEUE_APPROVAL_DRIFT")
        for index, code in enumerate(expected):
            with self.subTest(code=code, case=index):
                run = 410 + index * 2
                plan = self.run_phase(run)
                state, epoch = deepcopy(self.state), self.epoch.copy()
                if index == 0:
                    store.save(self.root / "supervisor", {**self.supervisor_row, "epochs": {**self.epochs, "adapter": 45}},
                               replace=True)
                elif index == 1:
                    store.save(self.root / "lease", {"state": "QUIESCED", "leaseAuthorized": False}, replace=True)
                elif index == 2:
                    self.epoch = {**epoch, "startedAt": "different time"}
                else:
                    self.rows = [{"ref": "queued"}]
                for dispatch, stamp in ((run, plan["digest"]), (run + 1, None)):
                    with self.assertRaisesRegex(mandate.Held, code):
                        self.run_phase(dispatch, stamp)
                self.state, self.epoch, self.rows = state, epoch, []
                store.save(self.root / "supervisor", self.supervisor_row, replace=True)
                store.save(self.root / "lease", state["r3"]["lease"], replace=True)
        self.assertFalse(any(phase == "apply" for _, phase in self.requests))
        self.assertFalse((self.origin / "failure-stop.reconciliation").exists())

    def test_stop_with_docker_requests_is_not_reconciled(self):
        path = self.origin / "book-stop"
        invocation = store.read(path)
        invocation["result"]["dockerStartRequests"] = 1
        store.save(path, invocation, replace=True)
        with self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_STOP_OUTCOME_UNPROVEN"):
            self.run_phase(400)
        self.assertEqual(self.requests, [])

    def test_forward_probe_succeeded_before_executor_receipt(self):
        self.seed_transaction("forward")
        claim = store.read(self.origin / "probe.claim")
        book = claim["plan"]
        output = Path(book["outputDirectory"])
        output.mkdir()
        result = dict(status="C_PROBE_PASSED", planSha256=book["planSha256"], before=book["observation"],
                      after=book["observation"], r3Unchanged=True, failedCases=[],
                      containerLifecycleOperations=0, nftWrites=0,
                      cases={case: {"passed": True} for case in pipeline.PROBE_RETRY_CASES})
        store.save(output / "result.json", result)
        for key in ("book-probe", "probe.failure", "failure-stop.claim", "failure-stop.failure", "book-stop"):
            (self.origin / key).unlink()
        plan = self.run_phase(400)
        self.assertEqual(self.run_phase(400, plan["digest"])["status"], "FORWARD_COMPLETED")
        self.assertEqual(store.read(self.root / "completed-forward")["run"], self.origin.name)
        self.assertTrue(all(phase == "plan" for _, phase in self.requests))

    def test_retry_success_before_receipt_closes_without_second_probe(self):
        from interruption_sweep import ProcessLost

        planned = self.run_phase(400)
        save = store.save

        def lose_after_probe(path, value, **kw):
            if path.name == "probe-retry.receipt":
                raise ProcessLost()
            return save(path, value, **kw)

        with patch.object(store, "save", side_effect=lose_after_probe), self.assertRaises(ProcessLost):
            self.run_phase(400, planned["digest"])
        self.assertFalse((self.origin / "result").exists())
        resumed = self.run_phase(401)
        self.assertEqual(resumed["probeRetry"]["action"], "record-observed")
        self.assertEqual(self.run_phase(401, resumed["digest"])["status"], "RETURN_COMPLETED")
        self.assertEqual([run for run, phase in self.requests if phase == "apply"], ["400"])

    def test_matching_claim_from_different_run_cannot_recover(self):
        other = store.Journal(self.root / "885").path
        for path in self.origin.iterdir():
            store.save_bytes(other / path.name, path.read_bytes())
        with self.assertRaisesRegex(mandate.Held, "RECOVERY_REVIEW_DRIFT"):
            self.run_phase(400, failureRun=other.name)
        self.assertEqual(self.requests, [])

    def test_probe_cut_after_claim_requires_zero_effect_proof(self):
        for key in ("book-probe", "probe.failure", "failure-stop.claim", "failure-stop.failure", "book-stop"):
            (self.origin / key).unlink()
        with self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_BOOK_OUTCOME_UNPROVEN"):
            self.run_phase(400)
        claim = {**store.read(self.origin / "probe.claim"), "lockedBook": True}
        store.save(self.origin / "probe.claim", claim, replace=True)
        self.claim_sha = mandate.digest(claim)
        plan = self.run_phase(401)
        self.assertEqual(self.run_phase(401, plan["digest"])["status"], "RETURN_COMPLETED")
        self.assertEqual([run for run, phase in self.requests if phase == "apply"], ["401"])

    def test_mandate_is_closed_and_summary_names_the_only_effect(self):
        for fields in ({"failureRun": "042"}, {"run": self.origin.name}, {"phase": "sign"},
                       {"queue": "inventory"}, {"release": "a2"}, {"confirmNoReturn": False}):
            with self.subTest(fields=fields), self.assertRaisesRegex(mandate.Held, "PROBE_RETRY_REQUEST_SCOPE"):
                mandate.validate(self.request(400, **fields), self.cfg)
        summary = io.StringIO()
        script = Path(__file__).resolve().parents[1] / ".github/scripts/semantic_review.py"
        planned = self.run_phase(400)
        runpy.run_path(str(script))["cutover"](summary, self.request(400), planned, "apply", {})
        for fragment in ("SHA-256 book C", "zero richieste Docker", self.origin.name, planned["digest"]):
            self.assertIn(fragment, summary.getvalue())
