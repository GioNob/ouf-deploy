import copy
import tempfile
import unittest
from pathlib import Path

from tools import semantic_d080 as d080
from tools.module_release.contract import Held


class PublisherTest(unittest.TestCase):
    def setUp(self):
        self.pins = {
            "sourceCommit": "a" * 40, "imageId": "sha256:" + "b" * 64,
            "zipSha256": "c" * 64, "runId": 10, "artifactId": 20,
        }
        source = self.pins["sourceCommit"]
        self.run = {
            "id": 10, "status": "completed", "conclusion": "success", "path": d080.WORKFLOW,
            "event": "push", "head_sha": source, "head_branch": d080.RELEASE_BRANCH, "run_attempt": 1,
            "repository": {"full_name": d080.REPOSITORY}, "head_repository": {"full_name": d080.REPOSITORY},
        }
        self.artifact = {
            "id": 20, "name": "semantic-registry-candidate-10-1",
            "digest": "sha256:" + self.pins["zipSha256"], "expired": False,
            "workflow_run": {"id": 10, "head_sha": source},
        }
        self.api = {
            "/actions/runs/10": self.run, "/actions/artifacts/20": self.artifact,
            f"/git/commits/{source}": {"sha": source, "tree": {"sha": "d" * 40}},
        }

    def test_selects_candidate_from_release_branch_with_exact_zip_pin(self):
        result = d080.select_release("candidate", self.pins, self.api.__getitem__)
        self.assertEqual(result["zipSha256"], self.pins["zipSha256"])
        self.assertFalse(result["expired"])
        self.artifact["expired"] = True
        self.assertTrue(d080.select_release("candidate", self.pins, self.api.__getitem__)["expired"])

    def test_rejects_artifact_from_other_run_or_zip(self):
        for field in ("workflow_run", "digest"):
            with self.subTest(field=field), self.assertRaisesRegex(Held, "D080_PUBLISHER_ARTIFACT"):
                artifact = copy.deepcopy(self.artifact)
                artifact[field] = {"id": 11} if field == "workflow_run" else "sha256:" + "e" * 64
                d080.select_release("candidate", self.pins,
                                    (self.api | {"/actions/artifacts/20": artifact}).__getitem__)

    def test_rejects_candidate_from_other_branch(self):
        self.run["head_branch"] = "sprint-03/integration-t2-discovery"
        with self.assertRaisesRegex(Held, "D080_CANDIDATE_RELEASE_BRANCH"):
            d080.select_release("candidate", self.pins, self.api.__getitem__)

    def candidate_pr(self):
        self.run["event"] = "pull_request"
        self.artifact["name"] = "semantic-registry-governed-image-10"
        pr = {
            "number": 68, "state": "open", "merged": False,
            "head": {"ref": "release/d091-t2-semantic", "sha": self.pins["sourceCommit"],
                     "repo": {"full_name": d080.REPOSITORY}},
            "base": {"ref": "release/d090-t1-semantic", "repo": {"full_name": d080.REPOSITORY}},
        }
        self.api["/pulls/68"] = pr
        return pr

    def test_selects_candidate_from_open_release_pr(self):
        self.candidate_pr()
        result = d080.select_release("candidate", self.pins, self.api.__getitem__)
        self.assertEqual(result["releaseCommit"], self.pins["sourceCommit"])

    def test_requires_requalification_after_candidate_pr_merge(self):
        self.candidate_pr().update(state="closed", merged=True)
        with self.assertRaisesRegex(Held, "D080_CANDIDATE_PR_MERGED_REQUALIFICATION_REQUIRED"):
            d080.select_release("candidate", self.pins, self.api.__getitem__)

    def test_rejects_candidate_pr_with_other_head_sha(self):
        self.candidate_pr()["head"]["sha"] = "e" * 40
        with self.assertRaisesRegex(Held, "D080_PUBLISHER_PR"):
            d080.select_release("candidate", self.pins, self.api.__getitem__)

    def test_rejects_candidate_pr_with_other_base(self):
        self.candidate_pr()["base"]["ref"] = "main"
        with self.assertRaisesRegex(Held, "D080_PUBLISHER_PR"):
            d080.select_release("candidate", self.pins, self.api.__getitem__)


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "target"
        self.target.mkdir()
        self.trace = self.root / "trace"
        self.trace.mkdir()
        self.env = {f"GITHUB_{field}": "synthetic" for field in
                    ("REPOSITORY", "WORKFLOW_REF", "SHA", "RUN_ID", "RUN_ATTEMPT")}
        self.scripts = [f"V{version}__sql.sql" for version in range(1, 29)]
        self.images = {"predecessor": "sha256:" + "a" * 64, "candidate": "sha256:" + "b" * 64}
        self.before = {"revisionId": "base", "publicationSetId": "baseline-set"}
        self.at_v27 = {"semanticId": "predecessor-v27", "revisionId": "predecessor",
                       "publicationSetId": "v27-predecessor-set"}
        self.t2_v27 = {"semanticId": "candidate-v27", "revisionId": "candidate-before",
                       "publicationSetId": "v27-candidate-set"}
        self.t2 = {"revisionId": "candidate-after", "publicationSetId": "v28-set"}
        discovery = {"requestId": "d", "replayRequestId": "d", "candidateId": "c", "state": "SUCCEEDED"}
        recovered = discovery | {"attempts": 2, "rateLimited": True}
        self.http = {
            "baseline": {"publication": self.before, "discovery": discovery},
            "v27": {"publication": self.at_v27, "baselineReplay": self.before, "discovery": recovered},
            "candidate-v27": {"publication": self.t2_v27, "predecessorRead": self.at_v27},
            "candidate": {"publication": self.t2, "v27ReadBack": [self.at_v27, self.t2_v27],
                          "retryAfterReplay": True, "candidateWrites": ["review batches", "datatype", "value map", "OntoPiA adoption"],
                          "discovery": discovery},
            "return": {"candidateReplay": self.t2, "v27ReadBack": [self.at_v27, self.t2_v27],
                       "retryAfterReplay": True, "reviewWrite": {"revisionId": "new", "challengeId": "challenge"},
                       "discovery": recovered},
        }
        for role, limit in (("predecessor", 26), ("candidate", 28)):
            d080.dump(self.target / f"{role}.json", {"imageId": self.images[role],
                      "migrations": [{"name": name, "sha256": "c" * 64} for name in self.scripts[:limit]]})
        (self.trace / "support").write_text(" ".join(self.images.values()), encoding="utf-8")
        for phase, version, role in d080.PHASES:
            (self.trace / f"{phase}.db").write_text("d" * 64 + " 111 1234\n", encoding="utf-8")
            (self.trace / f"{phase}.history").write_text(self.history(version), encoding="utf-8")
            d080.dump(self.trace / f"{phase}.population.json", dict(artifacts=1, revisions=1, discoveryRequests=1))
            if role:
                cid = ("e" if role == "predecessor" else "f") * 64
                (self.trace / f"{phase}.app").write_text(cid + " " + self.images[role], encoding="utf-8")
                d080.dump(self.trace / f"{phase}.http.json", {"phase": phase, "retryAfterRequestId": "q",
                          "checks": {"readiness": "UP"} | self.http[phase]})
        d080.dump(self.trace / "slot-v27.json", [
            {"admission": "ACQUIRED", "requestId": "request1", "reservationId": "reservation1"},
            {"admission": "WAIT", "remainingMs": 100, "requestId": "request2", "reservationId": "reservation2"},
            {"occupancy": 1, "firstReservation": "reservation1"},
        ])
        self.incident = {"attempts": 1, "code": "PROVIDER_HTTP_429", "requestId": "q",
                         "incidentId": "i", "state": "OPEN", "retryNotBefore": "infinity",
                         "legacyNextAttemptAt": "2026-12-06T09:00:00Z", "budgetDeadline": "2026-12-06T09:00:00Z"}
        for phase in ("candidate", "return"):
            d080.dump(self.trace / f"{phase}.incident.json", self.incident)

    def history(self, version):
        return "".join(f"{n}:{script}:{-n}:true\n" for n, script in enumerate(self.scripts[:version], 1))

    def seal(self):
        return d080.make_receipt(self.target, self.trace, self.env)

    def test_requires_full_sequence_on_one_database(self):
        result = self.seal()
        self.assertEqual(result["result"], "PASS")
        self.assertEqual([len(step["history"]) for step in result["steps"]], [26, 26, 27, 27, 27, 27, 28, 28, 28])
        self.assertEqual(result["database"]["oid"], 1234)
        self.assertEqual(result["steps"][-1]["history"][-1]["checksum"], -28)

    def test_rejects_replaced_database_or_predecessor(self):
        cases = {"db": ("d" * 64 + " 111 1235", "D080_DATABASE_CHANGED"),
                 "app": ("9" * 64 + " " + self.images["predecessor"], "D080_PREDECESSOR_REPLACED")}
        for extension, (value, error) in cases.items():
            path = self.trace / f"return.{extension}"
            with self.subTest(extension=extension):
                original = path.read_bytes()
                path.write_text(value, encoding="utf-8")
                with self.assertRaisesRegex(Held, error):
                    self.seal()
                path.write_bytes(original)

    def test_rejects_changed_history_and_incident(self):
        history = self.trace / "return.history"
        history.write_text(self.history(28).replace(":-28:", ":28:"), encoding="utf-8")
        with self.assertRaisesRegex(Held, "D080_HISTORY_REWRITTEN"):
            self.seal()
        history.write_text(self.history(28), encoding="utf-8")
        incident = self.trace / "return.incident.json"
        incident.unlink()
        d080.dump(incident, self.incident | {"incidentId": "replaced"})
        with self.assertRaisesRegex(Held, "D080_V28_INCIDENT_CHANGED"):
            self.seal()

    def test_never_seals_partial_execution(self):
        (self.trace / "return.history").unlink()
        with self.assertRaises(FileNotFoundError):
            self.seal()


if __name__ == "__main__":
    unittest.main()
