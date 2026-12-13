import copy
import json
import tempfile
import unittest
from unittest.mock import patch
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


def switch_dispatch():
    return {"D080_PREDECESSOR_PR": "85", "D080_CANDIDATE_COMMIT": "99c0de62b738d7832f9911ebe0796485a5e61c05",
            **{"D080_CANDIDATE_" + field: "auto" for field in ("RUN", "ARTIFACT", "ZIP_SHA256", "IMAGE_ID")}}


def dispatch():
    env = {"D080_PREDECESSOR_PR": "81"}
    candidate = d080.profile(env)["candidate"]
    return env | {"D080_CANDIDATE_" + suffix: str(candidate[field]) for suffix, field in (
        ("COMMIT", "sourceCommit"), ("RUN", "runId"), ("ARTIFACT", "artifactId"),
        ("ZIP_SHA256", "zipSha256"), ("IMAGE_ID", "imageId"))}


class PinnedReleaseTest(unittest.TestCase):
    def setUp(self):
        self.env = dispatch()
        self.spec = d080.profile(self.env)

    def publisher(self, pins, merged=True):
        repo = {"full_name": d080.REPOSITORY}
        head = pins["sourceCommit"]
        run = {"id": pins["runId"], "status": "completed", "conclusion": "success",
               "path": d080.WORKFLOW, "event": "pull_request", "head_sha": head,
               "head_branch": pins["sourceBranch"], "run_attempt": pins.get("runAttempt", 1),
               "repository": repo, "head_repository": repo, "run_started_at": "2026-12-01T10:00:00Z"}
        pr = {"number": pins["pullRequest"], "merged": merged, "merge_commit_sha": "e" * 40,
              "state": "closed" if merged else "open",
              "head": {"ref": pins["sourceBranch"], "sha": head, "repo": repo},
              "base": {"ref": pins.get("baseBranch", "main"), "repo": repo}}
        artifact = {"id": pins["artifactId"], "name": f"semantic-registry-governed-image-{run['id']}",
                    "digest": "sha256:" + pins["zipSha256"], "expired": False,
                    "created_at": "2026-12-01T10:01:00Z", "workflow_run": {"id": run["id"], "head_sha": head}}
        return {f"/actions/runs/{run['id']}": run, f"/pulls/{pr['number']}": pr,
                f"/git/commits/{head}": {"sha": head, "tree": {"sha": pins["sourceTree"]}},
                f"/actions/artifacts/{artifact['id']}": artifact}

    def test_selects_both_predecessors_and_exact_open_candidate(self):
        for env, number, run in (({}, 75, 46394630601), (self.env, 81, 48294134713)):
            pins = d080.profile(env)["predecessor"]
            ci = d080.select_release("predecessor", pins, self.publisher(pins).__getitem__)
            self.assertEqual((ci["pullRequest"], ci["runId"]), (number, run))
            self.assertEqual(ci["releaseCommit"], "e" * 40)
        candidate = d080.candidate_pins(self.env, self.spec)
        ci = d080.select_release("candidate", candidate, self.publisher(candidate, False).__getitem__)
        self.assertEqual((ci["pullRequest"], ci["runId"], ci["artifactId"]), (85, 49035049021, 16642018991))
        self.assertEqual(ci["sourceCommit"], self.spec["fixtureCommit"])

    def test_switch_uses_deployed_open_85_and_only_reviewed_87(self):
        env = switch_dispatch()
        spec = d080.profile(env)
        old = spec["predecessor"]
        self.assertEqual(old, self.spec["candidate"])
        d080.select_release("predecessor", old, self.publisher(old, False).__getitem__)
        pins = d080.candidate_pins(env, spec)
        self.assertEqual(pins["pullRequest"], 87)
        api = self.publisher(pins | dict(runId=12, artifactId=13, sourceTree="a"*40, zipSha256="b"*64), False)
        listing = {"total_count": 1, "artifacts": [api["/actions/artifacts/13"]]}
        api["/actions/runs/12/artifacts"] = listing
        runs = {"total_count": 1, "workflow_runs": [api["/actions/runs/12"]]}
        selected = d080.resolve_candidate(pins, runs, api.__getitem__)
        self.assertEqual(selected["zipSha256"], "b"*64)
        self.assertEqual(d080.select_release("candidate", selected, api.__getitem__)["artifactId"], 13)
        with self.assertRaisesRegex(Held, "RUN"):
            d080.resolve_candidate(pins, dict(total_count=2, workflow_runs=runs["workflow_runs"]*2), api.__getitem__)
        listing["artifacts"][0]["expired"] = True
        with self.assertRaisesRegex(Held, "EXPIRED"):
            d080.select_release("candidate", selected, api.__getitem__)
        for key, value in (("CANDIDATE_COMMIT", "0"*40), ("CANDIDATE_RUN", "12"), ("REBUILD_EXPIRED", "true")):
            bad = env | {"D080_" + key: value}
            with self.subTest(key=key), self.assertRaises(Held):
                d080.candidate_pins(bad, d080.profile(bad))

    def test_switch_admits_original_zip_with_verified_tested_tree(self):
        from test_module_release import TESTED, artifact
        pins = d080.profile(switch_dispatch())["candidate"]
        tree = "a" * 40
        ci = pins | dict(imageName="ouf-semantic-registry", manifestSchema=d080.SEMANTIC_SCHEMA,
                         repository=d080.REPOSITORY, sourceTree=tree, runId=12, runAttempt=1,
                         runHead=pins["sourceCommit"])
        api = self.publisher(ci | dict(artifactId=13, zipSha256="b" * 64), False)
        api["/git/commits/" + TESTED] = dict(sha=TESTED, tree={"sha": tree}, parents=[{"sha": ci["sourceCommit"]}])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            artifact({"ci": ci}, root)
            config = ci["imageId"]
            artifact({"ci": ci}, root, imageId=config, qualifiedInCiOnly=True, targetApplyAuthorized=False,
                     humanBudgetGranted=False, releaseAcceptance=False,
                     flywayMigrations=[dict(name="V1__init.sql", sha256="d" * 64)])
            del ci["imageId"]
            facts = d080.verify_package(ci, root, root, api.__getitem__)
            self.assertEqual(facts["imageId"], config)
            self.assertEqual(set(facts["verifiedImageIds"]), {config, facts["deployedManifestDigest"]})
            api["/git/commits/" + TESTED]["parents"] = []
            (root / "second").mkdir()
            with self.assertRaisesRegex(Held, "TESTED_TREE_CHANGED"):
                d080.verify_package(ci, root, root / "second", api.__getitem__)

    def test_rejects_unapproved_dispatch(self):
        for bad in ("..", "081", "80", "81/../../75"):
            with self.subTest(bad=bad), self.assertRaisesRegex(Held, "D080_PREDECESSOR_PR"):
                d080.profile({"D080_PREDECESSOR_PR": bad})
        for key, value, reason in (
            ("CANDIDATE_IMAGE_ID", self.spec["predecessor"]["imageId"], "IMAGES_MUST_DIFFER"),
            ("CANDIDATE_ARTIFACT", "1", "CANDIDATE_PIN"),
            ("CANDIDATE_COMMIT", "a" * 40, "CANDIDATE_PIN"),
            ("PREDECESSOR_TESTED_COMMIT", "b" * 40, "TESTED_COMMIT"),
            ("REBUILD_EXPIRED", "true", "ORIGINAL_ZIPS_REQUIRED"),
        ):
            env = self.env | {"D080_" + key: value}
            with self.subTest(key=key), self.assertRaisesRegex(Held, reason):
                d080.candidate_pins(env, d080.profile(env))

    def test_rejects_unmerged_predecessor_and_source_drift(self):
        for spec in (d080.profile({}), self.spec):
            pins = spec["predecessor"]
            api = self.publisher(pins, False)
            with self.assertRaisesRegex(Held, "PUBLISHER_PR"):
                d080.select_release("predecessor", pins, api.__getitem__)
            api = self.publisher(pins)
            api[f"/pulls/{pins['pullRequest']}"]["head"]["sha"] = "b" * 40
            with self.assertRaisesRegex(Held, "PUBLISHER_PR"):
                d080.select_release("predecessor", pins, api.__getitem__)

    def test_rejects_expired_original_before_download(self):
        pins = self.spec["predecessor"]
        api = self.publisher(pins)
        api["/actions/artifacts/16285532243"]["expired"] = True

        def get(endpoint):
            return api[endpoint.removeprefix("repos/" + d080.REPOSITORY)]

        with patch.object(d080, "github", get), tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(Held, "D080_ORIGINAL_ARTIFACT_EXPIRED"):
                d080.acquire(Path(work), self.env)

    def test_rejects_wrong_publisher_attempt_or_checkout(self):
        for role in ("predecessor", "candidate"):
            pins = self.spec[role]
            for field, value, reason in (("run_attempt", 5, "RUN_ATTEMPT"), ("head_sha", "f" * 40, "TESTED_COMMIT")):
                api = self.publisher(pins, role == "predecessor")
                api[f"/actions/runs/{pins['runId']}"][field] = value
                with self.subTest(role=role, field=field), self.assertRaisesRegex(Held, reason):
                    d080.select_release(role, pins, api.__getitem__)

    def test_rejects_another_tested_commit_even_with_identical_tree(self):
        pins = self.spec["predecessor"]
        with tempfile.TemporaryDirectory() as work, patch.object(d080, "package", return_value={"testedCommit": "f" * 40}):
            with self.assertRaisesRegex(Held, "D080_TESTED_COMMIT"):
                d080.verify_package(pins, Path(work), Path(work), self.publisher(pins).__getitem__)


class ReceiptFixture(unittest.TestCase):
    row_model = False
    switches = False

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
        if self.row_model:
            self.env.update(switch_dispatch() if self.switches else dispatch())
        spec = d080.profile(self.env)
        if self.switches:
            spec["candidate"].update(runId=12, runAttempt=1, artifactId=13, sourceTree="a"*40, zipSha256="b"*64,
                                     artifactName="semantic-registry-governed-image-12", expired=False,
                                     repository=d080.REPOSITORY, workflow=d080.WORKFLOW, runHead="e"*40,
                                     testedCommit="e"*40, imageId="sha256:"+"b"*64,
                                     deployedManifestDigest="sha256:"+"c"*64)
        phases = d080.SCENARIOS[spec["scenario"]]
        self.scripts = [f"V{version}__sql.sql" for version in range(1, phases[-1][1] + 1)]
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
        for role, limit in (("predecessor", phases[0][1]), ("candidate", phases[-1][1])):
            facts = {"imageId": self.images[role],
                     "migrations": [{"name": name, "sha256": "c" * 64} for name in self.scripts[:limit]]}
            if role in spec:
                facts.update(spec[role])
                self.images[role] = facts["imageId"]
            if self.row_model:
                pins = spec[role]
                self.images[role] = pins["deployedManifestDigest"]
                facts.update(verifiedImageIds=[pins["imageId"], self.images[role]], publisherImageId=pins["imageId"],
                             acquisition="verified-original-zip", originalZipVerified=True)
            d080.dump(self.target / f"{role}.json", facts)
        if self.row_model:
            for phase in ("candidate", "return"):
                self.http[phase].pop("v27ReadBack")
                self.http[phase]["baselineRead"] = self.before
                if not self.switches:
                    d080.dump(self.trace / f"{phase}.row-model.json", dict(catalog="1" * 64, proof="2" * 64, csv="3" * 64))
        (self.trace / "support").write_text(" ".join(self.images.values()), encoding="utf-8")
        count = 0
        for phase, version, role in phases:
            if role:
                count += 1
            (self.trace / f"{phase}.db").write_text("d" * 64 + " 111 1234\n", encoding="utf-8")
            (self.trace / f"{phase}.history").write_text(self.history(version), encoding="utf-8")
            d080.dump(self.trace / f"{phase}.population.json", dict(artifacts=count, revisions=count, discoveryRequests=count))
            if role:
                cid = ("e" if role == "predecessor" else "f") * 64
                (self.trace / f"{phase}.app").write_text(cid + " " + self.images[role], encoding="utf-8")
                d080.dump(self.trace / f"{phase}.http.json", {"phase": phase, "retryAfterRequestId": "q",
                          "checks": {"readiness": "UP"} | self.http[phase]})
        d080.dump(self.trace / ("slot-v29.json" if self.row_model else "slot-v27.json"), [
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


class RowModelReceiptTest(ReceiptFixture):
    row_model = True

    def change(self, file, update):
        path = self.trace / file
        value = d080.load(path)
        update(value)
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_complete_row_model_return(self):
        result = self.seal()
        self.assertEqual([len(s["history"]) for s in result["steps"]], [29, 29, 29, 32, 32, 32])
        self.assertEqual(result["images"]["predecessor"]["artifactId"], 16285532243)
        self.assertEqual(result["steps"][1]["containerId"], result["steps"][-1]["containerId"])
        self.assertEqual(result["steps"][-1]["rowModel"]["csv"], "3" * 64)

    def test_no_return_without_retry(self):
        self.change("return.http.json", lambda f: f["checks"]["discovery"].update(attempts=1))
        with self.assertRaisesRegex(Held, "PREDECESSOR_WORKER_RETRY"):
            self.seal()

    def test_no_return_without_write(self):
        self.change("return.population.json", lambda f: f.update(revisions=2))
        with self.assertRaisesRegex(Held, "WRITES_MISSING"):
            self.seal()

    def test_rejects_changed_proof(self):
        self.change("return.row-model.json", lambda f: f.update(proof="a" * 64))
        with self.assertRaisesRegex(Held, "ROW_MODEL_CHANGED"):
            self.seal()

    def test_rejects_wrong_replay(self):
        self.change("return.http.json", lambda f: f["checks"].update(candidateReplay=self.before))
        with self.assertRaisesRegex(Held, "HTTP_CONTINUITY"):
            self.seal()

    def test_rejects_downgrade(self):
        (self.trace / "return.history").write_text(self.history(29), encoding="utf-8")
        with self.assertRaisesRegex(Held, "HISTORY_TARGET"):
            self.seal()


class SwitchReceiptTest(RowModelReceiptTest):
    switches = True

    def setUp(self):
        super().setUp()
        event = "12345678-1234-4234-8234-123456789abc"
        for phase in ("baseline", "candidate", "return"):
            active = phase == "candidate"
            enabled = str(active).lower()
            d080.dump(self.trace / f"{phase}.env.json", {k: enabled for k in d080.SWITCHES})
            events = [] if phase == "baseline" else [event]
            d080.dump(self.trace / f"{phase}.callbacks.json", dict(requests=len(events)*2, events=events))
            if phase != "baseline":
                d080.dump(self.trace / f"{phase}.row-model.json", dict(
                    catalog="1"*64, proof="2"*64, csv="3"*64, outbox="4"*64, revocations="5"*64,
                    pages="6"*64, recovery="7"*64, flyway="8"*64, pendingEvent=event, attempts=1, due=True,
                    counts=dict(baseline=1, pending=1, revoked=1, paused=1, proof=1, pages=1)))

    def test_complete_row_model_return(self):
        steps = self.seal()["steps"]
        self.assertEqual([len(s["history"]) for s in steps], [32]*4)
        self.assertEqual(steps[1]["containerId"], steps[-1]["containerId"])
        self.assertEqual(steps[-1]["callbacks"], steps[-2]["callbacks"])
        self.assertEqual(set(steps[-1]["environment"].values()), {"false"})

    def test_switch_rechecks_ci_metadata_before_signing(self):
        for key, changed in (("artifactName", "other"), ("runHead", "f" * 40), ("expired", True)):
            path = self.target / "candidate.json"
            original = path.read_bytes()
            path.write_text(json.dumps(d080.load(path) | {key: changed}), encoding="utf-8")
            with self.subTest(key=key), self.assertRaisesRegex(Held, "RECEIPT_PIN"):
                self.seal()
            path.write_bytes(original)

    def test_switch_refuses_replaced_cid_or_database(self):
        for suffix, value, reason in (("app", "a" * 64 + " " + self.images["predecessor"], "PREDECESSOR_REPLACED"),
                                      ("db", "b" * 64 + " 111 1234", "DATABASE_CHANGED")):
            path = self.trace / ("return." + suffix)
            original = path.read_bytes()
            path.write_text(value, encoding="utf-8")
            with self.subTest(suffix=suffix), self.assertRaisesRegex(Held, reason):
                self.seal()
            path.write_bytes(original)

    def test_no_return_with_wrong_switch_or_delivery(self):
        for phase in ("baseline", "candidate", "return"):
            for key in d080.SWITCHES:
                path = self.trace / f"{phase}.env.json"
                original = path.read_bytes()
                self.change(path.name, lambda data: data.pop(key))
                with self.subTest(phase=phase, key=key), self.assertRaisesRegex(Held, "SWITCH"):
                    self.seal()
                path.write_bytes(original)
        self.change("return.callbacks.json", lambda f: f.update(requests=3))
        with self.assertRaisesRegex(Held, "CALLBACK"):
            self.seal()

    def test_requires_pending_work_and_positive_control(self):
        self.change("candidate.callbacks.json", lambda f: f.update(events=[]))
        with self.assertRaisesRegex(Held, "CALLBACK"):
            self.seal()

    def test_rejects_empty_or_changed_snapshots(self):
        for key in ("outbox", "revocations", "csv", "pages", "flyway", "recovery"):
            path = self.trace / "return.row-model.json"
            original = path.read_bytes()
            self.change(path.name, lambda f: f.update({key: "9"*64}))
            with self.subTest(key=key), self.assertRaisesRegex(Held, "ROW_MODEL_CHANGED"):
                self.seal()
            path.write_bytes(original)
        self.change("candidate.row-model.json", lambda f: f["counts"].update(revoked=0))
        with self.assertRaisesRegex(Held, "ROW_MODEL"):
            self.seal()


class ReceiptTest(ReceiptFixture):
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
