import copy
import hashlib
import json
import shutil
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


def frame_dispatch(step="88a"):
    return switch_dispatch() | {"D080_PREDECESSOR_PR": step,
                                "D080_CANDIDATE_COMMIT": "2f3c3a8187feb2ef8684a9899316082d991caef0"}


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
        self.admit_zip(switch_dispatch())

    def test_frame_admits_original_zip_with_verified_tested_tree(self):
        self.admit_zip(frame_dispatch())

    def admit_zip(self, env):
        from test_module_release import TESTED, artifact
        pins = d080.profile(env)["candidate"]
        tree = pins.get("sourceTree", "a" * 40)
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
            paired = dict(ci, archiveSha256=facts["archiveSha256"], runtimeImageId=config,
                          publisherImageId=facts["deployedManifestDigest"])
            (root / "correct").mkdir()
            correct = dict(paired, runtimeImageId=facts["deployedManifestDigest"], publisherImageId=config)
            self.assertEqual(d080.verify_package(correct, root, root / "correct", api.__getitem__), facts)
            (root / "swapped").mkdir()
            with self.assertRaisesRegex(Held, "CONFIG_ID|MANIFEST"):
                d080.verify_package(paired, root, root / "swapped", api.__getitem__)
            (root / "wrong-input").mkdir()
            with self.assertRaisesRegex(Held, "PUBLISHER_CONFIG_ID"):
                d080.verify_package(dict(correct, publisherImageId="sha256:" + "9"*64), root,
                                    root / "wrong-input", api.__getitem__)
            # A ZIP declaring the OCI digest as the publisher's config must fail
            # even if the caller also exchanges both pins.
            reversed_ci = dict(paired)
            artifact({"ci": reversed_ci}, root, qualifiedInCiOnly=True, targetApplyAuthorized=False,
                     humanBudgetGranted=False, releaseAcceptance=False,
                     flywayMigrations=[dict(name="V1__init.sql", sha256="d" * 64)])
            del reversed_ci["imageId"]
            (root / "swapped-zip").mkdir()
            with self.assertRaisesRegex(Held, "PUBLISHER_CONFIG_ID_CHANGED"):
                d080.verify_package(reversed_ci, root, root / "swapped-zip", api.__getitem__)
            api["/git/commits/" + TESTED]["parents"] = []
            (root / "second").mkdir()
            with self.assertRaisesRegex(Held, "TESTED_TREE_CHANGED"):
                d080.verify_package(ci, root, root / "second", api.__getitem__)

    def test_frames_use_only_approved_88_with_original_85_seed(self):
        for step in ("88a", "88b"):
            env = frame_dispatch(step)
            spec = d080.profile(env)
            self.assertEqual(spec["predecessor"], self.spec["candidate"])
            self.assertEqual(spec["switches"]["candidate"], "000" if step == "88a" else "111")
            pins = d080.candidate_pins(env, spec)
            self.assertEqual(pins["pullRequest"], 88)
            api = self.publisher(pins | dict(runId=12, artifactId=13, zipSha256="b"*64), False)
            coords = pins | dict(runId=12, artifactId=13, zipSha256="b"*64)
            d080.select_release("candidate", coords, api.__getitem__)
            api["/actions/artifacts/13"]["expired"] = True
            with self.assertRaisesRegex(Held, "EXPIRED"):
                d080.select_release("candidate", coords, api.__getitem__)
            with self.assertRaisesRegex(Held, "CANDIDATE_PIN"):
                d080.candidate_pins(switch_dispatch(), spec)
            with self.assertRaisesRegex(Held, "ORIGINAL_ZIPS"):
                d080.profile(env | {"D080_REBUILD_EXPIRED": "true"})

    def test_frame_delays_fit_recovery_drain_and_observation_windows(self):
        for step in ("88a", "88b"):
            env = frame_dispatch(step)
            spec = d080.profile(env)
            limits = spec["drain"]
            delay = limits["retryAfterSeconds"]
            self.assertGreater(delay, 5)
            invalid = [dict(retryAfterSeconds=5), dict(recoveryBudgetSeconds=delay),
                       dict(maxSeconds=delay), dict(discoveryRetryAfterSeconds=60),
                       dict(discoveryRetryAfterSeconds=True)]
            if step == "88a":
                invalid += [dict(urgentTestTimeoutSeconds=delay), dict(retryObservationSeconds=delay+2)]
            d080.check_drain_limits(limits | dict(retryAfterSeconds=delay+1), step == "88a")
            for changes in invalid:
                with self.subTest(step=step, changes=changes), self.assertRaisesRegex(Held, "D080_TIMEOUT"):
                    d080.check_drain_limits(limits | changes, step == "88a")

    def test_frame_proof_binds_generation_configuration_deadline_and_stop(self):
        digest = "a"*64
        first = dict(state="DRAINED", generation=3, configurationDigest=digest, urgent=False, deadline=123)
        second = first | dict(configurationDigest="b"*64)
        d080.check_observation(second, "DRAINED", 3, "b"*64, False, 123)
        for field, value in (("generation", 4), ("urgent", True), ("deadline", 124),
                             ("configurationDigest", digest), ("state", "DRAIN_FAILED")):
            with self.subTest(field=field), self.assertRaisesRegex(Held, "D080_FRAME"):
                d080.check_observation(second | {field: value}, "DRAINED", 3, "b"*64, False, 123)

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
    frame = None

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
        if self.frame:
            self.env.update(frame_dispatch(self.frame))
        elif self.row_model:
            self.env.update(switch_dispatch() if self.switches else dispatch())
        spec = d080.profile(self.env)
        if self.switches:
            spec["candidate"].update(runId=12, runAttempt=1, artifactId=13, sourceTree=spec["candidate"].get("sourceTree", "a"*40),
                                     zipSha256="b"*64,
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
            "seed": {},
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

    def row_snapshots(self):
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
        self.row_snapshots()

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


class FrameFixture(ReceiptFixture):
    row_model = switches = True
    frame = "88a"

    def setUp(self):
        super().setUp()
        if self.frame == "88b":
            self.row_snapshots()
        self.populate(self.trace, False)
        if self.frame == "88a":
            emergency = self.trace / "urgent"
            shutil.copytree(self.trace, self.root / "second")
            (self.root / "second").rename(emergency)
            self.populate(emergency, True)

    def populate(self, trace, urgent):
        b = self.frame == "88b"
        spec = d080.profile(self.env)
        off, on = "1"*64, "2"*64

        def write(name, value):
            (trace / (name + ".json")).write_text(json.dumps(value), encoding="utf-8")

        def gate(state, g, digest, failure=False):
            return dict(state=state, generation=g, configurationDigest=digest, urgent=failure,
                        deadline=None if state == "ACTIVE" else deadline)

        source = "LEGACY"
        records = {}
        for g, (role, target) in enumerate([("46", off)] + ([("48", on), ("49", off)] if b else [("47", "LEGACY")])):
            digest = source if g else off
            failed = urgent and role == "47"
            start = (g + 1) * 200_000_000
            seconds = 1 if failed else 120
            deadline = start // 1000 + seconds * 1000
            timing = dict(beforeUs=start, afterUs=start+800, deadlineUs=deadline*1000+500,
                          testTimeoutSeconds=8 if failed else 150, firstUs=start+20_000_000,
                          secondUs=start+30_000_000)
            origin = ("seed" if b else "baseline") if not g else "baseline" if role == "48" else "candidate"
            freeze = None
            events = dict(BEGIN="ci-"+role, ACTIVATE="ci-"+role)
            if failed:
                timing.update(failedUs=start+1_500_000, dueCheckedUs=start+14_000_000, retryObservationSeconds=45,
                              reconcileStartUs=start+15_000_000, reconcileSeconds=60)
                events["URGENT"] = hashlib.sha256(f"ci-only:1:{deadline}:{off}:{'f'*64}:urgent".encode()).hexdigest()
                write("failure", dict(failure=gate("DRAIN_FAILED", g, digest), callsBefore=7,
                                      requestId="urgent", stopProof=events["URGENT"]))
            else:
                freeze = dict(before=gate("DRAINING", g, digest), after=gate("DRAINING", g, digest),
                              checkedUs=start+2_000_000, requestId=origin,
                              keyHash=hashlib.sha256(origin.encode()).hexdigest(), changedIntent=409,
                              refused="SEM_DISCOVERY_FRAME_NOT_DRAINED")
            records[role] = dict(source=source, target=target, control="5"*64, stopped=("8" if role == "48" else "f")*64,
                             maxSeconds=seconds, timing=timing, freeze=freeze, events=events, callsAfter=7 if failed else None,
                             initial=gate("ACTIVE", g, digest), first=gate("DRAINED", g, digest, failed),
                             second=gate("DRAINED", g, on if role == "48" else off, failed), deadline=deadline)
            if g:
                records[role]["retry"] = dict(requestId="urgent" if failed else "retry"+role,
                                              dueUs=start+11_500_000, state="PENDING", recovery="RETRY_WAIT",
                                              attempts=1, code="PROVIDER_HTTP_429")
            source = target

        jobs, replay = {}, {}

        def add(request, actor, intent, gen, prior=None):
            def sha(value):
                return hashlib.sha256(value.encode()).hexdigest()
            base = '["CLASS","' + intent + '",["it"]'
            terminal = None if not prior else dict(generation=gen or 0, incidentId="i", provider="SCHEMA_GOV_IT",
                                                  code="PROVIDER_HTTP_429", **{"from": prior})
            subject = "mcp-discovery-v1:" + sha('["https://127.0.0.1:9443","tenant-a","' + actor + '"]')
            jobs[request] = dict(state="FAILED" if prior else "SUCCEEDED", subject=subject, intent=intent,
                                 recovery="BLOCKED" if prior == "RETRY_WAIT" else prior, terminal=terminal,
                                 mirrorResult="NO_CREDIBLE_CANDIDATE" if gen == 2 else None,
                                 generation=gen, digest=None if not gen else on if gen == 2 else off,
                                 attempts=1 if prior else 2, keyHash=sha(request), rowHash=sha("row"+request),
                                 legacy=sha(base + ',["SCHEMA_GOV_IT"]]'),
                                 v2=dict(version=2, sha256=sha(base + ']')) if gen else None,
                                 providers=(["ONTOPIA_MIRROR"] if gen == 2 else []) + ["SCHEMA_GOV_IT"] if gen else None,
                                 rollback=["SCHEMA_GOV_IT"] if gen else None)

        for phase, version, role in d080.SCENARIOS[spec["scenario"]]:
            if urgent:
                (trace / (phase+".db")).write_text("7"*64 + " 111 1234", encoding="utf-8")
            if role:
                if b and phase in ("baseline", "return"):
                    (trace / (phase+".app")).write_text("8"*64+" "+self.images[role], encoding="utf-8")
                mirror = b and phase == "candidate"
                env = {k: str(mirror).lower() for k in d080.SWITCHES}
                write(phase+".env", dict(env, OUF_SEM_REVIEW_BATCH_ENABLED="true", OUF_DISCOVERY_WORKER_ENABLED="true",
                      OUF_SCHEMA_GOV_ENABLED="true", OUF_ONTOPIA_MIRROR_ENABLED=str(mirror).lower(),
                      OUF_SEM_DISCOVERY_SOURCE_POLICY="MIRROR_THEN_NATIONAL"))
                generation = None if role == "predecessor" else {"baseline":1, "candidate":2 if b else 1, "return":3}[phase]
                add(phase, "agent", "punto di interesse", generation)
                http = d080.load(trace / (phase+".http.json"))
                key = jobs[phase]["keyHash"]
                http["checks"].update(batchId=phase, replays=replay, discovery=dict(requestId=phase, keyHash=key,
                    replayRequestId=phase, rateLimited=True, attempts=2, state="SUCCEEDED", candidateId="c"))
                if version == 32:
                    http["legacyPause"] = "paused"
                    add("paused", "legacy-agent", "retryafterd080", None, "PAUSED_EXHAUSTED")
                if phase == "candidate":
                    add("q", "retry-after-agent", "retryafterd080", generation, "PAUSED_EXHAUSTED")
                if phase == "candidate" or (b and phase == "baseline"):
                    transition = records["48" if phase == "baseline" else "49" if b else "47"]
                    if urgent and phase == "candidate":
                        add("urgent", "urgent-agent", "urgentd080", 1, "RETRY_WAIT")
                    else:
                        add(transition["retry"]["requestId"], "agent", "punto di interesse", generation)
                    retry = transition["retry"]
                    retry.update(subject=jobs[retry["requestId"]]["subject"], budgetUs=retry["dueUs"]+3_500_000_000)
                    transition["preDrain"] = dict(atUs=transition["timing"]["beforeUs"]-1000,
                        generation=generation, state="ACTIVE", jobs={
                            k: {f: row[f] for f in ("keyHash", "legacy", "v2", "rollback", "generation", "digest")}
                            for k, row in jobs.items()})
                if phase == "return":
                    http["checks"]["batchReplay"] = "candidate"
                if phase in ("candidate", "return"):
                    write(phase+".jobs", jobs)
                write(phase+".http", http)
                replay[phase] = dict(requestId=phase, keyHash=key, changedIntent=409)
            population = d080.load(trace / (phase+".population.json"))
            write(phase+".population", population | {"discoveryRequests":len(jobs)})
        for g, (role, record) in enumerate(records.items()):
            sql = dict(state="DRAINED", generation=g, urgent=record["first"]["urgent"],
                       deadlineUs=record["timing"]["deadlineUs"], databaseConfigurationDigest=record["source"],
                       beginDecision=record["events"]["BEGIN"], urgentEvent=record["events"].get("URGENT"))
            calc = dict(cid=record["control"], image=self.images["candidate"], harnessSha256="7"*64,
                        materialsSha256="5"*64, localConfigurationDigest=record["second"]["configurationDigest"])
            if record["target"] == on:
                calc["projection"] = dict(profileSha256="a"*64, sourceCid="8"*64, targetCid="f"*64,
                                          targetMaterialsSha256="b"*64)
            write(role, dict(record, firstSQL=sql, secondSQL=sql, calculation=calc))

    def corrupt(self, name, mutate, reason):
        path = self.trace / (name+".json")
        original = path.read_bytes()
        value = d080.load(path)
        mutate(value)
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.subTest(name=name), self.assertRaisesRegex(Held, reason):
            self.seal()
        path.write_bytes(original)


class FrameReceiptTest(FrameFixture):
    def test_isolated_digest_and_two_sql_observations_are_required(self):
        self.corrupt("46", lambda v: v["calculation"].update(localConfigurationDigest="e"*64), "LOCAL_DIGEST")
        self.corrupt("46", lambda v: v["calculation"].update(cid="e"*64), "LOCAL_DIGEST")
        self.corrupt("47", lambda v: v["firstSQL"].update(databaseConfigurationDigest="LEGACY"), "SQL_OBSERVATION")
        self.corrupt("urgent/47", lambda v: v["secondSQL"].update(urgentEvent=None), "SQL_OBSERVATION")


    def test_retry_binds_exact_delegated_subject_request_and_live_budget(self):
        # Run 49247806962 has two different 429 jobs in generation 1.
        agent = "mcp-discovery-v1:c9cd586bb63ce4db3c4a9fe21871d3c5267a1dfa0c398a19faf4262d092a4266"
        paused = "mcp-discovery-v1:3eed57f178f5dcacf304e1f0486f2c0d5cb532e71e786df40116f839811d9f1f"
        self.assertEqual(d080.job_subject("agent"), agent)
        self.assertEqual(d080.job_subject("retry-after-agent"), paused)
        self.seal()
        for name, wrong in (("47", "agent"), ("47", paused), ("urgent/47", agent)):
            self.corrupt(name, lambda v: v["retry"].update(subject=wrong), "FRAME_RETRY")
        self.corrupt("47", lambda v: v["retry"].update(requestId="q"), "FRAME_RETRY")
        self.corrupt("47", lambda v: v["retry"].update(budgetUs=v["retry"]["dueUs"]), "FRAME_RETRY")
        for wrong in ("agent", paused):
            self.corrupt("return.jobs", lambda v: v["return"].update(subject=wrong), "FRAME_FINGERPRINT")

    def test_freeze_is_bracketed_by_draining_with_retry_still_pending(self):
        record = self.seal()["transitions"]["47"]
        self.assertEqual(record["freeze"]["requestId"], "candidate")
        for side in ("before", "after"):
            self.corrupt("47", lambda v: v["freeze"][side].update(state="DRAINED"), "OBSERVATION")
        self.corrupt("46", lambda v: v.pop("freeze"), "FREEZE")
        self.corrupt("47", lambda v: v["freeze"].update(requestId="baseline"), "FREEZE")
        self.corrupt("47", lambda v: v["freeze"].update(refused=None), "FREEZE")
        self.corrupt("47", lambda v: v["retry"].update(dueUs=v["freeze"]["checkedUs"]), "RETRY")
        self.corrupt("47", lambda v: v["retry"].update(recovery="PAUSED_EXHAUSTED"), "RETRY")
        self.corrupt("return.jobs", lambda v: v["retry47"].update(attempts=1), "RETRY")

    def test_postgres_bounds_for_duration_and_ordinary_success(self):
        def late(v):
            v["timing"].update(firstUs=v["timing"]["deadlineUs"]+1, secondUs=v["timing"]["deadlineUs"]+2)
        self.corrupt("47", late, "TIMING")
        self.corrupt("46", lambda v: v["timing"].update(afterUs=v["timing"]["beforeUs"]+499), "TIMING")
        self.corrupt("47", lambda v: v["timing"].update(testTimeoutSeconds=120), "TIMING")
        self.corrupt("47", lambda v: v.pop("timing"), "TIMING")
        self.corrupt("47", lambda v: v["timing"].update(secondUs=v["timing"]["firstUs"]-1), "TIMING")
        self.corrupt("47", lambda v: v["timing"].update(secondUs=v["timing"]["beforeUs"]+150_000_001), "TIMING")

    def test_only_first_ordinary_read_is_due_by_drain_deadline(self):
        path = self.trace / "47.json"
        record = d080.load(path)
        deadline = record["timing"]["deadlineUs"]
        record["timing"].update(firstUs=deadline, secondUs=deadline+1)
        path.write_text(json.dumps(record), encoding="utf-8")
        timing = self.seal()["transitions"]["47"]["timing"]
        self.assertGreater(timing["secondUs"], timing["deadlineUs"])

    def test_urgent_four_second_deadline_rejected_even_when_all_readings_agree(self):
        path = self.trace / "urgent"
        record, failure = (d080.load(path / name) for name in ("47.json", "failure.json"))
        record["timing"]["deadlineUs"] += 3_000_000
        record["timing"]["failedUs"] += 3_000_000
        for row in (record, record["first"], record["second"], failure["failure"]):
            row["deadline"] += 3000
        stop = f"ci-only:1:{record['deadline']}:{record['source']}:{record['stopped']}:urgent"
        record["events"]["URGENT"] = failure["stopProof"] = hashlib.sha256(stop.encode()).hexdigest()
        for name, value in (("47.json", record), ("failure.json", failure)):
            (path / name).write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(Held, "TIMING"):
            self.seal()

    def test_urgent_failure_and_reconciliation_have_independent_clocks(self):
        timing = self.seal()["urgent47"]["transitions"]["47"]["timing"]
        self.assertGreater(timing["firstUs"] - timing["beforeUs"], timing["testTimeoutSeconds"] * 1_000_000)
        for field, value in (("failedUs", timing["deadlineUs"]-1), ("testTimeoutSeconds", 120),
                             ("failedUs", timing["beforeUs"]+8_000_001), ("reconcileSeconds", 120),
                             ("dueCheckedUs", timing["beforeUs"]+10_000_000),
                             ("reconcileStartUs", timing["failedUs"])):
            self.corrupt("urgent/47", lambda v: v["timing"].update({field:value}), "TIMING")
        self.corrupt("urgent/47", lambda v: v["timing"].update(
            firstUs=timing["reconcileStartUs"]+60_000_001, secondUs=timing["reconcileStartUs"]+61_000_000), "TIMING")
        self.corrupt("urgent/47", lambda v: v["timing"].update(
            dueCheckedUs=timing["failedUs"]+45_000_001, reconcileStartUs=timing["failedUs"]+46_000_000,
            firstUs=timing["failedUs"]+50_000_000, secondUs=timing["failedUs"]+55_000_000), "TIMING")

    def test_pre_drain_fingerprints_are_required_on_both_returns(self):
        for role in ("47", "urgent/47"):
            self.corrupt(role, lambda v: v["preDrain"]["jobs"]["candidate"].update(legacy=None), "PRE_DRAIN")
            self.corrupt(role, lambda v: v["preDrain"].update(atUs=v["timing"]["afterUs"]), "PRE_DRAIN")
            self.corrupt(role, lambda v: v.pop("preDrain"), "PRE_DRAIN")

    def test_return_and_urgent_must_both_pass(self):
        receipt = self.seal()
        self.assertEqual(list(receipt["transitions"]), ["46", "47"])
        self.assertTrue(receipt["urgent47"]["transitions"]["47"]["second"]["urgent"])
        self.corrupt("urgent/failure", lambda v: v.update(stopProof="7"*64), "FRAME_STOP")
        self.corrupt("urgent/47", lambda v: v.update(callsAfter=8), "URGENT_SEND")
        self.corrupt("urgent/47", lambda v: v["events"].pop("URGENT"), "FRAME_EVENTS")
        self.corrupt("urgent/failure", lambda v: v["failure"].update(state="DRAINING"), "OBSERVATION")
        self.corrupt("urgent/return.jobs", lambda v: v["urgent"].update(attempts=2), "RECONCILIATION")
        self.corrupt("47", lambda v: v.update(control=v["stopped"]), "FRAME_CONTROL")
        self.corrupt("47", lambda v: v["second"].update(generation=2), "OBSERVATION")
        self.corrupt("46", lambda v: v["first"].update(state="DRAINING"), "OBSERVATION")
        self.corrupt("return.jobs", lambda v: v["paused"].update(terminal=None), "FRAME_PAUSE")
        (self.trace / "urgent/failure.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.seal()


class MirrorReceiptTest(FrameFixture):
    frame = "88b"

    def test_fence_and_fingerprints_for_each_provider_change(self):
        for role, origin in (("48", "baseline"), ("49", "candidate")):
            self.corrupt(role, lambda v: v["preDrain"]["jobs"][origin].update(v2=None), "PRE_DRAIN")
            self.corrupt(role, lambda v: v["preDrain"]["jobs"].pop(origin), "PRE_DRAIN")
            self.corrupt(role, lambda v: v["freeze"]["after"].update(generation=0), "OBSERVATION")
            self.corrupt(role, lambda v: v["retry"].update(requestId=origin), "RETRY")

    def test_mirror_on_and_off(self):
        receipt = self.seal()
        self.assertEqual(list(receipt["transitions"]), ["46", "48", "49"])
        self.assertEqual(receipt["steps"][-1]["containerId"], "8"*64)
        self.corrupt("candidate.http", lambda v: v["checks"]["replays"].pop("baseline"), "FRAME_REPLAY")
        self.corrupt("return.http", lambda v: v["checks"].update(batchReplay="other"), "FRAME_BATCH")
        self.corrupt("return.env", lambda v: v.update(OUF_SEM_REVIEW_BATCH_ENABLED="false"), "SWITCHES")
        self.corrupt("candidate.env", lambda v: v.update(OUF_ONTOPIA_MIRROR_ENABLED="false"), "SWITCHES")
        self.corrupt("49", lambda v: v.update(stopped="0"*64), "FRAME_STOP")
        self.corrupt("48", lambda v: v["calculation"].pop("projection"), "LOCAL_DIGEST")
        self.corrupt("48", lambda v: v["calculation"]["projection"].update(targetCid="9"*64), "PROJECTION")
        self.corrupt("48", lambda v: v["second"].update(configurationDigest="1"*64), "OBSERVATION")
        self.corrupt("return.jobs", lambda v: v["return"].update(v2=None), "FRAME_FINGERPRINT")
        self.corrupt("return.jobs", lambda v: v["return"].update(legacy="f"*64), "FRAME_FINGERPRINT")
        self.corrupt("return.jobs", lambda v: v["candidate"].update(rowHash="f"*64), "JOBS_CHANGED")
        self.corrupt("return.callbacks", lambda v: v.update(requests=4), "CALLBACK_ON_RETURN")


class PairReceiptTest(FrameFixture):
    frame = "88b"

    def setUp(self):
        super().setUp()
        fixture = d080.profile(self.env)
        evidence = d080.load(self.target / "candidate.json")
        self.env.update(D080_PREDECESSOR_PR="pair", D080_CANDIDATE_COMMIT="f"*40,
                        D080_CANDIDATE_RUN="14", D080_CANDIDATE_ARTIFACT="15",
                        D080_CANDIDATE_ZIP_SHA256="d"*64, D080_CANDIDATE_IMAGE_ID="sha256:"+"f"*64)
        self.scripts.extend(["V34__fixture.sql", "V35__fixture.sql"])
        rows = [dict(name=name, checksum=-i, sha256="c"*64) for i, name in enumerate(self.scripts, 1)]
        def side(facts, migrations, pin):
            ci = {k: facts[k] for k in ("repository", "pullRequest", "runId", "runAttempt", "artifactId",
                                         "sourceCommit", "sourceTree", "zipSha256")}
            ci.update(imageId=facts["deployedManifestDigest"], workflow="module-ci.yml",
                      manifestSchema=d080.SEMANTIC_SCHEMA, imageName="ouf-semantic-registry")
            data = dict(ci=ci, migrations=migrations, sourceBranch=facts["sourceBranch"],
                        archiveSha256=pin*64, harnessSha256=pin*64, testedCommit=facts["testedCommit"])
            facts.update(archiveSha256=pin*64, runtimeImageId=ci["imageId"], migrations=d080.ci_inventory(data),
                         manifestSchema=ci["manifestSchema"], imageName=ci["imageName"])
            return data
        source = side(evidence, rows[:-2], "7")
        d080.dump(self.target / "baseline.json", evidence)
        new = dict(evidence, sourceCommit="f"*40, testedCommit="1"*40, runHead="1"*40, sourceTree="2"*40,
                   sourceBranch="candidate", baseBranch=evidence["sourceBranch"], pullRequest=105, artifactId=15,
                   runId=14, zipSha256="d"*64, artifactName="semantic-registry-governed-image-14",
                   imageId="sha256:"+"f"*64, deployedManifestDigest="sha256:"+"e"*64)
        new["publisherImageId"] = new["imageId"]
        new["verifiedImageIds"] = [new["imageId"], new["deployedManifestDigest"]]
        target = side(new, rows, "8")
        (self.target / "candidate.json").unlink()
        d080.dump(self.target / "candidate.json", new)
        self.spec = dict(fixture=self.frame, drain=fixture["drain"], imageChange=dict(source=source, target=target),
                         baseBranches=dict(source=evidence["baseBranch"], target=new["baseBranch"]))
        for name in ("81", "85", self.frame):
            shutil.copy(d080.PIN_DIR / (name+".json"), self.root)
        self.enterContext(patch.object(d080, "PIN_DIR", self.root))
        d080.dump(self.root / "pair.json", self.spec)
        for suffix in ("db", "population.json"):
            shutil.copy(self.trace / ("baseline."+suffix), self.trace / ("migrate-target."+suffix))
        for phase in ("migrate-target", "candidate", "return"):
            (self.trace / (phase+".history")).write_text(self.history(len(rows)))
        (self.trace / "candidate.app").write_text("f"*64 + " " + new["runtimeImageId"])
        for old, role in (("48", "47"), ("49", "48")):
            record = d080.load(self.trace / (old+".json"))
            for k in ("firstSQL", "secondSQL"):
                record[k]["beginDecision"] = "ci-"+role
            record["events"] = dict(BEGIN="ci-"+role, ACTIVATE="ci-"+role)
            if role == "47":
                record["calculation"].update(image=new["runtimeImageId"], harnessSha256="8"*64)
            (self.trace / (role+".json")).write_text(json.dumps(record))
        (self.trace / "49.json").unlink()
        (self.trace / "materials").write_text("missing")
        shutil.copytree(self.trace, self.root / "second")
        (self.root / "second").rename(self.trace / "corrupt")
        (self.trace / "corrupt/materials").write_text("corrupt")
        for path in (self.trace / "corrupt").glob("*.db"):
            path.write_text("a"*64 + " 111 1234")

    def test_pair_non_contiguous_signed_history(self):
        path = self.root / "pair.json"
        facts = self.target / "candidate.json"
        for file in (path, facts):
            file.write_text(file.read_text().replace("V35__", "V107__"))
        candidate = d080.load(facts)
        candidate["migrations"].sort(key=lambda row: row["name"])
        facts.write_text(json.dumps(candidate))
        for trace in (self.trace, self.trace / "corrupt"):
            for phase in ("migrate-target", "candidate", "return"):
                history = trace / (phase + ".history")
                history.write_text(history.read_text().replace("35:V35__", "107:V107__"))
        self.assertEqual(self.seal()["steps"][-1]["history"][-1]["version"], 107)
        good = history.read_text().splitlines()
        for bad in (good[:-1], good + good[-1:], good[:-2] + good[-2:][::-1],
                    good[:-1] + [good[-1].replace("107:", "35:")]):
            history.write_text("\n".join(bad))
            with self.assertRaisesRegex(Held, "HISTORY"):
                self.seal()

    def test_pair_dispatch_requires_publisher_config_id(self):
        with patch.dict(self.env, D080_CANDIDATE_IMAGE_ID="sha256:"+"e"*64), self.assertRaisesRegex(Held, "CONFIG_ID"):
            self.seal()

    def test_pair_two_real_images_and_both_material_failures(self):
        result = self.seal()
        self.assertEqual(list(result["transitions"]), ["46", "47", "48"])
        self.assertEqual(result["images"]["predecessor"]["runtimeImageId"], self.images["candidate"])
        self.assertEqual(result["corrupt"]["steps"][-1]["history"], result["steps"][-2]["history"])
        self.corrupt("47", lambda obj: obj["calculation"].update(harnessSha256="7"*64), "D080_HARNESS")
        self.corrupt("48", lambda obj: obj["calculation"].update(image=self.env["D080_CANDIDATE_IMAGE_ID"]), "LOCAL_DIGEST")
        history = self.trace / "corrupt/return.history"
        history.write_text(history.read_text().replace(":-35:", ":1:"))
        with self.assertRaisesRegex(Held, "HISTORY_PIN"):
            self.seal()

    def test_pair_refuses_inventory_swap_and_unqualified_artifact(self):
        with patch.dict(self.env, D080_CANDIDATE_ARTIFACT="17"), self.assertRaisesRegex(Held, "CANDIDATE_PIN"):
            self.seal()
        facts = d080.load(self.target / "candidate.json")
        facts["migrations"] = d080.load(self.target / "baseline.json")["migrations"]
        (self.target / "candidate.json").unlink()
        d080.dump(self.target / "candidate.json", facts)
        with self.assertRaisesRegex(Held, "RECEIPT_PIN"):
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
