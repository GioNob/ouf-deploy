"""Original Semantic publisher ZIP through transport and A2 admission, without a network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_module_release import ROOT, TESTED, artifact, sha
from module_release import transport
from module_release.contract import Held
from store import Journal
import mandate
from successor_image import admit


RUN = 44796175289
ARTIFACT = 73  # Synthetic numeric artifact ID.
REPO = "GioNob/ouf-semantic-registry"
HEAD = "8a79db9201c6285749669a58b169ccf9e0da7cb2"
TREE = "e293bbe42b3229087027d015a2002b0775939bd4"
MIGRATIONS = [{"name": "V13__adoption.sql", "sha256": sha(b"fixture SQL")}]


class SemanticTransport(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((ROOT / "tests/fixtures/module-release/semantic-successor.example.json").read_bytes())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inbox = self.root / "inbox"
        self.inbox.mkdir()
        repo = {"full_name": REPO}
        self.run = dict(id=RUN, status="completed", conclusion="success", event="pull_request",
                        path=".github/workflows/module-ci.yml", run_attempt=2, run_started_at="2026-11-20T10:00:00Z",
                        head_branch="reviewed", created_at="2026-11-20T09:30:00Z",
                        repository=repo, head_repository=repo, head_sha=HEAD,
                        pull_requests=[{"number": 49, "head": {"sha": HEAD}}])
        self.item = dict(id=ARTIFACT, expired=False, workflow_run=dict(id=RUN, head_sha=HEAD),
                         created_at="2026-11-20T10:01:00Z", name=f"semantic-registry-governed-image-{RUN}")
        self.merge = dict(sha=TESTED, tree={"sha": TREE}, parents=[{"sha": "c"*40}, {"sha": HEAD}])
        self.source = dict(sha=HEAD, tree={"sha": TREE})
        pr = dict(number=49, merged=True, merged_at="2026-11-20T09:45:00Z",
                  head=dict(sha=HEAD, ref="reviewed", repo=repo), base=dict(repo=repo))
        self.api = {f"/actions/runs/{RUN}": self.run, f"/actions/artifacts/{ARTIFACT}": self.item,
                    "/pulls/49": pr, "/pulls?state=all&head=GioNob:reviewed&per_page=100": [pr],
                    "/git/commits/" + TESTED: self.merge, "/git/commits/" + HEAD: self.source}
        self.make_zip()
        self.enterContext(patch.object(transport, "github", side_effect=self.github))

    def make_zip(self, **overrides):
        ci = dict(imageName="ouf-semantic-registry", manifestSchema="ouf.semantic-tested-image.v1",
                  repository=REPO, sourceCommit=HEAD, sourceTree=TREE, runId=RUN, runAttempt=2)
        fields = dict(qualifiedInCiOnly=True, targetApplyAuthorized=False, humanBudgetGranted=False,
                      releaseAcceptance=False, flywayMigrations=MIGRATIONS)
        self.image = artifact({"ci": ci}, self.root, **(fields | overrides))
        self.target_id = ci["imageId"]
        self.zip = self.root / (ci["zipSha256"] + ".zip")
        self.item["digest"] = "sha256:" + ci["zipSha256"]

    def github(self, path, out=None):
        prefix = "repos/" + REPO
        if out is not None:
            self.assertEqual(path, prefix + f"/actions/artifacts/{ARTIFACT}/zip")
            out.write(self.zip.read_bytes())
        else:
            self.assertTrue(path.startswith(prefix + "/"))
            return self.api[path[len(prefix):]]

    def deliver(self):
        return transport.transport(self.profile, RUN, ARTIFACT, self.inbox)

    def test_original_zip_and_reviewed_merge_reach_a2(self):
        receipt = self.deliver()
        self.assertEqual(receipt["testedCommit"], TESTED)
        self.assertEqual(receipt["sourceCommit"], HEAD)
        self.assertEqual(receipt["migrations"], MIGRATIONS)
        self.assertEqual(receipt["zipSha256"] + ".zip", self.zip.name)
        self.assertEqual((self.inbox / self.zip.name).read_bytes(), self.zip.read_bytes())
        # GitHub can report the tested merge as the run head and omit the merged PR.
        self.run["pull_requests"] = []
        self.run["head_sha"] = self.item["workflow_run"]["head_sha"] = TESTED
        self.assertEqual(self.deliver(), receipt)
        self.assertEqual(list(self.inbox.iterdir()), [self.inbox / self.zip.name])
        ci = self.profile["ci"].copy()
        del ci["artifactPrefix"]
        ci.update({k: receipt[k] for k in ("runId", "runAttempt", "artifactId", "zipSha256")}, imageId=self.target_id)
        spec = dict(ci=ci, inbox=str(self.inbox), migrationsField="flywayMigrations", predecessorMigrations=[])
        with patch("store.sync_dir"), patch("successor_image.Docker") as engine:
            def load(archive, facts):
                self.assertEqual(archive.read(), self.image)
                self.assertEqual(facts["testedCommit"], TESTED)
                return self.target_id
            engine.return_value.load.side_effect = load
            result = admit(dict(successorImage=spec, socket="fixture"), Journal(self.root / "run"), self.api.__getitem__)
            engine.return_value.load.assert_called_once()
        self.assertEqual(result["newMigrations"], MIGRATIONS)

    def test_image_change_transport_uses_candidate_branch(self):
        from tools.semantic_row_transport import row_transport_profile
        pins = dict(self.profile["ci"], runId=RUN, runAttempt=2, artifactId=ARTIFACT,
                    zipSha256=self.zip.stem, imageId=self.target_id)
        del pins["artifactPrefix"]
        self.run["pull_requests"][0]["head"]["ref"] = "reviewed"
        prefix = dict(name="V12__prefix.sql", sha256="3"*64, checksum=12)
        self.make_zip(flywayMigrations=[dict(name=prefix["name"], sha256=prefix["sha256"]), *MIGRATIONS])
        pins.update(zipSha256=self.zip.stem, imageId=self.target_id)
        target = dict(ci=pins, sourceBranch="reviewed", testedCommit=TESTED, archiveSha256=sha(self.image),
                      harnessSha256="7"*64, migrations=[prefix, dict(MIGRATIONS[0], checksum=13)])
        source = dict(target, ci=dict(pins, pullRequest=12, runId=20, artifactId=30, sourceCommit="a"*40,
                                    sourceTree="b"*40, zipSha256="9"*64, imageId="sha256:"+"4"*64),
                      archiveSha256="8"*64, migrations=[prefix], sourceBranch="previous")
        self.profile = row_transport_profile(json.dumps(dict(imageChange=dict(source=source, target=target))))
        self.assertEqual(self.profile["ci"]["sourceBranch"], "reviewed")
        self.assertEqual(self.deliver()["archiveSha256"], target["archiveSha256"])

    def test_row_model_task80_pins_transport_and_admission_before_load(self):
        from tools.semantic_row_transport import ROW_BRANCH, row_transport_profile
        self.run["head_branch"] = ROW_BRANCH
        self.run["pull_requests"] = [{"number": 123, "head": {"sha": HEAD, "ref": ROW_BRANCH}}]
        pins = dict(self.profile["ci"], pullRequest=123, runId=RUN, runAttempt=2, artifactId=ARTIFACT,
                    zipSha256=self.zip.stem, imageId=self.target_id)
        del pins["artifactPrefix"]
        for changes in (dict(pullRequest=85), dict(pullRequest=87), dict(repository="fixture/ouf-semantic-registry"), dict(tag="latest")):
            with self.assertRaises(ValueError):
                row_transport_profile(json.dumps(dict(pins, **changes)))
        self.profile = row_transport_profile(json.dumps(pins))
        ci = self.profile["ci"]
        self.assertEqual(ci["sourceBranch"], ROW_BRANCH)
        for changes in (dict(zipSha256="e"*64), dict(runAttempt=1), dict(imageId="sha256:"+"f"*64)):
            with patch.dict(ci, changes), self.assertRaises(Held):
                self.deliver()
            self.assertFalse(list(self.inbox.iterdir()))
        receipt = self.deliver()
        self.assertIn(self.target_id, receipt["verifiedImageIds"])
        self.assertEqual(pins, {k: ci[k] for k in pins})
        spec = dict(ci=pins, inbox=str(self.inbox), migrationsField="flywayMigrations", predecessorMigrations=MIGRATIONS)
        cfg = dict(successorImage=spec, socket="fixture")
        archive = receipt["archiveSha256"]
        with patch("store.sync_dir"), patch("successor_image.Docker") as engine:
            journal = Journal(self.root / "run")
            def check(expected=archive):
                return admit(cfg, journal, self.api.__getitem__, row_archive=expected)
            with patch.dict(self.run["pull_requests"][0]["head"], ref="other"), self.assertRaises(mandate.Held):
                check()
            with patch.dict(pins, zipSha256="3"*64), self.assertRaises(mandate.Held):
                check()
            with self.assertRaises(mandate.Held):
                check("4"*64)
            with patch.dict(spec, predecessorMigrations=[]), self.assertRaises(mandate.Held):
                check()
            engine.return_value.load.assert_not_called()
            engine.return_value.load.return_value = self.target_id
            result = check()
            self.assertEqual(result["newMigrations"], [])
            self.assertEqual(result["archiveSha256"], archive)
            engine.return_value.load.assert_called_once()

    def test_refuses_unrelated_heads_trees_and_old_attempt_before_publication(self):
        for obj, changes, error in (
                (self.merge, {"parents": []}, "TESTED_TREE_CHANGED"),
                (self.merge, {"tree": {"sha": "f"*40}}, "TESTED_TREE_CHANGED"),
                (self.source, {"tree": {"sha": "f"*40}}, "SOURCE_TREE_CHANGED"),
                (self.item, {"created_at": "2026-11-20T09:59:00Z"}, "ARTIFACT_ATTEMPT_CHANGED"),
                (self.item, {"name": f"source-onboarding-governed-image-{RUN}"}, "CI_ARTIFACT_CHANGED"),
                (self.item, {"digest": "sha256:" + "0"*64}, "ARTIFACT_DIGEST_CHANGED")):
            with self.subTest(error=error), patch.dict(obj, changes), self.assertRaisesRegex(Held, error):
                self.deliver()
            self.assertEqual(list(self.inbox.iterdir()), [])
        self.run["pull_requests"] = []
        self.run["head_sha"] = self.item["workflow_run"]["head_sha"] = "e"*40
        with self.assertRaisesRegex(Held, "TESTED_RUN_CHANGED"):
            self.deliver()
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_tested_merge_fallback_requires_the_pr_branch(self):
        self.run.update(pull_requests=[], head_sha=TESTED, head_branch="other-branch")
        self.item["workflow_run"]["head_sha"] = TESTED
        with self.assertRaisesRegex(Held, "SUCCESSFUL_APPROVED_PR_RUN_REQUIRED"):
            self.deliver()
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_refuses_manifest_drift_before_publication(self):
        for changes, reason in (({"reviewedSourceCommit": TESTED}, "CI_PROVENANCE_CHANGED"),
                                ({"workflowRunAttempt": "1"}, "CI_PROVENANCE_CHANGED"),
                                ({"targetApplyAuthorized": True}, "CI_PROVENANCE_CHANGED"),
                                ({"flywayMigrations": [{"name": "V13.sql"}]}, "MIGRATION_INVENTORY_REQUIRED")):
            with self.subTest(changes=changes):
                self.make_zip(**changes)
                with self.assertRaisesRegex(Held, reason):
                    self.deliver()
                self.assertEqual(list(self.inbox.iterdir()), [])
