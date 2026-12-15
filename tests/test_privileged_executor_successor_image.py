"""Offline admission of a Semantic CI ZIP into a simulated local image store."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_module_release import PROFILE, TESTED, artifact
from mandate import Held
from module_release.docker import Docker
from store import Journal
from successor_image import admit, live_manifest
from module_release.contract import SEMANTIC_SCHEMA


class SemanticArtifact(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("store.sync_dir"))
        self.journal = Journal(self.root / "run")
        ci = json.loads(PROFILE.read_bytes())["ci"]
        ci.update(repository="owner/ouf-semantic-registry", workflow="module-ci.yml", imageName="registry",
                  runId=42, runAttempt=2, artifactId=19)
        self.spec = dict(inbox=str(self.root), ci=ci, migrationsField="migrations",
                         predecessorMigrations=["V12__previous.sql"])
        self.cfg = dict(successorImage=self.spec, socket="unused")
        self.blob = artifact(self.spec, self.root, migrations=["V12__previous.sql", "V13__adoption.sql"])
        repo = {"full_name": ci["repository"]}
        self.run = dict(id=42, run_attempt=2, event="pull_request", status="completed", conclusion="success",
                        path=".github/workflows/module-ci.yml", repository=repo, head_repository=repo,
                        head_sha=ci["sourceCommit"], pull_requests=[{"number": ci["pullRequest"],
                                                                    "head": {"sha": ci["sourceCommit"]}}])
        self.obj = dict(id=19, name="semantic-registry-governed-image-42", expired=False,
                        workflow_run={"id": 42, "head_sha": ci["sourceCommit"]}, digest="sha256:" + ci["zipSha256"])
        self.tree = dict(sha=TESTED, tree={"sha": ci["sourceTree"]}, parents=[{"sha": ci["sourceCommit"]}])
        pr = dict(number=ci["pullRequest"], merged=False, head=dict(sha=ci["sourceCommit"], repo=repo),
                  base=dict(repo=repo))
        self.get = {"/actions/runs/42": self.run, "/actions/artifacts/19": self.obj,
                    f"/pulls/{ci['pullRequest']}": pr, "/git/commits/" + TESTED: self.tree}.__getitem__
        def engine(method, path, **kw):
            if method == "POST":
                self.assertEqual(path, "/images/load?quiet=1")
                self.assertEqual(kw["archive"].read(), self.blob)
                return None
            return {"Id": ci["imageId"], "Config": {"Labels": {"org.opencontainers.image.revision": TESTED,
                    "org.opencontainers.image.source": "https://github.com/" + ci["repository"]}}}
        self.engine = self.enterContext(patch.object(Docker, "api", side_effect=engine))

    def run_plan(self):
        return admit(self.cfg, self.journal, self.get)

    def test_live_inventory_selects_exact_profile_image_without_load(self):
        self.spec.update(migrationsField="flywayMigrations")
        ci = self.spec["ci"]
        ci["manifestSchema"] = SEMANTIC_SCHEMA
        rows = [{"name": "V12__previous.sql", "sha256": "a"*64}]
        artifact(self.spec, self.root, flywayMigrations=rows, qualifiedInCiOnly=True,
                 targetApplyAuthorized=False, humanBudgetGranted=False, releaseAcceptance=False)
        for key in ("successorImage", "nextSuccessorImage"):
            with self.subTest(key=key):
                self.assertEqual(live_manifest({key: self.spec}, ci["imageId"]), rows)
        with self.assertRaisesRegex(Held, "LIVE_SEMANTIC_MANIFEST_REQUIRED"):
            live_manifest(self.cfg, "sha256:" + "9"*64)
        self.engine.assert_not_called()

    def test_image_change_checks_branch_archive_and_exact_manifest_before_load(self):
        from hashlib import sha256
        from semantic_t2_install_books import ci_inventory
        ci = self.spec["ci"]
        ci.update(repository="GioNob/ouf-semantic-registry", imageName="ouf-semantic-registry",
                  manifestSchema=SEMANTIC_SCHEMA, pullRequest=205, runAttempt=1, sourceCommit="c"*40,
                  sourceTree="a"*40)
        rows = [dict(name=f"V{v}__step.sql", checksum=v, sha256=str(v%10)*64) for v in (9, 11)]
        target = dict(ci=ci, migrations=rows, testedCommit=TESTED, sourceBranch="candidate", harnessSha256="a"*64)
        self.spec.update(migrationsField="flywayMigrations", predecessorMigrations=ci_inventory(dict(migrations=rows[:1])))
        from module_release.contract import package
        artifact(self.spec, self.root)
        config = ci["imageId"]
        self.blob = artifact(self.spec, self.root, imageId=config, flywayMigrations=ci_inventory(target),
                             qualifiedInCiOnly=True, targetApplyAuthorized=False, humanBudgetGranted=False,
                             releaseAcceptance=False)
        ci["imageId"], = set(package(self.spec)["verifiedImageIds"]) - {config}
        archive = target["archiveSha256"] = sha256(self.blob).hexdigest()
        source = dict(target, ci=dict(ci, imageId="sha256:"+"5"*64, sourceCommit="8"*40, sourceTree="9"*40,
                                      runId=11, artifactId=12, zipSha256="3"*64), sourceBranch="previous",
                      migrations=rows[:1], archiveSha256="b"*64, testedCommit="6"*40)
        repo = dict(full_name=ci["repository"])
        head = dict(ref=target["sourceBranch"], sha=ci["sourceCommit"])
        self.run.update(repository=repo, head_repository=repo, head_sha=head["sha"], run_attempt=1,
                        pull_requests=[dict(number=ci["pullRequest"], head=head)])
        self.obj.update(digest="sha256:"+ci["zipSha256"], workflow_run=dict(id=42, head_sha=head["sha"]))
        def get(path):
            if path.startswith("/git/commits/"):
                return dict(sha=path.split("/")[-1], tree={"sha":ci["sourceTree"]}, parents=[{"sha":head["sha"]}])
            return self.get(path)
        def run():
            return admit(self.cfg, self.journal, get, row_archive=archive,
                         image_change=dict(source=source, target=target))
        for bad in (dict(sourceBranch="other"), dict(testedCommit="7"*40), dict(archiveSha256="f"*64),
                    dict(migrations=[rows[0], dict(rows[1], name="V11__foreign.sql")])):
            with self.subTest(bad=bad), patch.dict(target, bad), self.assertRaises(Held):
                run()
            self.engine.assert_not_called()
        with patch.dict(ci, imageId=config), self.assertRaisesRegex(Held, "RUNTIME_MANIFEST"):
            run()
        self.engine.assert_not_called()
        self.assertEqual(run()["newMigrations"], [ci_inventory(target)[0]])

    def test_load_exact_publisher_bytes_into_approved_store_identity(self):
        result = self.run_plan()
        self.assertEqual(result["ci"], self.spec["ci"])
        self.assertIn(result["ci"]["imageId"], result["verifiedImageIds"])
        self.assertEqual(result["newMigrations"], ["V13__adoption.sql"])
        self.assertEqual(result["migrations"], ["V12__previous.sql", "V13__adoption.sql"])
        self.assertEqual(self.engine.call_count, 2)
        self.assertTrue((self.journal.path / "load-image.receipt").exists())

    def test_ci_membership_and_tested_tree_before_load(self):
        for obj, key, bad in ((self.obj, "name", "different"), (self.obj, "workflow_run", {"id": 41}),
                              (self.run, "path", ".github/workflows/other.yml"), (self.run, "run_attempt", 1),
                              (self.run, "repository", {"full_name": "other/module"}), (self.run, "pull_requests", []),
                              (self.run, "head_sha", "a"*40), (self.tree, "parents", []),
                              (self.obj, "digest", "sha256:" + "a"*64)):
            with self.subTest(key=key), patch.dict(obj, {key: bad}), self.assertRaises(Held):
                self.run_plan()
        self.engine.assert_not_called()

    def test_tampered_local_zip(self):
        next(self.root.glob("*.zip")).write_bytes(b"other bytes")
        with self.assertRaisesRegex(Held, "ARTIFACT_DIGEST_CHANGED"):
            self.run_plan()
        self.engine.assert_not_called()

    def test_image_id_outside_published_archive(self):
        self.spec["ci"]["imageId"] = "sha256:" + "9"*64
        with self.assertRaisesRegex(Held, "IMAGE_ID_CHANGED"):
            self.run_plan()
        self.engine.assert_not_called()

    def test_publisher_manifest_drift(self):
        for changes, code in (({"imageId": "sha256:" + "9"*64}, "IMAGE_ID_CHANGED"),
                              ({"reviewedSourceCommit": "9"*40}, "CI_PROVENANCE_CHANGED")):
            with self.subTest(code=code):
                self.blob = artifact(self.spec, self.root, migrations=self.spec["predecessorMigrations"], **changes)
                self.obj["digest"] = "sha256:" + self.spec["ci"]["zipSha256"]
                with self.assertRaisesRegex(Held, code):
                    self.run_plan()
        self.engine.assert_not_called()

    def test_loaded_image_drift(self):
        self.engine.side_effect = [None, {"Id": "sha256:" + "9"*64, "Config": {"Labels": {}}}]
        with self.assertRaisesRegex(Held, "LOADED_IMAGE_CHANGED"):
            self.run_plan()
        self.assertFalse((self.journal.path / "load-image.receipt").exists())

    def test_unverifiable_migrations_before_load(self):
        for fields in ({"migrationsField": "absent"}, {"predecessorMigrations": ["V12__other.sql"]}):
            with self.subTest(fields=fields), patch.dict(self.spec, fields), self.assertRaises(Held):
                self.run_plan()
        self.engine.assert_not_called()
