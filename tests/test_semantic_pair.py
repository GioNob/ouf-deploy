"""Offline preparation, with synthetic publisher ZIPs and Boot JARs."""
import hashlib
import json
import re
import shlex
from string import Template
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from tools import semantic_d080 as d080
from tools.module_release.contract import Held
from tools.semantic_row_transport import row_transport_profile


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PairPreparation(unittest.TestCase):
    def procedure(self, candidate=None):
        """Drive the table itself. The only simulated Git writes are into published."""
        self.fixture()
        doc = (self.pair.ROOT / "docs/OUF_SEMANTIC_PAIR_47_48.md").read_text(encoding="utf-8")
        self.deploy = re.search(r"Il pin sorgente .*?è `([a-f0-9]{40})`", doc)[1]
        rows = re.findall(r"^\| (\d+)\. ([^|]+?) \| ([^|]+) \|", doc.split("## 4. ")[1], re.M)
        self.instructions = {}
        published = {}
        artifact = "9" * 40
        git = self.pair.PIN["git"]
        def read(repo, operation, kind, ref):
            if ref == artifact:
                return b"commit"
            if ref.startswith(artifact + ":"):
                return published[ref.split(":", 1)[1]]
            return git(repo, operation, kind, ref)

        def delivery(repo, revision, origin):
            from test_r3_runbooks import generation
            with generation.git_sources(revision) as src:
                return self.pair.PIN["release_delivery"](repo, revision, origin, vars(generation),
                                                         generation.OverlaySources(src, candidate or {}))

        def render(command):
            env = dict(CI=str(self.root), DEPLOY=self.deploy, OUT=str(self.output),
                       SEALED=str(self.root / "sealed"), BOOKS_COMMIT=artifact if published else self.deploy)
            args = [Template(v).substitute(env) for v in shlex.split(command)]
            self.assertEqual(args[:4], ["python3", "-B", "-m", "tools.semantic_pair"])
            (self.root / "spec.json").write_text(json.dumps(self.spec))
            with patch.object(self.pair, "compile_digest", side_effect=lambda app, src, dest: dest.write_bytes(b"jar")), \
                    patch.dict(self.pair.PIN, git=read, reviewed_delivery=delivery), \
                    patch.dict(self.pair.PIN["commit"].__globals__, git=read):
                self.assertEqual(self.pair.main(args[4:]), 0)

        for i, (number, title, instructions) in enumerate(rows, 1):
            self.assertEqual(int(number), i)
            self.instructions[title] = instructions
            if title == "Sorgenti e libri":
                render(doc.split("```bash\n")[1].split("```")[0].replace("\\\n", " "))
            elif title == "Pubblicazione":
                for src, dst in re.findall(r"`\$OUT/(\S+?)` → `(\S+?)`", instructions):
                    published[dst] = (self.output / src).read_bytes()
                self.assertEqual(len(published), 5)
            elif title == "Verifica libri":
                render(re.search(r"`(python3 .*?)`", instructions)[1])
                self.assertEqual(set(d080.load(self.root / "sealed/artifacts.json").values()), {artifact})
            else:
                yield title

    def test_documented_publication(self):
        self.assertEqual(list(self.procedure()), ["Prova D-080", "Trasporto", "Kit privato", "Autostart",
                                                 "Libri A2", "Piano a caldo", "Andata", "Riavvio", "Rientro"])

    def test_reviewed_inventory(self):
        spec = d080.load(d080.PIN_DIR / "pair.json")
        a, b = (spec["imageChange"][role] for role in ("source", "target"))
        self.assertEqual(a["ci"]["sourceCommit"], d080.load(d080.PIN_DIR / "88b.json")["fixtureCommit"])
        self.assertEqual(b["ci"]["sourceCommit"], "c93c70196b816454d2a63c8547a823fa7acd4e58")
        self.assertEqual(b["ci"]["sourceTree"], "4b09b6d23c908cc8c8397496ba3471b63f5df493")
        self.assertEqual((a["ci"]["pullRequest"], b["ci"]["pullRequest"]), (88, 93))
        self.assertEqual(a["migrations"], b["migrations"][:33])
        self.assertEqual(sha(json.dumps(b["migrations"], sort_keys=True, separators=(",", ":")).encode()),
                         "e5ca05039f55c32693ade2d034d44026bd639885b63447f9ae87b9aac357ab1c")
        self.assertEqual([r["version"] for r in d080.sql_rows(b)], list(map(str, range(1, 39))))
        self.assertEqual([r["script"] for r in d080.sql_rows(b)[33:]], [
            "V34__dynamic_row_model.sql", "V35__csv_delivery.sql",
            "V36__csv_admission_and_catalog_load.sql", "V37__live_catalog.sql",
            "V38__mirror_assertions.sql"])
        if b["ci"]["runId"] is None:
            with self.assertRaisesRegex(Held, "D080_PAIR_INCOMPLETE"):
                d080.profile({"D080_PREDECESSOR_PR": "pair"})

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / "out"

    def fixture(self):
        from test_module_release import artifact
        from tools import semantic_pair as pair
        self.pair = pair
        self.spec = d080.load(d080.PIN_DIR / "pair.json")
        self.spec["baseBranches"]["target"] = "previous"
        self.spec["drain"] = d080.load(d080.PIN_DIR / "88b.json")["drain"]
        self.deploy = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=pair.ROOT, text=True).strip()
        for i, (role, side) in enumerate(self.spec["imageChange"].items(), 1):
            folder = self.root / role
            folder.mkdir()
            app = folder / "application.jar"
            with ZipFile(app, "w") as jar:
                for row in reversed(side["migrations"]):
                    jar.writestr("BOOT-INF/classes/db/migration/" + row["name"], row["name"])
            (folder / "SHA256SUMS").write_text(sha(app.read_bytes()) + "  application.jar\n")
            for key in ("migrations", "harnessSha256", "testedCommit", "archiveSha256"):
                side[key] = None
            ci = side["ci"]
            ci.update(runId=i, runAttempt=1, artifactId=i+10)
            migrations = pair.inventory(app)
            args = dict(image_env=[f"VERSION={i}"], qualifiedInCiOnly=True, targetApplyAuthorized=False,
                        releaseAcceptance=False, humanBudgetGranted=False,
                        flywayMigrations=d080.ci_inventory({"migrations": migrations}))
            artifact({"ci": ci}, folder, **args)
            self.publisher = ci["imageId"]
            artifact({"ci": ci}, folder, imageId=self.publisher, **args)
            ci["imageId"] = None

    def prepare(self, *extra):
        spec = self.root / "spec.json"
        spec.write_text(json.dumps(self.spec))
        with patch.object(self.pair, "compile_digest", side_effect=lambda app, src, dest: dest.write_bytes(b"jar")):
            return self.pair.main(["--spec", str(spec), "--ci", str(self.root), "--origin", "46",
                                   "--deploy-commit", self.deploy, "--output", str(self.output), *extra])

    def test_complete(self):
        self.fixture()
        self.assertEqual(self.prepare(), 0)
        result = d080.load(self.output / "pair.json")
        dispatch = d080.load(self.output / "dispatch.json")
        self.assertEqual(dispatch["candidate_image_id"], self.publisher)
        target = result["imageChange"]["target"]
        self.assertNotEqual(target["ci"]["imageId"], self.publisher)
        self.assertEqual(target["harnessSha256"], sha(b"jar"))
        profile = row_transport_profile((self.output / "row_model_ci.json").read_bytes())
        self.assertEqual(profile["ci"]["imageId"], target["ci"]["imageId"])
        self.assertEqual(target["migrations"][9]["name"].split("__")[0], "V10")
        pins = d080.load(self.output / "pins.json")
        self.assertEqual(pins["manifestSha256"], sha((self.output / "delivery/SHA256SUMS").read_bytes()))
        for op in ("issue", "upgrade"):
            for seq in (47, 48):
                book = self.output / "books" / f"r3-{op}-v{seq}.sh"
                pin = pins["runbooks"][f"{op}-{seq}"]
                self.assertEqual(pin["sha256"], sha(book.read_bytes()))
                self.assertEqual(pin["sourceCommit"], self.deploy)
                self.assertIsNone(pin["artifactCommit"])
        self.assertNotEqual(self.prepare(), 0)
        self.assertFalse((self.output / "artifacts.json").exists())
        self.assertEqual(d080.load(self.output / "target-inventory.json"), target["migrations"])

        # Represent the later Git commit without writing to Git or to the live books.
        stage = self.output
        artifact = "9" * 40
        git = self.pair.PIN["git"]

        def read(repo, operation, kind, ref):
            if ref == artifact:
                return b"commit"
            if ref.startswith(artifact + ":"):
                if ref.endswith("pair.json"):
                    return (stage / "pair.json").read_bytes()
                return (stage / "books" / ref.split("/")[-1]).read_bytes()
            return git(repo, operation, kind, ref)

        self.output = self.root / "sealed"
        with patch.dict(self.pair.PIN, git=read), patch.dict(self.pair.PIN["commit"].__globals__, git=read):
            self.assertEqual(self.prepare("--artifact-commit", artifact), 0)
        roles = set(pins["runbooks"]) | {"start-47", "start-48", "stop-48", "probe-48"}
        self.assertEqual(d080.load(self.output / "artifacts.json"), dict.fromkeys(roles, artifact))

    def test_digest_compiler_inputs(self):
        from tools import semantic_pair as pair
        app = self.root / "application.jar"
        with ZipFile(app, "w") as jar:
            jar.writestr("BOOT-INF/classes/pkg/X.class", b"cls")
            jar.writestr("BOOT-INF/lib/library.jar", b"lib")
            jar.writestr("BOOT-INF/classes/settings.properties", b"unused")
        calls = []

        def run(argv, *, check, cwd, env):
            self.assertTrue(check)
            self.assertEqual((cwd / "DiscoveryDigest.java").read_bytes(), b"src")
            self.assertEqual((cwd / "classes/pkg/X.class").read_bytes(), b"cls")
            self.assertEqual((cwd / "lib/library.jar").read_bytes(), b"lib")
            self.assertFalse((cwd / "classes/settings.properties").exists())
            calls.append(argv)

        with patch.object(pair.subprocess, "run", run):
            pair.compile_digest(app, b"src", self.root / "out.jar")
        self.assertEqual(calls[0][:6], ["javac", "--release", "21", "-proc:none", "-parameters", "-g:none"])
        self.assertEqual(calls[1][:4], ["jar", "--create", "--no-manifest", "--date=2026-01-01T00:00:00Z"])
        with ZipFile(app, "a") as jar:
            jar.writestr("BOOT-INF/classes/../../bad.class", b"invalid")
        with self.assertRaisesRegex(Held, "PAIR_CLASS_PATH"):
            pair.compile_digest(app, b"src", self.root / "invalid.jar")

    def test_mismatched_application_and_zip(self):
        self.fixture()
        folder = self.root / "target"
        app = folder / "application.jar"
        with ZipFile(app, "a") as jar:
            jar.writestr("BOOT-INF/classes/db/migration/V39__surprise.sql", b"unexpected")
        with self.assertRaisesRegex(Held, "PAIR_JAR_DIGEST"):
            self.pair.publisher(folder, self.spec["imageChange"]["target"])
        (folder / "SHA256SUMS").write_text(sha(app.read_bytes()) + "  application.jar\n")
        with self.assertRaisesRegex(Held, "PAIR_JAR_INVENTORY"):
            self.pair.publisher(folder, self.spec["imageChange"]["target"])

    def test_missing_base_branch_stops_before_artifacts(self):
        self.fixture()
        for role in ("source", "target"):
            with self.subTest(role=role), patch.dict(self.spec["baseBranches"], {role: None}), \
                    patch.object(self.pair, "publisher") as publisher:
                self.assertNotEqual(self.prepare(), 0)
                publisher.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_unavailable_or_inconsistent(self):
        self.fixture()
        target = self.spec["imageChange"]["target"]
        for obj, change in [(target["ci"], dict(runId=None)), (target["ci"], dict(zipSha256="1"*64)),
                            (target["ci"], dict(imageId=self.publisher)), (target, dict(migrations=[])),
                            (target, dict(harnessSha256="0"*64)), (target, dict(testedCommit="f"*40)),
                            (target, dict(archiveSha256="f"*64)), (target["ci"], dict(sourceTree="a"*40))]:
            with self.subTest(change=change), patch.dict(obj, change):
                self.assertNotEqual(self.prepare(), 0)
                self.assertFalse(self.output.exists())
        self.assertNotEqual(self.prepare("--artifact-commit", self.deploy), 0)
        self.assertFalse(self.output.exists())
