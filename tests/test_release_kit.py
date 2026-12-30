"""Tiny offline builders exercise the same checkpoints, closure and replay as the CLI."""
import gzip
import hashlib
import io
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools.release_kit import build, collect, proof, replay, safety, store


def jar(day, content):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, value in content.items():
            archive.writestr(zipfile.ZipInfo(name, (2026, 12, day, 0, 0, 0)), value)
    return out.getvalue()


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.kit = self.root / "kit"
        self.specs = {"tiny": ("a" * 40, "example"), "other": ("b" * 40, "example")}
        self.calls = []
        self.forget = False
        self.extra = None

    def capture(self, entry, folder):
        name = entry.module
        self.calls.append(name)
        src = folder / "src"
        src.write_text(name)
        entry.add(src, f"sources/{name}/main")
        dep = folder / "dep"
        dep.write_text("shared")
        entry.add(dep, f"dependencies/{name}/first")
        if not self.forget:
            entry.add(dep, f"dependencies/{name}/second")
        product = folder / "result"
        product.write_bytes(src.read_bytes() + dep.read_bytes())
        entry.add(product, f"verification/{name}/result", "verifica")
        if self.extra:
            entry.add(self.extra, f"sources/{name}/" + self.extra.name)

    def complete(self, manifest):
        store.require({r["module"] for r in manifest["files"]} == self.specs.keys(), "incomplete")

    def record(self):
        store.record(self.work, {"sample": 1}, self.specs, self.capture)

    def close(self):
        store.close(self.work, self.kit, self.specs, self.complete)

    def replay(self):
        def compiler(name, tmp, images, offline):
            self.assertTrue(offline)
            self.assertFalse(images)
            product = tmp / "result"
            self.assertFalse(product.exists())
            product.write_bytes((tmp / "src/main").read_bytes() + (tmp / "cache/second").read_bytes())
            return product
        with patch.object(replay, "empty_engine"), patch.dict(build.RECIPES, self.specs, clear=True), \
                patch.object(build, "compile_module", compiler):
            replay.verify(self.kit, self.complete)

    def test_resume_and_replay_from_only_the_distribution(self):
        real = self.capture

        def interrupted(entry, folder):
            if entry.module == "other":
                raise InterruptedError
            real(entry, folder)

        with patch.object(self, "capture", interrupted), self.assertRaises(InterruptedError):
            self.record()
        with self.assertRaisesRegex(store.Invalid, "incompleta"):
            self.close()
        self.assertFalse(self.kit.exists())
        self.record()
        self.record()
        self.assertEqual(self.calls, ["tiny", "other"])
        self.close()
        self.close()
        self.assertEqual(len(list((self.kit / "objects").iterdir())), 5)
        self.work.rename(self.root / "unavailable")
        self.replay()

    def test_forgotten_dependency_breaks_replay_even_with_valid_hashes(self):
        self.forget = True
        self.record()
        self.close()
        with self.assertRaisesRegex(FileNotFoundError, "second"):
            self.replay()

    def test_tamper_missing_extra_and_sums_stop_before_engine(self):
        self.record()
        self.close()
        blob = next((self.kit / "objects").iterdir())
        for path, replacement in [(blob, b"!" * blob.stat().st_size), (blob, None),
                                  (self.kit / "SHA256SUMS", b""), (self.kit / "manifest.json", b"{}\n"),
                                  (self.kit / "extra", b"a")]:
            with self.subTest(path=path), patch.object(replay, "empty_engine") as engine:
                data = path.read_bytes() if path.exists() else None
                path.unlink() if replacement is None else path.write_bytes(replacement)
                with self.assertRaises(store.Invalid):
                    replay.verify(self.kit, self.complete)
                engine.assert_not_called()
                path.unlink() if data is None else path.write_bytes(data)

    def test_changed_plan_or_corrupt_checkpoint(self):
        self.record()
        with self.assertRaisesRegex(store.Invalid, "cambiate"):
            store.record(self.work, {}, self.specs, self.capture)
        next((self.work / "objects").iterdir()).write_bytes(b"bad")
        with self.assertRaises(store.Invalid):
            self.record()

    def test_ci_and_secret_rejection_including_nested_archive(self):
        self.extra = self.root / "lib.jar"
        self.extra.write_bytes(jar(1, {"foo": b"GITHUB_TOKEN=example-only"}))
        with self.assertRaisesRegex(store.Invalid, "lib.jar interno=foo regola=ambiente_ci"):
            self.record()
        self.assertFalse((self.work / "tiny.json").exists())
        # A stale checkpoint from a version that did not inspect at capture
        # must still be rejected independently by closure.
        with patch.object(store, "audit"):
            self.record()
        with self.assertRaisesRegex(ValueError, "non distribuibile"):
            self.close()
        self.assertFalse(self.kit.exists())
        for value in (b"RUNNER_TEMP=/test", b'{"password":"example-only"}', b"export CI=true",
                      b"ghp_" + b"a"*36, b"API_KEY=example-only"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                safety.check_bytes(value)

    def test_malformed_third_party_pom_keeps_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            pom = Path(tmp)/"1.0"/"old-1.0.pom"
            pom.parent.mkdir()
            for text, expected in ((b"<project><name>&oslash;</name></project>", ["non leggibile nel POM"]),
                    (b"<project><licenses><license><name>MIT</name></license></licenses></project>", ["MIT"])):
                pom.write_bytes(text)
                self.assertEqual(dict(version="1.0", license=expected), collect.dependency(pom, "maven"))

    def test_no_traversal(self):
        for name in ("../escape", "/abs", "a\\b", "c:/a", "a/../b", "a//b", "."):
            with self.assertRaises(store.Invalid):
                store.relative(name)

    def test_nested_jar_dates_and_binary_identity(self):
        before, after = self.root / "before", self.root / "after.jar"
        before.write_bytes(jar(1, {"lib.jar": jar(1, {"x": b"one"}), "a": b"a"}))
        after.write_bytes(jar(2, {"a": b"a", "lib.jar": jar(3, {"x": b"one"})}))
        build.compare(before, after)
        after.write_bytes(jar(2, {"a": b"a", "lib.jar": jar(3, {"x": b"two"})}))
        with self.assertRaisesRegex(store.Invalid, "JAR"):
            build.compare(before, after)
        with self.assertRaisesRegex(store.Invalid, "Binario"):
            build.compare(after, before)

    def test_real_recipes_use_only_offline_flags_and_local_ids(self):
        src = self.root / "src"
        src.mkdir()
        (src / "Dockerfile").write_text("FROM local AS build\n")
        cache = self.root / "cache/go"
        cache.mkdir(parents=True)
        (cache / "dep").write_bytes(b"D")
        (src / "ouf-mcp").write_bytes(b"GO")
        with patch.object(build, "run") as call:
            build.compile_module("mcp", self.root, {"local": {"imageId": "sha256:example"}}, True)
        args = call.call_args.args
        self.assertEqual(args[args.index("--network")+1], "none")
        for flag in ("--pull=never", "GOTOOLCHAIN=local", "GOPROXY=off", "npm_config_offline=true",
                     "PIP_NO_INDEX=1", "sha256:example"):
            self.assertIn(flag, args)
        self.assertTrue(any(x.startswith("MAVEN_ARGS=--offline ") for x in args))

    def test_bootstrap_and_module_heads(self):
        app = self.root / "ouf-kit.pyz"
        collect.bootstrap(app)
        safety.check_file(app, app.name)
        with zipfile.ZipFile(app) as archive:
            lock = json.loads(archive.read(collect.LOCK))
        self.assertEqual(set(lock["runs"]), set(build.RECIPES))
        self.assertEqual(len(build.RECIPES), 6)
        result = subprocess.run([sys.executable, "-I", "-B", app, "--help"], cwd=self.root,
                                capture_output=True, check=True)
        self.assertIn(b"verifica", result.stdout)

    def test_six_recipes_from_a_sealed_kit_and_installation_tree(self):
        self.six_recipes("ouf.release-kit.v1")

    def test_sealed_server_kit(self):
        self.six_recipes("ouf.release-kit.v2")
        manifest = store.read(self.kit, replay.complete)
        self.assertTrue((self.kit/"INSTALLARE_OUF.md").is_file())
        m8 = manifest["plan"]["lock"]["sha256"]["m8"]
        manifest["files"] = [row for row in manifest["files"] if row["name"]!="server/inbox/"+m8+".zip"]
        with self.assertRaisesRegex(store.Invalid, "server/inbox"):
            replay.complete(manifest)
        manifest = store.read(self.kit, replay.complete)
        manifest["files"] = [row for row in manifest["files"] if "catalog-egress" not in row["name"]]
        with self.assertRaisesRegex(store.Invalid, "Installazione incompleta"):
            replay.complete(manifest)

    def six_recipes(self, schema):
        lock = json.loads((collect.ROOT / collect.LOCK).read_bytes())
        plan = dict(schema=schema, deploy="d"*40, lock=lock, differences=[])
        ident = "sha256:" + "1"*64
        image = dict(imageId=ident, pinned="local@" + ident, users=list(build.RECIPES))
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w"):
            pass
        archives = {}
        for key in ["m8", "udp", "mcp", "semantic", "onboarding", "ingestion", "seaweed"]:
            member = "runtime.docker.tar" if key == "seaweed" else "image.tar.gz"
            archives[key] = jar(1, {member: gzip.compress(tar.getvalue(), mtime=0), "name": key.encode()})
            if key != "seaweed":
                lock["sha256"][key] = hashlib.sha256(archives[key]).hexdigest()

        archives["evidence"] = jar(1, {"sql": b"demo"})
        lock["sha256"]["evidence"] = hashlib.sha256(archives["evidence"]).hexdigest()
        plan["seaweed"] = dict(producerCommit="f"*40, producerArtifact=dict(
            digest="sha256:" + hashlib.sha256(archives["seaweed"]).hexdigest()))
        by_digest = {hashlib.sha256(data).hexdigest(): data for data in archives.values()}
        app = self.root / "app"
        collect.bootstrap(app)
        synthetic = io.BytesIO()
        with zipfile.ZipFile(app) as source, zipfile.ZipFile(synthetic, "w") as out:
            replacements = {collect.LOCK: store.encode(lock), lock["seaweed"]: store.encode(plan["seaweed"])}
            for item in source.infolist():
                out.writestr(item, replacements.get(item.filename, source.read(item)))

        def capture(entry, folder):
            name = entry.module

            def put(key, data=b"x", **meta):
                p = folder / "input"
                p.write_bytes(data)
                entry.add(p, key, **meta)

            if name == "installation":
                for key in ["OUF_KIT_VERSIONE.md", "data/ontopia/LICENSE", "data/ontopia/manifest.json",
                            "installation/d213/policy.json", "installation/deploy/scripts/a5/machine.py",
                            "installation/deploy/tools/site_profile/d213.py", "installation/deploy/" + lock["seaweed"]]:
                    put(key)
                put("installation/d213/lock.json", b"{}")
                put("ouf-kit.pyz", synthetic.getvalue())
                for path, (repo, rev, pin) in proof.deliveries(plan):
                    meta = {} if pin == lock["sha256"]["evidence"] else dict(imageId=ident)
                    put(path, by_digest[pin], origin=repo, commit=rev, **meta)
                    if schema.endswith(".v2") and path!="installation/seaweed.zip":
                        put("server/inbox/"+pin+".zip", by_digest[pin])
                if schema.endswith(".v2"):
                    put("INSTALLARE_OUF.md")
                    put("server/codice.bundle")
                    put("server/ontopia/manifest.json")
                    put("server/sorgenti/avvio.tar",tar.getvalue())
                    for role in ("runner","docker","containerd"):
                        put("server/pacchetti/"+role+".tgz",gzip.compress(tar.getvalue()))
                    for role in ("postgres","apisix","keycloak","m8","weed","etcd","control","caddy","catalog-egress"):
                        put("server/immagini/"+role+".tar",tar.getvalue())
                    put("server/sorgenti/catalog-egress.json")
                    gateway = jar(1, {"bundle.json": b"{}"})
                    pin = hashlib.sha256(gateway).hexdigest()
                    for prefix in ("server/inbox/","installation/d213/new/inbox/"):
                        put(prefix+pin+".zip",gateway)
                    put("server/raccolta.json",b"{}",gateway=dict(
                        runId=lock["runs"]["gateway"][2],artifactId=10,zipSha256=pin))
                return
            if name == "images":
                for n, ref in zip(("postgres", "apisix", "keycloak"), ("local", build.MAVEN, "node:22-bookworm-slim")):
                    put(f"images/{n}.tar", tar.getvalue(), origin=ref, **image)
                return
            for ref, kind, cmd in build.RECIPES[name]:
                if ref.startswith("@"):
                    put(f"sources/{name}/{ref[1:]}", b"FROM local AS build\n")
                put(f"dependencies/{name}/{kind}/dep")
            put(f"verification/{name}/" + ("ouf-mcp" if name == "mcp" else "app.jar"),
                b"GO" if name == "mcp" else jar(1, {"A": b"a"}))

        def fake_run(*args, **kwargs):
            if args[1] == "run":
                self.assertEqual(args[args.index("--network")+1], "none")
                base = Path(args[args.index("-v")+1].removesuffix(":/build"))
                for prefix in ("", "operational-owner"):
                    (base / prefix / "target").mkdir(parents=True, exist_ok=True)
                    (base / prefix / "target/app.jar").write_bytes(jar(2, {"A": b"a"}))
                (base / "ouf-mcp").write_bytes(b"GO")
            out = (ident + " linux/amd64").encode() if "inspect" in args else b""
            return subprocess.CompletedProcess(args, 0, stdout=out)

        specs = replay.specs(plan)
        store.record(self.work, plan, specs, capture)
        store.close(self.work, self.kit, specs, replay.complete)
        dest = self.root / "install"
        with patch.object(build, "run", side_effect=fake_run), \
                patch.object(replay.socket, "if_nameindex", return_value=[(1, "lo")]):
            app = str(self.kit / "ouf-kit.pyz")
            with patch.object(sys, "argv", [app, "verifica", "--kit", str(self.kit), "--prepara", str(dest)]):
                runpy.run_path(app, run_name="__main__")
        self.assertEqual(set(json.loads((dest / "lock.json").read_bytes())["sources"]), set(lock["runs"]))
        self.assertTrue((dest / "deploy/scripts/a5/machine.py").is_file())
