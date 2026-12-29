"""Generated fixtures only. No engines, checkout, network or host caches."""
import base64
import gzip
import hashlib
import http.client
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tools.release_kit import build, collect, proof, replay, safety, store


def zip_bytes(**entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return out.getvalue()


def tar_bytes(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in entries.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return out.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def b64(data):
    return base64.b64encode(data).decode()


def h1(name, data):
    return "h1:" + b64(hashlib.sha256((sha(data) + "  " + name + "\n").encode()).digest())


KEY = b"-----BEGIN PRIVATE KEY-----\n" + b"Y" * 36
SECRET = b"synthetic-only"
CONFIG = b"password=" + SECRET
JAR = "org/demo/lib/1/lib-1.jar"


class Provenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / "work"
        self.dest = self.work.parent / "kit"
        self.specs = {"tiny": ("a" * 40, "example")}
        self.plan = {"lock": {}}
        self.calls = []
        self.rows = {"tiny": {}}

    def capture(self, entry, folder):
        self.calls.append(entry.module)
        for name, contents in self.rows[entry.module].items():
            data, meta = contents if isinstance(contents, tuple) else (contents, {})
            f = folder / "data"
            f.write_bytes(data)
            entry.add(f, name, **meta)

    def record(self, repeat=None):
        store.record(self.work, self.plan, self.specs, self.capture, repeat)

    def seal(self):
        self.record()
        store.close(self.work, self.dest, self.specs, lambda m: None)
        self.work.rename(self.work.parent / "unavailable")
        return store.read(self.dest, lambda m: None)

    def packages(self, bad=False):
        mod = b"module example.test/Demo\n// " + KEY
        inner = "example.test/Demo@v1.0.0/example.key"
        cache = "dependencies/tiny/go/cache/download/example.test/!demo/@v/v1.0.0"
        wheel = zip_bytes(example=KEY)
        tgz = gzip.compress(tar_bytes({"package/demo": KEY}))
        integrity = hashlib.sha512(tgz).digest()
        key = integrity.hex()
        lock = {"packages": {"node_modules/demo": {
            "resolved": "https://registry.npmjs.org/demo/-/demo-1.tgz",
            "integrity": "sha512-" + b64(integrity)}}}
        self.rows["tiny"] = {
            "sources/tiny/go.sum": (
                "example.test/Demo v1.0.0 " + h1(inner, b"wrong" if bad else KEY) + "\n"
                "example.test/Demo v1.0.0/go.mod " + h1("go.mod", b"wrong" if bad else mod)).encode(),
            cache + ".zip": zip_bytes(**{inner: KEY}),
            cache + ".mod": mod,
            cache + ".ziphash": h1(inner, KEY).encode(),
            "dependencies/tiny/go/example.test/!demo@v1.0.0/example.key": KEY,
            "sources/tiny/tooling/package-lock.json": store.encode(lock),
            f"dependencies/tiny/npm/_cacache/content-v2/sha512/{key[:2]}/{key[2:4]}/{key[4:]}":
                gzip.compress(tar_bytes({"package/changed": KEY})) if bad else tgz,
            "sources/tiny/deploy/authority/requirements-authority.txt":
                ("demo-pkg==1.0 \\\n    --hash=sha256:" + sha(b"wrong" if bad else wheel)).encode(),
            "dependencies/tiny/wheels/demo_pkg-1.0-py3-none-any.whl": wheel,
            "dependencies/tiny/maven/" + JAR: wheel,
            "proofs/tiny/central.json": store.encode({JAR: sha(wheel)}),
        }

    def test_roundtrip_and_offline_recheck_even_with_resealed_hashes(self):
        self.packages()
        manifest = self.seal()
        row, = [r for r in manifest["files"] if r["name"].endswith("go.sum")]
        old = self.dest / store.location(row)
        row.update(sha256=sha(b""), size=0, public=True)
        old.unlink()
        (self.dest / store.location(row)).write_bytes(b"")
        (self.dest / "manifest.json").write_bytes(store.encode(manifest))
        (self.dest / "SHA256SUMS").write_bytes(store.checksums(manifest))
        with patch.object(replay, "empty_engine") as engine, self.assertRaisesRegex(store.Invalid, "example.key"):
            replay.verify(self.dest, lambda m: None)
        engine.assert_not_called()

    def test_mismatches_control_every_use_and_never_show_values(self):
        self.packages(bad=True)
        self.plan["lock"]["maven"] = {JAR: sha(b"different")}
        with self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        for part in ("v1.0.0.zip", "example.key", "v1.0.0.mod", "package/changed", "any.whl", JAR, "regola=chiave"):
            self.assertIn(part, message)
        self.assertNotIn("YYYY", message)

    def test_go_h1_does_not_exempt_zip_comments(self):
        self.packages()
        files = self.rows["tiny"]
        name, = [n for n in files if n.endswith(".zip")]
        out = io.BytesIO(files[name])
        with zipfile.ZipFile(out, "a") as z:
            z.comment = CONFIG
        files[name] = out.getvalue()
        with self.assertRaisesRegex(store.Invalid, "interno=ZIP regola=credenziale"):
            self.record()

    def library(self):
        data = zip_bytes(example=KEY)
        self.rows["tiny"] = {"dependencies/tiny/maven/" + JAR: data,
                             "proofs/tiny/central.json": store.encode({JAR: sha(data)})}
        return data

    def test_boot_jar_renamed_library_even_beyond_eight_envelopes(self):
        data = self.library()
        app = zip_bytes(**{"BOOT-INF/lib/renamed.bin": data})
        for _ in range(10):
            app = zip_bytes(**{"deep.jar": app})
        self.rows["tiny"]["verification/tiny/output.jar"] = app
        self.seal()

    def test_one_changed_byte_and_a_private_sibling_both_stop(self):
        data = bytearray(self.library())
        data[10] ^= 1  # ZIP time, same size and same readable payload.
        self.rows["tiny"]["verification/tiny/output.jar"] = zip_bytes(**{
            "BOOT-INF/lib/lib-1.jar": data, "BOOT-INF/classes/app.properties": CONFIG})
        with self.assertRaises(store.Invalid) as error:
            self.record()
        self.assertIn("lib-1.jar > example regola=chiave", str(error.exception))
        self.assertIn("app.properties regola=credenziale", str(error.exception))

    def test_bad_member_crc_does_not_hide_the_next_file(self):
        data = self.library()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("lib.jar", data)
            archive.writestr("own", CONFIG)
        self.rows["tiny"]["app.jar"] = out.getvalue().replace(data, b"!" + data[1:], 1)
        with self.assertRaises(store.Invalid) as error:
            self.record()
        self.assertIn("lib.jar regola=archivio-illeggibile", str(error.exception))
        self.assertIn("own regola=credenziale", str(error.exception))

    def test_nested_go_zip_h1_never_authenticates_the_envelope(self):
        self.packages()
        name, = [k for k in self.rows["tiny"] if k.endswith(".zip")]
        out = io.BytesIO(self.rows["tiny"][name])
        with zipfile.ZipFile(out, "a") as archive:
            archive.comment = CONFIG
        self.rows["tiny"][name] = out.getvalue()
        self.rows["tiny"]["app.tar"] = tar_bytes({"module.zip": out.getvalue()})
        with self.assertRaisesRegex(store.Invalid, "module.zip > ZIP regola=credenziale"):
            self.record()

    def test_exact_library_does_not_cover_siblings_comments_or_local_extra(self):
        data = self.library()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            info = zipfile.ZipInfo("exact.jar")
            info.comment = KEY
            info.extra = b"XX" + len(CONFIG).to_bytes(2, "little") + b"x" * len(CONFIG)
            archive.writestr(info, data)
            archive.writestr("own", CONFIG)
            archive.comment = CONFIG
        # Local-only extra, independent of the central directory.
        self.rows["tiny"]["app.jar"] = out.getvalue().replace(b"x" * len(CONFIG), CONFIG, 1)
        with self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        for member in ("own", "ZIP", "exact.jar"):
            self.assertIn("interno=" + member + " regola=credenziale", message)
        self.assertIn("interno=exact.jar regola=chiave", message)
        self.assertNotIn("exact.jar > example", message)
        self.assertNotIn(SECRET.decode(), message)

    def test_installation_before_producer_resume_and_recheck_after_proof_loss(self):
        data = self.library()
        self.specs = {n: ("a"*40, "test") for n in ("images", "installation", "tiny")}
        layer = tar_bytes({"app.jar": zip_bytes(**{"BOOT-INF/lib/app.jar": data})})
        image = tar_bytes({"blobs/sha256/other": gzip.compress(layer)})
        self.rows.update(images={"images/local.tar": (image, {"imageId": "id"})},
                         installation={"installation/app.zip": (
                             zip_bytes(**{"image.tar.gz": gzip.compress(image)}), {"imageId": "id"})})
        self.rows["tiny"]["sources/tiny/problem"] = CONFIG
        with self.assertRaisesRegex(store.Invalid, "sources/tiny/problem"):
            self.record()
        self.assertTrue((self.work / "installation.pending.json").is_file())
        self.assertEqual(self.calls, ["images", "installation", "tiny"])
        self.rows["tiny"]["sources/tiny/problem"] = b"ok"
        self.record("tiny")
        manifest = self.seal()
        self.assertEqual(self.calls, ["images", "installation", "tiny", "tiny"])
        rows = [r for r in manifest["files"] if not r["name"].endswith("central.json")]
        with self.assertRaises(store.Invalid) as error:
            store.audit(self.dest, rows, self.plan)
        for module in self.specs:
            self.assertIn("modulo=" + module, str(error.exception))

    def test_installed_wheel_and_npm_files_require_exact_locked_payloads(self):
        self.packages()
        files = self.rows["tiny"]
        # Give each distribution its own payload, independent of the Go example.
        for name in list(files):
            if "/go/" in name or name.endswith("go.sum"):
                del files[name]
        wheel = zip_bytes(example=CONFIG)
        files["dependencies/tiny/wheels/demo_pkg-1.0-py3-none-any.whl"] = wheel
        files["sources/tiny/deploy/authority/requirements-authority.txt"] = (
            "demo-pkg==1.0 --hash=sha256:" + sha(wheel)).encode()
        files["app.tar"] = tar_bytes({"site-packages/example": CONFIG, "renamed.whl": wheel,
                                      "resources/node_modules/example": KEY,
                                      "resources/changed": KEY + b"!", "site-packages/changed": CONFIG + b"x"})
        with self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        self.assertIn("resources/changed", message)
        self.assertIn("site-packages/changed", message)
        self.assertNotIn("/example", message)
        self.assertNotIn("renamed.whl", message)

    def test_templates_and_code_references_never_exempt_literal_values(self):
        examples = [
            ("wait.go", b"updated := next()\n\ttoken = updated", b'updated := next()\n\ttoken = "updated"'),
            ("Gateway.java", b'call("token:"+token, other)', b'call("token:synthetic", other)'),
            ("fixture.mjs", b"call('secret://sample-ref', other)", b"call('secret:synthetic', other)"),
            ("settings.xml", b"<password>${env.DEMO}</password>", b"<password>synthetic</password>"),
            ("config", b"_authToken=${NPM_TOKEN}", b"_authToken=${NPM_TOKEN}-literal"),
            ("script.sh", b'run -e DB_PASSWORD="$DB_VALUE"', b'run -e DB_PASSWORD="synthetic"'),
            ("config", b"CI_TOKEN=${SAMPLE}", b"CI_TOKEN=synthetic\r\n"),
        ]
        for name, reference, literal in examples:
            with self.subTest(name=name):
                self.assertFalse(safety.scan(io.BytesIO(reference), name))
                self.assertIn("credenziale", safety.scan(io.BytesIO(literal), name))

    def test_no_proof_for_apt_toolchain_or_ontopia_by_name(self):
        self.rows["tiny"] = {"app.tar": tar_bytes({"cache/package.deb": CONFIG,
                              "var/lib/apt/lists/Packages": CONFIG, "toolchain/go": CONFIG}),
                              "data/ontopia/manifest.json": CONFIG}
        with self.assertRaises(store.Invalid) as error:
            self.record()
        for part in ("package.deb", "Packages", "toolchain/go", "ontopia"):
            self.assertIn(part, str(error.exception))

    def test_central_requires_complete_independent_response(self):
        self.addCleanup(collect.central_digest.cache_clear)
        with patch.object(http.client, "HTTPSConnection") as connect:
            self.assertIsNone(collect.central_digest("../" + JAR))
            connect.assert_not_called()
            connection = connect.return_value
            for status, length, expected in ((302, 3, None), (200, 8, None), (200, 3, sha(b"jar"))):
                collect.central_digest.cache_clear()
                sock = Mock()
                sock.makefile.return_value = io.BytesIO(
                    f"HTTP/1.1 {status} test\r\nContent-Length: {length}\r\n\r\njar".encode())
                response = http.client.HTTPResponse(sock)
                response.begin()
                connection.getresponse.return_value = response
                self.assertEqual(collect.central_digest(JAR), expected)
                connect.assert_called_with("repo.maven.apache.org", timeout=20)
                connection.request.assert_called_with("GET", "/maven2/" + JAR)

    def test_local_sidecars_and_public_bytes_in_a_product_do_not_count(self):
        self.packages()
        files = self.rows["tiny"]
        del files["proofs/tiny/central.json"]
        data = files["dependencies/tiny/maven/" + JAR]
        files["dependencies/tiny/maven/" + JAR + ".sha256"] = sha(data).encode()
        files["verification/tiny/output.jar"] = (data, {"public": True})
        files["dependencies/tiny/maven/_remote.repositories"] = CONFIG
        files["dependencies/tiny/maven/settings.xml"] = b"<password>" + SECRET + b"</password>"
        files["dependencies/tiny/npm/.npmrc"] = b"//registry.npmjs.org/:_authToken=" + SECRET
        files["dependencies/tiny/npm/_cacache/index-v5/log"] = CONFIG
        files["sources/tiny/file"] = (b"", {"password": SECRET.decode()})
        with self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        for part in (JAR, "output.jar", "_remote.repositories", "settings.xml", ".npmrc", "index-v5/log",
                     "manifest.json", "regola=credenziale", "modulo=tiny"):
            self.assertIn(part, message)
        self.assertNotIn(SECRET.decode(), message)

    def test_pending_rechecks_without_capture_and_can_repeat_only_stopped_module(self):
        self.specs = {n: ("a"*40, "example") for n in ("before", "tiny", "after")}
        self.rows.update(before={"first": b"a"}, tiny={"blocked": CONFIG}, after={"last": b"c"})
        for _ in range(2):
            with self.assertRaisesRegex(store.Invalid, "blocked"):
                self.record()
        self.assertEqual(self.calls, ["before", "tiny"])
        self.assertFalse((self.work / "tiny.json").exists())
        with self.assertRaisesRegex(store.Invalid, "incompleta"):
            store.close(self.work, self.dest, self.specs, lambda m: None)
        self.rows["tiny"]["blocked"] = b"corrected"
        self.record("tiny")
        self.assertEqual(self.calls, ["before", "tiny", "tiny", "after"])

    def test_registry_chain_raw_and_diff_ids_and_our_layer_inside_delivery(self):
        public = tar_bytes({"example.key": KEY})
        compressed = gzip.compress(public)
        own = tar_bytes({"app/config": CONFIG, "app/inner.jar": zip_bytes(marker=KEY)})
        config = store.encode({"rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(public)]}})
        manifest = store.encode({"schemaVersion": 2, "config": {"digest": "sha256:" + sha(config)},
                                 "layers": [{"digest": "sha256:" + sha(compressed)}]})
        index = store.encode({"manifests": [{"platform": {"os": "linux", "architecture": "amd64"},
                                            "digest": "sha256:" + sha(manifest)}]})
        pin = "demo@sha256:" + sha(index)
        self.plan["lock"]["images"] = {"demo": pin}
        self.specs = {n: ("a"*40, "test") for n in ("images", "installation")}
        base = tar_bytes({"blobs/sha256/" + sha(config): config, "blobs/sha256/" + sha(compressed): compressed})
        self.rows["images"] = {"images/demo.tar": (base, {"imageId": "id", "pinned": pin})}
        self.rows["installation"] = {"installation/demo.zip": (zip_bytes(**{"image.tar.gz": gzip.compress(
            tar_bytes({"base/layer.tar": public, "blobs/sha256/" + sha(compressed): gzip.compress(own),
                       "config.json": CONFIG}))}), {"imageId": "id"})}
        real = self.capture

        def capture(entry, folder):
            real(entry, folder)
            if entry.module == "images":
                with patch.object(build, "run") as run:
                    run.side_effect = [Mock(stdout=x) for x in (index, manifest)]
                    self.assertTrue(collect.registry_proof(entry, folder, pin, folder / "data"))

        with patch.object(self, "capture", capture), self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        self.assertTrue((self.work / "images.json").exists())
        self.assertIn("image.tar.gz", message)
        self.assertIn("app/config", message)
        self.assertIn("inner.jar > marker", message)
        self.assertIn("config.json", message)
        self.assertNotIn("example.key", message)
        self.assertNotIn(SECRET.decode(), message)
        self.rows["installation"]["installation/demo.zip"] = (
            zip_bytes(**{"image.tar.gz": gzip.compress(tar_bytes({"base/layer.tar": public}))}), {"imageId": "id"})
        self.record("installation")
        self.seal()
        self.assertEqual(self.calls, ["images", "installation", "installation"])
        for missing in (index, manifest):
            docs = {f"proofs/images/{sha(x)}.json": x for x in (index, manifest, config) if x != missing}
            self.assertEqual(proof.image_layers(self.plan["lock"], docs), (set(), set()))
        docs = {f"proofs/images/{sha(x)}.json": x for x in (index, manifest, config)}
        self.assertEqual(proof.image_layers({}, docs, [("demo", pin)]), (set(), set()))
        docs["proofs/images/bases.json"] = store.encode({"demo": pin})
        self.assertEqual(proof.image_layers({}, docs, [("demo", pin)]), ({sha(compressed)}, {sha(public)}))
        docs[f"proofs/images/{sha(manifest)}.json"] = b"{}"
        self.assertEqual(proof.image_layers({}, docs, [("demo", pin)]), (set(), set()))
