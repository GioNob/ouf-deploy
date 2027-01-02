"""Generated fixtures only. No engines, checkout, network or host caches."""
import gzip
import hashlib
import http.client
import io
import json
import subprocess
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tools.release_kit import build, collect, proof, safety, store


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

    def library(self, content=KEY):
        data = zip_bytes(example=content)
        name = "dependencies/tiny/maven/" + JAR
        origin = "https://repo.maven.apache.org/maven2/" + JAR
        self.rows["tiny"] = {name: (data, dict(origin=origin)),
                             "proofs/tiny/registry.json": store.encode({name: [origin, None, None, sha(data)]})}
        return data

    def test_public_container_changed_byte_even_without_secret(self):
        self.library(b"ok")
        name = "dependencies/tiny/maven/" + JAR
        data, meta = self.rows["tiny"][name]
        self.rows["tiny"][name] = (bytes([data[0] ^ 1]) + data[1:], meta)
        with self.assertRaisesRegex(store.Invalid, "lib-1.jar regola=integrita motivo="):
            self.record()

    def test_generated_profile_alias_and_manifest_are_inspected(self):
        data = self.library()
        self.rows["tiny"].update({"profiles/new.json": (CONFIG, {"public": True}),
                                  "verification/tiny/output.jar": (data, {"public": True}),
                                  "sources/tiny/main": (b"", {"password": SECRET.decode()})})
        with self.assertRaises(store.Invalid) as error:
            self.record()
        for part in ("profiles/new.json", "output.jar", "manifest.json", "regola=credenziale motivo="):
            self.assertIn(part, str(error.exception))
        self.assertNotIn(SECRET.decode(), str(error.exception))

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
        self.rows["tiny"]["verification/tiny/app.jar"] = out.getvalue().replace(data, b"!" + data[1:], 1)
        with self.assertRaises(store.Invalid) as error:
            self.record()
        self.assertIn("lib.jar regola=archivio-illeggibile", str(error.exception))
        self.assertIn("own regola=credenziale", str(error.exception))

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
        self.rows["tiny"]["verification/tiny/app.jar"] = out.getvalue().replace(b"x" * len(CONFIG), CONFIG, 1)
        with self.assertRaises(store.Invalid) as error:
            self.record()
        message = str(error.exception)
        for member in ("own", "ZIP", "exact.jar"):
            self.assertIn("interno=" + member + " regola=credenziale", message)
        self.assertIn("interno=exact.jar regola=chiave", message)
        self.assertNotIn("exact.jar > example", message)
        self.assertNotIn(SECRET.decode(), message)

    def test_runner_only_at_official_digest(self):
        self.specs = {"installation": ("a"*40, "ouf-deploy")}
        name = "server/pacchetti/runner.tgz"
        data = gzip.compress(tar_bytes({"example": CONFIG}))
        self.assertIn(proof.RUNNER_SHA256+"  $archive", (collect.ROOT/"scripts/bootstrap-runner.sh").read_text())
        self.rows["installation"] = {name: data}
        with self.assertRaisesRegex(store.Invalid, "example regola=credenziale"):
            self.record()
        with patch.object(proof, "RUNNER_SHA256", sha(data)):
            self.seal()

    def test_base_layers_only_from_bound_config_and_exact_content(self):
        self.specs = {m: ("a"*40, "ouf-deploy") for m in ("images", "installation")}
        layer = tar_bytes({"base": CONFIG})
        compressed = gzip.compress(layer)
        own = tar_bytes({"own": CONFIG})

        def blob(data):
            return "blobs/sha256/"+sha(data)

        config = store.encode({"rootfs": {"type": "layers", "diff_ids": ["sha256:"+sha(layer)]}})
        manifest = store.encode([{"Config": blob(config), "Layers": [blob(compressed)]}])
        image = tar_bytes({"manifest.json": manifest, blob(config): config, blob(compressed): compressed,
                           blob(own): own})
        name = "images/base-0.tar"
        pin = "demo@sha256:"+sha(b"manifest")
        ident = "sha256:"+sha(config)
        self.rows["images"] = {name: (image, dict(origin="demo", pinned=pin, imageId=ident)),
                               "proofs/images/registry.json": store.encode({name: ["demo", pin, ident, sha(image)]})}
        target = "server/immagini/app.tar"
        self.rows["installation"] = {target: tar_bytes({blob(compressed): compressed, blob(own): own})}
        with self.assertRaises(store.Invalid) as err:
            self.record()
        self.assertIn("> own regola=credenziale", str(err.exception))
        self.assertNotIn("> base regola=", str(err.exception))
        self.rows["installation"][target] = tar_bytes({blob(compressed): own})
        with self.assertRaisesRegex(store.Invalid, "> own regola=credenziale"):
            self.record("installation")
        self.rows["installation"][target] = tar_bytes({blob(compressed): compressed, blob(layer): layer})
        self.record("installation")
        rows = json.loads((self.work/"installation.json").read_bytes())
        images = json.loads((self.work/"images.json").read_bytes())
        with self.assertRaisesRegex(store.Invalid, "> base regola=credenziale"):
            store.audit(self.work, rows, self.plan, context=images[:1]+rows)
        self.seal()

    def test_config_and_diff_id_are_required(self):
        image = self.work.parent/"save.tar"
        layer = tar_bytes({"base": CONFIG})
        config = store.encode({"rootfs": {"type": "layers", "diff_ids": ["sha256:"+sha(layer)]}})
        manifest = store.encode([{"Config": "config.json", "Layers": ["layer.tar"]}])
        for data, ident in [(layer, sha(b"other config")), (gzip.compress(b"changed"), sha(config))]:
            image.write_bytes(tar_bytes({"manifest.json": manifest, "config.json": config, "layer.tar": data}))
            self.assertFalse(proof.base_layers(image, "sha256:"+ident))

    def test_server_registry_bases(self):
        entry = Mock()
        cfg = {"etcd": "sha256:"+sha(b"etcd")}
        digest = "sha256:"+sha(b"manifest")

        def docker(*args, **kwargs):
            if ".RepoDigests" in args[-2]:
                self.assertEqual(args[-1], cfg["etcd"])
                return '["quay.io/coreos/etcd@'+digest+'"]'
            return cfg["etcd"]

        with patch.object(build, "docker", side_effect=docker), patch.object(collect, "archive") as save, \
                patch.object(collect, "evidence"):
            collect.images(entry, self.work, cfg, {"runs": {}})
        pins = [call.kwargs["pinned"] for call in save.call_args_list]
        self.assertIn("quay.io/coreos/etcd@"+digest, pins)
        self.assertTrue(any(pin.startswith("caddy@sha256:") for pin in pins))

    def test_missing_registry_digest_does_not_invent_a_pin(self):
        with patch.object(build, "docker", return_value="[]"), patch.object(collect, "archive") as save, \
                patch.object(collect, "evidence"):
            collect.images(Mock(), self.work, {"etcd": "sha256:"+sha(b"local")}, {"runs": {}})
        self.assertFalse(any("etcd" in call.kwargs["pinned"] for call in save.call_args_list))

    def test_weed_pinned_layer_only(self):
        layer = tar_bytes({"weed": CONFIG})
        target = "server/immagini/weed.tar"
        self.specs = {"installation": ("a"*40, "ouf-deploy")}
        self.rows["installation"] = {target: tar_bytes({"blobs/sha256/"+sha(layer): layer})}
        self.plan["seaweed"] = dict(producerCommit="b"*40, producerArtifact=dict(digest="sha256:"+"c"*64),
                                    image=dict(layerDigest="sha256:"+sha(layer)))
        with patch.dict(self.plan["seaweed"]["image"], layerDigest="sha256:"+"0"*64):
            with self.assertRaisesRegex(store.Invalid, "> weed regola=credenziale"):
                self.record()
        self.work = self.work.parent / "pinned"
        self.seal()

    def test_private_image_and_its_layers_are_inspected(self):
        self.specs = {"images": ("a"*40, "test")}
        layer = tar_bytes({"app/config": CONFIG, "app/inner.jar": zip_bytes(marker=KEY)})
        image = tar_bytes({"blobs/sha256/other": gzip.compress(layer)})
        self.rows["images"] = {"images/base-0.tar": (image, dict(imageId="id", pinned="demo@sha256:" + sha(image)))}
        with self.assertRaises(store.Invalid) as error:
            self.record()
        for member in ("app/config", "inner.jar > marker"):
            self.assertIn(member, str(error.exception))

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

    def test_registry_requires_complete_independent_response(self):
        self.addCleanup(collect.anonymous.cache_clear)
        with patch.object(http.client, "HTTPSConnection") as connect:
            connection = connect.return_value
            for status, length in ((302, 3), (503, 3), (200, 8), (403, 3), (200, 3)):
                collect.anonymous.cache_clear()
                sock = Mock()
                sock.makefile.return_value = io.BytesIO(
                    f"HTTP/1.1 {status} test\r\nContent-Length: {length}\r\n\r\njar".encode())
                response = http.client.HTTPResponse(sock)
                response.begin()
                connection.getresponse.return_value = response
                row = {"repository": "central"}
                if length != 3 or status in (302, 503):
                    with self.assertRaises(TimeoutError):
                        collect.registry_digest("maven", JAR, row, {})
                else:
                    self.assertEqual(collect.registry_digest("maven", JAR, row, {}),
                                     sha(b"jar") if status == 200 else None)
                connection.request.assert_called_with("GET", "/maven2/" + JAR)

    def test_other_registries_and_local_sidecars(self):
        with patch.object(collect, "anonymous", return_value=sha(b"file")) as get:
            rel = "cache/download/example.test/!demo/@v/v1.0.0.zip"
            self.assertEqual(collect.registry_digest("go", rel, {}, {}), sha(b"file"))
            get.assert_called_with("https://proxy.golang.org/example.test/!demo/@v/v1.0.0.zip")
            url = "https://registry.npmjs.org/demo/-/demo.tgz"
            self.assertEqual(collect.registry_digest("npm", "cache", {"origin": url}, {}), sha(b"file"))
            get.assert_called_with(url)
            wheel = "demo_pkg-1.0-py3-none-any.whl"
            get.return_value = [dict(filename=wheel, digests={"sha256": sha(b"file")})]
            self.assertEqual(collect.registry_digest("wheels", wheel, {}, {}), sha(b"file"))
            get.assert_called_with("https://pypi.org/pypi/demo_pkg/1.0/json", metadata=True)
            get.reset_mock()
            for rel in (JAR, "../" + JAR, "_remote.repositories", "settings.xml"):
                self.assertIsNone(collect.registry_digest("maven", rel, {}, {}))
            get.assert_not_called()

    def test_image_registry_anonymous_private_mismatch_and_unavailable(self):
        pin = "demo@sha256:" + sha(b"manifest")
        with patch.object(build, "run") as run:
            run.return_value.stdout = b"manifest"
            self.assertTrue(collect.public_image(pin, self.work.parent, "base"))
            self.assertEqual(list(Path(run.call_args.kwargs["env"]["DOCKER_CONFIG"]).iterdir()), [])
            run.return_value.stdout = b"manifesT"
            with self.assertRaisesRegex(store.Invalid, "regola=integrita"):
                collect.public_image(pin, self.work.parent, "base")
            run.side_effect = subprocess.CalledProcessError(1, [], stderr=b"unauthorized")
            self.assertFalse(collect.public_image(pin, self.work.parent, "base"))
            run.side_effect = subprocess.CalledProcessError(1, [], stderr=b"timeout")
            with self.assertRaises(store.Wait):
                collect.public_image(pin, self.work.parent, "base")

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
