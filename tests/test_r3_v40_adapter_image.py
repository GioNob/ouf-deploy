"""Offline OCI and Docker-observation regressions for the v40 build."""

import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("build_adapter", ROOT / "scripts/build-r3-v40-adapter-image.py")
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


def fixture_base(path):
    """Write an independent OCI archive with a small immutable parent layer."""
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar:
        entry = tarfile.TarInfo("app/retained")
        entry.size = 4
        tar.addfile(entry, io.BytesIO(b"base"))
    diff = "sha256:" + build.OCI.sha(layer.getvalue())

    def descriptor(raw, media):
        return {"digest": "sha256:" + build.OCI.sha(raw), "size": len(raw), "mediaType": media}

    config = build.OCI.canonical({
        **build.PLATFORM, "config": {**build.STARTUP, "Labels": {"retained": "true"}},
        "rootfs": {"type": "layers", "diff_ids": [diff]},
        "history": [{"created_by": "base fixture"}],
    })
    compressed = gzip.compress(layer.getvalue())
    cfg = descriptor(config, build.OCI.DOCKER_CONFIG)
    first = descriptor(compressed, build.OCI.DOCKER_LAYER)
    manifest = build.OCI.canonical({
        "schemaVersion": 2, "mediaType": build.OCI.DOCKER_MANIFEST, "config": cfg, "layers": [first],
    })
    image = descriptor(manifest, build.OCI.DOCKER_MANIFEST)
    with tarfile.open(path, mode="w:gz") as tar:
        build.add_bytes(tar, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        for desc, raw in ((image, manifest), (cfg, config), (first, compressed)):
            build.add_bytes(tar, "blobs/sha256/" + desc["digest"][7:], raw)
    return {"archiveSha256": build.file_hash(path), "manifestDigest": image["digest"],
            "configDigest": cfg["digest"]}, first["digest"], diff


def junit():
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", tests="44", failures="0", errors="0", skipped="0")
    names = [f"test_search_admits_semantic_queries[{i}]" for i in range(5)]
    names += [f"test_search_rejects_noncanonical_keyword_queries[{i}]" for i in range(16)]
    names += ["test_relay_exchanges_only_the_admitted_query"]
    names += [f"test_other_case_{i}" for i in range(22)]
    for name in names:
        ET.SubElement(suite, "testcase", name=name)
    return root


class AdapterImageTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.archive = self.root / "base.tar.gz"
        self.base, self.layer, self.diff = fixture_base(self.archive)
        self.runtime = {name: name.encode() for name in build.RUNTIME_FILES}
        self.runtime_hashes = {name: build.OCI.sha(blob) for name, blob in self.runtime.items()}
        self.revision = "a" * 40
        # Windows fixtures contain no links and need binary fd writes.
        if not hasattr(os, "O_NOFOLLOW"):
            guard = patch.object(build.OCI.os, "O_NOFOLLOW", os.O_BINARY, create=True)
            guard.start()
            self.addCleanup(guard.stop)

    def assemble(self, name="candidate.tar.gz"):
        output = self.root / name
        receipt = build.assemble(self.archive, output, self.runtime, self.revision,
                                 self.runtime_hashes, base=self.base)
        return output, receipt

    def test_build_verifies_both_mappings_and_preserves_layer_bytes(self):
        archive, receipt = self.assemble()
        self.assertEqual(receipt["retainedLayers"], [self.layer])
        self.assertEqual(receipt["diffIds"][0], self.diff)
        self.assertNotEqual(receipt["configDigest"], receipt["manifestDigest"])
        self.assertNotEqual(receipt["manifestDigest"], self.base["manifestDigest"])
        build.verify_archive(archive, receipt, self.revision, self.runtime_hashes)
        self.assertEqual(receipt, self.assemble("second.tar.gz")[1])
        with tarfile.open(archive, "r:gz") as tar:
            config = json.load(tar.extractfile("blobs/sha256/" + receipt["configDigest"][7:]))
            self.assertEqual(config["config"]["Labels"]["retained"], "true")
            self.assertEqual(config["config"]["Entrypoint"], build.STARTUP["Entrypoint"])

    def test_rejects_archive_source_and_index_drift(self):
        archive, receipt = self.assemble()
        with self.assertRaisesRegex(ValueError, "ADAPTER_ARCHIVE_HASH_DRIFT"):
            build.verify_archive(archive, {**receipt, "archiveSha256": "0" * 64},
                                 self.revision, self.runtime_hashes)
        with self.assertRaisesRegex(ValueError, "ADAPTER_SOURCE_LABEL_DRIFT"):
            build.verify_archive(archive, receipt, "b" * 40, self.runtime_hashes)
        changed = self.root / "changed.tar.gz"
        with tarfile.open(archive, "r:gz") as source, tarfile.open(changed, "w:gz") as dest:
            for entry in source:
                body = source.extractfile(entry).read()
                if entry.name == "manifest.json":
                    body = body.replace(build.TAG.encode(), b"unreviewed:ci")
                build.add_bytes(dest, entry.name, body)
        with self.assertRaisesRegex(ValueError, "ADAPTER_ARCHIVE_INDEX_DRIFT"):
            build.verify_archive(changed, {**receipt, "archiveSha256": build.file_hash(changed)},
                                 self.revision, self.runtime_hashes)
        self.runtime[build.RUNTIME_FILES[0]] = b"changed"
        with self.assertRaisesRegex(ValueError, "ADAPTER_SOURCE_DRIFT"):
            self.assemble("source-drift.tar.gz")

    def test_build_and_verify_bind_the_keyword_fixture_to_the_source_pins(self):
        fixture = b"pinned keyword test fixture\n"
        baseline = {"sourceCommit": "b" * 40}
        candidate = {"sourceCommit": self.revision, "runtimeOverrides": {},
                     "verificationSources": {build.FIXTURE: build.OCI.sha(fixture)}}
        output = self.root / "artifact"
        args = SimpleNamespace(base=self.archive, output=output, gateway=self.root, historical_gateway=self.root)
        with (patch.object(build, "BASE", self.base),
              patch.object(build, "pins", return_value=(candidate, baseline, self.runtime_hashes)),
              patch.object(build, "candidate_sources", return_value=(self.runtime, {build.FIXTURE: fixture}))):
            build.build(args)
            self.assertEqual(build.verify(output)["historicalSourceCommit"], baseline["sourceCommit"])
            (output / "proof" / Path(build.FIXTURE).name).write_bytes(b"substituted")
            with self.assertRaisesRegex(ValueError, "KEYWORD_PROOF_SOURCE_DRIFT"):
                build.verify(output)

    def test_docker_readback_and_keyword_run_bind_the_loaded_archive(self):
        archive, receipt = self.assemble(build.ARCHIVE)
        receipt["verificationSources"] = {build.FIXTURE: "b" * 64}
        receipt.update(sourceCommit=self.revision, runtimeSources=self.runtime_hashes)
        labels = {"org.opencontainers.image.revision": self.revision,
                  "ouf.payload.sha256": build.OCI.sha(build.OCI.canonical(self.runtime_hashes))}
        inspect = {
            "Id": receipt["manifestDigest"], "Os": "linux", "Architecture": "amd64",
            "RootFS": {"Type": "layers", "Layers": receipt["diffIds"]},
            "Config": {**build.STARTUP, "Labels": labels},
        }
        config_id = {**inspect, "Id": receipt["configDigest"]}
        self.assertEqual(build.checked_image_id(config_id, receipt), receipt["configDigest"])
        with self.assertRaisesRegex(ValueError, "LOADED_ADAPTER_IDENTITY_DRIFT"):
            build.checked_image_id({**inspect, "RootFS": {}}, receipt)
        xml = ET.tostring(junit())
        with (patch.object(build, "verify", return_value=receipt),
              patch.object(build.subprocess, "run") as load,
              patch.object(build.subprocess, "check_output",
                           side_effect=[json.dumps([inspect]), xml]) as call):
            build.test_image(self.root, self.root / "deps")
        load.assert_called_once_with([*build.DOCKER, "load", "--input", str(archive)], check=True, timeout=180)
        run = call.call_args.args[0]
        self.assertIn(receipt["manifestDigest"], run)
        self.assertIn("--network=none", run)
        self.assertIn("--read-only", run)
        self.assertNotIn("/app", " ".join(run))
        proof = json.loads((self.root / "keyword.json").read_bytes())
        self.assertEqual(proof["tests"], 44)
        self.assertEqual(proof["imageId"], receipt["manifestDigest"])
        self.assertEqual(proof["imageIdKind"], "manifest")

    def test_missing_or_skipped_keyword_cases_fail_the_gate(self):
        cases = junit()
        cases[0][0].set("name", "test_replacement")
        with self.assertRaisesRegex(ValueError, "KEYWORD_CASES_MISSING"):
            build.keyword_result(ET.tostring(cases))
        cases[0].set("skipped", "1")
        with self.assertRaisesRegex(ValueError, "IN_IMAGE_KEYWORD_SUITE_INCOMPLETE"):
            build.keyword_result(ET.tostring(cases))


if __name__ == "__main__":
    unittest.main()
