"""Offline OCI and Docker-observation regressions for the v40 build."""

import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("build_adapter", ROOT / "scripts/build-r3-v40-adapter-image.py")
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


def descriptor(raw, media):
    return {"digest": "sha256:" + build.OCI.sha(raw), "size": len(raw), "mediaType": media}


def fixture_layer(name):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        build.add_bytes(tar, name, name.encode())
    raw = buffer.getvalue()
    compressed = gzip.compress(raw, mtime=0)
    return compressed, descriptor(compressed, build.LAYER), "sha256:" + build.OCI.sha(raw)


def fixture_base(path, layers):
    path.mkdir()
    manifest = build.OCI.canonical({
        "schemaVersion": 2, "mediaType": build.OCI.DOCKER_MANIFEST,
        "layers": [{**layer, "mediaType": build.OCI.DOCKER_LAYER} for _, layer, _ in layers],
    })
    image = descriptor(manifest, build.OCI.DOCKER_MANIFEST)
    index = build.OCI.canonical({"manifests": [{**image, "platform": build.PLATFORM}]})
    (path / "python-index.json").write_bytes(index)
    (path / "python-amd64.json").write_bytes(manifest)
    return "python@" + descriptor(index, "")["digest"]


def fixture_buildkit(path, layers, labels):
    config = build.OCI.canonical({
        **build.PLATFORM, "config": {**build.STARTUP, "Labels": labels},
        "rootfs": {"type": "layers", "diff_ids": [diff for _, _, diff in layers]},
    })
    cfg = descriptor(config, build.OCI.OCI_CONFIG)
    manifest = build.OCI.canonical({
        "schemaVersion": 2, "mediaType": build.OCI.OCI_MANIFEST,
        "config": cfg, "layers": [layer for _, layer, _ in layers],
    })
    image = descriptor(manifest, build.OCI.OCI_MANIFEST)
    with tarfile.open(path, mode="w") as tar:
        build.add_bytes(tar, "index.json", build.OCI.canonical({"manifests": [image]}))
        build.add_bytes(tar, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        for desc, raw in ((image, manifest), (cfg, config), *((d, raw) for raw, d, _ in layers)):
            build.add_bytes(tar, "blobs/sha256/" + desc["digest"][7:], raw)
    return image["digest"], cfg["digest"]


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
        self.layers = [fixture_layer(name) for name in ("python", "alpine", "adapter")]
        self.base_dir = self.root / "base"
        self.reference = fixture_base(self.base_dir, self.layers[:2])
        _, self.parent = build.base_manifest(self.base_dir, self.reference)
        self.runtime = {name: name.encode() for name in build.RUNTIME_FILES}
        self.runtime_hashes = {name: build.OCI.sha(blob) for name, blob in self.runtime.items()}
        self.revision = "a" * 40
        self.inputs_hash = "b" * 64
        self.labels = {
            "org.opencontainers.image.revision": self.revision,
            "ouf.component": "semantic-provider-transport",
            "ouf.payload.sha256": build.OCI.sha(build.OCI.canonical(self.runtime_hashes)),
            "ouf.build-inputs.sha256": self.inputs_hash,
        }
        # Windows fixtures contain no links and need binary fd writes.
        if not hasattr(os, "O_NOFOLLOW"):
            guard = patch.object(build.OCI.os, "O_NOFOLLOW", os.O_BINARY, create=True)
            guard.start()
            self.addCleanup(guard.stop)

    def export(self, name="candidate.tar.gz", layers=None, parent=None):
        scratch = self.root / (name + "-scratch")
        scratch.mkdir()
        built = scratch / "buildkit.tar"
        digests = fixture_buildkit(built, layers or self.layers, self.labels)
        archive = self.root / name
        build.export_archive(built, archive, scratch, parent or self.parent,
                             self.revision, self.runtime_hashes, self.inputs_hash)
        return archive, digests

    def verify(self, archive):
        return build.verify_archive(archive, self.parent, self.revision, self.runtime_hashes, self.inputs_hash)

    def test_export_preserves_oci_manifest_config_and_ordered_layer_bytes(self):
        archive, digests = self.export()
        receipt = self.verify(archive)
        self.assertEqual((receipt["manifestDigest"], receipt["configDigest"]), digests)
        self.assertEqual(receipt["diffIds"], [diff for _, _, diff in self.layers])
        self.assertEqual(receipt, self.verify(self.export("second.tar.gz")[0]))

    def test_rejects_coherently_replaced_archive_and_base_expectations(self):
        layers = [self.layers[1], self.layers[0], self.layers[2]]
        wrong_base = self.root / "wrong-base"
        wrong_reference = fixture_base(wrong_base, layers[:2])
        _, wrong_parent = build.base_manifest(wrong_base, wrong_reference)
        archive, _ = self.export("wrong.tar.gz", layers, wrong_parent)
        with self.assertRaisesRegex(ValueError, "PYTHON_BASE_LAYER_ORDER_DRIFT"):
            self.verify(archive)
        for name in ("python-index.json", "python-amd64.json"):
            with self.subTest(name=name):
                path = self.base_dir / name
                original = path.read_bytes()
                path.write_bytes((wrong_base / name).read_bytes())
                with self.assertRaisesRegex(ValueError, "PYTHON_BASE_DESCRIPTOR_DIGEST_DRIFT"):
                    build.base_manifest(self.base_dir, self.reference)
                path.write_bytes(original)

    def test_rejects_source_label_and_docker_index_drift(self):
        archive, _ = self.export()
        with self.assertRaisesRegex(ValueError, "ADAPTER_SOURCE_LABEL_DRIFT"):
            build.verify_archive(archive, self.parent, "b" * 40, self.runtime_hashes, self.inputs_hash)
        changed = self.root / "changed.tar.gz"
        with tarfile.open(archive, "r:gz") as source, tarfile.open(changed, "w:gz") as dest:
            for entry in source:
                body = source.extractfile(entry).read()
                if entry.name == "manifest.json":
                    body = body.replace(build.TAG.encode(), b"unreviewed:ci")
                build.add_bytes(dest, entry.name, body)
        with self.assertRaisesRegex(ValueError, "ADAPTER_ARCHIVE_INDEX_DRIFT"):
            self.verify(changed)

    def test_historical_recipes_match_the_lock_and_inherit_the_local_packaging_stage(self):
        pins = json.loads(build.BUILD_INPUTS.read_bytes())
        recipes = build.recipe_bytes(pins)
        composed = build.dockerfile(recipes)
        self.assertEqual(composed.count(b"FROM ouf-adapter-package"), 2)
        self.assertIn(b"FROM ${PYTHON_BASE_IMAGE} AS ouf-adapter-package", composed)
        self.assertNotIn(b"INPUT_IMAGE", composed)
        pins["recipes"][build.GATEWAY_RECIPE]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "ADAPTER_RECIPE_SOURCE_DRIFT"):
            build.recipe_bytes(pins)

    def test_receipt_and_keyword_material_are_checked_against_local_inputs(self):
        pins = json.loads(build.BUILD_INPUTS.read_bytes())
        pins["pythonBase"] = self.reference
        local_inputs = self.root / "reviewed.json"
        build.write_json(local_inputs, pins)
        self.inputs_hash = build.file_hash(local_inputs)
        self.labels["ouf.build-inputs.sha256"] = self.inputs_hash
        self.export(build.ARCHIVE)

        fixture = b"reviewed keyword fixture"
        candidate = {"sourceCommit": self.revision,
                     "verificationSources": {build.FIXTURE: build.OCI.sha(fixture)}}
        baseline = {"sourceCommit": "b" * 40}
        proof = self.root / "proof"
        proof.mkdir()
        (proof / Path(build.FIXTURE).name).write_bytes(fixture)
        (proof / "run-keyword.py").write_bytes((ROOT / "tests/r3_v40_keyword_in_image.py").read_bytes())
        build.write_json(proof / "runtime-sources.json", {
            "modules": self.runtime_hashes, "zlibRuntimeVersion": pins["zlib"]["runtimeVersion"],
        })
        (self.root / build.KEYWORD_LOCK.name).write_bytes(build.KEYWORD_LOCK.read_bytes())
        with (patch.object(build, "BUILD_INPUTS", local_inputs),
              patch.object(build, "pins", return_value=(candidate, baseline, self.runtime_hashes))):
            receipt = build.expected_receipt(self.root, candidate, baseline, self.runtime_hashes)
            path = self.root / build.RECEIPT
            build.write_json(path, receipt)
            self.assertEqual(build.verify(self.root), receipt)
            path.write_bytes(build.OCI.canonical({**receipt, "diffIds": receipt["diffIds"][::-1]}))
            with self.assertRaisesRegex(ValueError, "ADAPTER_BUILD_RECEIPT_DRIFT"):
                build.verify(self.root)
            path.write_bytes(build.OCI.canonical(receipt))
            (proof / Path(build.FIXTURE).name).write_bytes(b"substituted")
            with self.assertRaisesRegex(ValueError, "KEYWORD_PROOF_SOURCE_DRIFT"):
                build.verify(self.root)

    def test_docker_readback_and_keyword_run_bind_the_loaded_archive(self):
        archive, _ = self.export(build.ARCHIVE)
        receipt = self.verify(archive)
        receipt["verificationSources"] = {build.FIXTURE: "b" * 64}
        receipt.update(sourceCommit=self.revision, runtimeSources=self.runtime_hashes,
                       keywordWheelLockSha256="c" * 64, buildInputsSha256=self.inputs_hash)
        inspect = {
            "Id": receipt["manifestDigest"], "Os": "linux", "Architecture": "amd64",
            "RootFS": {"Type": "layers", "Layers": receipt["diffIds"]},
            "Config": {**build.STARTUP, "Labels": self.labels},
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

    def test_grammar_proof_requires_golden_and_both_historical_forms(self):
        cases = junit()
        suite = cases[0]
        suite.set("tests", "117")
        for prefix, total in (("test_search_admits_gold_queries", 17),
                              ("test_search_preserves_both_predecessor_forms_for_each_artifact_type", 6),
                              ("test_additional_grammar_case", 48)):
            for index in range(total):
                ET.SubElement(suite, "testcase", name=f"{prefix}[{index}]")
        ET.SubElement(suite, "testcase", name="test_fetch_requires_the_installation_namespace_for_new_ontology")
        ET.SubElement(suite, "testcase", name="test_search_rejects_predecessor_discovery_description_count")
        counts = build.keyword_result(ET.tostring(cases), grammar=True)
        self.assertEqual((counts["tests"], counts["goldQueries"], counts["predecessorArtifactTypes"]), (117, 17, 6))
        suite[-1].set("name", "test_unrelated")
        with self.assertRaisesRegex(ValueError, "GRAMMAR_CASES_MISSING"):
            build.keyword_result(ET.tostring(cases), grammar=True)


if __name__ == "__main__":
    unittest.main()
