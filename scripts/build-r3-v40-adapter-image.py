#!/usr/bin/env python3
"""Assemble and verify the D-115 adapter OCI archive using the retained v2 base."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from r3_v40_adapter_keyword import (FIXTURE, MANIFEST, RELEASES, candidate_sources,
                                    source_hashes, verify_hashes)
from tools.semantic_image_rootfs import prepare_provider_image_rootfs as OCI


ARCHIVE = "adapter.image.tar.gz"
RECEIPT = "image.json"
TAG = "ouf-r3-v40-adapter:ci"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
PLATFORM = {"os": "linux", "architecture": "amd64"}
RUNTIME_FILES = (
    "tools/semantic_provider_adapter.py",
    "tools/semantic_provider_admission.py",
    "tools/semantic_provider_boundary.py",
    "tools/semantic_provider_relay.py",
    "tools/southbound_security.py",
)
STARTUP = {
    "User": "10006:10006", "WorkingDir": "/app",
    "Entrypoint": ["python3", "-B", "-m", "tools.semantic_provider_adapter"],
}
BASE = {
    "archiveSha256": "8301649b854a01d0306fabb14a5f93dd08eb4b1df98c2af356c0c84773821207",
    "manifestDigest": "sha256:277dcefd4744c244f4f6f23f8969f3d0acd64369e2ff1bd67594955c4ca7fbbc",
    "configDigest": "sha256:62e066bd021f386291f5de21ce0e1f9e67904a74b4146326070c7784493ad320",
}
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
SCHEMA = "ouf.semantic-provider-r3-v40-adapter-image.v1"
AUTHORITY = {"acceptanceGranted": False, "startAuthorized": False}
require = OCI.require


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    with path.open("xb") as stream:
        stream.write(OCI.canonical(value) + b"\n")


def pins():
    candidate = OCI.decode(MANIFEST.read_bytes())
    baseline = OCI.decode((RELEASES / candidate["baselineManifest"]).read_bytes())
    expected = baseline["sourceHashes"] | candidate["runtimeOverrides"]
    return candidate, baseline, {name: expected[name] for name in RUNTIME_FILES}


def check_startup(config):
    require(all(config.get(k) == v for k, v in STARTUP.items())
            and all(not config.get(k) for k in ("Cmd", "Volumes", "ExposedPorts")),
            "ADAPTER_STARTUP_DRIFT")


def open_image(archive, identity, layout):
    budget = OCI.Budget()
    with archive.open("rb") as stream:
        require(0 < archive.stat().st_size <= 512 << 20, "INVALID_ARCHIVE_SIZE")
        require(hashlib.file_digest(stream, "sha256").hexdigest() == identity["archiveSha256"],
                "ADAPTER_ARCHIVE_HASH_DRIFT")
        stream.seek(0)
        sizes = OCI.spool_stream(stream, layout, budget)
    manifest_digest, config_digest = (identity[key] for key in ("manifestDigest", "configDigest"))
    diffs = OCI.verify_layout(layout, manifest_digest, config_digest, sizes, budget)
    manifest = OCI.blob_json(layout, manifest_digest, sizes)
    config = OCI.blob_json(layout, config_digest, sizes)
    check_startup(config["config"])
    return manifest, config, diffs, sizes


def tar_file(archive, name, size, source, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mode = mode
    archive.addfile(entry, source)


def add_bytes(archive, name, data, mode=0o644):
    tar_file(archive, name, len(data), io.BytesIO(data), mode)


def add_blob(layout, raw, media_type):
    digest = "sha256:" + OCI.sha(raw)
    OCI.blob_path(layout, digest).write_bytes(raw)
    return {"mediaType": media_type, "digest": digest, "size": len(raw)}


def archive_metadata(descriptor, manifest):
    def member(digest):
        return "blobs/sha256/" + digest[7:]

    return {
        "oci-layout": {"imageLayoutVersion": "1.0.0"},
        "index.json": {
            "schemaVersion": 2, "manifests": [{
                **descriptor, "platform": PLATFORM,
                "annotations": {"io.containerd.image.name": "docker.io/library/" + TAG,
                                "org.opencontainers.image.ref.name": TAG},
            }],
        },
        "manifest.json": [{
            "Config": member(manifest["config"]["digest"]),
            "Layers": [member(layer["digest"]) for layer in manifest["layers"]],
            "RepoTags": [TAG],
        }],
    }


def assemble(base_archive, output_archive, runtime, revision, runtime_hashes, *, base=None):
    """Keep the original base layers and append the five read-only adapter modules."""
    with tempfile.TemporaryDirectory(prefix="ouf-adapter-oci-") as scratch:
        layout = Path(scratch) / "base"
        manifest, config, diffs, _ = open_image(base_archive, base or BASE, layout)
        base_layers = [
            {**layer, "mediaType": LAYER} if layer["mediaType"] == OCI.DOCKER_LAYER else layer
            for layer in manifest["layers"]
        ]
        plain = io.BytesIO()
        with tarfile.open(fileobj=plain, mode="w", format=tarfile.USTAR_FORMAT) as layer:
            for name in RUNTIME_FILES:
                require(OCI.sha(runtime[name]) == runtime_hashes[name], "ADAPTER_SOURCE_DRIFT")
                add_bytes(layer, "app/" + name, runtime[name], mode=0o444)
        payload = plain.getvalue()
        diff = "sha256:" + OCI.sha(payload)
        new_layer = add_blob(layout, gzip.compress(payload, mtime=0), LAYER)
        config["config"]["Labels"] = {
            **(config["config"].get("Labels") or {}),
            "org.opencontainers.image.revision": revision,
            "ouf.payload.sha256": OCI.sha(OCI.canonical(runtime_hashes)),
        }
        config["rootfs"]["diff_ids"] = [*diffs, diff]
        config.setdefault("history", []).append({"created_by": "OUF D-115 pinned adapter runtime sources"})
        new_config = add_blob(layout, OCI.canonical(config), OCI.OCI_CONFIG)
        new_manifest = {
            "schemaVersion": 2, "mediaType": OCI.OCI_MANIFEST, "config": new_config,
            "layers": [*base_layers, new_layer],
        }
        descriptor = add_blob(layout, OCI.canonical(new_manifest), OCI.OCI_MANIFEST)
        with output_archive.open("xb") as output, gzip.GzipFile(
                filename="", fileobj=output, mode="wb", mtime=0) as compressed, tarfile.open(
                fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, value in archive_metadata(descriptor, new_manifest).items():
                add_bytes(archive, name, OCI.canonical(value))
            for digest in dict.fromkeys(d["digest"] for d in (
                    descriptor, new_config, *new_manifest["layers"])):
                blob = OCI.blob_path(layout, digest)
                with blob.open("rb") as source:
                    tar_file(archive, "blobs/sha256/" + digest[7:], blob.stat().st_size, source)
    return {"archiveSha256": file_hash(output_archive),
            "manifestDigest": descriptor["digest"], "configDigest": new_config["digest"],
            "diffIds": config["rootfs"]["diff_ids"],
            "retainedLayers": [layer["digest"] for layer in base_layers]}


def verify_archive(archive, identity, revision, runtime_hashes):
    with tempfile.TemporaryDirectory(prefix="ouf-adapter-verify-") as scratch:
        layout = Path(scratch) / "image"
        manifest, config, diffs, sizes = open_image(archive, identity, layout)
        manifest_digest = identity["manifestDigest"]
        layers = manifest["layers"]
        require(manifest["mediaType"] == OCI.OCI_MANIFEST
                and manifest["config"]["mediaType"] == OCI.OCI_CONFIG
                and all(layer["mediaType"] in OCI.LAYER_TYPES for layer in layers)
                and diffs == identity["diffIds"] and len(layers) >= 2
                and [layer["digest"] for layer in layers[:-1]] == identity["retainedLayers"]
                and layers[-1]["mediaType"] == LAYER
                and set(sizes) == {manifest_digest, identity["configDigest"], *(d["digest"] for d in layers)},
                "ADAPTER_IMAGE_CLOSURE_DRIFT")
        labels = config["config"]["Labels"]
        require(labels["org.opencontainers.image.revision"] == revision
                and labels["ouf.payload.sha256"] == OCI.sha(OCI.canonical(runtime_hashes)),
                "ADAPTER_SOURCE_LABEL_DRIFT")
        descriptor = {"mediaType": OCI.OCI_MANIFEST, "digest": manifest_digest, "size": sizes[manifest_digest]}
        with tarfile.open(archive, mode="r|gz") as outer:
            for name, value in archive_metadata(descriptor, manifest).items():
                entry = outer.next()
                require(entry is not None and entry.isfile() and entry.name == name and entry.size <= 131072
                        and outer.extractfile(entry).read() == OCI.canonical(value), "ADAPTER_ARCHIVE_INDEX_DRIFT")
        with tarfile.open(OCI.blob_path(layout, layers[-1]["digest"]), mode="r|gz") as layer:
            for name in RUNTIME_FILES:
                entry = layer.next()
                require(entry is not None and entry.name == "app/" + name and entry.isfile()
                        and (entry.mode, entry.uid, entry.gid) == (0o444, 0, 0)
                        and entry.size <= 131072
                        and OCI.sha(layer.extractfile(entry).read()) == runtime_hashes[name],
                        "ADAPTER_IMAGE_SOURCE_DRIFT")
            require(layer.next() is None, "EXTRA_ADAPTER_LAYER_ENTRY")


def build(args):
    candidate, baseline, runtime_hashes = pins()
    runtime, verification = candidate_sources(args.gateway.resolve(), candidate, baseline,
                                              args.historical_gateway.resolve())
    verify_hashes(candidate, source_hashes(candidate, runtime, verification))
    args.output.mkdir()
    proof = args.output / "proof"
    proof.mkdir()
    identity = assemble(args.base, args.output / ARCHIVE, runtime, candidate["sourceCommit"], runtime_hashes)
    write_json(args.output / RECEIPT, {
        "schema": SCHEMA, **identity, "historicalImage": BASE,
        "sourceCommit": candidate["sourceCommit"], "historicalSourceCommit": baseline["sourceCommit"],
        "imageTag": TAG, "platform": PLATFORM, "runtimeSources": runtime_hashes,
        "verificationSources": candidate["verificationSources"], **AUTHORITY,
    })
    (proof / Path(FIXTURE).name).write_bytes(verification[FIXTURE])
    write_json(proof / "runtime-sources.json", runtime_hashes)
    shutil.copyfile(ROOT / "tests/r3_v40_keyword_in_image.py", proof / "run-keyword.py")


def verify(output):
    identity = OCI.decode((output / RECEIPT).read_bytes())
    candidate, baseline, runtime_hashes = pins()
    require(identity["schema"] == SCHEMA and identity["historicalImage"] == BASE
            and identity["imageTag"] == TAG and identity["platform"] == PLATFORM
            and identity["sourceCommit"] == candidate["sourceCommit"]
            and identity["historicalSourceCommit"] == baseline["sourceCommit"]
            and identity["runtimeSources"] == runtime_hashes
            and identity["verificationSources"] == candidate["verificationSources"]
            and all(identity.get(k) is v for k, v in AUTHORITY.items()),
            "ADAPTER_BUILD_RECEIPT_DRIFT")
    proof = output / "proof"
    require(file_hash(proof / Path(FIXTURE).name) == candidate["verificationSources"][FIXTURE]
            and OCI.decode((proof / "runtime-sources.json").read_bytes()) == runtime_hashes
            and file_hash(proof / "run-keyword.py") == file_hash(ROOT / "tests/r3_v40_keyword_in_image.py"),
            "KEYWORD_PROOF_SOURCE_DRIFT")
    verify_archive(output / ARCHIVE, identity, candidate["sourceCommit"], runtime_hashes)
    return identity


def checked_image_id(inspected, identity):
    image_id = inspected["Id"]
    require(image_id in (identity["manifestDigest"], identity["configDigest"])
            and inspected["Os"] == "linux" and inspected["Architecture"] == "amd64"
            and inspected["RootFS"] == {"Type": "layers", "Layers": identity["diffIds"]},
            "LOADED_ADAPTER_IDENTITY_DRIFT")
    check_startup(inspected["Config"])
    labels = inspected["Config"]["Labels"]
    require(labels["org.opencontainers.image.revision"] == identity["sourceCommit"]
            and labels["ouf.payload.sha256"] == OCI.sha(OCI.canonical(identity["runtimeSources"])),
            "LOADED_ADAPTER_SOURCE_LABEL_DRIFT")
    return image_id


def keyword_result(raw):
    document = ET.fromstring(raw)
    suites = list(document)
    cases = document.findall("./testsuite/testcase")
    names = {case.attrib["name"] for case in cases}
    require(document.tag == "testsuites" and len(suites) == 1 and len(cases) == len(names) == 44
            and suites[0].tag == "testsuite"
            and suites[0].get("tests") == "44"
            and all(suites[0].get(k) == "0" for k in ("failures", "errors", "skipped"))
            and all(not list(case) for case in cases),
            "IN_IMAGE_KEYWORD_SUITE_INCOMPLETE")
    counts = {
        "semantic75Queries": sum(name.startswith("test_search_admits_semantic_queries[") for name in names),
        "noncanonicalAlterations": sum(name.startswith("test_search_rejects_noncanonical_keyword_queries[")
                                      for name in names),
    }
    require(counts == {"semantic75Queries": 5, "noncanonicalAlterations": 16}
            and "test_relay_exchanges_only_the_admitted_query" in names, "KEYWORD_CASES_MISSING")
    return {"tests": len(cases), **counts, "relayFixturePassed": True}


def test_image(output, dependencies):
    identity = verify(output)
    subprocess.run([*DOCKER, "load", "--input", str(output / ARCHIVE)], check=True, timeout=180)
    inspected, = json.loads(subprocess.check_output(
        [*DOCKER, "image", "inspect", TAG], timeout=20))
    image_id = checked_image_id(inspected, identity)
    result = subprocess.check_output([
        *DOCKER, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777",
        "--mount", f"type=bind,source={output.resolve() / 'proof'},target=/proof,readonly",
        "--mount", f"type=bind,source={dependencies.resolve()},target=/test-dependencies,readonly",
        "--entrypoint", "python3", image_id, "-I", "-B", "/proof/run-keyword.py",
    ], timeout=120)
    counts = keyword_result(result)
    (output / "keyword-junit.xml").write_bytes(result)
    write_json(output / "keyword.json", {
        **counts, "archiveSha256": identity["archiveSha256"], "manifestDigest": identity["manifestDigest"],
        "configDigest": identity["configDigest"], "imageId": image_id,
        "imageIdKind": "manifest" if image_id == identity["manifestDigest"] else "config",
        "fixtureSha256": identity["verificationSources"][FIXTURE],
        "junitSha256": OCI.sha(result), "network": "none", "inImage": True, **AUTHORITY,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    producer = commands.add_parser("build")
    for arg in ("gateway", "historical_gateway", "base", "output"):
        producer.add_argument(arg, type=Path)
    commands.add_parser("verify").add_argument("output", type=Path)
    probe = commands.add_parser("test-image")
    probe.add_argument("output", type=Path)
    probe.add_argument("dependencies", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args)
        elif args.command == "verify":
            verify(args.output)
        else:
            test_image(args.output, args.dependencies)
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
