#!/usr/bin/env python3
"""Build and verify the D-115 adapter from the pinned historical recipes."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from r3_v40_adapter_keyword import (FIXTURE, MANIFEST, RELEASES, candidate_sources,
                                    git, source_hashes, verify_hashes, write_sources)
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
RECIPES = RELEASES / "r3-v40-adapter"
BUILD_INPUTS = RECIPES / "build-inputs.json"
KEYWORD_LOCK = RECIPES / "keyword-wheels.txt"
GATEWAY_RECIPE = "Dockerfile.semantic-provider"
REMEDIATION_RECIPE = "Dockerfile.semantic-provider-source-fixed"
APKBUILD = "zlib-source-fixed.APKBUILD"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
MAX_ARCHIVE = 512 << 20
SCHEMA = "ouf.semantic-provider-r3-v40-adapter-image.v2"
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


def open_image(archive, index, layout):
    budget = OCI.Budget()
    require(len(index["manifests"]) == 1, "SINGLE_ADAPTER_MANIFEST_REQUIRED")
    descriptor, = index["manifests"]
    manifest_digest = descriptor["digest"]
    with archive.open("rb") as stream:
        require(0 < archive.stat().st_size <= MAX_ARCHIVE, "INVALID_ARCHIVE_SIZE")
        sizes = OCI.spool_stream(stream, layout, budget)
    manifest = OCI.blob_json(layout, manifest_digest, sizes)
    config_digest = manifest["config"]["digest"]
    diffs = OCI.verify_layout(layout, manifest_digest, config_digest, sizes, budget)
    config = OCI.blob_json(layout, config_digest, sizes)
    check_startup(config["config"])
    require(descriptor["size"] == sizes[manifest_digest]
            and descriptor["mediaType"] == manifest["mediaType"] == OCI.OCI_MANIFEST
            and manifest["config"]["mediaType"] == OCI.OCI_CONFIG
            and all(layer["mediaType"] in OCI.LAYER_TYPES for layer in manifest["layers"])
            and set(sizes) == {manifest_digest, config_digest, *(d["digest"] for d in manifest["layers"])},
            "ADAPTER_IMAGE_CLOSURE_DRIFT")
    identity = {"archiveSha256": file_hash(archive), "manifestDigest": manifest_digest,
                "configDigest": config_digest, "diffIds": diffs}
    return manifest, config, sizes, identity


def tar_file(archive, name, size, source, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mode = mode
    archive.addfile(entry, source)


def add_bytes(archive, name, data, mode=0o644):
    tar_file(archive, name, len(data), io.BytesIO(data), mode)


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


def recipe_bytes(inputs):
    recipes = {name: (RECIPES / name).read_bytes() for name in (GATEWAY_RECIPE, REMEDIATION_RECIPE, APKBUILD)}
    require({name: OCI.sha(raw) for name, raw in recipes.items()}
            == {name: entry["sha256"] for name, entry in inputs["recipes"].items()},
            "ADAPTER_RECIPE_SOURCE_DRIFT")
    return recipes


def dockerfile(recipes):
    # Join the historical packaging and remediation in a single BuildKit solve.
    # Both remediation stages inherit the exact packaging stage, via a local name.
    gateway = recipes[GATEWAY_RECIPE]
    remediation = recipes[REMEDIATION_RECIPE]
    require(gateway.count(b"FROM ${PYTHON_BASE_IMAGE}\n") == 1
            and remediation.count(b"ARG INPUT_IMAGE\n") == 1
            and remediation.count(b"FROM ${INPUT_IMAGE}") == 2, "ADAPTER_RECIPE_WIRING_DRIFT")
    return (gateway.replace(b"FROM ${PYTHON_BASE_IMAGE}\n", b"FROM ${PYTHON_BASE_IMAGE} AS ouf-adapter-package\n")
            + b"\n" + remediation.replace(b"ARG INPUT_IMAGE\n", b"")
            .replace(b"FROM ${INPUT_IMAGE}", b"FROM ouf-adapter-package"))


def digest_document(raw, digest):
    # imagetools may append a newline for display. Only accept bytes matching the digest.
    if "sha256:" + OCI.sha(raw) != digest and raw.endswith(b"\n"):
        raw = raw[:-1]
    require("sha256:" + OCI.sha(raw) == digest, "PYTHON_BASE_DESCRIPTOR_DIGEST_DRIFT")
    return OCI.decode(raw)


def platform_descriptor(index):
    matches = [entry for entry in index["manifests"]
               if all(entry.get("platform", {}).get(k) == v for k, v in PLATFORM.items())]
    require(len(matches) == 1 and re.fullmatch(r"sha256:[0-9a-f]{64}", matches[0]["digest"]),
            "EXACT_PYTHON_BASE_PLATFORM_REQUIRED")
    return matches[0]


def base_manifest(base_dir, reference):
    _, digest = reference.split("@")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "EXACT_PYTHON_BASE_DIGEST_REQUIRED")
    index = digest_document((base_dir / "python-index.json").read_bytes(), digest)
    desc = platform_descriptor(index)
    manifest = digest_document((base_dir / "python-amd64.json").read_bytes(), desc["digest"])
    require(manifest["mediaType"] == desc["mediaType"]
            and manifest["mediaType"] in (OCI.OCI_MANIFEST, OCI.DOCKER_MANIFEST)
            and manifest["schemaVersion"] == 2 and manifest["layers"], "PYTHON_BASE_MANIFEST_REQUIRED")
    return desc["digest"], manifest


def fetch_base(base_dir, reference):
    command = [*DOCKER, "buildx", "imagetools", "inspect", "--raw"]
    repository, digest = reference.split("@")
    raw = subprocess.check_output([*command, reference], timeout=120)
    desc = platform_descriptor(digest_document(raw, digest))
    (base_dir / "python-index.json").write_bytes(raw)
    (base_dir / "python-amd64.json").write_bytes(subprocess.check_output(
        [*command, f"{repository}@{desc['digest']}"], timeout=120))


def layer_identity(layer):
    media_type = LAYER if layer["mediaType"] == OCI.DOCKER_LAYER else layer["mediaType"]
    return layer["digest"], layer["size"], media_type


def check_image(manifest, config, parent, revision, runtime_hashes, inputs_hash):
    layers = manifest["layers"]
    base_layers = parent["layers"]
    require(len(layers) > len(base_layers)
            and [layer_identity(layer) for layer in layers[:len(base_layers)]]
            == [layer_identity(layer) for layer in base_layers], "PYTHON_BASE_LAYER_ORDER_DRIFT")
    labels = config["config"]["Labels"]
    require(labels["org.opencontainers.image.revision"] == revision
            and labels["ouf.component"] == "semantic-provider-transport"
            and labels["ouf.payload.sha256"] == OCI.sha(OCI.canonical(runtime_hashes))
            and labels["ouf.build-inputs.sha256"] == inputs_hash,
            "ADAPTER_SOURCE_LABEL_DRIFT")


def tar_metadata(archive, name, mode):
    require(0 < archive.stat().st_size <= MAX_ARCHIVE, "INVALID_ARCHIVE_SIZE")
    with tarfile.open(archive, mode=mode) as outer:
        entry = outer.getmember(name)
        require(entry.isfile() and entry.size <= 131072, "ADAPTER_ARCHIVE_INDEX_DRIFT")
        return outer.extractfile(entry).read()


def gzip_tar(source, target):
    with source.open("rb") as stream, target.open("xb") as output, gzip.GzipFile(
            filename="", fileobj=output, mode="wb", mtime=0) as compressed:
        shutil.copyfileobj(stream, compressed)


def export_archive(built, archive, scratch, parent, revision, runtime_hashes, inputs_hash):
    index = OCI.decode(tar_metadata(built, "index.json", "r:"))
    compressed = scratch / "buildkit.tar.gz"
    gzip_tar(built, compressed)
    layout = scratch / "built"
    manifest, config, sizes, identity = open_image(compressed, index, layout)
    check_image(manifest, config, parent, revision, runtime_hashes, inputs_hash)
    digest = identity["manifestDigest"]
    descriptor = {"mediaType": OCI.OCI_MANIFEST, "digest": digest, "size": sizes[digest]}
    with archive.open("xb") as output, gzip.GzipFile(
            filename="", fileobj=output, mode="wb", mtime=0) as packed, tarfile.open(
            fileobj=packed, mode="w|", format=tarfile.USTAR_FORMAT) as outer:
        for name, value in archive_metadata(descriptor, manifest).items():
            add_bytes(outer, name, OCI.canonical(value))
        for digest in sizes:
            with OCI.blob_path(layout, digest).open("rb") as source:
                tar_file(outer, "blobs/sha256/" + digest[7:], sizes[digest], source)


def verify_archive(archive, parent, revision, runtime_hashes, inputs_hash):
    index = OCI.decode(tar_metadata(archive, "index.json", "r:gz"))
    with tempfile.TemporaryDirectory(prefix="ouf-adapter-verify-") as scratch:
        manifest, config, sizes, identity = open_image(archive, index, Path(scratch) / "image")
    check_image(manifest, config, parent, revision, runtime_hashes, inputs_hash)
    digest = identity["manifestDigest"]
    descriptor = {"mediaType": OCI.OCI_MANIFEST, "digest": digest, "size": sizes[digest]}
    with tarfile.open(archive, mode="r|gz") as outer:
        for name, value in archive_metadata(descriptor, manifest).items():
            entry = outer.next()
            require(entry is not None and entry.isfile() and entry.name == name and entry.size <= 131072
                    and outer.extractfile(entry).read() == OCI.canonical(value), "ADAPTER_ARCHIVE_INDEX_DRIFT")
    return identity


def stage_context(context, recipes, runtime, zlib, revision):
    require(git(zlib, "rev-parse", "HEAD").decode().strip() == revision, "ZLIB_SOURCE_COMMIT_DRIFT")
    zlib_tar = git(zlib, "archive", "--format=tar", revision)
    context.mkdir()
    with tarfile.open(fileobj=io.BytesIO(zlib_tar), mode="r:") as source:
        source.extractall(context / "generated/alpine-ubuntu-source-fixed/source-zlib", filter="data")
    (context / "Dockerfile").write_bytes(dockerfile(recipes))
    (context / "tests").mkdir()
    (context / "tests" / APKBUILD).write_bytes(recipes[APKBUILD])
    write_sources(context, {name: runtime[name] for name in RUNTIME_FILES})


def build(args):
    candidate, baseline, runtime_hashes = pins()
    revision = candidate["sourceCommit"]
    runtime, verification = candidate_sources(args.gateway.resolve(), candidate, baseline,
                                              args.historical_gateway.resolve())
    verify_hashes(candidate, source_hashes(candidate, runtime, verification))
    inputs = OCI.decode(BUILD_INPUTS.read_bytes())
    inputs_hash = file_hash(BUILD_INPUTS)
    recipes = recipe_bytes(inputs)
    reference = inputs["pythonBase"]
    args.output.mkdir()
    bases = args.output / "base"
    bases.mkdir()
    fetch_base(bases, reference)
    base_digest, parent = base_manifest(bases, reference)
    with tempfile.TemporaryDirectory(prefix="ouf-adapter-build-") as directory:
        scratch = Path(directory)
        context = scratch / "context"
        stage_context(context, recipes, runtime, args.zlib.resolve(), inputs["zlib"]["commit"])
        built = scratch / "buildkit.tar"
        base_repository = reference.split("@")[0]
        subprocess.run([
            *DOCKER, "buildx", "build", "--builder", "r3-v40-adapter", "--platform", "linux/amd64",
            "--provenance=false", "--sbom=false", "--tag", TAG,
            "--build-arg", f"PYTHON_BASE_IMAGE={base_repository}@{base_digest}",
            "--build-arg", f"SOURCE_REVISION={revision}",
            "--build-arg", f"PAYLOAD_SHA256={OCI.sha(OCI.canonical(runtime_hashes))}",
            "--build-arg", "RUNTIME_UID=10006", "--build-arg", "RUNTIME_GID=10006",
            "--label", f"ouf.build-inputs.sha256={inputs_hash}",
            "--output", f"type=oci,oci-mediatypes=true,compression=gzip,dest={built}",
            str(context),
        ], check=True, timeout=1200)
        export_archive(built, args.output / ARCHIVE, scratch, parent, revision, runtime_hashes, inputs_hash)
    write_json(args.output / RECEIPT, expected_receipt(args.output, candidate, baseline, runtime_hashes))
    proof = args.output / "proof"
    proof.mkdir()
    (proof / Path(FIXTURE).name).write_bytes(verification[FIXTURE])
    write_json(proof / "runtime-sources.json", {
        "modules": runtime_hashes, "zlibRuntimeVersion": inputs["zlib"]["runtimeVersion"],
    })
    shutil.copyfile(ROOT / "tests/r3_v40_keyword_in_image.py", proof / "run-keyword.py")
    shutil.copyfile(BUILD_INPUTS, args.output / BUILD_INPUTS.name)
    shutil.copyfile(KEYWORD_LOCK, args.output / KEYWORD_LOCK.name)


def expected_receipt(output, candidate, baseline, runtime_hashes):
    inputs = OCI.decode(BUILD_INPUTS.read_bytes())
    inputs_hash = file_hash(BUILD_INPUTS)
    revision = candidate["sourceCommit"]
    base_digest, parent = base_manifest(output / "base", inputs["pythonBase"])
    identity = verify_archive(output / ARCHIVE, parent, revision, runtime_hashes, inputs_hash)
    return {
        "schema": SCHEMA, **identity, "imageTag": TAG, "platform": PLATFORM,
        "sourceCommit": revision, "historicalSourceCommit": baseline["sourceCommit"],
        "runtimeSources": runtime_hashes, "verificationSources": candidate["verificationSources"],
        "buildInputsSha256": inputs_hash, "keywordWheelLockSha256": file_hash(KEYWORD_LOCK),
        "pythonBase": inputs["pythonBase"], "pythonPlatformManifest": base_digest,
        **AUTHORITY,
    }


def verify(output):
    candidate, baseline, runtime_hashes = pins()
    inputs = OCI.decode(BUILD_INPUTS.read_bytes())
    recipe_bytes(inputs)
    identity = expected_receipt(output, candidate, baseline, runtime_hashes)
    require(OCI.decode((output / RECEIPT).read_bytes()) == identity
            and (output / BUILD_INPUTS.name).read_bytes() == BUILD_INPUTS.read_bytes()
            and (output / KEYWORD_LOCK.name).read_bytes() == KEYWORD_LOCK.read_bytes(),
            "ADAPTER_BUILD_RECEIPT_DRIFT")
    proof = output / "proof"
    require(file_hash(proof / Path(FIXTURE).name) == candidate["verificationSources"][FIXTURE]
            and OCI.decode((proof / "runtime-sources.json").read_bytes()) == {
                "modules": runtime_hashes, "zlibRuntimeVersion": inputs["zlib"]["runtimeVersion"],
            }
            and file_hash(proof / "run-keyword.py") == file_hash(ROOT / "tests/r3_v40_keyword_in_image.py"),
            "KEYWORD_PROOF_SOURCE_DRIFT")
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
            and labels["ouf.payload.sha256"] == OCI.sha(OCI.canonical(identity["runtimeSources"]))
            and labels["ouf.build-inputs.sha256"] == identity["buildInputsSha256"],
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
        "keywordWheelLockSha256": identity["keywordWheelLockSha256"],
        "junitSha256": OCI.sha(result), "network": "none", "inImage": True, **AUTHORITY,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    producer = commands.add_parser("build")
    for arg in ("gateway", "historical_gateway", "zlib", "output"):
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
            print(OCI.canonical(verify(args.output)).decode())
        else:
            test_image(args.output, args.dependencies)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, ET.ParseError,
            subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
