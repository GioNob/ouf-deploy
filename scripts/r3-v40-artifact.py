#!/usr/bin/env python3
"""Verify the R3 v40 producer package or stage its exact Actions ZIP."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REPO = "GioNob/ouf-deploy"
WORKFLOW = ".github/workflows/r3-v40-adapter-image.yml"
RUN = "47499566843"
ATTEMPT = "1"
ARTIFACT = f"r3-v40-adapter-{RUN}-{ATTEMPT}"
HEX = r"[0-9a-f]{64}"


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def relative(name):
    path = PurePosixPath(name)
    need(re.fullmatch(r"[A-Za-z0-9_./-]+", name) and not path.is_absolute()
         and ".." not in path.parts and path.as_posix() == name
         and path.name not in ("", "."), "INVALID_ARTIFACT_PATH")
    return path


def check_checksums(root, approved):
    manifest = root / "SHA256SUMS"
    need(digest(manifest) == approved, "ATTESTED_CHECKSUM_LIST_DRIFT")
    rows = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        pin, sep, name = line.partition("  ")
        name = relative(name)
        need(sep and re.fullmatch(HEX, pin) and name not in rows
             and name.parts[0] != "attestations" and str(name) != "SHA256SUMS",
             "INVALID_CHECKSUM_ROW")
        rows[name] = pin
    files = set()
    for path in root.rglob("*"):
        need(not path.is_symlink() and (path.is_file() or path.is_dir()), "UNSAFE_ARTIFACT_ENTRY")
        name = PurePosixPath(path.relative_to(root).as_posix())
        if path.is_file() and name.parts[0] != "attestations" and str(name) != "SHA256SUMS":
            files.add(name)
    need(files == rows.keys(), "CHECKSUM_COVERAGE_DRIFT")
    for name, pin in rows.items():
        need(digest(root / name) == pin, "ARTIFACT_MEMBER_HASH_DRIFT")
    return rows


def verify(root, commit, ref, sums, *, run=RUN, attempt=ATTEMPT, grammar=False):
    rows = check_checksums(root, sums)
    producer = json.loads((root / "producer.json").read_bytes())
    need(producer == dict(sourceCommit=commit, sourceRef=ref, runId=run, runAttempt=attempt),
         "PRODUCER_COORDINATES_DRIFT")
    build = runpy.run_path(str(ROOT / "scripts/build-r3-v40-adapter-image.py"))
    identity = build["verify"](root, grammar=grammar)
    keyword = json.loads((root / "keyword.json").read_bytes())
    need(all(keyword[key] == identity[key] for key in ("archiveSha256", "manifestDigest", "configDigest"))
         and keyword["imageId"] == identity[keyword["imageIdKind"] + "Digest"]
         and keyword["inImage"] is True and keyword["network"] == "none"
         and keyword["junitSha256"] == digest(root / "keyword-junit.xml")
         and all(keyword[key] == expected for key, expected in
                 build["keyword_result"]((root / "keyword-junit.xml").read_bytes(), grammar=grammar).items()),
         "KEYWORD_PROOF_DRIFT")
    need(rows[PurePosixPath("adapter.image.tar.gz")] == identity["archiveSha256"], "ARCHIVE_HASH_DRIFT")
    result = {"status": "V42_BYTES_VERIFIED" if grammar else "V40_BYTES_VERIFIED",
            "producer": producer, "sumsSha256": sums,
            **{key: identity[key] for key in ("archiveSha256", "manifestDigest", "configDigest", "diffIds")},
            **{key: keyword[key] for key in ("imageId", "imageIdKind", "tests")}}
    if grammar:
        need(keyword["fixtureSha256"] == identity["verificationSources"]["tests/test_semantic_provider_boundary.py"]
             and keyword["keywordWheelLockSha256"] == identity["keywordWheelLockSha256"],
             "GRAMMAR_PROOF_PINS_DRIFT")
        result.update(gatewaySourceCommit=identity["sourceCommit"], buildInputsSha256=identity["buildInputsSha256"])
    return result


def transport(inbox, commit, ref, artifact_id, approved, github, *, run_id=RUN, attempt=ATTEMPT, grammar=False):
    prefix = f"repos/{REPO}/actions"
    run = github(f"{prefix}/runs/{run_id}/attempts/{attempt}")
    need(str(run["id"]) == run_id and str(run["run_attempt"]) == attempt and run["conclusion"] == "success"
         and run["head_sha"] == commit and "refs/heads/" + run["head_branch"] == ref
         and run["head_repository"]["full_name"] == REPO and run["path"] == WORKFLOW
         and run["event"] == "workflow_dispatch", "BUILD_RUN_DRIFT")
    item = github(f"{prefix}/artifacts/{artifact_id}")
    artifact = f"r3-v42-adapter-{run_id}-{attempt}" if grammar else ARTIFACT
    need(str(item["id"]) == artifact_id and item["name"] == artifact and item["expired"] is False
         and str(item["workflow_run"]["id"]) == run_id and item["workflow_run"]["head_sha"] == commit
         and item["digest"] == "sha256:" + approved and 0 < item["size_in_bytes"] <= 536870912,
         "ARTIFACT_SELECTION_DRIFT")
    need(inbox.is_absolute() and inbox.is_dir() and inbox.resolve() == inbox, "TRANSPORT_INBOX_REQUIRED")
    final = inbox / (approved + ".zip")
    with tempfile.TemporaryDirectory(dir=inbox) as scratch:
        copy = Path(scratch) / final.name
        with copy.open("xb") as stream:
            github(f"{prefix}/artifacts/{artifact_id}/zip", stream)
            stream.flush()
            os.fsync(stream.fileno())
        need(copy.stat().st_size == item["size_in_bytes"] and digest(copy) == approved, "ZIP_HASH_DRIFT")
        try:
            os.link(copy, final)
        except FileExistsError:
            need(not final.is_symlink() and final.is_file() and digest(final) == approved, "INBOX_HASH_DRIFT")
    return {"status": "V42_ZIP_TRANSPORTED" if grammar else "V40_ZIP_TRANSPORTED",
            "runId": run_id, "runAttempt": attempt, "artifactId": artifact_id,
            "sourceCommit": commit, "sourceRef": ref, "zipSha256": approved, "inbox": str(final)}


def extract(archive, approved, output):
    # Keep one open descriptor from verification through extraction. The inbox
    # is writable by the runner, so hash the private copy, not a second open.
    output.mkdir(mode=0o700)
    private = output / "transport.zip"
    fd = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as src, private.open("xb") as dst:
        info = os.fstat(src.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 536870912, "ZIP_SIZE_DRIFT")
        for _ in range((info.st_size + (1 << 20) - 1) >> 20):
            dst.write(src.read(1 << 20))
        need(dst.tell() == info.st_size and not src.read(1), "ZIP_SIZE_DRIFT")
    need(digest(private) == approved, "ZIP_HASH_DRIFT")
    root = output / "artifact"
    with zipfile.ZipFile(private) as z:
        names = {}
        total = 0
        for item in z.infolist():
            path = relative(item.filename.removesuffix("/"))
            kind = stat.S_IFMT(item.external_attr >> 16)
            need(path not in names and kind in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG),
                 "UNSAFE_ZIP_ENTRY")
            names[path] = item
            total += item.file_size
        need(len(names) <= 512 and total <= 536870912, "ZIP_BOUNDS")
        root.mkdir(mode=0o700)
        for path, item in names.items():
            target = root / path
            if item.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with z.open(item) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
    return {"status": "V40_ZIP_EXTRACTED", "zipSha256": approved, "artifact": str(root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    inspect = commands.add_parser("verify")
    inspect.add_argument("root", type=Path)
    inspect.add_argument("sums_sha256")
    stage = commands.add_parser("transport")
    stage.add_argument("inbox", type=Path)
    stage.add_argument("artifact_id")
    stage.add_argument("zip_sha256")
    for cmd in (inspect, stage):
        cmd.add_argument("commit")
        cmd.add_argument("ref")
        cmd.add_argument("--grammar-run", nargs=2, metavar=("RUN_ID", "ATTEMPT"))
    unpack = commands.add_parser("extract")
    unpack.add_argument("archive", type=Path)
    unpack.add_argument("zip_sha256")
    unpack.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action != "extract":
            need(re.fullmatch(r"[0-9a-f]{40}", args.commit)
                 and re.fullmatch(r"refs/heads/[A-Za-z0-9_./-]+", args.ref), "PRODUCER_PIN_REQUIRED")
            grammar = args.grammar_run is not None
            run, attempt = args.grammar_run if grammar else (RUN, ATTEMPT)
            need(all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run, attempt)),
                 "PRODUCER_RUN_REQUIRED")
        pin = args.sums_sha256 if args.action == "verify" else args.zip_sha256
        need(re.fullmatch(HEX, pin), "APPROVED_DIGEST_REQUIRED")
        if args.action == "transport":
            from tools.module_release.transport import github
            need(re.fullmatch(r"[1-9][0-9]{0,19}", args.artifact_id), "ARTIFACT_ID_REQUIRED")
            result = transport(args.inbox, args.commit, args.ref, args.artifact_id, pin, github,
                               run_id=run, attempt=attempt, grammar=grammar)
        elif args.action == "extract":
            result = extract(args.archive, pin, args.output)
        else:
            result = verify(args.root, args.commit, args.ref, pin, run=run, attempt=attempt, grammar=grammar)
        sys.stdout.buffer.write(json.dumps(result, sort_keys=True, separators=(",", ":"),
                                           allow_nan=False).encode("ascii") + b"\n")
    except Exception as error:
        # Never echo HTTP/ZIP contents, signed URLs or environment.
        parser.exit(1, (str(error) if type(error) is ValueError and re.fullmatch(r"[A-Z0-9_]+", str(error))
                        else "V40_ARTIFACT_IO_OR_PROOF_FAILED") + "\n")


if __name__ == "__main__":
    main()
