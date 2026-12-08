"""Verify the R3 v40 source closure and exercise it with the pinned Gateway fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


RELEASES = Path(__file__).resolve().parents[1] / "releases"
MANIFEST = RELEASES / "provider-r3-v40-adapter-sources.json"
GRAMMAR_MANIFEST = RELEASES / "provider-r3-v42-adapter-sources.json"
FIXTURE = "tests/test_semantic_provider_boundary.py"
GOLD = "tests/fixtures/semantic-hlazy-queries/"


def git(repo, *args):
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    result = subprocess.run(
        ["git", "--no-replace-objects", "-c", f"safe.directory={repo.as_posix()}",
         "-c", "protocol.allow=never", "-C", str(repo), *args],
        capture_output=True, env=env, check=False,
    )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"{repo}: git {' '.join(args)}: {detail}")
    return result.stdout


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def read_blob(repo, revision, path):
    blob = git(repo, "show", f"{revision}:{path}")
    if b"\r" in blob:
        raise ValueError(f"{revision}:{path}: expected an LF blob")
    return blob


def candidate_sources(repo, candidate, baseline, historical_repo=None):
    revision = candidate["sourceCommit"]
    if git(repo, "cat-file", "-t", revision) != b"commit\n":
        raise ValueError(f"{revision}: expected a Gateway commit")
    historical = baseline["sourceHashes"]
    overrides = candidate["runtimeOverrides"]
    delta_base = candidate.get("deltaBaseCommit", f"{revision}^1")
    if "deltaBaseCommit" in candidate:
        git(repo, "merge-base", "--is-ancestor", delta_base, revision)
    changes = git(repo, "diff", "--name-only", "--no-renames", delta_base, revision,
                  "--", *historical).decode("utf-8").splitlines()
    if set(changes) != set(overrides):
        raise ValueError(f"Unexpected PR delta in the adapter closure: {changes}")

    runtime = {}
    for path, expected in historical.items():
        if path in overrides:
            runtime[path] = read_blob(repo, revision, path)
        else:
            blob = read_blob(historical_repo or repo, baseline["sourceCommit"], path)
            if digest(blob) != expected:
                raise ValueError(f"{path}: historical source SHA-256 mismatch")
            runtime[path] = blob
    verification = {
        path: read_blob(repo, revision, path) for path in candidate["verificationSources"]
    }
    return runtime, verification


def source_hashes(candidate, runtime, verification):
    return {
        "runtimeOverrides": {path: digest(runtime[path]) for path in candidate["runtimeOverrides"]},
        "verificationSources": {path: digest(blob) for path, blob in verification.items()},
    }


def verify_hashes(candidate, hashes):
    for group, files in hashes.items():
        if candidate[group] != files:
            raise ValueError(f"{group}: candidate SHA-256 missing or mismatched; review --print-hashes")


def write_sources(root, runtime):
    for path, blob in runtime.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)


def proof_path(name):
    if name == FIXTURE:
        return Path(FIXTURE).name
    if not name.startswith(GOLD) or Path(name).parent.as_posix() != GOLD.rstrip("/"):
        raise ValueError(f"Unexpected Gateway test input: {name}")
    return name.removeprefix("tests/")


def run_keyword_suite(runtime, verification):
    # Import the assembled tools package from scratch, independently of both worktrees.
    with tempfile.TemporaryDirectory(prefix="ouf-r3-v40-") as directory:
        root = Path(directory)
        write_sources(root, runtime)
        (root / "tools/__init__.py").touch()
        test = root / Path(FIXTURE).name
        write_sources(root, {proof_path(name): raw for name, raw in verification.items()
                             if name != "scripts/verify.sh"})
        return subprocess.run(
            [sys.executable, "-I", "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", test.name],
            cwd=root, env={**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
            check=False,
        ).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=Path, help="Local Gateway clone with both pinned commits")
    parser.add_argument("--grammar", action="store_true", help="Verify the locally reviewed PR 152 pins")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--print-hashes", action="store_true", help="Print pins for review without running tests")
    output.add_argument("--stage-sources", type=Path, help="Write the tested runtime blobs to a new directory")
    args = parser.parse_args()
    candidate = json.loads((GRAMMAR_MANIFEST if args.grammar else MANIFEST).read_bytes())
    baseline = json.loads((RELEASES / candidate["baselineManifest"]).read_bytes())
    try:
        runtime, verification = candidate_sources(args.gateway.resolve(), candidate, baseline)
        hashes = source_hashes(candidate, runtime, verification)
        if args.print_hashes:
            print(json.dumps(hashes, indent=2))
            return 0
        verify_hashes(candidate, hashes)
        status = run_keyword_suite(runtime, verification)
        if status == 0 and args.stage_sources is not None:
            args.stage_sources.mkdir()
            write_sources(args.stage_sources, runtime)
        return status
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
