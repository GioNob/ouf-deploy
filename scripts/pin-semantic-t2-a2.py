#!/usr/bin/env python3
"""Compute A2 book pins from reviewed Git blobs for the 40 -> 41 -> 42 cutover."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


OPS = ("start", "stop", "probe", "issue", "upgrade")
ROLES = {f"{op}-{head}": (op, head) for head in (40, 41, 42) for op in OPS
         if head != 40 or op in ("start", "stop", "probe")}
HISTORICAL = {f"{op}-{head}" for op in OPS
              for head in range(28 if op in ("issue", "upgrade") else 27, 41)}


class Held(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Held("PROFILE_PIN_ARGUMENTS_REQUIRED")


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
             "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"})


def commit(repo, value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{40}", value) or value == "0" * 40:
        raise Held("EXACT_COMMIT_REQUIRED")
    try:
        if git(repo, "cat-file", "-t", value).strip() != b"commit":
            raise Held("EXACT_COMMIT_REQUIRED")
    except subprocess.CalledProcessError:
        raise Held("COMMIT_NOT_AVAILABLE_LOCALLY") from None
    return value


def pins(repo, profile, artifacts, deploy):
    if set(artifacts) != set(ROLES) or set(profile["runbooks"]) != HISTORICAL:
        raise Held("SEMANTIC_T2_BOOK_SET_REQUIRED")
    if set(profile["semanticT2Base"]) != {
        "authoritySha256", "returnArchiveSha256", "wrapper", "upgradeReceipt", "startReceipt",
        "d042", "volatileSource",
    } or not profile.get("nextSuccessorImage") or not profile.get("semanticDatabase"):
        raise Held("SEMANTIC_T2_PROFILE_REQUIRED")
    if profile["commit"] != commit(repo, deploy):
        raise Held("DEPLOY_COMMIT_DRIFT")
    selected = dict(profile["runbooks"])
    for role, (op, head) in sorted(ROLES.items()):
        artifact = commit(repo, artifacts[role])
        name = {"start": "r3-operate.sh", "stop": "r3-operate.sh", "probe": "c-probe.sh"}.get(
            op, f"r3-{op}-v{head}.sh")
        try:
            raw = git(repo, "cat-file", "blob", f"{artifact}:ops/vps/{name}")
        except subprocess.CalledProcessError:
            raise Held("RUNBOOK_BLOB_MISSING/" + role) from None
        src = re.findall(rb"^C=([0-9a-f]{40})$", raw, re.M)
        if len(src) != 1:
            raise Held("RUNBOOK_SOURCE_PIN_MISSING/" + role)
        source = commit(repo, src[0].decode("ascii"))
        selected[role] = {"artifactCommit": artifact, "sourceCommit": source,
                          "sha256": hashlib.sha256(raw).hexdigest()}
    return {**profile, "runbooks": selected}


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "draft", "artifacts", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--deploy-commit", required=True)
    try:
        args = parser.parse_args()
        repo = Path(os.fsdecode(git(args.repo, "rev-parse", "--show-toplevel").strip())).resolve()
        output = args.output.resolve()
        if output.is_relative_to(repo):
            raise Held("PRIVATE_PROFILE_OUTPUT_REQUIRED")
        profile = pins(repo, json.loads(args.draft.read_bytes()), json.loads(args.artifacts.read_bytes()),
                       args.deploy_commit)
        data = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"status": "PROFILE_PREPARED", "sha256": hashlib.sha256(data).hexdigest()}))
        return 0
    except Held as exc:
        print(json.dumps({"status": "HELD", "reason": str(exc)}))
    except FileExistsError:
        print(json.dumps({"status": "HELD", "reason": "PROFILE_OUTPUT_EXISTS"}))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError):
        print(json.dumps({"status": "HELD", "reason": "PROFILE_INPUT_UNPROVEN"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
