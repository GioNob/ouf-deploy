#!/usr/bin/env python3
"""Read-only cross-module checks for the D-119 window."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


class Held(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Held("ARGUMENTS_REQUIRED_OR_INVALID")


def require(condition, reason):
    if not condition:
        raise Held(reason)


def read_pinned(path, digest):
    require(re.fullmatch(r"[a-f0-9]{64}", digest), "SHA256_REQUIRED")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, "INPUT_DIGEST_DRIFT")
    return data


def inspect(path, cid):
    require(re.fullmatch(r"[a-f0-9]{64}", cid), "FULL_CID_REQUIRED")
    document = json.loads(path.read_bytes())
    frame, = document
    require(frame["Id"] == cid, "CONTAINER_ID_DRIFT")
    require(frame["State"]["Running"] is True, "CONTAINER_NOT_RUNNING")
    return frame


def matching_bind(frame, target, writable):
    mounts = [mount for mount in frame["Mounts"] if mount["Destination"] == target]
    require(len(mounts) == 1, "SHARED_MOUNT_MISSING_OR_AMBIGUOUS")
    mount = mounts[0]
    require(mount["Type"] == "bind" and mount["RW"] is writable,
            "SHARED_MOUNT_ACCESS_DRIFT")
    return mount["Source"]


def shared_frame(args):
    onboarding = inspect(args.onboarding, args.onboarding_cid)
    adapter = inspect(args.adapter, args.adapter_cid)
    require(onboarding["Id"] != adapter["Id"], "SHARED_FRAME_SAME_CONTAINER")
    users = [frame["Config"]["User"].partition(":")[0] for frame in (onboarding, adapter)]
    require(all(re.fullmatch(r"[1-9][0-9]*", user) for user in users) and users[0] == users[1],
            "SHARED_FRAME_UID_UNPROVEN")
    sources = []
    for owner_target, adapter_target in (args.credentials, args.publications):
        require(all(target.startswith("/") for target in (owner_target, adapter_target)),
                "ABSOLUTE_MOUNT_TARGET_REQUIRED")
        source = matching_bind(onboarding, owner_target, True)
        require(source == matching_bind(adapter, adapter_target, False),
                "SHARED_MOUNT_SOURCE_DRIFT")
        binds = adapter["HostConfig"]["Mounts"]
        require(any(bind["Target"] == adapter_target and bind["Source"] == source
                    and bind["BindOptions"].get("NonRecursive") is True
                    for bind in binds if bind.get("BindOptions")),
                "ADAPTER_BIND_NONRECURSIVE_UNPROVEN")
        sources.append(source)
    require(sources[0] != sources[1], "SHARED_DIRECTORIES_NOT_DISTINCT")


def files(args):
    for path, digest in args.file:
        read_pinned(Path(path), digest)


def cli(argv):
    parser = Parser(description=__doc__)
    subcommands = parser.add_subparsers(dest="check", required=True)
    pins = subcommands.add_parser("files", help="compare private files against reviewed digests")
    pins.add_argument("--file", nargs=2, metavar=("PATH", "SHA256"), action="append", required=True)
    pins.set_defaults(verify=files)
    frame = subcommands.add_parser("shared-frame", help="compare fresh Docker inspect files")
    frame.add_argument("--onboarding", type=Path, required=True)
    frame.add_argument("--onboarding-cid", required=True)
    frame.add_argument("--adapter", type=Path, required=True)
    frame.add_argument("--adapter-cid", required=True)
    frame.add_argument("--credentials", nargs=2, metavar=("OWNER_TARGET", "ADAPTER_TARGET"),
                       required=True)
    frame.add_argument("--publications", nargs=2, metavar=("OWNER_TARGET", "ADAPTER_TARGET"),
                       required=True)
    frame.set_defaults(verify=shared_frame)
    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = cli(argv)
        args.verify(args)
    except Held as exc:
        print(json.dumps({"state": "HELD", "reason": str(exc)}))
        return 2
    except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError):
        print(json.dumps({"state": "HELD", "reason": "INPUT_UNREADABLE_OR_INVALID"}))
        return 2
    print(json.dumps({"state": "CHECKED", "check": args.check}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
