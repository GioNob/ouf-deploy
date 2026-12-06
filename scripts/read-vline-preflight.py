#!/usr/bin/env python3
"""Read-only cross-module checks for the D-119 window."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


SHARED_FRAME = (
    '{"Id":{{json .Id}},"Running":{{json .State.Running}},"User":{{json .Config.User}},'
    '"Pid":{{json .State.Pid}},"StartedAt":{{json .State.StartedAt}},'
    '"RestartCount":{{json .RestartCount}},'
    '"Mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}'
    '{"Type":{{json $m.Type}},"RW":{{json $m.RW}},'
    '"Source":{{json $m.Source}},"Destination":{{json $m.Destination}}}{{end}}],'
    '"Binds":[{{range $i, $m := .HostConfig.Mounts}}{{if $i}},{{end}}'
    '{"Target":{{json $m.Target}},"Source":{{json $m.Source}},'
    '"NonRecursive":{{if $m.BindOptions}}{{json $m.BindOptions.NonRecursive}}{{else}}false{{end}}}'
    '{{end}}]}'
)
GENERATION = ('{"Id":{{json .Id}},"Running":{{json .State.Running}},'
              '"StartedAt":{{json .State.StartedAt}},"Pid":{{json .State.Pid}},'
              '"RestartCount":{{json .RestartCount}}}')
TIMESTAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")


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


def docker(socket, *argv, combine_output=False):
    require(socket.startswith("unix:///") and len(socket) > len("unix:///"), "LOCAL_DOCKER_SOCKET_REQUIRED")
    result = subprocess.run(
        ["docker", "--host", socket, *argv], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT if combine_output else subprocess.DEVNULL,
        timeout=30,
    )
    require(result.returncode == 0, "DOCKER_READ_FAILED")
    return result.stdout


def inspect(socket, cid, template):
    require(re.fullmatch(r"[a-f0-9]{64}", cid), "FULL_CID_REQUIRED")
    frame = json.loads(docker(socket, "container", "inspect", "--format", template, "--", cid))
    require(frame["Id"] == cid, "CONTAINER_ID_DRIFT")
    require(frame["Running"] is True, "CONTAINER_NOT_RUNNING")
    return frame


def matching_bind(frame, target, writable):
    mounts = [mount for mount in frame["Mounts"] if mount["Destination"] == target]
    require(len(mounts) == 1, "SHARED_MOUNT_MISSING_OR_AMBIGUOUS")
    mount = mounts[0]
    require(mount["Type"] == "bind" and mount["RW"] is writable,
            "SHARED_MOUNT_ACCESS_DRIFT")
    return mount["Source"]


def mount_identity(pid, target):
    require(type(pid) is int and pid > 0, "SHARED_MOUNT_PROCESS_UNPROVEN")
    parts = target.split("/")[1:]
    require(all(part and part not in {".", ".."} for part in parts),
            "CANONICAL_MOUNT_TARGET_REQUIRED")
    flags = os.O_PATH | os.O_DIRECTORY
    with ExitStack() as stack:
        directory = os.open(f"/proc/{pid}/root", flags)
        stack.callback(os.close, directory)
        for part in parts:
            directory = os.open(part, flags | os.O_NOFOLLOW, dir_fd=directory)
            stack.callback(os.close, directory)
        info = os.fstat(directory)
    return info.st_dev, info.st_ino


def shared_frame(args):
    onboarding = inspect(args.docker_socket, args.onboarding_cid, SHARED_FRAME)
    adapter = inspect(args.docker_socket, args.adapter_cid, SHARED_FRAME)
    require(onboarding["Id"] != adapter["Id"], "SHARED_FRAME_SAME_CONTAINER")
    users = [frame["User"].partition(":")[0] for frame in (onboarding, adapter)]
    require(all(re.fullmatch(r"[1-9][0-9]*", user) for user in users) and users[0] == users[1],
            "SHARED_FRAME_UID_UNPROVEN")
    sources = []
    identities = []
    for owner_target, adapter_target in (args.credentials, args.publications):
        require(all(target.startswith("/") for target in (owner_target, adapter_target)),
                "ABSOLUTE_MOUNT_TARGET_REQUIRED")
        source = matching_bind(onboarding, owner_target, True)
        require(source == matching_bind(adapter, adapter_target, False),
                "SHARED_MOUNT_SOURCE_DRIFT")
        binds = adapter["Binds"]
        require(any(bind["Target"] == adapter_target and bind["Source"] == source
                    and bind["NonRecursive"] is True for bind in binds),
                "ADAPTER_BIND_NONRECURSIVE_UNPROVEN")
        identity = mount_identity(onboarding["Pid"], owner_target)
        require(identity == mount_identity(adapter["Pid"], adapter_target),
                "SHARED_MOUNT_IDENTITY_DRIFT")
        sources.append(source)
        identities.append(identity)
    require(sources[0] != sources[1] and identities[0] != identities[1],
            "SHARED_DIRECTORIES_NOT_DISTINCT")
    for frame in (onboarding, adapter):
        require(inspect(args.docker_socket, frame["Id"], SHARED_FRAME) == frame,
                "SHARED_FRAME_GENERATION_DRIFT")


def files(args):
    for path, digest in args.file:
        read_pinned(Path(path), digest)


def timestamp(value):
    match = TIMESTAMP.fullmatch(value)
    return (match[1], (match[2] or "").ljust(9, "0")) if match else None


def java_started(args):
    start = timestamp(args.started_at)
    require(start and start[0][:4] != "0001", "START_GENERATION_REQUIRED")
    generation = inspect(args.docker_socket, args.cid, GENERATION)
    require(timestamp(generation["StartedAt"]) == start and generation["Pid"] > 0,
            "START_GENERATION_DRIFT")
    require(re.fullmatch(r"[A-Za-z0-9_.$]+", args.application), "JAVA_APPLICATION_REQUIRED")
    marker = re.compile(rb"\bStarted " + re.escape(args.application.encode("ascii"))
                        + rb" in \d+(?:\.\d+)? seconds\b")
    logs = docker(args.docker_socket, "container", "logs", "--since", args.started_at,
                  "--timestamps", "--", args.cid, combine_output=True)
    require(inspect(args.docker_socket, args.cid, GENERATION) == generation, "START_GENERATION_DRIFT")
    for line in logs.splitlines():
        logged_at, _, message = line.partition(b" ")
        observed = timestamp(logged_at.decode("ascii", errors="replace"))
        if observed and observed >= start and marker.search(message):
            return
    raise Held("JAVA_STARTED_UNPROVEN")


def return_access(args):
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    require(command and command[0].startswith("/"), "EXACT_RETURN_COMMAND_REQUIRED")
    result = subprocess.run(["sudo", "-n", "-l", "--", *command], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    require(result.returncode == 0, "RETURN_COMMAND_NOT_AUTHORIZED")


def cli(argv):
    parser = Parser(description=__doc__)
    subcommands = parser.add_subparsers(dest="check", required=True)
    pins = subcommands.add_parser("files", help="compare private files against reviewed digests")
    pins.add_argument("--file", nargs=2, metavar=("PATH", "SHA256"), action="append", required=True)
    pins.set_defaults(verify=files)
    frame = subcommands.add_parser("shared-frame", help="compare selected live Docker fields")
    frame.add_argument("--docker-socket", required=True)
    frame.add_argument("--onboarding-cid", required=True)
    frame.add_argument("--adapter-cid", required=True)
    frame.add_argument("--credentials", nargs=2, metavar=("OWNER_TARGET", "ADAPTER_TARGET"),
                       required=True)
    frame.add_argument("--publications", nargs=2, metavar=("OWNER_TARGET", "ADAPTER_TARGET"),
                       required=True)
    frame.set_defaults(verify=shared_frame)
    java = subcommands.add_parser("java-started", help="verify Spring startup for an observed generation")
    java.add_argument("--docker-socket", required=True)
    java.add_argument("--cid", required=True)
    java.add_argument("--started-at", required=True)
    java.add_argument("--application", required=True)
    java.set_defaults(verify=java_started)
    access = subcommands.add_parser("return-access", help="check sudo policy for the exact return argv")
    access.add_argument("command", nargs=argparse.REMAINDER)
    access.set_defaults(verify=return_access)
    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = cli(argv)
        args.verify(args)
    except Held as exc:
        print(json.dumps({"state": "HELD", "reason": str(exc)}))
        return 2
    except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError, subprocess.TimeoutExpired):
        print(json.dumps({"state": "HELD", "reason": "INPUT_UNREADABLE_OR_INVALID"}))
        return 2
    print(json.dumps({"state": "CHECKED", "check": args.check}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
