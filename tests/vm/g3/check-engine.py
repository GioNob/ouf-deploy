#!/usr/bin/env python3
"""Verify the guest services and the Unix listeners before exercising a case."""

import json
import re
import subprocess
import sys
from pathlib import Path


DOCKER_SOCKET = "/var/run/docker.sock"
CONTAINERD_SOCKET = "/run/containerd/containerd.sock"
PROC = Path("/proc")


class Held(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Held(reason)


def command(*argv):
    return subprocess.check_output(argv, text=True, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=10).strip()


def main_pid(unit):
    fields = dict(line.split("=", 1) for line in command(
        "systemctl", "show", unit, "-p", "ActiveState", "-p", "MainPID"
    ).splitlines())
    pid = int(fields["MainPID"])
    require(fields["ActiveState"] == "active" and pid > 1, "G3_ENGINE_UNIT_NOT_ACTIVE")
    return pid


def uses_socket(pid, option, address):
    argv = (PROC / str(pid) / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
    return f"{option}={address}" in argv or (option, address) in zip(argv, argv[1:])


def owns_listener(listeners, socket, pid):
    expected = Path(socket).resolve()
    return any(len(fields) > 5 and fields[1] == "LISTEN"
               and Path(fields[4]).resolve() == expected
               and re.search(rf"\bpid={pid},", fields[-1])
               for fields in (line.split(maxsplit=8) for line in listeners.splitlines()))


def observe():
    docker_pid = main_pid("docker.service")
    containerd_pid = main_pid("containerd.service")
    require(uses_socket(docker_pid, "--containerd", CONTAINERD_SOCKET)
            and uses_socket(containerd_pid, "--address", CONTAINERD_SOCKET),
            "G3_CONTAINERD_SOCKET_BINDING")
    listeners = command("ss", "-H", "-x", "-l", "-n", "-p")
    require(owns_listener(listeners, DOCKER_SOCKET, docker_pid)
            and owns_listener(listeners, CONTAINERD_SOCKET, containerd_pid),
            "G3_ENGINE_SOCKET_OWNER")
    docker = command("docker", "--host", "unix://" + DOCKER_SOCKET,
                     "version", "--format", "{{.Server.Version}}")
    containerd = command(str(PROC / str(containerd_pid) / "exe"), "--version").split()[2].removeprefix("v")
    require(docker == "29.8.1" and containerd == "2.3.5", "G3_ENGINE_VERSION_DRIFT")
    require(docker_pid == main_pid("docker.service") and containerd_pid == main_pid("containerd.service"),
            "G3_ENGINE_GENERATION_DRIFT")
    return {"state": "CHECKED", "bootId": (PROC / "sys/kernel/random/boot_id").read_text().strip(),
            "docker": docker, "dockerPid": docker_pid, "dockerSocket": DOCKER_SOCKET,
            "containerd": containerd, "containerdPid": containerd_pid, "containerdSocket": CONTAINERD_SOCKET}


def main():
    try:
        print(json.dumps(observe()))
    except (Held, OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError) as exc:
        reason = str(exc) if isinstance(exc, Held) else "G3_ENGINE_OBSERVATION_UNPROVEN"
        print(json.dumps({"state": "HELD", "reason": reason}))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
