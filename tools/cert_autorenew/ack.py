"""Local observation shared by the three owners. No saved process votes."""
from datetime import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time

if __package__:
    from .flow import MissingAck
else:
    from flow import MissingAck


class Invalid(MissingAck):
    """Fixed mismatch in the local observation contract."""


class Reload(MissingAck):
    """Running, but the mounted generation has not demonstrably been loaded."""


FRAME = ("[{{json .Id}},{{json .State.Status}},{{json .State.Pid}},"
         "{{json .State.StartedAt}},{{json .Mounts}}]")


def file_stamp(source, mounted, started):
    try:
        host = source.lstat()
    except FileNotFoundError:
        raise Invalid("FILE") from None
    live = mounted.lstat()
    if not stat.S_ISREG(host.st_mode) or source.resolve() != source:
        raise Invalid("FILE")
    if not os.path.samestat(host, live) or (
            started is not None and max(host.st_ctime_ns, host.st_mtime_ns) >= started):
        raise Reload
    return host.st_dev, host.st_ino, host.st_size, host.st_ctime_ns, host.st_mtime_ns


def processes(task, descendants=True):
    """Include actual applications under gates and workers under masters."""
    queue = [task]
    result = []
    while queue:
        path = queue.pop()
        fields = (path/"stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] == "Z":
            continue
        exe = (path/"exe").stat()
        result.append((path.name, int(fields[19]), exe.st_dev, exe.st_ino))
        if not descendants:
            break
        # Threads other than the group leader can fork a worker too.
        for thread in (path/"task").iterdir():
            children = (thread/"children").read_text().split()
            queue.extend(path.parent/pid for pid in children)
    return tuple(sorted(result))


def epoch(raw, cid, files, *, postmaster=False, proc=Path("/proc")):
    """Bound the entire worker generation by the start of container PID 1.

    A full restart replaces all descendants, including draining NGINX workers.
    Use the earlier of the process birth tick and Docker's start timestamp.
    """
    actual, status, pid, stamp, mounts = json.loads(raw)
    if (actual != cid or not re.fullmatch("[a-f0-9]{64}", cid)
            or status != "running" or pid <= 1 or not stamp.endswith("Z")):
        raise MissingAck
    boot = (proc/"sys/kernel/random/boot_id").read_text().strip()
    task = proc/str(pid)
    ticks = int((task/"stat").read_text().rsplit(")", 1)[1].split()[19])
    frequency = os.sysconf("SC_CLK_TCK")
    origin = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    started = min(int(datetime.fromisoformat(stamp).timestamp()*10**9),
                  origin + ticks*10**9//frequency)
    # PostgreSQL forks a backend for each connection, including our own
    # probe. Only the postmaster accepts new connections and reads the pair.
    # It has no client trust here. A fresh SSLRequest must prove its reload.
    cohort = processes(task, descendants=not postmaster)
    if postmaster:
        started = None
    bound = []
    for path, dest in files:
        # Match the most specific mount, including a single-file bind.
        target = PurePosixPath(dest)
        if not target.is_absolute() or ".." in target.parts:
            raise Invalid("MOUNT")
        mount = max((m for m in mounts if target.is_relative_to(m["Destination"])),
                    key=lambda m:len(m["Destination"]), default=None)
        if (not mount or mount["Type"] != "bind" or mount["RW"] is not False
                or Path(mount["Source"])/target.relative_to(mount["Destination"]) != path):
            raise Invalid("MOUNT")
        bound.append(file_stamp(path, task/"root"/str(target.relative_to("/")), started))
    if not boot:
        raise Invalid("PROC")
    if not bound:
        raise Invalid("MOUNT")
    if not cohort:
        raise MissingAck
    return boot, cid, stamp, pid, ticks, cohort, tuple(bound)


def quorum(samples, verify):
    """Bracket all live checks with two full sweeps. Never combine attempts."""
    def collect():
        result = {role: sample() for role, sample in samples.items()}
        if not result or not all(result.values()):
            raise MissingAck
        return result

    before = collect()
    verify()
    after = collect()
    for name in before:
        if before[name] != after[name]:
            raise MissingAck(name)


def confirm(role, sample, verify, restart=None):
    if restart:
        try:
            sample()
        except Reload:
            restart()
    quorum({role: sample}, verify)
