"""Read-only flock custody and handoff from reconcile to its observer."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from . import boot_dispatcher as boot

HANDOFF = 'OUF_G3_OBSERVER_LOCK_FDS'
DENIED = 'G3_OBSERVER_LOCK_UNPROVEN'


def layout(owner, guard=None):
    paths = owner['operationLockFiles']
    boot.need(type(paths) is list and len(paths) == 2 and len(set(paths)) == 2, DENIED)
    common = Path(owner['commonLockFile'])
    guard = Path(guard) if guard is not None else common
    entries = [(Path(path), False) for path in sorted(paths)]
    entries.extend(((Path(owner['authorizationDirectory']), True), (guard, False)))
    if common != guard:
        entries.append((common, False))
    boot.need(len({path for path, _ in entries}) == len(entries), DENIED)
    return entries


def identity(path, fd, directory):
    boot.ancestors(path)
    info, actual = os.fstat(fd), path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    boot.need(os.path.samestat(info, actual) and kind(info.st_mode)
              and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600)
              and info.st_uid == info.st_gid == 0
              and (directory or info.st_nlink == 1 and info.st_size == 0), DENIED)
    return info


def confirm(entries, fds):
    boot.need(len(fds) == len(entries) and len(set(fds)) == len(fds), DENIED)
    inodes = set()
    for (path, directory), fd in zip(entries, fds):
        info = identity(path, fd, directory)
        inodes.add((info.st_dev, info.st_ino))
        lines = Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii').splitlines()
        records = [line.split()[2:] for line in lines if line.startswith('lock:')]
        boot.need(len(records) == 1, DENIED)
        kind, scope, mode, _, device, start, end = records[0]
        major, minor, inode = device.split(':')
        boot.need((kind, scope, mode, start, end) == ('FLOCK', 'ADVISORY', 'WRITE', '0', 'EOF')
                  and (int(major, 16), int(minor, 16), int(inode)) ==
                  (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino), DENIED)
    boot.need(len(inodes) == len(entries), DENIED)


@contextmanager
def held(entries, inherited=None):
    import fcntl

    with ExitStack() as stack:
        if inherited is None:
            fds = []
            for path, directory in entries:
                boot.ancestors(path)
                flags = os.O_DIRECTORY if directory else 0
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | flags)
                stack.callback(os.close, fd)
                identity(path, fd, directory)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fds.append(fd)
        else:
            boot.need(re.fullmatch(r'[0-9]{1,9}(?:,[0-9]{1,9}){3,4}', inherited), DENIED)
            fds = [int(value) for value in inherited.split(',')]
            boot.need(all(fd >= 3 for fd in fds), DENIED)
        confirm(entries, fds)
        yield tuple(fds)
        confirm(entries, fds)


def invoke(binding, head, fds):
    binary = boot.executable(binding['path'], binding['sha256'])
    try:
        with tempfile.TemporaryFile() as output:
            try:
                result = subprocess.run([binary, 'observe', head], stdin=subprocess.DEVNULL,
                                        stdout=output, stderr=subprocess.DEVNULL, timeout=90, pass_fds=fds,
                                        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C',
                                             HANDOFF: ','.join(map(str, fds))})
            except subprocess.TimeoutExpired:
                raise ValueError('G3_RECONCILE_OBSERVATION') from None
            output.seek(0)
            raw = output.read(4097)
        boot.need(result.returncode == 0 and len(raw) <= 4096, 'G3_RECONCILE_OBSERVATION')
        return boot.document(raw)
    finally:
        boot.executable(binding['path'], binding['sha256'])
