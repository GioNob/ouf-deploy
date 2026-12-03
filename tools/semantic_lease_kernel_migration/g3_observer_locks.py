"""Read-only flock custody and handoff from reconcile to its observer."""
from contextlib import ExitStack, contextmanager
import errno
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time

from . import boot_dispatcher as boot

HANDOFF = 'OUF_G3_OBSERVER_LOCK_FDS'
DENIED = 'G3_OBSERVER_LOCK_UNPROVEN'
OBSERVATION = 'G3_RECONCILE_OBSERVATION'
MAX_OUTPUT = 4096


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


@contextmanager
def pinned_launcher(binding):
    import fcntl

    path = boot.safe(binding['path'])
    boot.ancestors(path)
    with ExitStack() as stack:
        source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stack.callback(os.close, source)
        info = os.fstat(source)
        limit = MAX_LAUNCHER_BYTES
        boot.need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                  and info.st_nlink == 1 and not info.st_mode & 0o022 and info.st_mode & 0o111
                  and 0 < info.st_size <= limit, 'ROOT_EXECUTABLE_REQUIRED')
        with os.fdopen(source, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        boot.need(len(raw) == info.st_size and boot.sha(raw) == binding['sha256'], 'EXECUTABLE_HASH_CHANGED')

        # A sealed in-memory copy prevents both replacement and in-place edits
        # from changing the bytes used by exec or by a shebang interpreter.
        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        try:
            fd = os.memfd_create('ouf-g3-observer', flags | getattr(os, 'MFD_EXEC', 0x0010))
        except OSError as error:
            if error.errno != errno.EINVAL:  # Older kernels have implicit MFD_EXEC.
                raise
            fd = os.memfd_create('ouf-g3-observer', flags)
        stack.callback(os.close, fd)
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
        os.fchmod(fd, 0o500)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        yield str(path), fd


def read_output(process, deadline, limit=MAX_OUTPUT, reason=OBSERVATION):
    raw = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            boot.need(remaining > 0 and selector.select(remaining), reason)
            chunk = os.read(process.stdout.fileno(), limit + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
            boot.need(len(raw) <= limit, reason)
    boot.need(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, reason)
    return bytes(raw)


def invoke(binding, head, fds):
    with approved_launcher(binding) as (binary, launcher_fd, python_fd):
        try:
            raw = launch(binary, launcher_fd, head, fds, python_fd=python_fd)
            return boot.document(raw)
        finally:
            boot.executable(binding['path'], binding['sha256'])


def launch(binary, launcher_fd, head, fds, *, python_fd=None):
    deadline = time.monotonic() + 90
    process = subprocess.Popen([binary, 'observe', head], executable=f'/proc/self/fd/{launcher_fd}',
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               pass_fds=(*fds, launcher_fd, *((python_fd,) if python_fd is not None else ())),
                               start_new_session=True,
                               env=launcher_environment(fds, python_fd))
    try:
        return read_output(process, deadline)
    except subprocess.TimeoutExpired:
        raise ValueError(OBSERVATION) from None
    finally:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.stdout.close()
        process.wait()


MAX_LAUNCHER_BYTES = 32 * 1024 * 1024


@contextmanager
def approved_launcher(binding):
    from .site_composer import pinned_python

    with pinned_launcher(binding) as (binary, launcher_fd), pinned_python(launcher_fd) as python_fd:
        yield binary, launcher_fd, python_fd


def launcher_environment(fds, python_fd):
    from .site_composer import OBSERVER_PYTHON_FD

    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', HANDOFF: ','.join(map(str, fds))}
    if python_fd is not None:
        env[OBSERVER_PYTHON_FD] = str(python_fd)
    return env
