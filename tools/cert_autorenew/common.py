import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path
from time import monotonic


def overlap_time(now):
    """Time source for the three overlap deadlines, independent of TLS validity."""
    return now


class Held(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Held(reason)


def reason(error):
    return str(error) if isinstance(error, Held) else type(error).__name__


def valid_code(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{2,79}", value) is not None


def storage_reason(error):
    # Never serialize an exception message, command or stderr. Held labels
    # are supplied by the checks, including three fixed lowercase role names.
    code = getattr(error, "storage_check", None)
    if valid_code(code):
        return code
    if isinstance(error, Held):
        label = str(error).upper()
        if valid_code(label):
            return label
    if isinstance(error, KeyboardInterrupt):
        return "STORAGE_INTERRUPTED"
    if isinstance(error, OSError):
        return "STORAGE_FILE_IO"
    return "STORAGE_CYCLE"


def inode(info):
    return info.st_dev, info.st_ino


def regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode), "REGULAR_FILE_REQUIRED")
    return info


def canonical(path):
    need(path.resolve() == path, "CANONICAL_PATH_REQUIRED")
    return path


def file(path):
    regular(canonical(path))
    return path


def binary(path):
    path = Path(path)
    try:
        regular(canonical(path))
        need(os.access(path, os.X_OK), "NOT_EXECUTABLE")
    except (OSError, Held):
        raise Held("INVALID_BINARY_" + path.name) from None
    return path


def sha(path):
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(label, *args, data=b"", timeout=30, check=True, deadline=None):
    if deadline is not None:
        timeout = min(timeout, deadline - monotonic())
        need(timeout > 0, "STARTUP_PROBE_DEADLINE")
    try:
        result = subprocess.run(
            args, input=data, capture_output=True, timeout=timeout,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/root"},
        )
    except subprocess.TimeoutExpired:
        if not check:
            return subprocess.CompletedProcess(args, 124, b"", b"")
        raise Held(label + "_TIMEOUT") from None
    except OSError:
        raise Held(label + "_EXEC") from None
    if check and result.returncode:
        raise Held(f"{label}_EXIT_{result.returncode}")
    return result


def docker(label, *args, **kwargs):
    return run(label, binary("/usr/bin/docker"), "--host", "unix:///var/run/docker.sock",
               *args, **kwargs)


def ssl(label, *args, **kwargs):
    return run(label, binary("/usr/bin/openssl"), *args, **kwargs)


def private_dir(path):
    info = canonical(path).lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
         and stat.S_IMODE(info.st_mode) == 0o700, "INVALID_WINDOW_CUSTODY")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
