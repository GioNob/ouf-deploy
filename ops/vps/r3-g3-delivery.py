"""Publish the g3 source closure from an approved local Git commit."""
import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory


SCHEMA = "ouf.r3-g3-delivery/v1"
MANIFEST = "delivery-manifest.json"
SOURCES = Path(__file__).with_suffix(".sources")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(repo, *args, data=None):
    # Keep Git offline and independent of the caller's GIT_DIR, config and replace refs.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    result = subprocess.run(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
        env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    require(result.returncode == 0, "R3_G3_DELIVERY_GIT")
    return result.stdout


def lf(raw):
    return b"\r" not in raw and b"\0" not in raw and (not raw or raw.endswith(b"\n"))


def source_paths():
    raw = SOURCES.read_bytes()
    require(lf(raw), "R3_G3_DELIVERY_SOURCE_LIST")
    paths = raw.decode("ascii").splitlines()
    require(paths and paths == sorted(set(paths)) and all(
        re.fullmatch(r"(?:scripts|tools)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py", path)
        for path in paths
    ), "R3_G3_DELIVERY_SOURCE_LIST")
    return paths


def check_checkout(repo, pin):
    require(re.fullmatch(r"[a-f0-9]{40}", pin) and pin != "0" * 40, "R3_G3_DELIVERY_PIN")
    top = os.fsdecode(git(repo, "rev-parse", "--show-toplevel").rstrip(b"\n"))
    require(Path(top).resolve() == repo, "R3_G3_DELIVERY_CHECKOUT_ROOT")
    require(git(repo, "rev-parse", "--verify", "HEAD").strip() == pin.encode("ascii"),
            "R3_G3_DELIVERY_PIN")
    entries = git(repo, "ls-files", "-v", "--stage", "-z").split(b"\0")[:-1]
    require(all(entry.startswith(b"H ") for entry in entries), "R3_G3_DELIVERY_DIRTY")
    require(not git(repo, "diff-index", "--cached", "--raw", "-z", "--ignore-submodules=none", pin, "--"),
            "R3_G3_DELIVERY_DIRTY")
    require(not git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"),
            "R3_G3_DELIVERY_DIRTY")
    return entries


def check_worktree(repo, entries):
    # Git status can trust cached metadata or normalize the worktree through filters.
    for entry in entries:
        fields, name = entry.split(b"\t", 1)
        _, mode, oid, _ = fields.split()
        path = repo / os.fsdecode(name)
        require(path.parent.resolve(strict=True) == path.parent, "R3_G3_DELIVERY_DIRTY")
        info = path.lstat()
        if mode == b"120000":
            require(stat.S_ISLNK(info.st_mode), "R3_G3_DELIVERY_DIRTY")
            target = os.fsencode(os.readlink(path))
            digest = hashlib.sha1(f"blob {len(target)}\0".encode("ascii") + target)
        else:
            require(mode in (b"100644", b"100755") and stat.S_ISREG(info.st_mode), "R3_G3_DELIVERY_DIRTY")
            if os.name == "posix":
                require(bool(info.st_mode & stat.S_IXUSR) == (mode == b"100755"), "R3_G3_DELIVERY_DIRTY")
            digest = hashlib.sha1(f"blob {info.st_size}\0".encode("ascii"))
            with path.open("rb") as file:
                hashlib.file_digest(file, lambda: digest)
        require(digest.hexdigest().encode("ascii") == oid, "R3_G3_DELIVERY_DIRTY")


def commit_sources(repo, pin, paths):
    entries = git(repo, "ls-tree", "-r", "-z", pin, "--", *paths)
    blobs = {}
    for entry in entries.split(b"\0")[:-1]:
        fields, name = entry.split(b"\t", 1)
        mode, kind, oid = fields.split()
        require(mode in (b"100644", b"100755") and kind == b"blob", "R3_G3_DELIVERY_SOURCE_TYPE")
        blobs[name.decode("ascii")] = oid.decode("ascii")
    require(set(blobs) == set(paths), "R3_G3_DELIVERY_SOURCE_MISSING")

    batch = io.BytesIO(git(repo, "cat-file", "--batch",
                           data="".join(blobs[name] + "\n" for name in paths).encode("ascii")))
    sources = {}
    for name in paths:
        header = batch.readline().split()
        require(len(header) == 3 and header[:2] == [blobs[name].encode("ascii"), b"blob"],
                "R3_G3_DELIVERY_GIT")
        raw = batch.read(int(header[2]))
        require(batch.read(1) == b"\n", "R3_G3_DELIVERY_GIT")
        require(lf(raw), "R3_G3_DELIVERY_NON_LF_BLOB")
        sources[name] = raw
    return sources


def pinned_sources(repo, pin, paths):
    entries = check_checkout(repo, pin)
    sources = commit_sources(repo, pin, paths)
    for name, raw in sources.items():
        checkout = repo / name
        require(checkout.resolve(strict=True) == checkout and stat.S_ISREG(checkout.lstat().st_mode),
                "R3_G3_DELIVERY_SOURCE_TYPE")
        local = checkout.read_bytes()
        require(lf(local), "R3_G3_DELIVERY_NON_LF_CHECKOUT")
        require(local == raw, "R3_G3_DELIVERY_SOURCE_DRIFT")
    check_worktree(repo, entries)
    check_checkout(repo, pin)
    return sources


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def manifest(pin, sources):
    return canonical({"schema": SCHEMA, "commit": pin, "files": [
        {"path": name, "sha256": sha256(raw)} for name, raw in sorted(sources.items())
    ]})


def checkout_root(path):
    path = Path.cwd() / path
    for component in (*reversed(path.parents), path):
        require(stat.S_ISDIR(component.lstat().st_mode), "R3_G3_DELIVERY_CHECKOUT_ROOT")
    return path.resolve(strict=True)


def protected_directory(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "R3_G3_DELIVERY_DESTINATION")
    for parent in (*reversed(path.parents), path):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "R3_G3_DELIVERY_DESTINATION")


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked_directory(path):
    import fcntl

    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def directories(tree, files):
    return {tree, *(parent for name in files for parent in (tree / name).parents if tree in parent.parents)}


def verify_tree(tree, files):
    folders = directories(tree, files)
    expected = folders | {tree / name for name in files}
    for folder in sorted(folders, key=lambda path: len(path.parts)):
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_uid == info.st_gid == 0, "R3_G3_DELIVERY_EXISTING_DRIFT")
        require(all(entry in expected for entry in folder.iterdir()), "R3_G3_DELIVERY_EXISTING_DRIFT")
    for name, raw in files.items():
        file = tree / name
        info = file.lstat()
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and file.read_bytes() == raw, "R3_G3_DELIVERY_EXISTING_DRIFT")


def publish(parent, pin, files):
    target = parent / pin
    with locked_directory(parent):
        if target.exists() or target.is_symlink():
            verify_tree(target, files)
            fsync_directory(parent)
            return target

        with TemporaryDirectory(prefix=".r3-g3-stage-", dir=parent) as temporary:
            tree = Path(temporary) / pin
            folders = sorted(directories(tree, files), key=lambda path: len(path.parts))
            for folder in folders:
                folder.mkdir(mode=0o700)
                shutil.chown(folder, user=0, group=0)
                folder.chmod(0o700)
            for name, raw in files.items():
                with (tree / name).open("xb") as file:
                    shutil.chown(file.name, user=0, group=0)
                    os.fchmod(file.fileno(), 0o600)
                    file.write(raw)
                    file.flush()
                    os.fsync(file.fileno())
            for folder in reversed(folders):
                fsync_directory(folder)
            os.rename(tree, target)
            fsync_directory(parent)
    return target


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--repo", type=Path, required=True)
    cli.add_argument("--commit", required=True, help="full operator-approved Git commit")
    cli.add_argument("--destination", type=Path, required=True, help="existing protected parent directory")
    args = cli.parse_args(argv)
    try:
        require(os.name == "posix" and os.geteuid() == 0, "R3_G3_DELIVERY_ROOT_REQUIRED")
        os.umask(0o077)
        protected_directory(args.destination)
        repo = checkout_root(args.repo)
        require(repo not in (args.destination, *args.destination.parents),
                "R3_G3_DELIVERY_DESTINATION_INSIDE_CHECKOUT")
        files = pinned_sources(repo, args.commit, source_paths())
        raw = manifest(args.commit, files)
        delivery = publish(args.destination, args.commit, {**files, MANIFEST: raw})
    except (OSError, ValueError) as exc:
        code = str(exc) if isinstance(exc, ValueError) and str(exc).isidentifier() else "R3_G3_DELIVERY_IO"
        cli.exit(1, code + "\n")
    print(canonical({"delivery": str(delivery), "deliveryManifest": {
        "path": str(delivery / MANIFEST), "sha256": sha256(raw),
    }}).decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
