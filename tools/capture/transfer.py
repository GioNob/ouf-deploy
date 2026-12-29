"""Same ciphertext and final manifest on every transport. Only the source can retire a run."""
import json
from pathlib import Path
import re
import shutil
import subprocess

from .apply import sync_dir
from .contract import Held, MIB, digest_file, read_json, registry, require
from .verify import check_manifest, verify

OPTIONS = ["-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oForwardAgent=no"]


def cleanup(host, cfg, digest, manifest_hash):
    folder = Path(cfg["outputDir"])
    s = cfg["survey"]
    with host.lock(folder):
        path = folder / "manifest.json"
        if not any(folder.iterdir()):
            return
        require(s["destination"]["mode"] in ("pull", "ssh") and not path.is_symlink() and
                digest_file(path) == manifest_hash, "DESTINATION_NOT_VERIFIED")
        doc = read_json(path)
        require(doc["planSha256"] == digest and doc["run"] == s["run"] == folder.name, "OWNER_CHANGED")
        verify(folder, registry())
        owned = {folder / (name + ".age") for name in doc["archives"]}
        require(set(folder.iterdir()) == owned | {path}, "FOREIGN_FILE")
        for item in owned:
            item.unlink()
        path.unlink()
        sync_dir(folder)


def safe(value):
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", value) and ".." not in Path(value).parts, "SSH_PATH")
    return value


def peer(dest):
    name = dest["host"]
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", name), "SSH_HOST")
    return name


def execute(args):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ssh(dest, *args):
    return execute(["ssh", *OPTIONS, peer(dest), *args]).decode().strip()


def remote(dest, mode, *args):
    try:
        return ssh(dest, "OUF_CAPTURE_PROFILE="+safe(dest["profile"]),
                   "OUF_PYTHON="+safe(dest["python"]), "bash", safe(dest["launcher"]), mode, *args)
    except subprocess.CalledProcessError as error:
        if mode in ("status", "apply"):
            try:
                result = json.loads(error.output)
            except (TypeError, ValueError):
                result = {}
            if (isinstance(result, dict) and result.get("status") == "HELD" and
                    str(result.get("reason")).startswith("Piano cambiato o bloccato\n")):
                raise Held(result["reason"]) from None
        raise


def pull(profile, mode, digest=None):
    cfg = read_json(profile)
    s = cfg["survey"]
    dest = s["destination"]
    require(dest["mode"] == "pull", "PULL_PROFILE")
    if mode == "fetch":
        status = json.loads(remote(dest, "published"))
        require(status["status"] == "COMPLETE", "REMOTE_STATE")
        digest = status["planSha256"]
        s["run"], cfg["outputDir"] = status["run"], status["outputDir"]
    require(dest["mode"] == "pull" and re.fullmatch("[0-9a-f]{32}", s["run"]), "PULL_PROFILE")
    if mode != "plan":
        require(dest["identity"] and dest["age"], "IDENTITY_REQUIRED")
    root = Path(dest["folder"])
    folder = root / s["run"]
    source = safe(cfg["outputDir"])
    require(source.rsplit("/", 1)[-1] == s["run"], "RUN_PATH")
    if mode == "verify":
        require(read_json(folder / "manifest.json")["run"] == s["run"], "OTHER_RUN")
        with_report = verify(folder, registry(), dest["identity"], dest["age"])
        return dict(status="VERIFIED", archives=with_report)
    if mode == "plan":
        try:
            return remote(dest, "plan")
        except subprocess.CalledProcessError as error:
            # A held plan deliberately exits 1. Keep its redacted inventory visible.
            message = error.output.decode(errors="replace").strip()
            if message.startswith("Solo sul server"):
                raise Held(message) from None
            raise
    require(re.fullmatch("[0-9a-f]{64}", digest or ""), "PLAN_DIGEST")
    require(root.is_dir() and not folder.is_symlink() and
            not getattr(folder, "is_junction", lambda: False)(), "DESTINATION")
    folder.mkdir(mode=0o700, exist_ok=True)
    target = folder / "manifest.json"
    if target.exists():
        doc = read_json(target)
        require(doc["run"] == s["run"] and doc["planSha256"] == digest, "OTHER_RUN")
        verify(folder, registry(), dest["identity"], dest["age"])
        if mode == "fetch":
            require(digest_file(target) == status["manifestSha256"], "SCP_MANIFEST")
        else:
            remote(dest, "retire", digest, digest_file(target))
        return dict(status="VERIFIED", planSha256=digest)
    if mode != "fetch":
        status = json.loads(remote(dest, "status", digest))
    floor = cfg["minFreeMiB"] * MIB
    if status["status"] != "COMPLETE":
        require(shutil.disk_usage(folder).free >= floor + status["estimatedBytes"], "DESTINATION_SPACE")
        status = json.loads(remote(dest, "apply", digest))
    require(status["status"] == "COMPLETE" and status["planSha256"] == digest, "REMOTE_STATE")

    def get(name, expected):
        path = folder / name
        tmp = folder / (name + ".part")
        require(not tmp.is_symlink() and not path.is_symlink(), "UNSAFE_DESTINATION")
        if not path.exists():
            if tmp.exists():
                require(tmp.stat().st_nlink == 1, "UNSAFE_DESTINATION")
                tmp.unlink()
            execute(["scp", *OPTIONS, peer(dest)+":"+source+"/"+name, str(tmp)])
            require(digest_file(tmp) == expected, "SCP_MISMATCH")
            tmp.replace(path)
        require(digest_file(path) == expected, "SCP_MISMATCH")

    # Stage manifest separately until every member has arrived.
    manifest = folder / "manifest.json.part"
    require(not manifest.is_symlink(), "UNSAFE_DESTINATION")
    manifest.unlink(missing_ok=True)
    execute(["scp", *OPTIONS, peer(dest)+":"+source+"/manifest.json", str(manifest)])
    require(digest_file(manifest) == status["manifestSha256"], "SCP_MANIFEST")
    doc = read_json(manifest)
    check_manifest(doc, registry())
    require(doc["planSha256"] == digest and doc["run"] == s["run"], "OTHER_RUN")
    todo = sum(r["cipherBytes"] for k, r in doc["archives"].items() if not (folder / (k+".age")).exists())
    require(shutil.disk_usage(folder).free >= floor + todo, "DESTINATION_SPACE")
    for key, row in doc["archives"].items():
        get(key+".age", row["cipherSha256"])
    manifest.replace(target)
    checked = verify(folder, registry(), dest["identity"], dest["age"])
    if mode != "fetch":
        remote(dest, "retire", digest, digest_file(target))
    return dict(status="VERIFIED", planSha256=digest, archives=checked)


def preflight(cfg, size):
    dest = cfg["survey"]["destination"]
    root = safe(dest["folder"])
    line = ssh(dest, "set -eu; cd", root, "; df -Pk . | tail -1")
    require(int(line.split()[3]) * 1024 >= cfg["minFreeMiB"] * MIB + size, "DESTINATION_SPACE")


def push(cfg, doc):
    s = cfg["survey"]
    dest = s["destination"]
    folder = Path(cfg["outputDir"])
    root = safe(dest["folder"])
    path = root + "/" + s["run"]
    # POSIX host, private pre-existing destination root.
    result = ssh(dest, "set -eu; umask 077; cd", root,
                 "; test ! -L", s["run"], "; mkdir -p", s["run"], "; cd", s["run"],
                 "; test $(stat -c %a .) = 700; df -Pk . | tail -1")
    free = int(result.split()[3]) * 1024
    expected = {k+".age": v["cipherSha256"] for k, v in doc["archives"].items()}
    expected["manifest.json"] = digest_file(folder / "manifest.json")
    pending = {}
    for name, digest in expected.items():
        remote_path = path + "/" + name
        present = ssh(dest, f"set -eu; test ! -L {remote_path}; "
                      f"if test -e {remote_path}; then sha256sum {remote_path}; else echo absent; fi")
        if present == "absent":
            pending[name] = digest
        else:
            require(present.split()[0] == digest, "REMOTE_COLLISION")
    require(free >= cfg["minFreeMiB"] * MIB + sum((folder / k).stat().st_size for k in pending),
            "DESTINATION_SPACE")
    for name, digest in pending.items():
        target = path + "/" + name
        tmp = target + ".part"
        ssh(dest, f"set -eu; test ! -L {tmp}; test ! -e {tmp} || test $(stat -c %h {tmp}) = 1")
        execute(["scp", *OPTIONS, str(folder / name), peer(dest)+":"+tmp])
        ssh(dest, f"set -eu; test $(sha256sum {tmp} | cut -d' ' -f1) = {digest}; "
                  f"mv -n {tmp} {target}; test ! -e {tmp}")
    for name, digest in expected.items():
        require(ssh(dest, "sha256sum", path+"/"+name).split()[0] == digest, "DESTINATION_MISMATCH")
    return expected["manifest.json"]
