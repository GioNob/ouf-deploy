"""Read installed g2 bindings and publish only the private g3 review inputs."""
import argparse
from contextlib import contextmanager, ExitStack
import ctypes
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from tools.semantic_provider_operation import authorization as A
from tools.semantic_provider_r3 import install_common as R3
from . import boot_dispatcher as B, g3_contract as G, g3_journal as J
from .native import Native, POINTER, covered

ROLES = ("adapter", "southbound")
HEX = re.compile(r"[0-9a-f]{64}")
GUARD = "ouf-semantic-boot-guard.service"
CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
PROTECT_SYSTEM_PATHS = {
    "no": "",
    "yes": "/usr /boot /efi",
    "full": "/usr /boot /efi /etc",
    "strict": "/",
}


def binding(path, digest):
    B.need(type(digest) is str and HEX.fullmatch(digest), "SHA256_REQUIRED")
    return {"path": str(B.safe(path)), "sha256": digest}


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def verified_file(path, *, executable=False, expected=None, limit=None, snapshot_name=None):
    """Keep the source open and optionally copy the bytes as they are hashed."""
    path = B.safe(path)
    B.ancestors(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream, ExitStack() as stack:
        before = os.fstat(stream.fileno())
        B.need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
               and before.st_nlink == 1 and not before.st_mode & 0o022
               and (not executable or before.st_mode & 0o111)
               and 0 < before.st_size <= file_size_limit(executable, limit), "BOUND_FILE_CUSTODY_REQUIRED")
        digest, pinned = hash_bound(stream, before.st_size, snapshot_name, stack)
        B.need(expected is None or digest == expected, "BOUND_FILE_HASH_CHANGED")
        B.need(identity(before) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
               "BOUND_FILE_CHANGED")
        yield pinned, digest
        B.need(identity(before) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
               "BOUND_FILE_CHANGED")


def file_hash(path, *, executable=False):
    with verified_file(path, executable=executable) as (_, digest):
        return digest


class Reads:
    def __init__(self):
        self.files = {}

    def record(self, path, digest, kind, expected):
        path = str(B.safe(path))
        value = binding(path, digest)
        B.need(expected is None or digest == expected, "BOUND_FILE_HASH_CHANGED")
        B.need(self.files.setdefault((path, kind), digest) == digest, "BOUND_FILE_CHANGED")
        return value

    def private(self, path, expected=None):
        raw = B.private(path, expected)
        return self.record(path, B.sha(raw), "private", expected), raw

    def file(self, path, expected=None, *, executable=False):
        return self.record(path, file_hash(path, executable=executable),
                           "executable" if executable else "file", expected)

    def verify(self):
        for (path, kind), digest in self.files.items():
            if kind == "private":
                B.private(path, digest)
            else:
                verify_file_binding(path, kind, digest)


def directory(path):
    path = B.safe(path)
    B.ancestors(path / ".custody")
    return path


def head_candidate(reads, chain):
    sequence = A.inventory(chain)
    B.need(sequence > 0, "R3_HEAD_ABSENT")
    ref, raw = reads.private(chain / f"{sequence}.json")
    payload = A.validate(raw)
    B.need(payload["sequence"] == sequence and payload["decision"] == "OPERATE", "R3_OPERATE_HEAD_REQUIRED")
    return ref, payload


def authenticate_head(mandates, op, openssl, chain):
    with verified_executable(
            openssl, limit=64_000_000) as (binary, _):
        # The installed verifier retains its temp files, subprocess calls and budget.
        # Its children can reach the pinned executable via the composer's fd table.
        class PinnedAuthenticator(mandates.MandateAuthenticator):
            def executable(self):
                self.budget.check()
                return f"/proc/{os.getpid()}/fd/{binary.fileno()}"

        mandates.MandateAuthenticator = PinnedAuthenticator
        return A.head(mandates, op["anchorBinding"], op["mandateRoot"], openssl, chain,
                      op["installationRef"], op["entityRef"], op["issuerRef"], time.time)


def head(reads, install_root, wrapper):
    chain = install_root / "authorization"
    ref, payload = head_candidate(reads, chain)
    sequence = payload["sequence"]
    with verified_file(wrapper, executable=True, limit=MAX_FILE_BYTES) as (stream, digest):
        reads.record(wrapper, digest, "executable", None)
        stream.seek(0)
        wrapper_raw = stream.read()
        B.need(B.sha(wrapper_raw) == digest, "R3_WRAPPER_CHANGED")
    code = R3.wrapper_code_root(install_root, wrapper_raw)
    B.need(code == (install_root if sequence == 1 else install_root / "versions" / str(sequence)),
           "R3_WRAPPER_HEAD_MISMATCH")
    _, raw_config = reads.private(code / "runtime-configuration.json", payload["runtimeConfigurationSha256"])
    cfg = B.document(raw_config)
    B.need(wrapper_raw == R3.wrapper_bytes(cfg["pythonPath"], code), "R3_WRAPPER_HEAD_MISMATCH")
    op = cfg["operation"]
    B.need(op["authorizationRoot"] == str(chain), "R3_AUTHORIZATION_ROOT_MISMATCH")
    module = op["mandatesModule"]
    _, mandates_raw = reads.private(module["path"], module["sha256"])
    mandates = R3.compiled(mandates_raw, module["path"], "g3_site_mandates", module["sha256"])
    result = authenticate_head(mandates, op, cfg["opensslBinding"], chain)
    B.need(result["sha256"] == ref["sha256"] and result["sequence"] == sequence, "R3_HEAD_CHANGED")
    return ref, payload, cfg


def claim_paths(roots):
    def fail(error):
        raise error

    paths = set()
    for root in sorted(set(roots)):
        directory(root)
        for folder, dirs, files in os.walk(root, onerror=fail, followlinks=False):
            if "upgrade-claim.json" in files or "upgrade-claim.json" in dirs:
                paths.add(Path(folder) / "upgrade-claim.json")
    return sorted(paths)


def select_claim(reads, paths, install_root, sequence, digest):
    matches = []
    for path in paths:
        # A candidate must be classifiable. An unreadable claim could hide a second match.
        raw = B.private(path)
        claim = B.document(raw)
        if type(claim["versionAfter"]) is int and claim["versionAfter"] == sequence and claim["authorization"]["sha256"] == digest:
            matches.append((path, raw, claim))
    B.need(len(matches) == 1, "R3_HEAD_CLAIM_NOT_UNIQUE")
    path, raw, claim = matches[0]
    B.need(claim["schema"] == "ouf.semantic-provider-r3-upgrade.v1"
           and claim["installRoot"] == str(install_root), "R3_HEAD_CLAIM_MISMATCH")
    indices = [binding(name, digest) for name, digest in claim["inputHashes"].items()
               if Path(name).name == "inputs.json"]
    B.need(len(indices) == 1, "R3_HEAD_INDEX_NOT_UNIQUE")
    index = indices[0]
    _, raw_index = reads.private(index["path"], index["sha256"])
    document = B.document(raw_index)
    B.need(set(document) == {"schema", "files", "sources"}
           and document["schema"] == "ouf.semantic-provider-r3-inputs.v1"
           and R3.C.input_set(document["files"], document["sources"]), "R3_HEAD_INDEX_INVALID")
    return reads.record(path, B.sha(raw), "private", None), index, claim


def boot(reads, path, payload):
    J.require_open(path, B)
    pointer_ref, raw = reads.private(path)
    pointer = B.document(raw)
    B.need(set(pointer) == {"schema", "receiptFile", "receiptHash", "observerFile", "observerHash"}
           and pointer["schema"] == "ouf.semantic-coordinated-boot-pointer.v1", "BOOT_POINTER_SCHEMA")
    dispatcher, _ = reads.private(pointer["observerFile"], pointer["observerHash"])
    B.need(dispatcher["sha256"] == B.sha(Path(B.__file__).read_bytes()), "BOOT_DISPATCHER_PIN_MISMATCH")
    receipt_ref, raw = reads.private(pointer["receiptFile"], pointer["receiptHash"])
    receipt = B.document(raw)
    generation = directory(receipt["directory"])
    B.need(receipt["schema"] == "ouf.semantic-lease-kernel-generation.v1" and receipt["generation"] == 2
           and B.safe(receipt_ref["path"]).parent == generation, "G2_BOOT_RECEIPT_REQUIRED")
    profile_ref, raw = reads.private(receipt["bootProfile"]["path"], receipt["bootProfile"]["sha256"])
    profile = B.document(raw)
    owner_ref, raw = reads.private(profile["coordinatedConfiguration"], profile["coordinatedConfigurationHash"])
    owner = B.document(raw)
    lease = payload["lease"]
    B.need(owner["kernel"]["generation"] == A.lease_generation(lease) == 2
           and owner_ref["sha256"] == receipt["configurationHash"] == lease["ownerConfigurationSha256"]
           and owner["expectedStructureHash"] == lease["leaseStructureHash"], "G2_BOOT_HEAD_MISMATCH")
    verify_boot_closure(reads, generation, receipt, profile_ref, profile, owner_ref, owner)
    return {"bootPointer": pointer_ref, "bootReceipt": receipt_ref, "bootProfile": profile_ref,
            "bootOwner": owner_ref, "bootDispatcher": dispatcher}, directory(generation.parent), B.safe(owner["commonLockFile"])


def verify_boot_closure(reads, generation, receipt, profile_ref, profile, owner_ref, owner):
    runner = "boot-runner-v2.py"
    compiler = "tools/materialize_southbound_kernel_v2.py"
    sources, closure = owner.get("sourceHashes"), receipt.get("closure")
    B.need(isinstance(closure, dict) and isinstance(sources, dict) and receipt.get("runner") == runner
           and profile["bootGuardFile"] == str(generation / runner)
           and receipt.get("bootProfileHash") == profile_ref["sha256"]
           and profile["sourceHashes"] == sources
           and {"tools/materialize_southbound_kernel.py", compiler,
                "tools/materialize_southbound_lease_refresh_v2.py"} <= sources.keys(), "G2_BOOT_CLOSURE_REQUIRED")
    boot_ref = binding(profile["bootConfiguration"], profile["bootConfigurationHash"])
    required = {"boot-profile.json": profile_ref, "coordinated-configuration.json": owner_ref,
                "boot-configuration.json": boot_ref,
                runner: binding(generation / runner, profile["bootGuardHash"])}
    expected = {name: ref["sha256"] for name, ref in required.items()}
    expected.update({"source/" + name: digest for name, digest in sources.items()})
    B.need(closure == expected and all(ref["path"] == str(generation / name) for name, ref in required.items()),
           "G2_BOOT_CLOSURE_REQUIRED")
    for name, digest in sorted(closure.items()):
        path = generation / name
        B.need(not Path(name).is_absolute() and ".." not in Path(name).parts
               and str(path.relative_to(generation)) == name, "CLOSURE_PATH_INVALID")
        reads.private(path, digest)
    for folder in ("source", "source/tools", "source/scripts"):
        B.need(not os.path.lexists(generation / folder / "__init__.py"), "UNSEALED_INITIALIZER")
    _, raw = reads.private(boot_ref["path"], boot_ref["sha256"])
    cfg = B.document(raw)
    B.need(cfg["kernel"] == owner["kernel"] and cfg["lockFile"] == owner["commonLockFile"]
           and cfg["nftPath"] == owner["nftPath"] and cfg["compilerHash"] == sources[compiler]
           and cfg["compilerFile"] == str(generation / "source" / compiler), "BOOT_OWNER_SCOPE_DRIFT")


def execute(ref, args):
    with verified_executable(ref) as (binary, _):
        fd = binary.fileno()
        return subprocess.check_output([ref["path"], *args], executable=f"/proc/self/fd/{fd}", pass_fds=(fd,),
                                       stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       env=ENV, timeout=15).decode("ascii")


def mount_targets(values):
    for entry in values["InaccessiblePaths"].split():
        yield B.safe(entry.removeprefix("-"))
    for entry in values["TemporaryFileSystem"].split():
        yield B.safe(entry.split(":", 1)[0].removeprefix("-"))
    for key in ("BindPaths", "BindReadOnlyPaths"):
        for entry in values[key].split():
            source, *destination = entry.removeprefix("-").split(":")
            yield B.safe(destination[0] if destination else source)


def generation_scope(systemctl, parent, python, dispatcher, pointer):
    props = ("LoadState", "NeedDaemonReload", "ProtectSystem", "ReadWritePaths", "ReadOnlyPaths",
             "InaccessiblePaths", "RootDirectory", "RootImage", "ProtectHome", "User", "Group",
             "PrivateUsers", "ProtectControlGroups", "TemporaryFileSystem", "BindPaths", "BindReadOnlyPaths",
             "MountImages", "ExtensionImages", "ExtensionDirectories")
    expected = f"{python['path']} -I -B {dispatcher['path']} --pointer {pointer} --self-sha256 {dispatcher['sha256']}"
    scope = {}
    for key, unit, directive in (("guard", GUARD, "ExecStart"), ("docker", "docker.service", "ExecStartPre")):
        names = (*props, directive)
        rows = execute(systemctl, ["show", unit, "--all", *("--property=" + p for p in names)]).splitlines()
        values = dict(row.split("=", 1) for row in rows)
        B.need(len(rows) == len(names) and set(values) == set(names) and values["LoadState"] == "loaded"
               and values["NeedDaemonReload"] == "no" and not values["RootDirectory"] and not values["RootImage"]
               and values["User"] in ("", "root") and values["Group"] in ("", "root")
               and values["PrivateUsers"] == "no", "G2_BOOT_GUARD_NOT_SETTLED")
        Native.verify_commands({key: values}, {key: expected})
        mandatory = re.findall(r"\{\s*path=(\S+)\s+;\s*argv\[\]=(.*?)\s*;\s*ignore_errors=no\s*;", values[directive])
        B.need((python["path"], expected) in mandatory, "LOADED_BOOT_COMMAND_DRIFT")
        hierarchy = B.safe(CGROUP)
        targets = tuple(mount_targets(values))
        B.need(values["ProtectControlGroups"] in ("no", "yes")
               and not any(values[p] for p in ("MountImages", "ExtensionImages", "ExtensionDirectories"))
               and not any(hierarchy.is_relative_to(path) or path.is_relative_to(hierarchy) for path in targets),
               "G2_HOST_CGROUP_HIERARCHY_HIDDEN")
        protected = PROTECT_SYSTEM_PATHS.get(values["ProtectSystem"])
        B.need(protected is not None, "G2_GENERATION_PARENT_NOT_WRITABLE")
        # ProtectSystem=strict uses / as a mount scope.
        protected_parent = next((Path(path) for path in protected.split() if covered(parent, path)), None)
        # A ProtectSystem mount takes precedence over ReadWritePaths at the same path.
        writable = any(covered(parent, entry)
                       and (protected_parent is None or protected_parent in Path(entry.removeprefix("-")).parents)
                       for entry in values["ReadWritePaths"].split())
        B.need((writable or key == "docker" and protected_parent is None)
               and not covered(parent, values["ReadOnlyPaths"])
               and not any(parent.is_relative_to(path) for path in targets)
               and (values["ProtectHome"] == "no" or not covered(parent, "/home /root /run/user"))
               and not (os.statvfs(parent).f_flag & os.ST_RDONLY), "G2_GENERATION_PARENT_NOT_WRITABLE")
        scope[key] = values
    return scope


def volatile(reads, config_path, install_root, claim, cids):
    config_ref, raw = reads.private(config_path)
    cfg = B.document(raw)
    socket = cfg["dockerSocket"]
    B.need(cfg["schema"] == "ouf.semantic-provider-r3-autostart.v1" and cfg["installRoot"] == str(install_root)
           and type(socket) is str and re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", socket)
           and socket == claim["docker"]["socket"], "R3_AUTOSTART_BINDING_MISMATCH")
    B.safe(socket.removeprefix("unix://"))
    for name in ("docker", "systemctl"):
        installed = cfg["bindings"][name]
        B.need(installed == {key: claim[name][key] for key in ("path", "sha256")}, "R3_TOOL_BINDING_MISMATCH")
    restore = cfg["volatileRestore"]
    result_ref, raw = reads.private(restore["result"], restore["sha256"])
    result = B.document(raw)
    B.need(result["schema"] == "ouf.semantic-provider-b1-rootfs-evidence.v1"
           and result["status"] == "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED"
           and result["rule"] == "D-042" and result["engine"]["dockerSocket"] == socket
           and {role: row["containerId"] for role, row in result["roles"].items()} == cids,
           "R3_VOLATILE_RESULT_COHORT_MISMATCH")
    source = directory(restore["source"])
    source_ref, _ = reads.private(source / "sources.json", result["sourceManifestSha256"])
    return {"volatileConfiguration": config_ref, "volatileResult": result_ref,
            "volatileSource": str(source), "volatileSourceManifest": source_ref, "dockerSocket": socket}


def live_cgroups(docker, socket, cids, *, proc=PROC, hierarchy=CGROUP):
    (hierarchy / "cgroup.controllers").read_bytes()
    result = {}
    for role, cid in cids.items():
        inspect = execute(docker, ["--host", socket, "inspect", "--type", "container", "--format",
                                   "{{.Id}} {{.State.Running}} {{.State.Pid}}", cid]).split()
        B.need(len(inspect) == 3 and inspect[:2] == [cid, "true"]
               and inspect[2].isascii() and inspect[2].isdigit() and int(inspect[2]) > 1, "R3_CID_NOT_RUNNING")
        pid = inspect[2]
        rows = (proc / pid / "cgroup").read_text(encoding="ascii").splitlines()
        B.need(len(rows) == 1 and rows[0].startswith("0::/"), "R3_CGROUP_V2_REQUIRED")
        leaf = B.safe(rows[0][3:])
        path = directory(hierarchy / leaf.relative_to("/"))
        B.need(path.name in (cid, f"docker-{cid}.scope"), "R3_CGROUP_CID_MISMATCH")
        events = (path / "cgroup.events").read_text(encoding="ascii").splitlines()
        B.need([row for row in events if row.startswith("populated ")] == ["populated 1"]
               and pid in (path / "cgroup.procs").read_text(encoding="ascii").splitlines(),
               "R3_CGROUP_NOT_POPULATED_BY_CID")
        result[role] = (pid, str(path))
    B.need(len({pid for pid, _ in result.values()}) == len(ROLES), "R3_CGROUP_PID_AMBIGUOUS")
    return result


def policy(args, reads):
    G.verify_renewal_margin(args.renewal_margin_seconds, args.tick_seconds)
    B.need(type(args.apply_budget_seconds) is int and 1 <= args.apply_budget_seconds <= 30, "G3_APPLY_BUDGET")
    B.need(type(args.opens_at) is type(args.closes_at) is int and 0 < args.opens_at < args.closes_at, "G3_WINDOW_ORDER")
    window, raw = reads.private(*args.window)
    receipt = B.document(raw)
    B.need(type(receipt["opensAt"]) is type(receipt["closesAt"]) is int
           and (receipt["opensAt"], receipt["closesAt"]) == (args.opens_at, args.closes_at),
           "G3_WINDOW_RECEIPT_MISMATCH")
    profile = {"tickSeconds": args.tick_seconds, "renewalMarginSeconds": args.renewal_margin_seconds,
               "applyBudgetSeconds": args.apply_budget_seconds}
    return window, profile


def cohort(payload):
    cids = {role: row["containerId"] for role, row in payload["roles"].items()}
    B.need(set(cids) == set(ROLES) and len(set(cids.values())) == len(ROLES)
           and all(HEX.fullmatch(cid) for cid in cids.values()), "R3_COHORT_INVALID")
    return cids


@contextmanager
def source_locks(install, cids, common):
    with ExitStack() as stack:
        try:
            for cid in sorted(cids.values()):
                # The runtime takes an exclusive flock on these same CID inodes.
                stack.enter_context(B.lock(install / "registry" / cid / "operation.lock"))
            stack.enter_context(B.directory_lock(install / "authorization"))
            stack.enter_context(B.lock(common))
        except BlockingIOError:
            raise ValueError("COMPOSE_SOURCE_BUSY") from None
        yield


def compose(args, output, output_fd):
    install = directory(args.install_root)
    pointer = B.safe(args.boot_pointer)
    reads = Reads()
    head_ref, payload = head_candidate(reads, install / "authorization")
    boot_refs, _, common = boot(reads, pointer, payload)
    cids = cohort(payload)
    with source_locks(install, cids, common):
        B.need(head_candidate(reads, install / "authorization")[0] == head_ref
               and reads.private(pointer)[0] == boot_refs["bootPointer"], "COMPOSE_SOURCE_CHANGED")
        site, profile = collect(args, output, reads, install, pointer, cids)
        publish(output, output_fd, (("g3-profile.json", profile), ("site.json", B.canonical(site))))
    return site, profile


def collect(args, output, reads, install, pointer, cids):
    window, profile = policy(args, reads)
    manifest = reads.file(*args.delivery_manifest)
    delivery = directory(args.delivery)
    observer = record_launcher(reads, *args.reconcile_observer)
    wrapper = B.safe(args.wrapper)
    head_ref, payload, cfg = head(reads, install, wrapper)
    paths = claim_paths(args.claim_root)
    claim_ref, index, claim = select_claim(reads, paths, install, payload["sequence"], head_ref["sha256"])
    B.need(claim["configurationSha256"] == payload["runtimeConfigurationSha256"], "R3_CLAIM_CONFIGURATION_MISMATCH")
    boot_refs, parent, _ = boot(reads, pointer, payload)
    restore = volatile(reads, args.autostart_config, install, claim, cids)
    tools = {name: reads.file(claim[name]["path"], claim[name]["sha256"], executable=True)
             for name in ("docker", "systemctl")}
    tools["python"] = reads.file(cfg["pythonPath"], cfg["pythonSha256"], executable=True)
    tools["unshare"] = reads.file(args.unshare, executable=True)
    scope = generation_scope(tools["systemctl"], parent, tools["python"], boot_refs["bootDispatcher"], pointer)
    current_boot = J.current_boot_id()
    live = live_cgroups(tools["docker"], restore["dockerSocket"], cids)
    profile.update(cohortCgroups={role: live[role][1] for role in ROLES}, reconcileObserver=observer)
    profile_raw = B.canonical(profile)
    site = {"delivery": str(delivery), "deliveryManifest": manifest, "baseInputs": index, "window": window,
            "generationParent": str(parent), "g3Profile": binding(output / "g3-profile.json", B.sha(profile_raw)),
            "currentHead": head_ref, "headSequence": payload["sequence"], "upgradeClaim": claim_ref,
            "bootId": current_boot, **boot_refs, **restore, **tools}

    # Reclassify candidates as well as rereading the selected bytes.
    confirmed, _, _ = select_claim(reads, claim_paths(args.claim_root), install, payload["sequence"], head_ref["sha256"])
    B.need(confirmed == claim_ref and head(reads, install, wrapper)[0] == head_ref, "R3_HEAD_CHANGED")
    J.require_open(pointer, B)
    B.need(scope == generation_scope(tools["systemctl"], parent, tools["python"], boot_refs["bootDispatcher"], pointer)
           and live == live_cgroups(tools["docker"], restore["dockerSocket"], cids)
           and current_boot == J.current_boot_id(), "R3_LIVE_BINDINGS_CHANGED")
    reads.verify()
    return site, profile_raw


def confirm_output(path, fd):
    B.ancestors(path)
    info = os.fstat(fd)
    B.need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
           and stat.S_IMODE(info.st_mode) == 0o700 and os.path.samestat(info, path.lstat()),
           "COMPOSE_OUTPUT_DIRECTORY_CHANGED")


@contextmanager
def output_directory(path):
    B.ancestors(path)
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        B.need(os.path.samestat(before, os.fstat(fd)), "COMPOSE_OUTPUT_DIRECTORY_CHANGED")
        confirm_output(path, fd)
        B.need(not {"site.json", "g3-profile.json"}.intersection(os.listdir(fd)), "COMPOSE_OUTPUT_EXISTS")
        yield fd
    finally:
        os.close(fd)


def link_from_descriptor(source_fd, directory_fd, name):
    linkat = ctypes.CDLL(None, use_errno=True).linkat
    linkat.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
    linkat.restype = ctypes.c_int
    at_empty_path = 0x1000  # Linux ABI: use source_fd itself as the link source.
    if linkat(source_fd, b"", directory_fd, os.fsencode(name), at_empty_path) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), name)


def publish(path, directory_fd, files):
    published = []
    try:
        for name, raw in files:
            confirm_output(path, directory_fd)
            fd = os.open(".", os.O_WRONLY | os.O_TMPFILE, 0o600, dir_fd=directory_fd)
            with os.fdopen(fd, "wb") as stage:
                os.fchmod(fd, 0o600)
                stage.write(raw)
                stage.flush()
                os.fsync(fd)
                info = os.fstat(fd)
                link_from_descriptor(fd, directory_fd, name)
                published.append((name, info))
            os.fsync(directory_fd)
        confirm_output(path, directory_fd)
    except Exception:
        for name, info in reversed(published):
            try:
                if os.path.samestat(info, os.stat(name, dir_fd=directory_fd, follow_symlinks=False)):
                    os.unlink(name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
        os.fsync(directory_fd)
        raise


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output-directory", type=Path, required=True)
    parser.add_argument("--delivery", required=True)
    for name in ("delivery-manifest", "reconcile-observer", "window"):
        parser.add_argument("--" + name, nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--tick-seconds", type=float, required=True)
    parser.add_argument("--renewal-margin-seconds", type=float, required=True)
    parser.add_argument("--apply-budget-seconds", type=int, required=True)
    parser.add_argument("--opens-at", type=int, required=True)
    parser.add_argument("--closes-at", type=int, required=True)
    parser.add_argument("--claim-root", action="append", required=True)
    parser.add_argument("--install-root", default="/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1")
    parser.add_argument("--wrapper", default="/usr/local/sbin/ouf-semantic-admitted-v2")
    parser.add_argument("--boot-pointer", default=POINTER)
    parser.add_argument("--autostart-config", default="/etc/ouf/semantic-provider-r3-autostart/config.json")
    parser.add_argument("--unshare", default="/usr/bin/unshare")
    return parser.parse_args(argv)


def main(argv=None):
    args = arguments(argv)
    try:
        B.need(sys.platform == "linux" and os.geteuid() == os.getegid() == 0, "LINUX_ROOT_REQUIRED")
        output = B.safe(args.output_directory)
        site_path, profile_path = output / "site.json", output / "g3-profile.json"
        with output_directory(output) as fd:
            site, profile = compose(args, output, fd)
    except Exception as error:
        # Report contract codes without leaking private paths or subprocess output.
        reason = str(error) if isinstance(error, (ValueError, A.OperationDenied)) and re.fullmatch(
            r"[A-Z][A-Z_0-9]+", str(error)) else type(error).__name__
        print(f"HELD {reason}", file=sys.stderr)
        return 1
    print(f"COMPOSED — testa OPERATE {site['headSequence']}, boot g2, due foglie cgroup v2 vive")
    print(f"Finestra UTC Unix [{args.opens_at}, {args.closes_at})")
    print(f"Tick {args.tick_seconds:g} s, margine {args.renewal_margin_seconds:g} s, apply {args.apply_budget_seconds} s")
    print(f"Directory delle generazioni {site['generationParent']}")
    options = B.document(profile)
    for role, path in options["cohortCgroups"].items():
        print(f"  {role} {path}")
    for name in ("currentHead", "upgradeClaim", "baseInputs", "bootReceipt", "volatileResult",
                 "deliveryManifest", "window", "python", "docker", "systemctl", "unshare"):
        print(f"  {name} {site[name]['path']} SHA-256 {site[name]['sha256']}")
    observer = options["reconcileObserver"]
    print(f"  reconcileObserver {observer['path']} SHA-256 {observer['sha256']}")
    print(f"Profilo {profile_path} SHA-256 {site['g3Profile']['sha256']}")
    print(f"Impronta da approvare SHA-256 di {site_path} {B.sha(B.canonical(site))}")
    return 0



OBSERVER_PYTHON_FD = "OUF_G3_OBSERVER_PYTHON_FD"
OBSERVER_PYTHON_REF = b"# ouf-g3-observer-python "
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024


def file_size_limit(executable, limit):
    if limit is not None:
        return limit
    return MAX_EXECUTABLE_BYTES if executable else MAX_FILE_BYTES


def bounded_hash(stream, size, snapshot):
    digest = hashlib.sha256()
    remaining = size + 1
    while remaining and (chunk := stream.read(min(HASH_CHUNK_BYTES, remaining))):
        digest.update(chunk)
        if snapshot is not None:
            B.need(snapshot.write(chunk) == len(chunk), "BOUND_FILE_CHANGED")
        remaining -= len(chunk)
    B.need(remaining == 1, "BOUND_FILE_CHANGED")
    return digest.hexdigest()


def hash_bound(stream, size, snapshot_name, stack):
    if snapshot_name is None:
        return bounded_hash(stream, size, None), stream
    B.need(not (os.fstatvfs(stream.fileno()).f_flag & os.ST_NOEXEC), "BOUND_FILE_CUSTODY_REQUIRED")
    snapshot = stack.enter_context(executable_snapshot(snapshot_name))
    digest = bounded_hash(stream, size, snapshot)
    seal_executable(snapshot)
    return digest, snapshot


@contextmanager
def executable_snapshot(name):
    import errno

    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    try:
        fd = os.memfd_create(name, flags | getattr(os, "MFD_EXEC", 0x0010))
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        fd = os.memfd_create(name, flags)  # Older kernels have implicit MFD_EXEC.
    with os.fdopen(fd, "r+b") as snapshot:
        yield snapshot


def seal_executable(snapshot):
    import fcntl

    snapshot.flush()
    snapshot.seek(0)
    fd = snapshot.fileno()
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)


def verified_executable(ref, *, limit=None, snapshot=True):
    expected = ref["sha256"]
    B.need(type(expected) is str, "BOUND_FILE_HASH_CHANGED")
    return verified_file(ref["path"], executable=True, expected=expected, limit=limit,
                         snapshot_name="ouf-g3-executable" if snapshot else None)


def observer_script(python, args):
    import shlex

    command = (f'exec -a {shlex.quote(python["path"])} '
               f'"/proc/self/fd/${{{OBSERVER_PYTHON_FD}:?}}" {shlex.join(args)} "$@"\n')
    return b"#!/bin/bash\n" + OBSERVER_PYTHON_REF + B.canonical(python) + b"\n" + command.encode("ascii")


@contextmanager
def pinned_python(launcher_fd):
    prefix = os.pread(launcher_fd, 4096, 0).splitlines()
    if len(prefix) < 2 or prefix[0] != b"#!/bin/bash" or not prefix[1].startswith(OBSERVER_PYTHON_REF):
        yield None
        return
    python = B.document(prefix[1].removeprefix(OBSERVER_PYTHON_REF))
    B.need(type(python) is dict and python.keys() == {"path", "sha256"}, "BOUND_FILE_CUSTODY_REQUIRED")
    with verified_executable(python) as (binary, _):
        yield binary.fileno()


def verify_file_binding(path, kind, digest):
    if kind == "launcher":
        from .g3_observer_locks import approved_launcher

        with approved_launcher(binding(path, digest)):
            pass
    else:
        B.need(file_hash(path, executable=kind == "executable") == digest, "BOUND_FILE_CHANGED")


def record_launcher(reads, path, expected):
    verify_file_binding(path, "launcher", expected)
    return reads.record(path, expected, "launcher", expected)


def execute_bounded(ref, args, *, timeout=30, limit=8_388_608):
    """Run a bound observer command and collect at most limit + 1 bytes."""
    with verified_executable(ref) as (binary, _):
        return capture_bounded([ref["path"], *args], binary.fileno(), (), ENV,
                               timeout=timeout, limit=limit, reason="BOUNDED_COMMAND_FAILED")


def capture_bounded(argv, executable_fd, fds, env, *, timeout, limit, reason):
    from .g3_observer_locks import read_output

    deadline = time.monotonic() + timeout
    info = os.fstat(executable_fd)
    B.need(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111, reason)
    # The parent owns this descriptor throughout the exec. The VM trace can
    # match the procfd target to this fstat by process and descriptor number.
    executable = f"/proc/{os.getpid()}/fd/{executable_fd}"
    process = subprocess.Popen(argv, executable=executable, pass_fds=fds,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env=env)
    try:
        return read_output(process, deadline, limit, reason)
    except subprocess.TimeoutExpired:
        raise ValueError(reason) from None
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.stdout.close()
        process.wait()
