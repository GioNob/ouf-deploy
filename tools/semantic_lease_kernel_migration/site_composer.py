"""Read installed g2 bindings and publish only the private g3 review inputs."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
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


def binding(path, digest):
    B.need(type(digest) is str and HEX.fullmatch(digest), "SHA256_REQUIRED")
    return {"path": str(B.safe(path)), "sha256": digest}


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def file_hash(path, *, executable=False):
    """Hash a root-owned regular file without following its final component."""
    path = B.safe(path)
    B.ancestors(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        B.need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
               and before.st_nlink == 1 and not before.st_mode & 0o022
               and (not executable or before.st_mode & 0o111)
               and 0 < before.st_size <= 33_554_432, "BOUND_FILE_CUSTODY_REQUIRED")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        B.need(identity(before) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
               "BOUND_FILE_CHANGED")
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
                B.need(file_hash(path, executable=kind == "executable") == digest, "BOUND_FILE_CHANGED")


def directory(path):
    path = B.safe(path)
    B.ancestors(path / ".custody")
    return path


def head(reads, install_root, wrapper):
    chain = install_root / "authorization"
    sequence = A.inventory(chain)
    B.need(sequence > 0, "R3_HEAD_ABSENT")
    ref, raw = reads.private(chain / f"{sequence}.json")
    payload = A.validate(raw)
    B.need(payload["sequence"] == sequence and payload["decision"] == "OPERATE", "R3_OPERATE_HEAD_REQUIRED")
    wrapper_ref = reads.file(wrapper, executable=True)
    wrapper_raw = wrapper.read_bytes()
    B.need(B.sha(wrapper_raw) == wrapper_ref["sha256"], "R3_WRAPPER_CHANGED")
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
    result = A.head(mandates, op["anchorBinding"], op["mandateRoot"], cfg["opensslBinding"],
                    chain, op["installationRef"], op["entityRef"], op["issuerRef"], time.time)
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
           and Path(receipt_ref["path"]).parent == generation, "G2_BOOT_RECEIPT_REQUIRED")
    profile_ref, raw = reads.private(receipt["bootProfile"]["path"], receipt["bootProfile"]["sha256"])
    profile = B.document(raw)
    owner_ref, raw = reads.private(profile["coordinatedConfiguration"], profile["coordinatedConfigurationHash"])
    owner = B.document(raw)
    lease = payload["lease"]
    B.need(owner["kernel"]["generation"] == A.lease_generation(lease) == 2
           and owner_ref["sha256"] == receipt["configurationHash"] == lease["ownerConfigurationSha256"]
           and owner["expectedStructureHash"] == lease["leaseStructureHash"], "G2_BOOT_HEAD_MISMATCH")
    return {"bootPointer": pointer_ref, "bootReceipt": receipt_ref, "bootProfile": profile_ref,
            "bootOwner": owner_ref, "bootDispatcher": dispatcher}, directory(generation.parent)


def execute(ref, args):
    return subprocess.check_output([ref["path"], *args], stdin=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env=ENV, timeout=15).decode("ascii")


def generation_scope(systemctl, parent, python, dispatcher, pointer):
    props = ("LoadState", "NeedDaemonReload", "ExecStart", "ProtectSystem", "ReadWritePaths",
             "ReadOnlyPaths", "InaccessiblePaths", "RootDirectory", "RootImage", "ProtectHome")
    raw = execute(systemctl, ["show", GUARD, "--all", *("--property=" + p for p in props)])
    rows = raw.splitlines()
    values = dict(row.split("=", 1) for row in rows)
    B.need(len(rows) == len(props) and set(values) == set(props) and values["LoadState"] == "loaded"
           and values["NeedDaemonReload"] == "no" and not values["RootDirectory"]
           and not values["RootImage"], "G2_BOOT_GUARD_NOT_SETTLED")
    expected = f"{python['path']} -I -B {dispatcher['path']} --pointer {pointer} --self-sha256 {dispatcher['sha256']}"
    Native.verify_commands({"guard": values}, {"guard": expected})
    B.need(covered(parent, values["ReadWritePaths"])
           and not any(covered(parent, values[key]) for key in ("ReadOnlyPaths", "InaccessiblePaths"))
           and (values["ProtectHome"] == "no" or not covered(parent, "/home /root /run/user"))
           and os.access(parent, os.W_OK), "G2_GENERATION_PARENT_NOT_WRITABLE")
    return values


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


def compose(args, output):
    reads = Reads()
    window, profile = policy(args, reads)
    manifest = reads.file(*args.delivery_manifest)
    delivery = directory(args.delivery)
    observer = reads.file(*args.reconcile_observer, executable=True)
    install = directory(args.install_root)
    pointer = B.safe(args.boot_pointer)
    wrapper = B.safe(args.wrapper)
    head_ref, payload, cfg = head(reads, install, wrapper)
    paths = claim_paths(args.claim_root)
    claim_ref, index, claim = select_claim(reads, paths, install, payload["sequence"], head_ref["sha256"])
    B.need(claim["configurationSha256"] == payload["runtimeConfigurationSha256"], "R3_CLAIM_CONFIGURATION_MISMATCH")
    boot_refs, parent = boot(reads, pointer, payload)
    cids = {role: row["containerId"] for role, row in payload["roles"].items()}
    B.need(set(cids) == set(ROLES) and len(set(cids.values())) == len(ROLES)
           and all(HEX.fullmatch(cid) for cid in cids.values()), "R3_COHORT_INVALID")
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


def publish(path, raw):
    # Install each complete file without replacing an earlier result.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".compose-", delete=False) as stage:
        temporary = Path(stage.name)
        try:
            os.fchmod(stage.fileno(), 0o600)
            stage.write(raw)
            stage.flush()
            os.fsync(stage.fileno())
            os.link(temporary, path, follow_symlinks=False)
        finally:
            temporary.unlink()
    B.sync(path.parent)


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
        J.private_directory(B, output)
        site_path, profile_path = output / "site.json", output / "g3-profile.json"
        B.need(not any(os.path.lexists(p) for p in (site_path, profile_path)), "COMPOSE_OUTPUT_EXISTS")
        site, profile = compose(args, output)
        raw = B.canonical(site)
        publish(profile_path, profile)
        publish(site_path, raw)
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
    print(f"Impronta da approvare SHA-256 di {site_path} {B.sha(raw)}")
    return 0
