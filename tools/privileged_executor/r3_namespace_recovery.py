"""Read and retire the single R-069 namespace left by the rolled-back epoch."""
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import types

from mandate import Held, digest, hex64, need
from semantic_identity_v25 import semantic_command, semantic_executable
from store import read, save, trusted

HEAD = 39
ROLLBACK_RUN = "47213787093"
EPOCHS = {"adapter": 42, "southbound": 41}
DENIALS = {"adapter": ("cohort-ready", "COHORT_PEER_WAIT_TIMEOUT"),
           "southbound": ("prepare", "COMMON_LOCK_TIMEOUT")}
FAILED = "TWO_PHASE_BROKER_DENIED"
BOOT = Path("/proc/sys/kernel/random/boot_id")
PROC = Path("/proc")
DAEMONS = {"docker.service": Path("/usr/bin/dockerd"), "containerd.service": Path("/usr/bin/containerd")}
RUNTIME_SOURCE = "source/tools/semantic_runtime_v52/semantic_provider_docker_runtime_v52.py"
RECEIPT = "runtime-netns-cleanup.json"
SCHEMA = "ouf.semantic-docker-runtime-netns-cleanup.v1"


def private_bytes(path):
    path = trusted(path, private=True)
    info = path.lstat()
    need(stat.S_IMODE(info.st_mode) == 0o600 and info.st_gid == 0 and info.st_nlink == 1
         and 0 < info.st_size <= 131072, "R3_NETNS_FILE_CUSTODY")
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "R3_NETNS_FILE_CUSTODY")
    return raw


def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def document(path, expected=None):
    raw = private_bytes(path)
    need(expected is None or hash_bytes(raw) == expected, "R3_NETNS_RECORD_DRIFT")

    def unique(pairs):
        value = dict(pairs)
        need(len(value) == len(pairs), "R3_NETNS_RECORD_DRIFT")
        return value

    return json.loads(raw, object_pairs_hook=unique), hash_bytes(raw)


@contextmanager
def lock(path, *, directory=False, empty=False):
    import fcntl

    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        need(path.resolve(strict=True) == path and all(p.lstat().st_uid == 0
             and not p.lstat().st_mode & 0o022 for p in path.parents), "R3_NETNS_LOCK_DRIFT")
        flags |= os.O_RDONLY | os.O_DIRECTORY
    else:
        trusted(path, private=True)
        flags |= os.O_RDWR
    fd = os.open(path, flags)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Held("R3_NETNS_LOCK_BUSY") from None
        info = os.fstat(fd)
        mode = 0o700 if directory else 0o600
        need(stat.S_IMODE(info.st_mode) == mode and info.st_uid == info.st_gid == 0
             and os.path.samestat(info, path.lstat())
             and (directory or info.st_nlink == 1)
             and (not empty or info.st_size == 0), "R3_NETNS_LOCK_DRIFT")
        yield
    finally:
        os.close(fd)


@contextmanager
def locked(cutover, sup):
    root = Path(cutover.cfg["installRoot"])
    with ExitStack() as stack:
        for cid in sorted(cutover.cfg["roleCids"]):
            need(hex64(cid), "R3_NETNS_CID_DRIFT")
            stack.enter_context(lock(root / "registry" / cid / "operation.lock", empty=True))
        stack.enter_context(lock(root / "authorization", directory=True))
        stack.enter_context(lock(Path(sup["coordinator"]["commonLockPath"]), empty=True))
        yield root


def mount_proof(namespace, inode, mountinfo=None):
    """Match the exact target and the v5.2 owned-network-namespace identity."""
    with (mountinfo or PROC / "self" / "mountinfo").open("rb") as stream:
        raw = stream.read(2097153)
    need(len(raw) <= 2097152, "R3_NETNS_MOUNTINFO_DRIFT")
    matches = []
    for line in raw.splitlines():
        fields = line.split()
        need(len(fields) >= 10 and b"-" in fields[6:-3], "R3_NETNS_MOUNTINFO_DRIFT")
        target = re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), fields[4])
        if target == os.fsencode(namespace):
            matches.append(fields)
    need(len(matches) <= 1, "R3_NETNS_MOUNT_DRIFT")
    if not matches:
        return None
    fields, = matches
    info = namespace.lstat()
    need(type(inode) is int and inode > 0 and stat.S_ISREG(info.st_mode)
         and fields[fields.index(b"-", 6) + 1] == b"nsfs" and info.st_ino == inode
         and fields[3] == f"net:[{inode}]".encode()
         and fields[2] == f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}".encode()
         and fields[0].isdigit() and int(fields[0]) > 0 and info.st_dev > 0, "R3_NETNS_MOUNT_DRIFT")
    return {"namespaceInode": inode, "namespaceDevice": info.st_dev, "mountId": int(fields[0])}


@contextmanager
def mount_views(systemctl, *, deadline=None):
    """Prove the host and the two systemd-managed runtime processes share our view."""
    reason = "R3_NETNS_MOUNT_NAMESPACE_UNPROVEN"
    daemons = {}
    try:
        for service, executable in DAEMONS.items():
            pid = semantic_command(systemctl, ["show", service, "--property=MainPID", "--value"],
                                   deadline=deadline).strip()
            need(re.fullmatch(rb"[1-9][0-9]{0,9}", pid) and int(pid) > 1, reason)
            proc = PROC / pid.decode("ascii")
            need(proc not in daemons, reason)
            daemons[proc] = trusted(executable).stat()
        views = (PROC / "self", PROC / "1", *daemons)
        namespace = (views[0] / "ns" / "mnt").stat()

        def verify():
            need(all(os.path.samestat((proc / "exe").stat(), exe) for proc, exe in daemons.items())
                 and all(os.path.samestat((proc / "ns" / "mnt").stat(), namespace) for proc in views), reason)

        verify()
        yield views
        verify()
    except OSError:
        raise Held(reason) from None


def shared_mount_proof(namespace, inode, views, *, reason="R3_NETNS_MOUNT_DRIFT"):
    proof, *peers = (mount_proof(namespace, inode, proc / "mountinfo") for proc in views)
    need(all(peer == proof for peer in peers), reason)
    return proof


def generation_dead(generation):
    proc = Path("/proc") / str(generation["pid"]) / "stat"
    try:
        with proc.open("rb") as stream:
            raw = stream.read(4097)
    except FileNotFoundError:
        return True
    need(len(raw) <= 4096 and raw.startswith(str(generation["pid"]).encode() + b" ("),
         "R3_NETNS_GENERATION_DRIFT")
    return int(raw[raw.rindex(b")") + 2:].split()[19]) != generation["startTicks"]


def runtime_absent(binding, cids):
    semantic_executable(binding)
    for cid in cids:
        with tempfile.TemporaryFile() as output:
            result = subprocess.run([binding["path"], "--root", binding["root"], "state", cid],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=output,
                                    timeout=5, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
            output.seek(0)
            error = output.read(16385).strip()
        need(result.returncode == 1 and (error == b"container does not exist" or re.fullmatch(
             rb'time="[^"\r\n]+" level=(?:error|fatal) msg="container does not exist"', error)),
             "R3_NETNS_RUNTIME_ABSENCE_UNPROVEN")
    semantic_executable(binding)


def closed(cutover, sup, systemctl, cids):
    coordinator = sup["coordinator"]
    need(coordinator["journalPath"] == cutover.cfg["leaseJournal"], "INSTALLATION_BINDING")
    cutover.closed(sup)
    lease = read(Path(coordinator["journalPath"]))
    props = semantic_command(systemctl,
                             ["show", "ouf-semantic-lease-supervisor-v2.service",
                              "--property=ActiveState", "--property=SubState"])
    need(lease["startAuthorized"] is False
         and set(props.splitlines()) == {b"ActiveState=active", b"SubState=running"},
         "R3_NETNS_COHORT_NOT_CLOSED")
    for cid in cids.values():
        row = cutover.engine.inspect(cid)
        need(row["Id"] == cid and row["State"]["Running"] is False and row["State"]["Status"] == "exited"
             and type(row["State"]["Pid"]) is int and row["State"]["Pid"] == 0
             and row["HostConfig"]["RestartPolicy"]["Name"] == "no"
             and row["HostConfig"]["Runtime"] == "ouf-semantic-admitted-v2", "R3_NETNS_COHORT_NOT_CLOSED")


def failed_epoch(root, role, cid, boot, authorization, configuration):
    epoch = EPOCHS[role]
    base = root / "registry" / cid
    folder = base / "epochs" / str(epoch)
    row, stamp = document(folder / "adapter.json")
    pointer, _ = document(base / "current")
    need(pointer == {"epoch": epoch, "journalSha256": stamp} and type(pointer["epoch"]) is int
         and row["schema"] == "ouf.semantic-docker-runtime-journal.v3"
         and row["containerId"] == cid and type(row["epoch"]) is int and row["epoch"] == epoch
         and row["bootId"] == boot and row["state"] == "FAILED" and row["failure"] == FAILED
         and row["authorizationSha256"] == authorization and row["configurationHash"] == configuration
         and row["driverHash"] is None and row["generation"] is None, "R3_NETNS_EPOCH_DRIFT")
    mode, reason = DENIALS[role]
    denial, denial_hash = document(folder / f"broker-denial-{mode}.json")
    need(denial["schema"] == "ouf.semantic-deployment-broker-denial.v1" and denial["containerId"] == cid
         and denial["epoch"] == epoch and denial["mode"] == mode and denial["reason"] == reason,
         "R3_NETNS_DENIAL_DRIFT")
    return folder, row, {f"{role}EpochSha256": stamp, f"{role}DenialSha256": denial_hash}


def installed_runtime(version, config):
    path = version / RUNTIME_SOURCE
    raw = private_bytes(path)
    need(hash_bytes(raw) == config["sourceHash"], "R3_NETNS_RUNTIME_DRIFT")
    module = types.ModuleType("recovery_runtime_v52")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def verify_epoch_opening(version, config, failed_epochs):
    # Use the installed runtime's validator, including its legacy journal support.
    runtime = installed_runtime(version, config)
    limits = config["limits"]
    need(limits == {"maxEpochsPerHour": 6} and type(limits["maxEpochsPerHour"]) is int,
         "R3_NETNS_RUNTIME_DRIFT")
    try:
        _, epochs = runtime.operation_modules(config)
        for folder, row in failed_epochs:
            base = folder.parent.parent
            runtime.private_directory(base)
            history = runtime.epoch_inventory(base, epochs, row)
            now = int(time.time())
            need(sum(entry["openedAt"] > now - 3600 for entry in history) < limits["maxEpochsPerHour"],
                 "R3_NETNS_EPOCH_RATE_EXCEEDED")
            need(row["epoch"] < epochs.MAX_EPOCH, "R3_NETNS_EPOCH_NUMBER_EXHAUSTED")
    except (OSError, RuntimeError, ValueError):
        raise Held("R3_NETNS_EPOCH_INVENTORY_DRIFT") from None


def rolled_back(folder, row, prior, rollback, coordinator):
    driver, driver_hash = document(folder / "driver.json", rollback["driverSha256"])
    admission, admission_hash = document(folder / "admission.json")
    need(type(admission) is dict and admission.keys() ==
         {"schema", "transactionId", "configurationHash", "state", "driverHash",
          "namespaceOwned", "namespaceInode", "containerGeneration"}, "R3_NETNS_ADMISSION_DRIFT")
    record, record_hash = document(folder / "preexec.json")
    request, request_hash = document(folder / "preparer.json")
    profile = driver["profile"]
    cid, epoch = row["containerId"], row["epoch"]
    scope = {"authorizationSha256": row["authorizationSha256"], "containerId": cid, "epoch": epoch,
             "configurationHash": prior["roles"]["southbound"]["admissionConfigurationSha256"]}
    binding = request["configurationBinding"]
    need(binding["sha256"] == scope["configurationHash"], "R3_NETNS_ADMISSION_DRIFT")
    stable, _ = document(Path(binding["path"]), binding["sha256"])
    template_binding = stable["preparerTemplate"]
    template, _ = document(Path(template_binding["path"]), template_binding["sha256"])
    generation = admission["containerGeneration"]
    inode = admission["namespaceInode"]
    transaction = digest({k: scope[k] for k in ("containerId", "epoch", "authorizationSha256")})
    need(type(inode) is int and inode > 0 and type(generation) is dict
         and generation.keys() == {"pid", "startTicks", "namespaceInode"}
         and all(type(v) is int and v > 0 for v in generation.values())
         and generation["pid"] > 1 and generation["namespaceInode"] == inode,
         "R3_NETNS_GENERATION_DRIFT")
    need(admission["schema"] == "ouf.semantic-admission-journal.v1" and admission["state"] == "PROTECTED"
         and admission["driverHash"] == driver_hash and admission["namespaceOwned"] is True
         and admission["configurationHash"] == request_hash and admission["transactionId"] == transaction
         and stable["containerId"] == cid and Path(stable["registryRoot"]) / cid / "epochs" / str(epoch) == folder
         and request["epochRoot"] == str(folder) and request["epoch"] == epoch
         and all(request["binding"][k] == v for k, v in scope.items())
         and request["template"] == template and request["runtimeRoot"] == row["runtimeRoot"]
         and driver["schema"] == "ouf.semantic-preexec-driver.v7" and driver["operationBinding"] == scope
         and driver["preexecJournal"] == str(folder / "preexec.json")
         and driver["runtimeBinding"]["root"] == row["runtimeRoot"]
         and driver["lockFile"] == template["lockFile"] == coordinator["commonLockPath"]
         and driver["coordinationJournal"] == template["coordinationJournal"] == coordinator["journalPath"]
         and profile["containerId"] == cid and profile["namespacePath"] == str(folder / "netns")
         and profile["namespaceInode"] == inode and profile["transactionId"] == transaction
         and profile["bundleHash"] == row["bundleHash"]
         and profile["policy"]["tableName"] == prior["roles"]["southbound"]["tableName"],
         "R3_NETNS_ADMISSION_DRIFT")
    need(record["schema"] == "ouf.semantic-preexec-journal.v1" and record["state"] == "ROLLED_BACK"
         and record["transactionId"] == transaction and record["configurationHash"] == digest(profile)
         and record["sharedStructureHash"] == rollback["structureSha256"]
         and record["containerGeneration"] in (None, generation)
         and rollback["preexecRecordSha256"] in {digest({**record, "state": state})
                                                 for state in ("INSTALLING", "PROTECTED", "REMOVING")},
         "R3_NETNS_ROLLBACK_DRIFT")
    need(generation_dead(generation), "R3_NETNS_GENERATION_LIVE")
    command = {"path": template["commands"]["umount"], "sha256": template["commandHashes"]["umount"]}
    semantic_executable(command)
    return inode, command, driver["runtimeBinding"], {"admissionSha256": admission_hash,
           "driverSha256": driver_hash, "preexecSha256": record_hash, "preparerSha256": request_hash}


def inspect(cutover, root, sup, claim, failed, stop_observation, rollback, *, cleaned=None):
    first = claim["plan"]["observation"]
    last = failed["lastObservation"]
    previous, expected = (obs["authorization"]["sha256"] for obs in (stop_observation, first))
    old, _ = document(root / "authorization" / "38.json", previous)
    head, _ = document(root / "authorization" / "39.json", expected)
    boot = BOOT.read_text(encoding="ascii").strip()
    need(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot)
         and all(auth["decision"] == "OPERATE" and auth["sequence"] == version
                 and auth["runtimeConfigurationSha256"] == obs["configurationSha256"]
                 for auth, version, obs in ((old, 38, stop_observation), (head, HEAD, first)))
         and all(last[k] == first[k] for k in ("authorization", "configurationSha256")),
         "R3_NETNS_HEAD_DRIFT")
    cids = {role: head["roles"][role]["containerId"] for role in EPOCHS}
    need(set(cids.values()) == set(cutover.cfg["roleCids"])
         and {head["roles"][role]["tableName"] for role in EPOCHS} == set(cutover.cfg["roleTables"])
         and all(old["roles"][role]["containerId"] == cids[role]
                 and old["roles"][role]["tableName"] == head["roles"][role]["tableName"]
                 and all(obs["candidates"][role]["cid"] == cids[role]
                         and obs["candidates"][role]["epoch"]["bootId"] == boot
                         for obs in (first, last, stop_observation))
                 and first["candidates"][role]["epoch"]["epoch"] == 41
                 and last["candidates"][role]["epoch"]["epoch"] == EPOCHS[role]
                 and last["candidates"][role]["epoch"]["state"] == "FAILED" for role in EPOCHS),
         "R3_NETNS_CID_BOOT_EPOCH_DRIFT")
    version = root / "versions" / str(HEAD)
    config, _ = document(version / "runtime-configuration.json", head["runtimeConfigurationSha256"])
    sup_binding = config["leaseQuiesce"]["configuration"]
    need(sup_binding["path"] == str(version / "supervisor" / "configuration.json")
         and document(Path(sup_binding["path"]), sup_binding["sha256"])[0] == sup
         and config["registryRoot"] == str(root / "registry")
         and {cid: entry["role"] for cid, entry in config["candidates"].items()} ==
             {cid: role for role, cid in cids.items()}, "R3_NETNS_SUPERVISOR_DRIFT")
    bindings = claim["plan"]["bindings"]
    systemctl = {"path": bindings["systemctl"], "sha256": bindings["systemctl_sha256"]}
    closed(cutover, sup, systemctl, cids)
    adapter, peer, peer_hashes = failed_epoch(root, "adapter", cids["adapter"], boot, expected,
                                          head["runtimeConfigurationSha256"])
    folder, row, failed_hashes = failed_epoch(root, "southbound", cids["southbound"], boot, previous,
                                              old["runtimeConfigurationSha256"])
    verify_epoch_opening(version, config, ((adapter, peer), (folder, row)))
    cleanup, cleanup_hash = document(adapter / "runtime-cleanup.json")
    need(cleanup["schema"] == "ouf.semantic-docker-runtime-cleanup.v1" and cleanup["epoch"] == 42
         and cleanup["operation"] == "delete" and cleanup["runcStatusBefore"] in ("created", "stopped", "running", "absent")
         and type(cleanup["at"]) is int and cleanup["at"] > 0
         and not any(os.path.lexists(adapter / name) for name in ("admission.json", "driver.json", "preexec.json", "netns")),
         "R3_NETNS_ADAPTER_RESIDUE")
    inode, command, runtime, records = rolled_back(folder, row, old, rollback, sup["coordinator"])
    need(runtime["root"] == peer["runtimeRoot"] and runtime["path"] == config["runtimePath"]
         and runtime["sha256"] == config["runtimeSha256"]
         and Path(config["runtimeStateRoot"]).resolve() in Path(runtime["root"]).resolve().parents,
         "R3_NETNS_RUNTIME_DRIFT")
    runtime_absent(runtime, cids.values())
    namespace = folder / "netns"
    with mount_views(systemctl) as views:
        need(shared_mount_proof(adapter / "netns", None, views) is None, "R3_NETNS_ADAPTER_RESIDUE")
        mount = shared_mount_proof(namespace, inode, views)
    path = folder / RECEIPT
    if cleaned is None:
        need(mount is not None and not os.path.lexists(path), "R3_NETNS_CLEANUP_PRECONDITION")
    else:
        receipt, _ = document(path)
        need(mount is None and valid_cleanup_record(receipt, inode) and valid_cleanup_record(cleaned, inode)
             and receipt == cleaned, "R3_NETNS_RECEIPT_DRIFT")
        mount = receipt["mount"]
    proof = {"cid": cids["southbound"], "bootId": boot, "epoch": row["epoch"], "mount": mount,
             "umount": command, "systemctl": systemctl, "adapterCleanupSha256": cleanup_hash,
             **peer_hashes, **failed_hashes, **records}
    return proof, namespace


def cleanup_record(mount, at):
    return {"schema": SCHEMA, "epoch": EPOCHS["southbound"], "operation": "umount", "at": at, "mount": mount}


def valid_cleanup_record(receipt, inode):
    return (type(receipt) is dict and receipt.keys() == {"schema", "epoch", "operation", "at", "mount"}
            and receipt["schema"] == SCHEMA and type(receipt["epoch"]) is int
            and receipt["epoch"] == EPOCHS["southbound"] and receipt["operation"] == "umount"
            and type(receipt["at"]) is int and receipt["at"] > 0 and type(receipt["mount"]) is dict
            and receipt["mount"].keys() == {"namespaceInode", "namespaceDevice", "mountId"}
            and all(type(value) is int and value > 0 for value in receipt["mount"].values())
            and receipt["mount"]["namespaceInode"] == inode)


def unmount(namespace, proof, deadline):
    path = namespace.parent / RECEIPT
    mount = proof["mount"]
    inode = mount["namespaceInode"]
    with mount_views(proof["systemctl"], deadline=deadline) as views:
        need(not os.path.lexists(path) and shared_mount_proof(namespace, inode, views) == mount,
             "R3_NETNS_MOUNT_DRIFT")
        semantic_command(proof["umount"], ["--internal-only", "--no-mtab", "--", str(namespace)], deadline=deadline)
        need(shared_mount_proof(namespace, inode, views, reason="R3_NETNS_UNMOUNT_UNPROVEN") is None,
             "R3_NETNS_UNMOUNT_UNPROVEN")
    receipt = cleanup_record(mount, int(time.time()))
    save(path, receipt)
    return receipt

