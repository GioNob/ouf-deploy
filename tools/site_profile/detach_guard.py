"""One-off g2 retirement under the current site's locks. Never imported at boot."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import tempfile
import stat
import sys
from types import SimpleNamespace

from tools.module_release import instance, operation
from tools.module_release.contract import digest, ordinary_batch
from tools.platform_restart.profile import custody
from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
from tools.semantic_lease_kernel_migration.native import POINTER, UNITS, boot_command
from tools.semantic_provider_r3 import operate

need = boot.need
GUARD = Path(UNITS["guard"]).name


def closed(observation, journal, tables):
    need(journal["state"] in ("BLOCKED", "QUIESCED") and journal["leaseAuthorized"] is False
         and journal["startAuthorized"] is False, "LEASE_NOT_CLOSED")
    boot.empty(tables)
    need(set(observation["candidates"]) == set(observation["tables"]) == set(operate.ROLES), "PAIR_REQUIRED")
    for role, row in observation["candidates"].items():
        need(operate.exited(row, operate.TERMINAL) and row["docker"]["RestartPolicy"] == "no", "ROLE_NOT_STOPPED")
        need(all(observation["tables"][role][family] is False for family in ("inet", "bridge")),
             "ROLE_TABLE_PRESENT")


def unit_custody(path):
    custody(path)
    need(path.stat().st_gid == 0, "UNIT_CUSTODY")


def capture(path, limit=65536):
    unit_custody(path)
    info = path.stat()
    need(info.st_size <= limit, "UNIT_CUSTODY")
    return dict(mode=stat.S_IMODE(info.st_mode), content=path.read_bytes().hex())


def publish_unit(path, entry, pin, limit=65536):
    """Only complete the hard link of this exact plan in the root-owned directory."""
    tmp = path.with_name("." + path.name + "." + pin)
    if os.path.lexists(tmp):
        info = tmp.lstat()
        need(stat.S_ISREG(info.st_mode), "FOREIGN_UNIT_PRESERVED")
        if os.path.lexists(path):
            need(stat.S_ISREG(path.lstat().st_mode) and info.st_nlink == 2 and tmp.samefile(path)
                 and tmp.read_bytes().hex() == entry["content"] and stat.S_IMODE(info.st_mode) == entry["mode"],
                 "FOREIGN_UNIT_PRESERVED")
        else:
            need(info.st_nlink == 1, "FOREIGN_UNIT_PRESERVED")
            unit_custody(tmp)
            need(info.st_size <= limit and bytes.fromhex(entry["content"]).startswith(tmp.read_bytes()),
                 "FOREIGN_UNIT_PRESERVED")
        tmp.unlink()
    if not os.path.lexists(path):
        with tmp.open("xb") as stream:
            stream.write(bytes.fromhex(entry["content"]))
            stream.flush()
            tmp.chmod(entry["mode"])
            os.fsync(stream.fileno())
        os.link(tmp, path)
        tmp.unlink()
    operation.sync_dir(path.parent)
    need(path.lstat().st_nlink == 1 and capture(path, limit) == entry, "FOREIGN_UNIT_PRESERVED")


def restore_guard(path, entry, pin):
    # A Before= in the guard itself creates an implicit After= on Docker.
    raw = bytes.fromhex(entry["content"])
    def without_engine(match):
        units = match[1].split()
        if b"docker.service" not in units:
            return match[0]
        rest = [u for u in units if u != b"docker.service"]
        return b"Before="+b" ".join(rest) if rest else b""
    detached = re.sub(rb"(?m)^[ \t]*Before[ \t]*=([^\r\n]*)", without_engine, raw)
    if detached != raw and os.path.lexists(path) and path.lstat().st_nlink == 1 and capture(path) == entry:
        path.unlink()  # Interrupted before the original unit was removed.
        operation.sync_dir(path.parent)
    publish_unit(path, dict(entry, content=detached.hex()), pin)


def renewal_files(root):
    inventory = root/"managed-files.json"
    custody(inventory)
    names = boot.document(inventory.read_bytes())
    tls = root/"lib/r3_cert"
    paths = {root/name for name in names if (root/name).parent == tls}
    if not paths:
        return {}
    need({tls/name for name in ("profile.json", "pipeline.py", "runbooks.py", "r3.py")} <= paths,
         "RENEWAL_INCOMPLETE")
    custody(tls/"profile.json")
    policy = boot.document((tls/"profile.json").read_bytes())
    for name, book in policy["runbooks"].items():
        path = root/"books"/name
        need(path.parent == root/"books" and str(path) == book["path"]
             and path.relative_to(root).as_posix() in names, "RENEWAL_BOOK_DRIFT")
        custody(path)
        need(boot.sha(path.read_bytes()) == book["sha256"], "RENEWAL_BOOK_DRIFT")
        paths.add(path)
    return {path.relative_to(root).as_posix():capture(path, 8 << 20) for path in paths}


def restore_renewal(root, files, pin):
    for name, entry in files.items():
        path = root/name
        need(path.parent in (root/"lib/r3_cert", root/"books") and not Path(name).is_absolute()
             and ".." not in Path(name).parts, "RENEWAL_PATH_DRIFT")
        custody(path.parent, stat.S_ISDIR)
        publish_unit(path, entry, pin, 8 << 20)
    if files:
        need(renewal_files(root) == files, "RENEWAL_DRIFT")


def transition(action, pin, units, work, check, reload, readback, *, suspend=None, withdraw=None, resume=None):
    """Journal phases under the A2 and power locks. Return is irreversible for this window."""
    need(action in ("plan", "apply", "withdraw", "restore"), "INVALID_GUARD_ACTION")
    backup = work / "backup.json"
    if not os.path.lexists(backup):
        need(action in ("plan", "apply"), "BACKUP_REQUIRED")
        plan = dict(evidence=check(), frame=readback(True), files={k:capture(p) for k,p in units.items()})
        if action == "plan":
            return digest(plan)
        need(pin == digest(plan), "DETACH_PLAN_CHANGED")
        work.mkdir(mode=0o700, exist_ok=True)
        operation.sync_dir(work.parent)
        # One writer under lock. Atomic rename also keeps nlink == 1 after process loss.
        with tempfile.NamedTemporaryFile(dir=work, delete=False) as out:
            out.write(boot.canonical(plan))
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, backup)
        operation.sync_dir(work)
    custody(backup)
    saved = boot.document(backup.read_bytes())
    need(pin == digest(saved) and set(saved["files"]) == set(units), "BACKUP_DRIFT")
    files, evidence = saved["files"], saved["evidence"]
    phases = ("suspended", "detached", "returning", "withdrawn", "isolated", "restoring", "restored")
    phase = "backup"
    for name in phases:
        marker = work/(name+".json")
        if marker.exists():
            need(operation.read(work, marker.name) == dict(plan=pin), "PHASE_DRIFT")
            phase = name

    def mark(name):
        operation.confirm(work, name+".json", dict(plan=pin))

    if action == "apply":
        need(phase in ("backup", "suspended", "detached"), "WINDOW_RETURNING")
        if suspend:
            suspend(evidence)
        need(check() == evidence, "DETACH_EVIDENCE_CHANGED")
        if phase != "detached":
            mark("suspended")
            for key in ("docker", "guard"):
                path = units[key]
                if os.path.lexists(path):
                    need(capture(path) == files[key], "UNIT_CHANGED")
                    path.unlink()
                operation.sync_dir(path.parent)
            reload()
        need(readback(False) == saved["frame"], "OTHER_DOCKER_BINDINGS_CHANGED")
        need(check() == evidence, "DETACH_EVIDENCE_CHANGED")
        mark("detached")
        return "DETACHED"

    need(action in ("withdraw", "restore"), "EXISTING_BACKUP")
    if phase == "restored":
        return "RESTORED"
    mark("returning")
    if withdraw:
        withdraw(evidence, phase)
    mark("withdrawn")
    if action == "withdraw":
        return "WITHDRAWN"
    mark("isolated")
    mark("restoring")
    # D-231: restore the guard for the legacy launcher only. Docker never requires it.
    hook = units["docker"]
    if os.path.lexists(hook):
        need(capture(hook) == files["docker"], "FOREIGN_UNIT_PRESERVED")
        hook.unlink()
        operation.sync_dir(hook.parent)
    restore_guard(units["guard"], files["guard"], pin)
    reload()
    need(readback(False) == saved["frame"], "GUARD_RESTORE_DRIFT")
    if resume:
        resume(evidence)
    mark("restored")
    return "RESTORED"


OLD = "ouf-accendi.service"
NEW = ("ouf-guardian.timer", "ouf-guardian.service", "ouf-platform-start.service")
RENEW = "ouf-r3-cert-renewal.timer"


def stop_source(batch, proof, ids, work, pin):
    rt = instance.Docker(batch["instance"])
    cid = batch["origin"]["sourceCid"]
    if rt.inspect(cid)["State"]["Running"]:
        need(instance.source_proof(batch, ids) == proof, "PREDECESSOR_CHANGED")
        operation.confirm(work, "source-stop.json", dict(plan=pin))
        rt.stop(cid)
    need(operation.read(work, "source-stop.json") == dict(plan=pin), "SOURCE_STOP_REQUIRED")
    instance.verify_stopped(batch, proof)


def resume_source(batch, proof, ids, work, pin):
    if not (work/"source-stop.json").exists() or (work/"source-restored.json").exists():
        return
    need(operation.read(work, "source-stop.json") == dict(plan=pin), "SOURCE_STOP_REQUIRED")
    rt = instance.Docker(batch["instance"])
    cid = batch["origin"]["sourceCid"]
    if not rt.inspect(cid)["State"]["Running"]:
        instance.verify_stopped(batch, proof)
        operation.confirm(work, "source-start.json", dict(plan=pin))
        rt.start(cid)
    for attempt in range(30):
        try:
            live = instance.source_proof(batch, ids)
            break
        except ConnectionError:
            if attempt == 29:
                raise
            rt.pause()
    expected = proof
    if (work/"source-start.json").exists():
        need(operation.read(work, "source-start.json") == dict(plan=pin), "SOURCE_START_DRIFT")
        expected = dict(proof, postgres=dict(proof["postgres"], startedAt=live["postgres"]["startedAt"]))
    need(live == expected, "PREDECESSOR_CHANGED")
    operation.confirm(work, "source-restored.json", dict(plan=pin))


def verify_return(batch, state, parent, proposal):
    from .window import return_journal, run_path
    head = state/"gateway-head"
    current = operation.read(state, head.name) if head.exists() else None
    need(current == proposal.get("gateway", {}).get("parent"), "GATEWAY_RETURN_REQUIRED")
    claim = parent/"gateway-AVVIO.run"
    if claim.exists():
        forward = run_path(state, operation.read(parent, claim.name)["run"])
        if (forward/"gateway.apply.result").is_file():
            applied = operation.read(forward, "gateway.apply.result")
            need((forward/"gateway.returned").is_file(), "GATEWAY_RETURN_REQUIRED")
            returned = operation.read(forward, "gateway.returned")
            reverse = run_path(state, returned["run"])
            request = operation.read(reverse, "gateway.return.review")["request"]
            need(returned == dict(run=reverse.name, applied=applied, successor=current)
                 and request["releaseRun"] == forward.name and request["phase"] == "return"
                 and request["digest"] == applied["digest"] and operation.read(reverse, "approvals") == ["return"]
                 and operation.read(reverse, "gateway.return.result") == {"status":"RETURNED"},
                 "GATEWAY_RETURN_REQUIRED")
    rt = instance.Docker(batch["instance"])
    for module, profile in batch["modules"].items():
        need(rt.inspect(profile["container"], missing=True) is None, "WRITER_ACTIVE")
        journal = return_journal(batch, state, parent, module)
        if journal is None:
            continue
        need((journal/"parked.json").is_file(), "WRITER_RETURN_REQUIRED")
        cid = operation.read(journal, "created.json")["cid"]
        doc = rt.inspect(cid)
        need(doc["Id"] == cid and not doc["State"]["Running"] and not doc["State"]["Restarting"]
             and doc["State"]["Pid"] == 0 and not doc["NetworkSettings"]["Networks"]
             and doc["HostConfig"]["RestartPolicy"]["Name"] == "no"
             and doc["Config"]["Labels"]["ouf.install.plan"] == journal.name, "WRITER_ACTIVE")
    cid = batch["instanceReceipt"]["postgresCid"]
    pg = rt.inspect(cid)
    need(pg["Id"] == cid != batch["origin"]["sourceCid"] and pg["Name"] == "/"+batch["instance"]["container"]
         and pg["HostConfig"]["RestartPolicy"]["Name"] == "no", "DATABASE_CHANGED")
    if pg["State"]["Running"]:
        rt.stop(cid)
    pg = rt.inspect(cid)
    need(not pg["State"]["Running"] and not pg["State"]["Restarting"] and pg["State"]["Pid"] == 0,
         "DATABASE_ACTIVE")


def bindings(root, work, socket):
    config, pins = root/"ops/vps/ouf-power.json", root/"r3-pins.json"
    for path in (config, pins):
        custody(path)
    current = boot.document(config.read_bytes())["r3"]
    expected = boot.document(pins.read_bytes())
    need(current["pointer"] == POINTER, "GUARD_POINTER_CHANGED")
    args = SimpleNamespace(install_root=current["install"], wrapper=current["wrapper"],
                           output_directory=str(work), timeout_seconds=30, docker_socket="unix://"+socket,
                           docker="/usr/bin/docker", nft="/usr/sbin/nft", systemctl="/usr/bin/systemctl")
    for key in ("docker", "nft", "systemctl", "wrapper"):
        path = Path(getattr(args, key))
        custody(path)
        setattr(args, key+"_sha256", boot.sha(path.read_bytes()))
    need(args.docker_sha256 == expected["DOCKER_SHA"] and args.nft_sha256 == expected["NFT_SHA"],
         "EXECUTABLE_CHANGED")
    return args, expected["files"]


def lock_site(locks, state, power):
    import fcntl
    locks.enter_context(boot.lock(state.parent/"lock"))
    # Serialize with finish, which cannot hold the exclusive A2 lock during its own startup.
    platform = Path("/var/lib/ouf-platform")
    if platform.exists():
        custody(platform, stat.S_ISDIR)
        lock = locks.enter_context((platform/"install.lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    custody(power, stat.S_ISDIR)
    fd = os.open(power, os.O_DIRECTORY | os.O_NOFOLLOW)
    locks.callback(os.close, fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def run(action, folder, state, power, pin):
    from datetime import datetime, timezone
    batch = boot.document(boot.private(folder/"d213.json"))
    need(batch["status"] == "CREATED" and "modules" in batch["origin"], "PREDECESSOR_REQUIRED")
    units = {key:Path(path) for key,path in UNITS.items()}
    for path in units.values():
        boot.ancestors(path)
    with ExitStack() as locks:
        lock_site(locks, state, power)
        parent, = [f.parent for f in state.glob("*/bootstrap.result") if f.parent.name.isdigit()
                   and boot.document(boot.private(f))["instanceReceipt"] == batch["instanceReceipt"]]
        records = boot.document(boot.private(parent/"bootstrap.result"))
        proposal = boot.document(boot.private(parent/"plan"))
        ref = proposal["draft"]
        draft = boot.document(boot.private(ref["path"], ref["sha256"]))
        need(ordinary_batch(draft) and ordinary_batch(batch)
             and draft["modules"].keys() == batch["modules"].keys()
             and all(draft["modules"][m].get(k) == row.get(k)
                     for m,row in batch["modules"].items() for k in ("container","journal"))
             and draft["origin"] == batch["origin"] and draft["instance"] == batch["instance"]
             and proposal["request"]["run"] == parent.name
             and boot.document(boot.private(parent/"apply.review"))["request"] ==
                 dict(proposal["request"], phase="apply", digest=digest(proposal))
             and digest(draft) == records["batchSha256"] == proposal["batchSha256"]
             and records["bootstrapReceipts"] == batch["receipts"]
             and boot.document(boot.private(parent/"approvals")) == ["apply"], "WINDOW_DRIFT")
        work = parent/"guard-retirement"
        args, sources = bindings(power, work, batch["instance"]["dockerSocket"])
        ctl = dict(path=args.systemctl, sha256=args.systemctl_sha256)
        def show(unit, fields):
            raw = boot.command(ctl, ["show", unit, "--all", "--property="+",".join(fields)])
            row = dict(line.split("=", 1) for line in raw.decode().splitlines())
            need(set(row) == set(fields), "INCOMPLETE_UNIT")
            return row

        active = dict(run=parent.name, digest=digest(proposal))
        need(boot.document(boot.private(state/"d213-active")) == active, "WINDOW_CLOSED")
        if action in ("plan", "apply"):
            need(not (parent/"onboarding.run").exists(), "WINDOW_CLOSED")
            end = datetime.strptime(proposal["request"]["until"], "%Y-%m-%dT%H:%M:%SZ")
            need(datetime.now(timezone.utc) < end.replace(tzinfo=timezone.utc), "WINDOW_EXPIRED")

        def status(unit):
            load = show(unit, ("LoadState",))
            if load["LoadState"] == "not-found":
                return load
            fields = ("LoadState", "ActiveState", "UnitFileState")
            return show(unit, fields if unit.endswith(".timer") else fields + ("MainPID", "ControlPID"))

        def quiet(unit):
            row = status(unit)
            if row["LoadState"] == "not-found":
                return
            need(row["UnitFileState"] in ("disabled", "static") and row["ActiveState"] in ("inactive", "failed")
                 and all(row.get(k, "") in ("", "0") for k in ("MainPID", "ControlPID")), "LAUNCHER_ACTIVE")

        def disable(unit):
            row = status(unit)
            if row["LoadState"] != "not-found":
                if row["UnitFileState"] == "enabled":
                    boot.command(ctl, ["disable", unit])
                if row["ActiveState"] not in ("inactive", "failed"):
                    boot.command(ctl, ["stop", unit])
            quiet(unit)

        def owners():
            result = {}
            for unit in (OLD, RENEW):
                row = status(unit)
                if unit == RENEW and row["LoadState"] == "not-found":
                    continue
                need(row["LoadState"] == "loaded" and row["UnitFileState"] in ("enabled", "disabled"),
                     "LEGACY_UNIT_DRIFT")
                result[unit] = dict(enabled=row["UnitFileState"] == "enabled",
                                    active=row["ActiveState"] in ("active", "activating"))
            return result

        suspended = None
        def suspend(evidence):
            nonlocal suspended
            need(evidence["window"] == digest(proposal), "WINDOW_CLOSED")
            for unit in NEW:
                quiet(unit)
            disable(OLD)
            if RENEW in evidence["owners"]:
                disable(RENEW)
                quiet(RENEW.replace(".timer", ".service"))
            stop_source(batch, evidence["source"], proposal["sourceIds"], work, pin)
            suspended = evidence

        def withdraw(evidence, phase):
            need(evidence["window"] == digest(proposal), "WINDOW_CLOSED")
            for unit in NEW:
                disable(unit)
            if phase != "restoring":
                disable(OLD)
            advanced = (work/"detached.json").exists() or any((parent/(m+".run")).exists() for m in batch["modules"])
            if action == "restore" and (advanced or (parent/"gateway-AVVIO.run").exists()):
                verify_return(batch, state, parent, proposal)
            for unit in NEW:
                quiet(unit)

        def resume(evidence):
            restore_renewal(state.parent, evidence["renewal"], pin)
            resume_source(batch, evidence["source"], proposal["sourceIds"], work, pin)
            # Leave the old service's existing After= ordering intact, without any Docker dependency.
            deps = show(OLD, ("After", "Wants"))
            need(GUARD in deps["After"].split(), "LEGACY_ORDER_DRIFT")
            if GUARD not in deps["Wants"].split():
                boot.command(ctl, ["add-wants", OLD, GUARD])
                need(GUARD in show(OLD, ("Wants",))["Wants"].split(), "LEGACY_GUARD_DRIFT")
            for unit in (RENEW, OLD):
                if unit not in evidence["owners"]:
                    continue
                before = evidence["owners"][unit]
                if before["enabled"] and status(unit)["UnitFileState"] != "enabled":
                    boot.command(ctl, ["enable", unit])
                need(status(unit)["UnitFileState"] == ("enabled" if before["enabled"] else "disabled"),
                     "LEGACY_RESTORE_DRIFT")
                if before["active"] and status(unit)["ActiveState"] not in ("active", "activating"):
                    boot.command(ctl, ["--no-block", "start", unit])

        pointer, receipt = boot.sealed_receipt(POINTER)
        need(receipt["generation"] == 2 and receipt["schema"] == "ouf.semantic-lease-kernel-generation.v1",
             "G2_REQUIRED")
        prefix = "tools/semantic_lease_kernel_migration/"
        need(pointer["observerHash"] == sources[prefix+"boot_dispatcher.py"]
             and receipt["closure"][receipt["runner"]] == sources[prefix+"boot_runner_v2.py"], "GUARD_SOURCE_DRIFT")
        for name, expected in receipt["closure"].items():
            need(not Path(name).is_absolute() and ".." not in Path(name).parts, "GUARD_SOURCE_DRIFT")
            boot.private(Path(receipt["directory"])/name, expected)
        profile = boot.document(boot.private(receipt["bootProfile"]["path"], receipt["bootProfile"]["sha256"]))
        owner = boot.document(boot.private(profile["coordinatedConfiguration"], receipt["configurationHash"]))
        conf = boot.document(boot.private(profile["bootConfiguration"], profile["bootConfigurationHash"]))
        need(profile["coordinatedConfigurationHash"] == receipt["configurationHash"]
             and owner["kernel"]["generation"] == 2 and owner["kernel"] == conf["kernel"] and owner["commonLockFile"] == conf["lockFile"]
             and owner["nftPath"] == conf["nftPath"] == args.nft and owner["nftSha256"] == args.nft_sha256, "G2_PROFILE_DRIFT")
        install = Path(args.install_root)
        if action in ("plan", "apply"):
            first = operate.observe(args, output_exists=work.exists())
            cids = sorted(row["cid"] for row in first["candidates"].values())
            need(len(set(cids)) == 2, "PAIR_REQUIRED")
            locks.enter_context(operate.I.operation_locks(install, cids))
        locks.enter_context(boot.directory_lock(install/"authorization"))
        locks.enter_context(boot.lock(owner["commonLockFile"]))

        def check():
            need(boot.document(boot.private(state/"d213-active")) == dict(run=parent.name, digest=digest(proposal))
                 and not (parent/"onboarding.run").exists(), "WINDOW_CLOSED")
            end = datetime.strptime(proposal["request"]["until"], "%Y-%m-%dT%H:%M:%SZ")
            need(datetime.now(timezone.utc) < end.replace(tzinfo=timezone.utc), "WINDOW_EXPIRED")
            observation = operate.observe(args, output_exists=work.exists())
            need(observation == first and boot.sealed_receipt(POINTER) == (pointer, receipt), "G2_DRIFT")
            head = observation["authorization"]
            signed = operate.I.A.validate(boot.private(install/"authorization"/(str(head["sequence"])+".json"), head["sha256"]))
            need(signed["runtimeConfigurationSha256"] == observation["configurationSha256"]
                 and signed["lease"]["leaseStructureHash"] == owner["expectedStructureHash"]
                 and signed["lease"]["ownerConfigurationSha256"] == receipt["configurationHash"], "OTHER_COORDINATOR")
            journal = boot.document(boot.private(owner["journalFile"]))
            need(owner["binding"] and all(journal[k] == v for k,v in owner["binding"].items()), "LEASE_DRIFT")
            tables = boot.tables(dict(path=args.nft, sha256=args.nft_sha256), conf["kernel"]["tableName"])
            closed(observation, journal, tables)
            need(boot.digest(boot.structure(tables)) == owner["expectedStructureHash"]
                 and boot.digest(boot.stable(tables)) == conf["expectedFootprint"], "NFT_DRIFT")
            sup = show(operate.I.UNIT, ("ActiveState","UnitFileState","MainPID","ControlPID"))
            need(sup["ActiveState"] in ("inactive","failed") and sup["UnitFileState"] == "disabled"
                 and sup["MainPID"] == sup["ControlPID"] == "0", "SUPERVISOR_ACTIVE")
            if suspended:
                quiet(OLD)
                instance.verify_stopped(batch, suspended["source"])
                source, legacy = suspended["source"], suspended["owners"]
            else:
                source, legacy = instance.source_proof(batch, proposal["sourceIds"]), owners()
            renewal = renewal_files(state.parent) if (state.parent/"managed-files.json").exists() else {}
            need(RENEW not in legacy or renewal, "RENEWAL_INCOMPLETE")
            return dict(window=digest(proposal), source=source, owners=legacy, renewal=renewal,
                        observation=digest(observation), bindings=digest(vars(args)),
                        pointer=digest(pointer), journal=digest(journal), docker=show("docker.service", ("MainPID",)))

        def readback(attached):
            deps = ("Requires","After","Wants","BindsTo","Requisite")
            docker = show("docker.service", ("DropInPaths","ExecStartPre","NeedDaemonReload","MainPID",*deps))
            need(docker["NeedDaemonReload"] == "no" and (action == "restore" or int(docker["MainPID"]) > 1),
                 "DOCKER_CHANGED")
            need((UNITS["docker"] in docker["DropInPaths"].split()) == attached
                 and (POINTER in docker["ExecStartPre"]) == attached, "DOCKER_BINDING_DRIFT")
            if attached or action == "restore":
                command = boot_command(units["guard"].read_bytes(), "ExecStart")
                unit = show(GUARD, ("FragmentPath","NeedDaemonReload","DropInPaths","ExecStart"))
                need((not attached or command == boot_command(units["docker"].read_bytes(), "ExecStartPre"))
                     and command.endswith(" -I -B "+pointer["observerFile"]+" --pointer "+POINTER+
                                          " --self-sha256 "+pointer["observerHash"])
                     and unit["FragmentPath"] == UNITS["guard"] and not unit["DropInPaths"]
                     and unit["NeedDaemonReload"] == "no" and command in unit["ExecStart"]
                     and (not attached or command in docker["ExecStartPre"]), "GUARD_CHANGED")
            if not attached:
                need(all(GUARD not in docker[k].split() for k in deps)
                     and not os.path.lexists(units["docker"]) and (action == "restore" or not os.path.lexists(units["guard"]))
                     and pointer["observerFile"] not in docker["ExecStartPre"], "GUARD_STILL_BOUND")
            return dict(dropins=[p for p in docker["DropInPaths"].split() if p != UNITS["docker"]],
                        dependencies={k:sorted(set(docker[k].split()) - {GUARD}) for k in deps})

        return transition(action, pin, units, work, check, lambda:boot.command(ctl, ["daemon-reload"]), readback,
                          suspend=suspend, withdraw=withdraw, resume=resume)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "withdraw", "restore"))
    for name in ("folder", "state", "power"):
        parser.add_argument(name, type=Path)
    parser.add_argument("pin", nargs="?")
    args = parser.parse_args()
    try:
        need(args.action == "plan" or re.fullmatch("[a-f0-9]{64}", args.pin or ""), "PLAN_REQUIRED")
        need(sys.platform == "linux" and os.geteuid() == 0, "ROOT_REQUIRED")
        os.umask(0o077)
        print(run(**vars(args)))
    except Exception as error:
        print(str(error) if re.fullmatch("[A-Z0-9_]{1,80}", str(error)) else "GUARD_TRANSITION_HELD", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
