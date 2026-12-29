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

from tools.module_release import operation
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


def capture(path):
    unit_custody(path)
    info = path.stat()
    need(info.st_size <= 65536, "UNIT_CUSTODY")
    return dict(mode=stat.S_IMODE(info.st_mode), content=path.read_bytes().hex())


def transition(action, pin, units, work, check, reload, readback):
    """The saved plan is also the immutable backup. A crash can only resume towards restore."""
    need(action in ("plan", "apply", "restore"), "INVALID_GUARD_ACTION")
    backup = work / "backup.json"
    if action in ("plan", "apply"):
        need(not os.path.lexists(backup), "EXISTING_BACKUP_USE_RESTORE")
        evidence = check()
        frame = readback(True)
        plan = dict(evidence=evidence, frame=frame, files={k:capture(path) for k,path in units.items()})
        if action == "plan":
            return digest(plan)
        need(pin == digest(plan), "DETACH_PLAN_CHANGED")
        work.mkdir(mode=0o700, exist_ok=True)
        operation.sync_dir(work.parent)
        operation.record(work, backup.name, plan)
    custody(backup)
    saved = boot.document(backup.read_bytes())
    need(pin == digest(saved) and set(saved["files"]) == set(units), "BACKUP_DRIFT")
    files = saved["files"]

    def restore():
        operation.confirm(work, "restoring.json", dict(plan=pin))
        for key, path in units.items():
            if os.path.lexists(path):
                need(capture(path) == files[key], "FOREIGN_UNIT_PRESERVED")
        for key in ("guard", "docker"):
            path = units[key]
            if not os.path.lexists(path):
                entry = files[key]
                with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                    temporary = Path(stream.name)
                    try:
                        stream.write(bytes.fromhex(entry["content"]))
                        stream.flush()
                        temporary.chmod(entry["mode"])
                        os.fsync(stream.fileno())
                        stream.close()
                        os.link(temporary, path)
                    finally:
                        stream.close()
                        temporary.unlink(missing_ok=True)
                operation.sync_dir(path.parent)
            need(capture(path) == files[key], "FOREIGN_UNIT_PRESERVED")
        reload()
        need(readback(True) == saved["frame"], "GUARD_RESTORE_DRIFT")

    if action == "restore":
        restore()
        operation.confirm(work, "restored.json", dict(plan=pin))
        return "RESTORED"
    need(check() == saved["evidence"], "DETACH_EVIDENCE_CHANGED")
    try:
        for key in ("docker", "guard"):
            path = units[key]
            need(capture(path) == files[key], "UNIT_CHANGED")
            path.unlink()
            operation.sync_dir(path.parent)
        reload()
        need(readback(False) == saved["frame"], "OTHER_DOCKER_BINDINGS_CHANGED")
        need(check() == saved["evidence"], "DETACH_EVIDENCE_CHANGED")
        operation.record(work, "detached.json", dict(plan=pin))
    except Exception:
        restore()
        raise
    return "DETACHED"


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
        if action != "restore":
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
            return dict(window=digest(proposal), observation=digest(observation), bindings=digest(vars(args)),
                        pointer=digest(pointer), journal=digest(journal), docker=show("docker.service", ("MainPID",)))

        def readback(attached):
            deps = ("Requires","After","Wants","BindsTo","Requisite")
            docker = show("docker.service", ("DropInPaths","ExecStartPre","NeedDaemonReload","MainPID",*deps))
            need(docker["NeedDaemonReload"] == "no" and (action == "restore" or int(docker["MainPID"]) > 1),
                 "DOCKER_CHANGED")
            need((UNITS["docker"] in docker["DropInPaths"].split()) == attached
                 and (POINTER in docker["ExecStartPre"]) == attached, "DOCKER_BINDING_DRIFT")
            if attached:
                command = boot_command(units["guard"].read_bytes(), "ExecStart")
                unit = show(GUARD, ("FragmentPath","NeedDaemonReload","DropInPaths","ExecStart"))
                need(command == boot_command(units["docker"].read_bytes(), "ExecStartPre")
                     and command.endswith(" -I -B "+pointer["observerFile"]+" --pointer "+POINTER+
                                          " --self-sha256 "+pointer["observerHash"])
                     and unit["FragmentPath"] == UNITS["guard"] and not unit["DropInPaths"]
                     and unit["NeedDaemonReload"] == "no" and command in unit["ExecStart"]
                     and command in docker["ExecStartPre"], "GUARD_CHANGED")
            else:
                need(all(GUARD not in docker[k].split() for k in deps)
                     and not any(os.path.lexists(path) for path in units.values())
                     and pointer["observerFile"] not in docker["ExecStartPre"], "GUARD_STILL_BOUND")
            return dict(dropins=[p for p in docker["DropInPaths"].split() if p != UNITS["docker"]],
                        dependencies={k:sorted(set(docker[k].split()) - {GUARD}) for k in deps})

        return transition(action, pin, units, work, check, lambda:boot.command(ctl, ["daemon-reload"]), readback)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "restore"))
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
