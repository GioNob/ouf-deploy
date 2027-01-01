#!/usr/bin/env python3
"""Operator CLI, also installed as the archive's __main__.py."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import time

if Path(__file__).is_file():  # Repository entry point. A zipapp already contains the package.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from platform_restart.controller import Controller, incident, receipt, stamp
from platform_restart.docker import Docker
from platform_restart.identity import reserve
from module_release import messages
from platform_restart.profile import Held, canonical, custody, load_profile, private_dir, require, sha


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["plan", "apply", "boot", "watch", "status", "auto"])
    parser.add_argument("--action", choices=["start", "stop"])
    parser.add_argument("--plan-sha256")
    for field in ("profile", "profile-sha256", "receipts", "incidents"):
        parser.add_argument("--" + field, required=True)
    args = parser.parse_args()
    if ((args.mode in ("boot", "watch", "status")) != (args.action is None)
            or (args.mode == "apply") != (args.plan_sha256 is not None)):
        parser.error("plan/apply require --action; only apply requires --plan-sha256")
    if args.mode != "status":
        return execute(args)
    # Status reads the atomically published snapshot without taking a
    # writer's lock. Only actual contention may defer the read.
    for attempt in range(9):
        try:
            return execute(args)
        except BlockingIOError:
            if not attempt:
                print("Attesa breve · lettura della sorveglianza occupata", flush=True)
            if attempt == 8:
                print("ATTESA · sorveglianza ancora occupata, riprovare ouf-stato")
                return 75
            time.sleep(.25)


def execute(args):
    action = args.action or "start"
    try:
        import fcntl
        require(os.geteuid() == 0, "ROOT_REQUIRED")
        private_dir(args.receipts)
        private_dir(args.incidents)
        # Both paths come from the installation, independently of the bytes under validation.
        inherited = os.environ.get("OUF_COPY_SITE_FD")
        fd = os.open(args.receipts, os.O_DIRECTORY) if inherited is None else int(inherited)
        require(os.path.samestat(os.fstat(fd), Path(args.receipts).stat()), "SITE_LOCK_CHANGED")
        recovery = None
        owner = ExitStack()
        stop = None
        try:
            fallback = dict(schema="ouf.platform-restart-receipt.v1", mode=args.mode, action=action,
                            startedAt=stamp(), status="HELD", level=None, container=None, events=[],
                            profileSha256=args.profile_sha256)
            boot_id = None
            try:
                if args.mode == "auto" and action == "start" and inherited is None:
                    marker = Path(args.receipts)/"stopped"
                    previous = marker.stat() if marker.exists() else None
                if args.mode == "auto" and action == "stop":
                    from platform_restart import recovery
                    stop = recovery.request_stop(args.receipts, owner)
                if args.mode != "status":
                    flags = fcntl.LOCK_EX if args.mode == "auto" else fcntl.LOCK_EX | fcntl.LOCK_NB
                    reserve(lambda: fcntl.flock(fd, flags), wait=args.mode == "plan")
                if args.mode == "boot":
                    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                custody(args.profile)
                cfg = load_profile(Path(args.profile).read_bytes(), args.profile_sha256)
                require(cfg["receipts"] == args.receipts and cfg["incidents"] == args.incidents,
                        "OUTPUT_BINDING_CHANGED")
                source_hash = sha(Path(sys.argv[0]).read_bytes())
            except (OSError, Held) as error:
                if args.mode == "status":
                    raise  # Read-only, including on failure. No receipt or incident.
                fallback["reason"] = (str(error) if isinstance(error, Held) else
                                      "OPERATION_BUSY" if isinstance(error, BlockingIOError) else "IO_FAILED")
                # No admitted plan, hence no boot claim. A transient read failure
                # must not consume this boot or shadow an existing checkpoint.
                if args.mode == "boot" and fallback["reason"] != "BOOT_ALREADY_ATTEMPTED":
                    incident(args.incidents, fallback)
                result = {**fallback, "receipt": receipt(args.receipts, fallback), "deferred": True}
            else:
                ctl = Controller(cfg, args.profile_sha256, Docker(cfg), source_hash=source_hash)
                if "recovery" in cfg:
                    from platform_restart import recovery
                    monitor = recovery.monitor
                    if args.mode != "status":
                        recovery.reconcile_stops(args.receipts)
                    current = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                    if args.mode in ("watch", "status"):
                        return monitor(ctl, args.mode, current)
                else:
                    require(args.mode not in ("watch", "status", "auto"), "RECOVERY_NOT_INSTALLED")
                if args.mode == "auto":
                    if action == "start" and inherited is None:
                        recovery.resume_after_stop(args.receipts, previous)
                    result = ctl.run("plan", action)
                    if result["status"] != "PLAN_READY":
                        print("FERMO", result["reason"], result.get("message") or messages.describe(result["reason"]))
                        return 75 if recovery.retry_boot(result) else 1
                    args.mode, args.plan_sha256 = "apply", result["planSha256"]
                if "recovery" in cfg and args.mode == "apply" and action == "stop":
                    if stop is None:
                        stop = recovery.request_stop(args.receipts, owner)
                    stop = recovery.begin_stop(stop)
                    monitor(ctl, "stop", current)
                on_boot = None
                if "recovery" in cfg and args.mode == "boot":
                    on_boot = lambda: monitor(ctl, "start", current)
                result = ctl.run(args.mode, action, args.plan_sha256, boot_id, on_boot_success=on_boot)
                if "recovery" in cfg and action == "stop" and result["status"] == "SUCCEEDED":
                    recovery.finish_stop(stop, True)
                    stop = None
                if "recovery" in cfg and args.mode != "boot" and action == "start" and result["status"] == "SUCCEEDED":
                    monitor(ctl, "start", current)
        finally:
            try:
                if stop is not None and stop.exists() and stop != recovery.COPY_PAUSE:
                    recovery.finish_stop(stop, False)
                    print("Spegnimento annullato. Verificare la causa e usare ouf-accendi per ripartire.",
                          file=sys.stderr)
            finally:
                owner.close()
                os.close(fd)
    except (OSError, ImportError, Held, ValueError, KeyError, TypeError) as error:
        if args.mode == "status" and isinstance(error, BlockingIOError):
            raise
        code = str(error) if isinstance(error, Held) else "PLATFORM_RESTART_CUSTODY_OR_IO_FAILED"
        if args.mode in ("boot", "watch"):
            print("<3>" + canonical(dict(reason=getattr(error, "code", code))).decode(), file=sys.stderr)
        else:
            print("<3>" + code, messages.describe(code), file=sys.stderr)
        return 1
    if result.get("reason"):
        result.setdefault("message", messages.describe(result["reason"]))
    print(canonical(result).decode())
    if args.mode == "boot" and result["status"] == "HELD":
        if result["reason"] in ("STOP_REQUESTED", "BOOT_ALREADY_ATTEMPTED"):
            return 0
        return 75 if result.get("deferred") or result["reason"] == "OPERATION_BUSY" else 2
    if result["status"] == "HELD" and (result["reason"] == "OPERATION_BUSY" or recovery and recovery.retry_boot(result)):
        return 75
    return int(result["status"] == "HELD")


if __name__ == "__main__":
    raise SystemExit(main())
