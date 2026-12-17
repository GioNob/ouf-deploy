#!/usr/bin/env python3
"""Recovery pass and maintenance declaration. Also installed as the archive's __main__.py."""
import argparse
import fcntl
import os
from pathlib import Path
import sys
import time

if Path(__file__).is_file():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from platform_restart.docker import Docker
from platform_restart.profile import Held, canonical, custody, load_profile, private_dir, require
from platform_restart.watch import MAINTENANCE, Watch, declare


def operation(args, directory):
    if args.mode == "maintenance-on":
        declare(args.receipts, args.minutes, time.time())
        # The declaration is already effective. Wait for the action that may be in progress.
        deadline = time.monotonic() + 120
        while True:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return dict(status="MAINTENANCE_ON", minutes=args.minutes)
            except BlockingIOError:
                require(time.monotonic() < deadline, "PASS_STILL_RUNNING")
                time.sleep(0.5)
    if args.mode == "maintenance-off":
        (Path(args.receipts) / MAINTENANCE).unlink(missing_ok=True)
        return dict(status="MAINTENANCE_OFF")
    custody(args.profile)
    cfg = load_profile(Path(args.profile).read_bytes(), args.profile_sha256)
    require(cfg["receipts"] == args.receipts, "OUTPUT_BINDING_CHANGED")
    private_dir(cfg["incidents"])
    watch = Watch(cfg, args.profile_sha256, Docker(cfg),
                  boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  booted=time.time() - time.clock_gettime(time.CLOCK_BOOTTIME))
    if args.mode == "check":
        return watch.check()
    try:
        # Shared with the governed start and stop, and with any other watcher.
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return dict(status="BUSY")
    return watch.run_once()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["run", "check", "maintenance-on", "maintenance-off"])
    for field in ("profile", "profile-sha256", "receipts"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--minutes", type=int)
    args = parser.parse_args()
    if (args.mode == "maintenance-on") != (args.minutes is not None):
        parser.error("maintenance-on requires --minutes")
    try:
        require(os.geteuid() == 0, "ROOT_REQUIRED")
        private_dir(args.receipts)
        directory = os.open(args.receipts, os.O_DIRECTORY)
        try:
            result = operation(args, directory)
        finally:
            os.close(directory)
    except (Held, OSError) as error:
        reason = str(error) if isinstance(error, Held) else "IO_FAILED"
        print("<3>" + canonical(dict(status="HELD", reason=reason)).decode(), file=sys.stderr)
        return 1
    print(canonical(result).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
