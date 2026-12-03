"""Operator entry point for the private g3 window."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys

from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J

from .controllers import Commands
from .driver import DEADLINE_RECONCILE, Driver, Window, reason, require
from .host import Host


STOP_APPLY_SECONDS = 80


class Deadline(BaseException):
    pass


@contextmanager
def alarm(seconds):
    def expired(signum, frame):
        raise Deadline()
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def custody(parent):
    import fcntl

    J.private_directory(B, parent)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(parent, flags)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            require(False, "WINDOW_INVOCATION_BUSY")
        require(os.path.samestat(os.fstat(fd), parent.lstat()), "WINDOW_CUSTODY_CHANGED")
        yield fd
    finally:
        os.close(fd)


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--window", default="/root/ouf-g3-window.json")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", allow_abbrev=False)
    commands.add_parser("plan", allow_abbrev=False).add_argument("step")
    apply = commands.add_parser("apply", allow_abbrev=False)
    apply.add_argument("step")
    apply.add_argument("--plan-sha256", required=True)
    returning = commands.add_parser("return", allow_abbrev=False).add_subparsers(dest="command", required=True)
    returning.add_parser("plan", allow_abbrev=False).set_defaults(step="return")
    apply_return = returning.add_parser("apply", allow_abbrev=False)
    apply_return.set_defaults(step="return")
    apply_return.add_argument("--plan-sha256", required=True)
    return parser.parse_args(argv)


def main(argv=None):
    args = arguments(argv)
    try:
        require(sys.platform == "linux" and os.geteuid() == os.getegid() == 0
                and sys.flags.isolated and sys.flags.dont_write_bytecode, "ROOT_ISOLATED_REQUIRED")
        os.umask(0o077)
        path = B.safe(args.window)
        raw = B.private(path)
        seal = B.sha(raw)
        budget = STOP_APPLY_SECONDS if args.command == "apply" and args.step == "stop" else None
        window = Window(B.document(raw), budget_seconds=budget)
        window.verify_seal = lambda: B.private(path, seal)
        if args.command != "status":
            window.check_step(args.step)
        parent = B.safe(window.value.get("stateParent", str(path.parent)))
        with custody(parent) as fd:
            root = parent / ("g3-" + seal)
            exists = os.path.lexists(root)
            if exists:
                J.private_directory(B, root)
            try:
                left = window.remaining(before_open=True)
            except ValueError:
                driver = Driver(root, seal, window, None)
                require(args.command in ("status", "apply"), "WINDOW_CLOSED")
                result = (driver.status() if args.command == "status"
                          else driver.apply(args.step, args.plan_sha256))
            else:
                with alarm(left):
                    if args.command == "plan" and not exists:
                        window.remaining(before_open=args.step == "preflight")
                        J.make_directory(B, root)
                    backend = None
                    if args.command != "apply" or exists:
                        backend = Host(window, {"path": str(path), "sha256": seal}, root, Commands(window, fd))
                    driver = Driver(root, seal, window, backend)
                    if args.command == "status":
                        result = driver.status()
                    elif args.command == "plan":
                        result = driver.plan(args.step)
                    else:
                        result = driver.apply(args.step, args.plan_sha256)
    except (Deadline, subprocess.TimeoutExpired):
        result = {"status": "HELD", "missing": DEADLINE_RECONCILE}
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        result = {"status": "HELD", "missing": reason(error)}
    print(B.canonical(result).decode("ascii"), flush=True)
    return int(result["status"] == "HELD")

