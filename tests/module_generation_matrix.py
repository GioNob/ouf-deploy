"""Crash boundaries and single transient faults in the reads preceding each effect."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from test_module_release_generation import OLD, NEW, PG, generations, operation, return_operation
from tools.module_release import generation, install_operation as install, recovery, reviewed


# Operation, state at dispatch, external effect, successful continuation, return.
# During = Engine mutation without reply. After = first observation made,
# interrupted before the caller can use it. A consumed signal is never repeated.
EFFECTS = (
    ("apply", "PREPARING", "load", "GATED", "ROLLED_BACK"),
    ("apply", "PARKING", "stop", "GATED", "ROLLED_BACK"),
    ("apply", "PARKING", "disconnect", "GATED", "ROLLED_BACK"),
    ("apply", "PARKING", "rename", "GATED", "ROLLED_BACK"),
    ("apply", "CREATING", "create", "GATED", "ROLLED_BACK"),
    ("apply", "STARTING", "start", "GATED", "ROLLED_BACK"),
    ("dedicated", "MIGRATING", "migrate", "READY", "ROLLED_BACK"),
    ("migrate", "SIGNALLING", "signal", "READY", "ROLLED_BACK"),
    ("rollback", "RETURNING", "stop", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "disconnect", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "rename", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "restore_name", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "connect", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "start", "ROLLED_BACK", "ROLLED_BACK"),
    ("rollback", "RETURNING", "signal", "ROLLED_BACK", "ROLLED_BACK"),
    ("install", "install-intent", "create", "READY", "ROLLED_BACK"),
    ("install", "start-intent", "start", "READY", "ROLLED_BACK"),
    ("install", "signal", "signal", "READY", "ROLLED_BACK"),
    ("uninstall", "park-intent", "stop", "ROLLED_BACK", "ROLLED_BACK"),
    ("uninstall", "park-intent", "disconnect", "ROLLED_BACK", "ROLLED_BACK"),
    ("uninstall", "park-intent", "rename", "ROLLED_BACK", "ROLLED_BACK"),
)


@contextmanager
def interrupt(rt, root, effect, when, phase):
    from tools.module_release.generation import state
    name = "rename" if effect == "restore_name" else effect
    real = getattr(rt, name)
    inspect = rt.inspect
    dispatched = False

    def send(*args, **kwargs):
        nonlocal dispatched
        if effect == "restore_name" and args[0] != OLD:
            return real(*args, **kwargs)
        if phase.isupper():
            assert state(root) == phase, (state(root), phase)
        else:
            assert (root / (phase + ".json")).is_file(), phase
        if when == "before":
            raise KeyboardInterrupt
        value = real(*args, **kwargs)
        if when == "during":
            raise KeyboardInterrupt
        dispatched = True
        return value

    def observe(*args, **kwargs):
        value = inspect(*args, **kwargs)
        if dispatched:
            raise KeyboardInterrupt
        return value

    with patch.object(rt, "inspect", observe), patch.object(rt, name, send):
        yield


# Follow the real read sequence, including repeated calls to the same reader.
# Parking covers stop through rename. Return covers parking and reconnection.
WINDOWS = {
    "stop-intent": "rename", "park-intent": "rename", "return-intent": "start",
    "create-intent": "create", "install-intent": "create", "start-intent": "start",
    "migration-intent": "migrate", "restore-signal": "signal",
    "release-signal-prepared": "signal", "signal-prepared": "signal",
    "release-signal": "signal", "signal": "signal",
    "receipt": "unlock", "return-receipt": "unlock",
}


class Reads:
    def __init__(self, fault=None):
        self.fault = fault
        self.points = []
        self.window = None

    def run(self, case, rt, root, action, resume, expected):
        with ExitStack() as stack:
            def wrap(owner, name, *, effect=False):
                real = getattr(owner, name)

                def call(*args, **kwargs):
                    if effect:
                        if WINDOWS.get(self.window) == name:
                            self.window = None
                    elif self.window:
                        point = (self.window, name, len(self.points))
                        self.points.append(point)
                        if point == self.fault:
                            raise TimeoutError
                    return real(*args, **kwargs)

                stack.enter_context(patch.object(owner, name, call))

            record = operation.record
            def publish(directory, name, data):
                record(directory, name, data)
                marker = name.removesuffix(".json")
                if directory == root and marker in WINDOWS:
                    self.window = marker

            for module in (operation, install):
                stack.enter_context(patch.object(module, "record", publish))
                wrap(module, "read")
            for name in ("inspect", "image_defaults", "process", "owned_containers"):
                wrap(rt, name)
            for name in ("generation_facts", "application_identity"):
                wrap(operation.postgres, name)
            wrap(operation.flyway, "observe")
            wrap(generation.instance, "password")
            for name in set(WINDOWS.values()) - {"unlock"}:
                wrap(rt, name, effect=True)
            # Exercise both checked() calls and the handler check on the pidfd
            # path without touching any host process or requiring Linux.
            if expected in ("READY", "ROLLED_BACK") and "install" not in rt.p:
                cid = NEW if expected == "READY" else OLD
                stack.enter_context(patch.object(reviewed, "Docker", type(rt)))
                kernel = Mock(wraps=reviewed.os, pidfd_open=lambda pid: pid, close=Mock())
                stack.enter_context(patch.object(reviewed, "os", kernel))
                wrap(kernel, "pidfd_open")
                signals = Mock(SIGUSR1=10, pidfd_send_signal=lambda fd, sig: rt.signal(cid))
                stack.enter_context(patch.object(reviewed, "signals", signals))
            result = action()
        if self.fault:
            case.assertIn(self.fault, self.points)
            case.assertNotIn(self.fault[0], ("release-signal", "signal"), "read after dispatch marker")
            case.assertFalse((root / "migration-failure.json").exists(), result)
            case.assertFalse((root / "failure.json").exists(), result)
            if self.fault[0] in ("release-signal-prepared", "signal-prepared") and self.fault[1] not in (
                    "generation_facts", "application_identity", "observe"):
                case.assertEqual(result["status"], "RETRY", result)
                case.assertFalse((root / (self.fault[0].removesuffix("-prepared") + ".json")).exists())
                case.assertNotIn("spring-flyway", rt.events)
            # The lock can already be retired when a cleanup read fails.
            result = resume() if reviewed.lock_path(rt.p).exists() else action()
        case.assertEqual(result["status"], expected, result)
        for event in ("create", "migrate", "spring-flyway", "signal:2", "signal:1"):
            case.assertLessEqual(rt.events.count(event), 1, (event, rt.events))


def check(case, row, when, returning):
    command, phase, effect, expected, restored = row
    with generations() as (p, rt, _, _, history):
        original = deepcopy((rt.docs["3"*64], rt.docs[PG], history))
        stamp = operation.plan(p, rt)["planSha256"]
        root = Path(p["journal"]) / stamp
        apply = lambda: operation.apply(p, stamp, rt)
        rollback = lambda: return_operation.run(p, stamp, rt)
        action = apply
        if command != "apply":
            stage = apply()
            case.assertEqual(stage["status"], "GATED", stage)
            action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
            if command == "rollback":
                case.assertEqual(action()["status"], "READY")
                action = rollback
        if isinstance(when, Reads):
            when.run(case, rt, root, action, lambda: recovery.resume(p, rt, recovery.proposal(p, rt)), expected)
            case.assertEqual((rt.docs["3"*64], rt.docs[PG], history), original)
            return
        with interrupt(rt, root, effect, when, phase), case.assertRaises(KeyboardInterrupt):
            action()
        if returning:
            action, expected = rollback, restored
        elif command == "migrate" and when == "before":
            expected = restored
        if returning:
            result = rollback()
        else:
            result = recovery.resume(p, rt, recovery.proposal(p, rt))
        case.assertEqual(result.get("rollback", result["status"]), expected, result)
        case.assertEqual(action(), result)
        if expected == restored:
            with operation.public_output.scope(p):
                case.assertTrue(operation.ready(rt, rt.inspect(OLD), p["readiness"]))
            if NEW in rt.docs:
                case.assertFalse(rt.docs[NEW]["State"]["Running"])
                case.assertFalse(rt.docs[NEW]["NetworkSettings"]["Networks"])
        case.assertLessEqual(rt.events.count("create"), 1)
        case.assertLessEqual(rt.events.count("signal:2"), 1)
        case.assertEqual((rt.docs["3"*64], rt.docs[PG], history), original)


def matrix(command):
    def register(cls):
        def exercise(self, row, when, returning):
            if command == "dedicated":
                self.mcp_interruption("matrix", (row, when, returning))
            elif command in ("install", "uninstall"):
                self.first_install("matrix:" + command, (row, when, returning))
            else:
                check(self, row, when, returning)

        def transient_reads(self):
            def run(trial):
                if command == "install_dedicated":
                    return self.first_mcp_install(trial)
                row = next(r for r in EFFECTS if r[0] == command)
                exercise(self, row, trial, False)

            trace = Reads()
            run(trace)
            self.assertTrue(trace.points)
            print(f"{command}: {len(trace.points)} transient read faults", flush=True)
            for point in trace.points:
                with self.subTest(read=point):
                    run(Reads(point))

        setattr(cls, f"test_{command}_transient_reads", transient_reads)
        for row in EFFECTS:
            if row[0] != command:
                continue
            for when in ("before", "during", "after"):
                for returning in (False, True):
                    def run(self, row=row, when=when, returning=returning):
                        exercise(self, row, when, returning)
                    suffix = "return" if returning else "resume"
                    setattr(cls, f"test_{row[2]}_{when}_{suffix}", run)
        return cls
    return register
