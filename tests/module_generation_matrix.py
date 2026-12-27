"""Each row produces three crash points crossed with two independent continuations."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from test_module_release_generation import OLD, NEW, PG, generations, operation, return_operation
from tools.module_release import recovery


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
        for row in EFFECTS:
            if row[0] != command:
                continue
            for when in ("before", "during", "after"):
                for returning in (False, True):
                    def run(self, row=row, when=when, returning=returning):
                        if command == "dedicated":
                            self.mcp_interruption("matrix", (row, when, returning))
                        elif command in ("install", "uninstall"):
                            self.first_install("matrix:" + command, (row, when, returning))
                        else:
                            check(self, row, when, returning)
                    suffix = "return" if returning else "resume"
                    setattr(cls, f"test_{row[2]}_{when}_{suffix}", run)
        return cls
    return register
