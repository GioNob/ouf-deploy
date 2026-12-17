import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]

from tools.module_release.frame import ENTRY
from tools.platform_restart import identity, watch, watch_install
from tools.platform_restart.controller import persist
from tools.platform_restart.profile import Held, canonical, load_profile, sha

START = 1_800_000_000


def configuration():
    """A database, two applications with a gate at successive levels, and a proxy."""
    def gated(name, port):
        return dict(containerName=name,
                    gate=dict(entrypoint=ENTRY, identity=dict(source="module-release", module=name, journalRoot="/j/" + name,
                                                              executorRoot="/executor")),
                    readiness=dict(type="actuator", address="127.0.0.1", port=port, path="/ready", acceptStatus=[200],
                                   timeoutSeconds=1, budgetSeconds=5))
    plain = dict(type="tcp", network="net", port=1, timeoutSeconds=1)
    levels = [[dict(containerName="db", readiness=plain)], [gated("app", 2)], [gated("api", 3)],
              [dict(containerName="proxy", readiness=plain)]]
    return dict(schema="ouf.platform-restart-profile.v1", governedElsewhere=["peer-a", "peer-b"],
                levels=[dict(timeoutSeconds=5, containers=c) for c in levels],
                docker=dict(path="/example/docker", sha256="a" * 64), dockerSocket="/example/socket",
                stopTimeoutSeconds=2, inventoryTimeoutSeconds=30, receipts="/example/receipts",
                incidents="/example/incidents", bootRetryDelaysSeconds=[1, 2])


class Killed(BaseException):
    """The process disappears: no handler of the watcher may run."""


class Engine:
    def __init__(self, clock, names):
        self.clock = clock
        self.trace = []
        self.broken = set()
        self.down = False
        self.rows = {}
        for index, name in enumerate(names):
            self.rows[name] = dict(cid=f"{index + 1:064x}", name="/" + name, status="running", gate=False,
                                   started=START - 5000, finished=START - 6000)

    def stamp(self, value):
        return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")

    def row(self, cid):
        return next(row for row in self.rows.values() if row["cid"] == cid)

    def crash(self, name):
        self.rows[name].update(status="exited", finished=self.clock.now, gate=False)

    def command(self, *args, deadline=None):
        if self.down:
            raise Held("DOCKER_COMMAND_FAILED")
        if args[0] == "ps":
            return "".join(f"{row['cid']} {row['name'][1:]}\n" for row in self.rows.values())
        if args[0] == "kill":
            row = self.row(args[2])
            self.trace.append(("USR1", row["name"][1:]))
            row["gate"] = False
            if row["name"][1:] in self.broken:
                self.crash(row["name"][1:])
            return ""
        return "\n".join(json.dumps([r["cid"], r["name"], r["status"], self.stamp(r["started"]),
                                     self.stamp(r["finished"]), int(r["cid"], 16) + 1, 137, False])
                         for r in map(self.row, args[5:] if args[3] == "--format" else ()))

    def change(self, action, cid, deadline):
        row = self.row(cid)
        name = row["name"][1:]
        self.trace.append((action, name))
        row.update(status="running", started=self.clock.now, gate=name in ("app", "api"))
        if name in self.broken and not row["gate"]:
            self.crash(name)

    def gate_state(self, step, gate, deadline):
        row = self.row(step["observation"]["cid"])
        return ("generation", 10), "armed" if row["gate"] else "application"

    def inspect(self, cid, deadline):
        return dict(running=self.row(cid)["status"] == "running", restarting=False, status="running", cid=cid,
                    networks={"net": dict(live="192.0.2.1")})


class WatchTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        raw = canonical(configuration())
        self.cfg = load_profile(raw, sha(raw))
        for field in ("receipts", "incidents"):
            path = Path(folder.name) / field
            path.mkdir()
            self.cfg[field] = str(path)
        self.now = START
        self.engine = Engine(self, ["db", "app", "api", "proxy", "peer-a", "peer-b", "app-retained"])
        self.refused = {}      # container -> error raised by the release journal
        self.lock_error = None
        self.locked = False
        self.enterContext(patch.object(watch, "concluded", side_effect=self.concluded))
        self.enterContext(patch.object(identity, "release_locks", side_effect=self.locks))
        self.boot = "boot-1"
        self.booted = START - 100_000

    def concluded(self, binding, name, cid, docker):
        if name in self.refused:
            raise self.refused[name]
        return dict(command=["/app"], entrypoint=ENTRY, imageId="sha256:" + "b" * 64)

    @contextlib.contextmanager
    def locks(self, sources):
        if self.lock_error:
            raise self.lock_error
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def sleep(self, seconds):
        self.now += seconds

    def step(self, advance=30):
        self.now += advance
        waiting = lambda pid, entry: next(r["gate"] for r in self.engine.rows.values() if int(r["cid"], 16) + 1 == pid)
        watcher = watch.Watch(self.cfg, "f" * 64, self.engine, boot_id=self.boot, booted=self.booted,
                              wall=lambda: self.now, clock=lambda: self.now, sleep=self.sleep, gate=waiting,
                              tcp=lambda *args: True)
        watcher.gated_ready = lambda *args, **kwargs: True
        self.journal = io.StringIO()
        with contextlib.redirect_stderr(self.journal):
            return watcher.run_once()

    def incidents(self):
        return [json.loads(p.read_bytes()) for p in Path(self.cfg["incidents"]).iterdir()]

    def state(self):
        return json.loads((Path(self.cfg["receipts"]) / watch.STATE).read_bytes())

    def test_a_healthy_platform_is_left_alone_and_writes_nothing(self):
        self.step()
        self.step()
        self.assertEqual(self.engine.trace, [])
        self.assertEqual(self.journal.getvalue(), "")

    def test_crash_is_recovered_through_the_gate(self):
        self.engine.crash("app")
        self.step()
        self.assertEqual(self.engine.trace, [("start", "app"), ("USR1", "app")])
        self.assertIn("SERVICE_DOWN", self.journal.getvalue())
        self.step()
        self.assertIn("SERVICE_RUNNING", self.journal.getvalue())
        self.step(1000)
        self.assertEqual(self.state()["members"], {})
        self.assertEqual(self.incidents(), [])

    def test_host_or_docker_restart_follows_the_levels(self):
        for name in self.engine.rows:
            self.engine.crash(name)
        self.boot = "boot-2"
        self.step()
        self.assertEqual(self.engine.trace, [("start", "db"), ("start", "app"), ("USR1", "app"),
                                             ("start", "api"), ("USR1", "api"), ("start", "proxy")])
        for excluded in ("peer-a", "peer-b", "app-retained"):
            self.assertEqual(self.engine.rows[excluded]["status"], "exited")

    def test_a_restart_by_someone_else_gets_its_time(self):
        self.engine.crash("app")
        self.step(5)
        self.assertEqual(self.engine.trace, [])
        self.engine.rows["app"].update(status="running", started=self.now, gate=True)
        self.step(30)
        self.assertEqual(self.engine.trace, [])
        self.step(31)
        self.assertEqual(self.engine.trace, [("USR1", "app")])

    def test_release_in_progress_or_waiting_is_never_touched(self):
        self.engine.rows["app"].update(gate=True, started=self.now)
        self.engine.crash("api")
        self.refused["app"] = identity.OpenTransaction("receipt.json")
        for _ in range(10):
            self.step(60)
        self.assertEqual(self.engine.trace, [("start", "api"), ("USR1", "api")])
        self.assertEqual(self.incidents(), [])
        self.assertEqual(self.state()["members"]["app"]["failures"], 0)
        self.step(3600)
        self.assertEqual([i["reason"] for i in self.incidents()], ["RELEASE_TRANSACTION_OPEN"])
        # As soon as the release is concluded the same service is opened, without waiting for a turn.
        self.refused.clear()
        self.step()
        self.assertEqual(self.engine.trace[-1], ("USR1", "app"))

    def test_executor_lock_excludes_every_service(self):
        self.engine.crash("db")
        self.engine.crash("app")
        self.lock_error = identity.OpenTransaction("executor-lock")
        self.step()
        self.assertEqual(self.engine.trace, [])
        self.lock_error = None
        self.step()
        self.assertEqual([t for t in self.engine.trace if t[0] == "start"], [("start", "db"), ("start", "app")])

    def test_pending_release_is_recognized_without_taking_the_executor_lock(self):
        self.engine.crash("app")
        self.refused["app"] = identity.OpenTransaction("receipt.json")
        self.step()
        identity.release_locks.assert_not_called()

    def test_unverified_version_is_never_started(self):
        self.engine.crash("app")
        self.refused["app"] = Held("RELEASE_IMAGE_MISMATCH")
        for _ in range(12):
            self.step(60)
        self.assertEqual(self.engine.trace, [])
        incident, = self.incidents()
        self.assertEqual((incident["container"], incident["reason"]), ("app", "RELEASE_IMAGE_MISMATCH"))

    def test_static_gate_and_first_start_belong_to_the_release(self):
        gate = self.cfg["levels"][1]["containers"][0]["gate"]
        del gate["identity"]
        gate.update(imageId="sha256:" + "b" * 64, command=["/app"])
        self.engine.crash("app")
        self.engine.rows["api"]["status"] = "created"
        self.step(60)
        self.assertEqual(self.engine.trace, [])
        self.assertEqual({n: e["reason"] for n, e in self.state()["members"].items()},
                         {"app": "RELEASE_STATE_UNPROVEN", "api": "FIRST_START_REQUIRES_UPGRADE_OWNER"})

    def test_repeated_crash_slows_down_without_giving_up(self):
        self.engine.broken.add("db")
        self.engine.crash("db")
        attempts = []
        for _ in range(4 * 3600 // 30):
            known = len(self.engine.trace)
            self.step()
            attempts += [self.now] * (len(self.engine.trace) - known)
        gaps = [b - a for a, b in zip(attempts, attempts[1:])]
        self.assertEqual(gaps[:5], [30, 60, 120, 240, 480])
        self.assertEqual(set(gaps[5:]), {900})
        self.assertEqual(len(self.incidents()), 1)
        self.engine.broken.clear()
        self.step(900)
        self.step()
        self.assertEqual(self.engine.rows["db"]["status"], "running")

    def test_dependents_restart_as_soon_as_the_dependency_returns(self):
        self.engine.broken.update(("db", "app"))
        self.engine.crash("db")
        for _ in range(10):
            self.step()
        self.engine.crash("app")
        for _ in range(60):
            self.step()
        self.engine.broken.remove("db")
        while self.engine.rows["db"]["status"] != "running":
            self.step()
        self.engine.broken.clear()
        # The turn of the application is still far away: the return of the database brings it forward.
        self.assertGreater(self.state()["members"]["app"]["nextAt"], self.now + 60)
        self.step()
        self.assertEqual(self.engine.rows["app"]["status"], "running")

    def test_absent_dependency_does_not_block_the_others(self):
        del self.engine.rows["db"]
        self.engine.crash("app")
        self.step()
        self.assertEqual(self.engine.trace, [("start", "app"), ("USR1", "app")])
        self.assertEqual(self.state()["members"]["db"]["reason"], "MISSING_CONTAINER")

    def test_declared_maintenance_expires_by_itself(self):
        watch.declare(self.cfg["receipts"], 60, self.now)
        self.engine.crash("db")
        self.engine.down = True  # Docker must not even be queried.
        self.assertEqual(self.step()["maintenance"], "DECLARED")
        self.assertEqual(self.incidents(), [])
        self.engine.down = False
        self.step(3600)
        self.assertEqual(self.engine.trace, [("start", "db")])

    def test_maintenance_declared_during_the_pass_stops_the_next_effect(self):
        self.engine.crash("db")
        self.engine.crash("app")
        change = self.engine.change
        def then_declare(*args):
            change(*args)
            watch.declare(self.cfg["receipts"], 60, self.now)
        self.engine.change = then_declare
        self.step()
        self.assertEqual(self.engine.trace, [("start", "db")])

    def receipt(self, action, when, events=("event",)):
        name = f"apply-{when}-{action}.json"
        persist(self.cfg["receipts"], name, dict(action=action, events=list(events)))
        os.utime(Path(self.cfg["receipts"]) / name, (when, when))

    def test_governed_stop_is_a_maintenance_until_start_or_reboot(self):
        self.engine.crash("db")
        self.receipt("stop", START)
        self.receipt("start", START + 1, events=())  # Denied: without effects.
        self.assertEqual(self.step()["maintenance"], "GOVERNED_STOP")
        self.receipt("start", START + 2)
        self.assertIsNone(self.step()["maintenance"])
        self.receipt("stop", START + 3)
        self.assertEqual(self.step()["maintenance"], "GOVERNED_STOP")
        self.booted = START + 10
        self.assertIsNone(self.step()["maintenance"])

    def test_invalid_declarations(self):
        for minutes in (0, 1441, True, None):
            with self.assertRaisesRegex(Held, "MAINTENANCE_DURATION_INVALID"):
                watch.declare(self.cfg["receipts"], minutes, self.now)
        # A clock that moved back must not extend it beyond the limit.
        watch.declare(self.cfg["receipts"], 1440, self.now + 5000)
        self.assertIsNone(self.step()["maintenance"])

    def test_watcher_killed_between_start_and_signal(self):
        self.engine.crash("app")
        with patch.object(self.engine, "gate_state", side_effect=Killed), self.assertRaises(Killed):
            self.step()
        self.assertEqual(self.engine.trace, [("start", "app")])
        self.assertEqual(self.state()["members"]["app"]["failures"], 1)
        self.step(61)
        self.assertEqual(self.engine.trace, [("start", "app"), ("USR1", "app")])

    def test_damaged_state_does_not_prevent_recovery(self):
        (Path(self.cfg["receipts"]) / watch.STATE).write_text("{")
        self.engine.crash("db")
        self.step()
        self.assertEqual(self.engine.trace, [("start", "db")])

    def test_valid_json_with_a_wrong_shape_is_recovered(self):
        good = dict(cid=self.engine.rows["db"]["cid"], since=START, failures=2, nextAt=START + 500, reason="NOT_STABLE",
                    down=True)
        shapes = [[], "x", None, {"db": None}, {"db": []}, {"db": {}}, {"db": dict(good, nextAt="later")},
                  {"db": dict(good, failures=-1)}, {"db": dict(good, since=START * 9)}, {"db": dict(good, down=1)}]
        self.engine.crash("db")
        self.step()
        base = self.state()
        for changes in [dict(members=m) for m in shapes] + [dict(members={}, engine=v) for v in ([1], {}, dict(since="x"))]:
            with self.subTest(changes):
                (Path(self.cfg["receipts"]) / watch.STATE).write_bytes(canonical({**base, **changes}))
                self.engine.trace.clear()
                self.engine.crash("db")
                self.step()
                self.assertEqual(self.engine.trace, [("start", "db")])
        # A damaged entry does not cost the others their delays.
        (Path(self.cfg["receipts"]) / watch.STATE).write_bytes(canonical(
            {**base, "members": {"app": [], "db": dict(good, since=self.now, nextAt=self.now + 500)}}))
        self.engine.trace.clear()
        self.engine.crash("db")
        self.step()
        self.assertEqual(self.engine.trace, [])

    def test_docker_unavailable_is_reported_once_and_resumes(self):
        self.engine.down = True
        for _ in range(30):
            self.assertEqual(self.step()["engine"], "DOCKER_COMMAND_FAILED")
        self.assertEqual([i["container"] for i in self.incidents()], [None])
        self.engine.down = False
        self.engine.crash("db")
        self.step()
        self.assertEqual(self.engine.trace, [("start", "db")])

    def test_container_changed_after_the_observation(self):
        self.engine.crash("app")
        def restarted(sources):
            self.engine.rows["app"].update(status="running", started=self.now)
            return contextlib.nullcontext()
        with patch.object(identity, "release_locks", side_effect=restarted):
            self.step()
        self.assertEqual(self.engine.trace, [])

    def test_new_container_starts_a_new_episode(self):
        self.engine.broken.add("db")
        self.engine.crash("db")
        for _ in range(20):
            self.step()
        self.engine.broken.clear()
        self.engine.rows["db"].update(cid="e" * 64)
        self.engine.crash("db")
        self.step()
        self.assertEqual(self.engine.rows["db"]["status"], "running")

    def test_check_explains_without_effects(self):
        self.refused["api"] = Held("RELEASE_CID_MISMATCH")
        watcher = watch.Watch(self.cfg, "f" * 64, self.engine, boot_id="b", booted=0, wall=lambda: self.now,
                              gate=lambda *args: False)
        result = {s["container"]: (s["recoverable"], s["reason"]) for s in watcher.check()["services"]}
        self.assertEqual(result, dict(db=(True, None), app=(True, None), api=(False, "RELEASE_CID_MISMATCH"),
                                      proxy=(True, None)))
        self.assertEqual((self.engine.trace, list(Path(self.cfg["receipts"]).iterdir())), ([], []))


class ReleaseProofTests(unittest.TestCase):
    """The journal written by the installed executor decides whether a container may be opened."""

    def setUp(self):
        import test_module_release as producer
        self.case = producer.ReleaseTest()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        # Real modules have private inputs, which the producer binds with a keyed digest.
        self.case.rt.docs[producer.OLD]["Config"]["Env"].append("SPRING_DATASOURCE_PASSWORD=fixture")
        self.old, self.new = producer.OLD, producer.NEW
        self.call, self.request = self.case.governed_dispatch()
        self.enterContext(patch.object(watch, "custody"))
        self.enterContext(patch.object(identity, "custody"))

    def prove(self, cid):
        """Read a copy arranged as on the host, as the journal stands at this moment."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(self.case.root, root / "state")
        profile = dict(self.case.p, journal=str(root / "state"))
        (root / "profile.json").write_text(json.dumps({"modules": {profile["module"]: profile}}))
        def launch(cid):
            doc = self.case.rt.docs[cid]
            return {**{k: doc[k] for k in ("Id", "Image")}, "Name": "/" + profile["container"], "Config": doc["Config"]}
        docker = SimpleNamespace(cfg=dict(dockerSocket=profile["dockerSocket"]), release_launch=launch)
        binding = dict(module=profile["module"], executorRoot=str(root), journalRoot=str(root / "state"))
        return watch.concluded(binding, profile["container"], cid, docker)

    def advance(self, phase, approvals):
        self.request["phase"] = phase
        result = self.call(approvals)
        if "digest" in result:
            self.request["digest"] = result["digest"]
        return result

    def test_only_the_outcome_of_a_concluded_release(self):
        self.advance("plan", 0)
        self.assertEqual(self.advance("apply", 1)["status"], "GATED")
        # The new version waits at the gate for the approval of its migration.
        for cid in (self.new, self.old):
            with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
                self.prove(cid)
        self.assertEqual(self.advance("migrate", 2)["status"], "READY")
        proven = self.prove(self.new)
        self.assertEqual((proven["entrypoint"], proven["command"]), (ENTRY, self.case.p["gate"]["command"]))
        with self.assertRaisesRegex(Held, "RELEASE_CID_MISMATCH"):
            self.prove(self.old)
        # The retained predecessor may be removed: it is not part of the proof.
        del self.case.rt.docs[self.old]
        self.prove(self.new)

    def test_automatic_return_after_a_failed_migration(self):
        self.advance("plan", 0)
        self.assertEqual(self.advance("apply", 1)["status"], "GATED")
        self.case.rt.fault = "readiness"
        with self.assertRaisesRegex(Exception, "ROLLED_BACK"):
            self.advance("migrate", 2)
        receipt, = self.case.root.glob("*/receipt.json")
        saved = json.loads(receipt.read_bytes())
        self.assertEqual((saved["status"], saved["rollback"]), ("HELD", "ROLLED_BACK"))
        proven = self.prove(self.old)
        self.assertEqual(proven["imageId"], self.case.rt.docs[self.old]["Image"])
        with self.assertRaisesRegex(Held, "RELEASE_CID_MISMATCH"):
            self.prove(self.new)
        # Without every element of the receipt, or with the lock, the outcome is not proven.
        for change in (dict(predecessorReadiness="DOWN"), dict(restoredCid=self.new), dict(rollback="HELD")):
            receipt.write_text(json.dumps({**saved, **change}))
            with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
                self.prove(self.old)
        receipt.write_text(json.dumps(saved))
        lock = self.case.root / (self.case.p["module"] + ".lock")
        lock.mkdir()
        with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
            self.prove(self.old)


class HistoryTests(unittest.TestCase):
    """Sequences of releases, with the outcomes that the executor writes."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("state", "journal"):
            (self.root / name).mkdir()
        self.enterContext(patch.object(watch, "custody"))
        self.enterContext(patch.object(identity, "custody"))
        self.enterContext(patch.object(identity, "ready_head"))
        self.runs = 0

    def release(self, old, new, outcome):
        self.runs += 1
        plan = dict(module="m", operation="module-release", oldCid=old * 64, oldImage="image-" + old,
                    ci=dict(imageId="image-" + new), run=self.runs)
        source = identity.digest(plan)
        directory = self.root / "journal" / source
        directory.mkdir()
        def put(name, value):
            (directory / name).write_bytes(canonical(value))
        put("plan.json", plan)
        put("created.json", dict(cid=new * 64))
        if outcome in ("READY", "RETURNED", "UNPUBLISHED"):
            put("receipt.json", dict(status="READY", successorCid=new * 64, planSha256=source))
        if outcome == "AUTOMATIC":
            put("receipt.json", dict(status="HELD", rollback="ROLLED_BACK", predecessorReadiness="UP",
                                     restoredCid=old * 64, planSha256=source))
        if outcome in ("READY", "RETURNED"):
            (self.root / "state/module-m.ready").write_bytes(canonical(dict(planSha256=source)))
        if outcome in ("RETURNED", "INTERRUPTED_RETURN"):
            put("return-intent.json", dict(cid=new * 64, planSha256=source))
            put("return-receipt.json", dict(status="ROLLED_BACK", restoredCid=old * 64, predecessorReadiness="UP",
                                            planSha256=source))

    def current(self):
        cid, image, _ = watch.current(self.root / "state", self.root / "journal", "m")
        self.assertEqual(image, "image-" + cid[0])
        return cid[0]

    def test_sequences(self):
        for sequence, expected in [
            ([("a", "b", "AUTOMATIC")], "a"),
            ([("a", "b", "AUTOMATIC"), ("a", "c", "AUTOMATIC")], "a"),
            ([("a", "b", "AUTOMATIC"), ("a", "c", "READY")], "c"),
            ([("a", "b", "READY"), ("b", "c", "AUTOMATIC")], "b"),
            ([("a", "b", "READY"), ("b", "c", "AUTOMATIC"), ("b", "d", "READY")], "d"),
            ([("a", "b", "READY"), ("b", "c", "RETURNED")], "b"),
            ([("a", "b", "RETURNED"), ("a", "c", "AUTOMATIC")], "a"),
            ([("a", "b", "INTERRUPTED_RETURN")], "a"),
            ([("a", "b", "READY"), ("b", "c", "INTERRUPTED_RETURN")], "b"),
        ]:
            with self.subTest(sequence):
                for path in (self.root / "journal").iterdir():
                    shutil.rmtree(path)
                (self.root / "state/module-m.ready").unlink(missing_ok=True)
                for step in sequence:
                    self.release(*step)
                self.assertEqual(self.current(), expected)

    def test_completed_but_unpublished_release_is_open(self):
        self.release("a", "b", "READY")
        self.release("b", "c", "UNPUBLISHED")
        with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
            self.current()

    def test_one_open_transaction_excludes_the_module(self):
        self.release("a", "b", "READY")
        self.release("b", "c", "STARTED")
        with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
            self.current()


class UpdateTests(unittest.TestCase):
    def test_updated_docker_is_accepted_under_root_custody(self):
        docker = watch.LocalDocker(configuration())
        with patch.object(watch, "custody") as custody:
            docker.verify()
        self.assertEqual([call.args[0] for call in custody.call_args_list], ["/example/docker", "/example/socket"])


@unittest.skipUnless(sys.platform == "linux", "flock")
class QuietTests(unittest.TestCase):
    def test_waits_for_the_real_lock_within_the_limit(self):
        import fcntl
        with tempfile.TemporaryDirectory() as folder:
            held = os.open(folder, os.O_DIRECTORY)
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaisesRegex(watch_install.Held, "TIMER_OFF_PASS_STILL_RUNNING"):
                with watch_install.quiet(folder, 0.5):
                    self.fail("entered during a pass")
            release = threading.Timer(0.5, os.close, (held,))
            release.start()
            with watch_install.quiet(folder, 10):
                self.assertTrue(release.finished.is_set())
                with self.assertRaises(BlockingIOError):
                    other = os.open(folder, os.O_DIRECTORY)
                    self.addCleanup(os.close, other)
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.units = self.folder / "units"
        self.units.mkdir()
        self.dest = self.folder / "watch"
        cfg = configuration()
        raw = canonical(cfg)
        profile = self.folder / "input.json"
        profile.write_bytes(raw)
        self.calls, self.enabled = [], False
        self.args = SimpleNamespace(mode="plan", profile=str(profile), profile_sha256=sha(raw), unit_dir=str(self.units),
                                    checksum="checksum", systemctl="manager", plan_sha256=None)
        def digest(path):
            return sha(Path(path).read_bytes()) if Path(path).is_file() else cfg["docker"]["sha256"]
        for name, value in dict(custody=None, private_dir=None).items():
            self.enterContext(patch.object(watch_install, name, return_value=value))
        self.enterContext(patch.object(watch_install, "safe_path", side_effect=Path))
        self.enterContext(patch.object(watch_install, "filehash", side_effect=digest))
        self.enterContext(patch("tools.platform_restart.install.filehash", side_effect=digest))
        self.enterContext(patch.object(watch_install, "publish", side_effect=lambda p, b, m: p.write_bytes(b)))
        self.enterContext(patch.object(watch_install, "quiet", side_effect=lambda *a: contextlib.nullcontext(), create=True))
        self.enterContext(patch.object(watch_install, "systemctl", side_effect=self.manager))

    def manager(self, binary, action, *rest, check=True):
        self.calls.append((action, *rest))
        if action in ("enable", "disable"):
            self.enabled = action == "enable"
        return {"is-enabled": "enabled" if self.enabled else "disabled",
                "is-active": "active" if self.enabled else "inactive"}.get(action, "")

    def install(self):
        self.args.plan_sha256 = watch_install.configure(self.args, self.dest)["planSha256"]
        self.assertFalse(self.dest.exists())
        self.args.mode = "apply"
        return watch_install.configure(self.args, self.dest)

    def test_installed_disabled_then_enabled_and_removed(self):
        self.assertEqual(self.install()["status"], "INSTALLED_DISABLED")
        self.assertFalse(self.enabled)
        service = (self.units / watch_install.SERVICE).read_text()
        self.assertNotRegex(service, "@[A-Z_]+@")
        # An update of the interpreter or of Docker must not turn off the recovery.
        self.assertEqual([line.split()[1] for line in (self.dest / "watch.sha256").read_text().splitlines()],
                         [str(self.dest / "watch.pyz")])
        self.args.mode = "enable"
        self.assertEqual(watch_install.administer(self.args, self.dest)["status"], "ENABLED")
        self.args.mode = "remove"
        self.assertEqual(watch_install.administer(self.args, self.dest)["status"], "REMOVED")
        self.assertFalse(self.enabled)
        self.assertEqual(([*self.units.iterdir()], self.dest.exists()), ([], False))

    def test_changed_plan_or_file_is_refused_but_the_return_is_not(self):
        self.install()
        (self.dest / "watch.pyz").write_bytes(b"changed")
        self.args.mode = "enable"
        with self.assertRaisesRegex(watch_install.Held, "INSTALLED_FILE_CHANGED"):
            watch_install.administer(self.args, self.dest)
        self.args.mode = "disable"
        self.assertEqual(watch_install.administer(self.args, self.dest)["status"], "DISABLED")
        self.args.mode, self.args.plan_sha256 = "apply", "0" * 64
        with self.assertRaisesRegex(watch_install.Held, "INSTALL_TARGET_CHANGED"):
            watch_install.configure(self.args, self.dest)

    def test_the_return_waits_for_the_pass_after_stopping_the_timer(self):
        self.install()
        order = []
        @contextlib.contextmanager
        def quiet(directory, seconds):
            self.assertEqual(directory, configuration()["receipts"])
            self.assertGreater(seconds, 0)
            order.append([c[0] for c in self.calls])
            yield
            order.append([c[0] for c in self.calls])
        self.calls.clear()
        self.args.mode = "disable"
        with patch.object(watch_install, "quiet", quiet):
            watch_install.administer(self.args, self.dest)
        self.assertEqual(order[0], ["disable"])
        self.assertIn("stop", order[1])

    def test_approved_digest_is_required(self):
        self.args.mode, self.args.plan_sha256 = "apply", "0" * 64
        with self.assertRaisesRegex(watch_install.Held, "INSTALL_PLAN_CHANGED"):
            watch_install.configure(self.args, self.dest)
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
