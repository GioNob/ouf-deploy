"""Sizing rules and state machine, without Docker."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from platform_restart.profile import Held
from postgres_tuning import sizing
from postgres_tuning.operation import Tuning, run
from postgres_tuning.sizing import GIB, MIB

spec = importlib.util.spec_from_file_location("postgres_tuning_cli", ROOT / "scripts/postgres-tuning.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

DEFAULTS = {"shared_buffers": 128 * MIB, "effective_cache_size": 4 * GIB, "wal_buffers": 4 * MIB,
            "max_wal_size": GIB, "min_wal_size": 80 * MIB, "work_mem": 4 * MIB,
            "maintenance_work_mem": 64 * MIB, "checkpoint_timeout": 300_000, "random_page_cost": 4.0,
            "wal_compression": "off", "jit": "on"}


def machine(total, available=None, cpus=8, disk=200 * GIB, **changes):
    return {**dict(memoryTotal=total, memoryAvailable=available or total * 3 // 4, memoryLimit=0, cpus=cpus,
                   shm=GIB, storage="ssd", walDiskFree=disk, walBytes=GIB, walSegment=16 * MIB,
                   maxConnections=100, hashMemMultiplier=2.0, gatherWorkers=2, autovacuumWorkers=3,
                   dynamicSharedMemory="posix", walCompressionMethods=["pglz", "lz4", "zstd", "on", "off"],
                   current=dict(DEFAULTS), uid=70), **changes}


def policy(percent=25):
    return dict(percent=percent, minFreeMemory=GIB, minFreeDisk=5 * GIB)


class SizingTest(unittest.TestCase):
    def propose(self, facts, percent=25, pins=None):
        values, reasons, problems, warnings = sizing.propose(facts, policy(percent), pins or {})
        self.assertEqual(set(values), set(sizing.KINDS))
        self.assertEqual(set(reasons), set(sizing.KINDS))
        self.assertTrue(all(reasons.values()))
        return {k: sizing.show(k, v) for k, v in values.items()}, reasons, problems, warnings

    def test_shared_reference_machine_gets_the_measured_values(self):
        values, _, problems, warnings = self.propose(machine(15 * GIB + 600 * MIB, 6 * GIB))
        self.assertEqual((problems, warnings), ([], []))
        self.assertEqual(values, {
            "shared_buffers": "1GB", "effective_cache_size": "3968MB", "wal_buffers": "64MB", "max_wal_size": "8GB",
            "min_wal_size": "1GB", "work_mem": "16MB", "maintenance_work_mem": "256MB",
            "checkpoint_timeout": "15min", "random_page_cost": "1.1", "wal_compression": "lz4", "jit": "off"})

    def test_small_shared_machine_keeps_the_floors(self):
        values, _, problems, _ = self.propose(machine(4 * GIB, 3 * GIB, cpus=2))
        self.assertEqual(problems, [])
        self.assertEqual((values["shared_buffers"], values["work_mem"], values["max_wal_size"]),
                         ("256MB", "4MB", "2GB"))
        values, _, problems, _ = self.propose(machine(GIB, 600 * MIB, cpus=1))
        self.assertEqual(values["shared_buffers"], "128MB")
        self.assertEqual(problems, ["MEMORY_INSUFFICIENT"])

    def test_large_dedicated_machine_stops_at_the_ceilings(self):
        values, _, problems, _ = self.propose(machine(256 * GIB, 240 * GIB, cpus=64, disk=2048 * GIB), 100)
        self.assertEqual(problems, [])
        self.assertEqual((values["shared_buffers"], values["effective_cache_size"], values["max_wal_size"],
                          values["work_mem"], values["maintenance_work_mem"]),
                         ("16GB", "192GB", "16GB", "64MB", "1GB"))

    def test_shared_machine_never_exceeds_its_share(self):
        for gib in (2, 4, 8, 16, 32, 64, 128, 512):
            shared, dedicated = (sizing.propose(machine(gib * GIB), policy(p), {})[0] for p in (25, 100))
            self.assertLessEqual(shared["shared_buffers"], max(128 * MIB, gib * GIB // 12))
            self.assertLessEqual(shared["shared_buffers"], dedicated["shared_buffers"])

    def test_little_free_memory_reduces_the_share_and_says_so(self):
        values, reasons, problems, _ = self.propose(machine(16 * GIB, 3 * GIB))
        self.assertEqual(problems, [])
        self.assertLess(sizing.parse("shared_buffers", values["shared_buffers"]), GIB)
        self.assertIn("quota ridotta", reasons["shared_buffers"])
        self.assertEqual(self.propose(machine(16 * GIB, GIB))[2], ["MEMORY_INSUFFICIENT"])

    def test_container_limit_replaces_the_machine_memory(self):
        limited = self.propose(machine(64 * GIB, memoryLimit=4 * GIB), 100)[0]
        self.assertEqual(limited["shared_buffers"], self.propose(machine(4 * GIB, 4 * GIB), 100)[0]["shared_buffers"])

    def test_disk_bounds_the_wal(self):
        values, reasons, problems, _ = self.propose(machine(16 * GIB, disk=24 * GIB))
        self.assertEqual((values["max_wal_size"], values["min_wal_size"], problems), ("4GB", "512MB", []))
        self.assertIn("disco", reasons["max_wal_size"])
        self.assertEqual(self.propose(machine(16 * GIB, disk=5 * GIB))[2], ["DISK_INSUFFICIENT"])

    def test_small_shm_bounds_work_mem(self):
        values, reasons, _, warnings = self.propose(machine(16 * GIB, shm=64 * MIB))
        self.assertEqual((values["work_mem"], warnings), ("8MB", []))
        self.assertIn("/dev/shm", reasons["work_mem"])
        self.assertEqual(self.propose(machine(16 * GIB, shm=64 * MIB), pins={"work_mem": "16MB"})[3],
                         ["WORK_MEM_ABOVE_SHM"])
        self.assertEqual(self.propose(machine(16 * GIB, shm=64 * MIB, dynamicSharedMemory="mmap"))[0]["work_mem"],
                         "16MB")

    def test_unknown_or_rotating_disk_keeps_the_planner_cost(self):
        for storage in ("unknown", "hdd"):
            self.assertEqual(self.propose(machine(16 * GIB, storage=storage))[0]["random_page_cost"], "4")

    def test_pins_win_and_are_checked(self):
        values, reasons, problems, _ = self.propose(machine(16 * GIB), pins={"shared_buffers": "512MB", "jit": "on"})
        self.assertEqual((values["shared_buffers"], values["max_wal_size"], values["jit"], problems),
                         ("512MB", "4GB", "on", []))
        self.assertEqual(reasons["shared_buffers"], "fissato nel profilo")
        self.assertIn("SHARED_BUFFERS_TOO_LARGE", self.propose(machine(16 * GIB), pins={"shared_buffers": "8GB"})[2])
        self.assertEqual(self.propose(machine(16 * GIB, disk=20 * GIB), pins={"max_wal_size": "16GB"})[2],
                         ["DISK_INSUFFICIENT"])
        self.assertEqual(self.propose(machine(16 * GIB), pins={"min_wal_size": "16GB"})[2], ["MIN_WAL_SIZE_INVALID"])

    def test_missing_lz4(self):
        facts = machine(16 * GIB, walCompressionMethods=["pglz", "on", "off"])
        self.assertEqual(self.propose(facts)[0]["wal_compression"], "pglz")
        self.assertEqual(self.propose(facts, pins={"wal_compression": "lz4"})[2], ["WAL_COMPRESSION_UNAVAILABLE"])

    def test_second_run_proposes_the_same_values(self):
        for total, percent in ((4, 25), (16, 25), (16, 100), (64, 100)):
            facts = machine(total * GIB)
            values = sizing.propose(facts, policy(percent), {})[0]
            again = {**facts, "current": values, "walBytes": 3 * GIB, "walDiskFree": facts["walDiskFree"] - 2 * GIB}
            self.assertEqual(sizing.propose(again, policy(percent), {})[0], values)

    def test_notation(self):
        for name, text in (("shared_buffers", "1GB"), ("work_mem", "1536kB"), ("checkpoint_timeout", "90s"),
                           ("random_page_cost", "1.1"), ("jit", "off")):
            self.assertEqual(sizing.show(name, sizing.parse(name, text)), text)
        for name, text in (("shared_buffers", "1G"), ("work_mem", "0MB"), ("jit", "off'; DROP"),
                           ("random_page_cost", "-1"), ("checkpoint_timeout", "15")):
            with self.assertRaises(ValueError):
                sizing.parse(name, text)
        self.assertEqual(sizing.observed("wal_buffers", "512", "8kB"), 4 * MIB)


class FakeHost:
    """A database whose settings file, running values and failures are explicit."""
    def __init__(self):
        self.file, self.live, self.busy = {}, dict(DEFAULTS), []
        self.up, self.restarts, self.refuse, self.cid = True, 0, None, "a" * 64
        self.command_line, self.rehearsals, self.crash_after = set(), 0, None

    def bind(self):
        return self.frame()

    def frame(self):
        return dict(name="fixture", cid=self.cid, image="sha256:" + "b" * 64, status="running" if self.up else "exited",
                    restartPolicy=dict(name="always", maximumRetryCount=0), networks={"n": dict(live="x", static=None)})

    def state(self, timeout=0):
        if not self.up:
            raise Held("POSTGRES_QUERY_FAILED")
        rows = {k: [None, None, "postmaster" if k in ("shared_buffers", "wal_buffers") else "sighup",
                    "command line" if k in self.command_line else "default", None] for k in DEFAULTS}
        return dict(version=170004, superuser=True, recovery=False, alterSystem="on", dataDirectory="/data",
                    settings=rows, overrides=[], current=dict(self.live))

    def facts(self, frame, state):
        return machine(16 * GIB, current=state["current"])

    def read_conf(self, directory):
        raw = json.dumps(self.file, sort_keys=True).encode()
        return raw, sizing.re.sub("[^0-9a-f]", "", raw.hex())[-64:].rjust(64, "0")

    def write_conf(self, directory, raw):
        self.file = json.loads(raw)

    def alter(self, values):
        for name, value in values.items():
            self.file[name] = value
            if self.crash_after == name:
                raise KeyboardInterrupt

    def load_file(self, names):
        for name in names:
            self.live[name] = self.file.get(name, DEFAULTS[name])

    def reload(self):
        self.load_file(set(DEFAULTS) - {"shared_buffers", "wal_buffers"})

    def start(self):
        self.up = self.refuse is None or not self.refuse(self.file)
        if self.up:
            self.load_file(DEFAULTS)

    def stop(self):
        self.up = False

    def restart(self):
        self.restarts += 1
        self.start()

    def rehearse(self, *_):
        self.rehearsals += 1

    def checkpoint(self):
        pass

    def activity(self):
        return self.busy.pop(0) if self.busy and isinstance(self.busy[0], list) else list(self.busy)

    def healthy(self, seconds):
        return self.up


class OperationTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.host, self.now = FakeHost(), 0.0
        self.cfg = dict(receipts=folder.name, host="shared", minFreeMemoryMiB=1024, minFreeDiskMiB=5120,
                        settings={}, quietSeconds=5, healthTimeoutSeconds=30)
        self.tuning = Tuning(self.cfg, "p" * 64, "c" * 40, self.host, clock=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds):
        self.now += seconds

    def go(self, mode, *args):
        return run(self.tuning, mode, *args)

    def held(self, reason, mode, *args):
        with self.assertRaises(Held) as caught:
            self.go(mode, *args)
        self.assertTrue(str(caught.exception).startswith(reason), caught.exception)

    def test_apply_never_writes_what_needs_a_restart(self):
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"]), ("PLANNED", []))
        result = self.go("apply", plan["planSha256"])
        self.assertEqual(result["waitingRestart"], ["shared_buffers", "wal_buffers"])
        self.assertNotIn("shared_buffers", self.host.file)
        self.assertEqual((self.host.live["max_wal_size"], self.host.restarts), (8 * GIB, 0))
        self.assertEqual(self.go("apply", plan["planSha256"])["status"], "ALREADY_APPLIED")

    def test_full_path_and_rollback(self):
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        self.assertEqual(self.go("verify", digest)["status"], "DIFFERENT")
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")
        self.assertEqual(self.go("restart", digest)["status"], "ALREADY_APPLIED")
        self.assertEqual(self.go("plan")["status"], "NOTHING_TO_DO")
        self.held("RESTART_APPROVAL_REQUIRED", "rollback", digest)
        self.assertEqual(self.go("rollback", digest, True), dict(status="ROLLED_BACK", restarted=True))
        self.assertEqual((self.host.file, self.host.live), ({}, DEFAULTS))
        self.assertEqual(self.go("rollback", digest)["status"], "ALREADY_PREVIOUS")

    def test_work_in_progress_blocks_before_any_change(self):
        digest = self.go("plan")["planSha256"]
        self.host.busy = ["ingestion-runs"]
        self.held("WORK_IN_PROGRESS", "restart", digest)
        self.assertEqual((self.host.file, self.host.restarts), ({}, 0))
        # The work starts only after the settings are written: they are taken back, no restart happens.
        self.host.busy = [[]] * 7 + [["ingestion-runs"]]
        self.held("RETURNED_TO_PREVIOUS:WORK_IN_PROGRESS", "restart", digest)
        self.assertEqual((self.host.file, self.host.restarts, self.host.up), ({}, 0, True))

    def test_failed_restart_returns_alone_and_keeps_the_reloadable_part(self):
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        applied = dict(self.host.file)
        self.host.refuse = lambda file: "shared_buffers" in file
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "restart", digest)
        self.assertTrue(self.host.up)
        self.assertEqual((self.host.file, self.host.live["shared_buffers"]), (applied, 128 * MIB))
        self.assertEqual(self.go("rollback", digest), dict(status="ROLLED_BACK", restarted=False))
        self.assertEqual(self.host.file, {})

    def test_return_retries_until_the_engine_answers(self):
        digest = self.go("plan")["planSha256"]
        attempts = []
        self.host.refuse = lambda file: attempts.append(1) or len(attempts) < 4
        self.held("RETURNED_TO_PREVIOUS", "restart", digest)
        self.assertEqual((self.host.up, self.host.file), (True, {}))
        attempts.clear()
        self.host.refuse = lambda file: attempts.append(1) or len(attempts) < 9
        self.held("RETURN_FAILED", "restart", digest)
        self.assertEqual(self.tuning.journal()["phase"], "return-failed")
        # The same command settles the open return, then goes on.
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")

    def test_interrupted_run_is_settled_by_the_next_command(self):
        digest = self.go("plan")["planSha256"]
        self.host.crash_after = "max_wal_size"
        with unittest.mock.patch.object(self.tuning, "returned", side_effect=SystemExit):
            with self.assertRaises(BaseException):
                self.go("apply", digest)
        self.host.crash_after = None
        self.assertEqual(self.go("plan")["problems"], ["OPERATION_TO_SETTLE:" + digest])
        self.assertEqual(self.go("apply", digest)["status"], "APPLIED")

        real = self.tuning.enter
        def lost(phase, *args, **facts):
            if phase == "restarted":
                raise SystemExit
            real(phase, *args, **facts)
        with unittest.mock.patch.object(self.tuning, "enter", side_effect=lost), self.assertRaises(SystemExit):
            self.go("restart", digest)
        self.assertEqual(self.go("restart", digest)["status"], "ALREADY_APPLIED")
        self.assertEqual((self.host.restarts, self.tuning.journal()["phase"]), (1, "restarted"))

    def test_changed_target_is_refused(self):
        digest = self.go("plan")["planSha256"]
        self.host.file["jit"] = "off"
        self.held("CONFIGURATION_CHANGED", "apply", digest)
        self.host.file, self.host.cid = {}, "d" * 64
        self.held("POSTGRES_CONTAINER_CHANGED", "apply", digest)
        self.held("PLAN_NOT_FOUND", "apply", "e" * 64)

    def test_container_command_line_wins(self):
        self.host.command_line = {"shared_buffers"}
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"]),
                         ("HELD", ["SETTING_FIXED_AT_CONTAINER_START:shared_buffers"]))
        self.held("PLAN_HAS_PROBLEMS", "apply", plan["planSha256"])


class ProfileTest(unittest.TestCase):
    def setUp(self):
        text = (ROOT / "config/postgres-tuning/profile.example.json").read_text(encoding="utf-8")
        self.cfg = json.loads(text)
        self.cfg["docker"] = dict(path="/usr/bin/docker", sha256="0" * 64)
        self.cfg.update({k: "/fixture/" + k for k in ("dockerSocket", "receipts", "executorRoot")},
                        container="fixture-pg", user="admin")
        for row in self.cfg["batchChecks"]:
            row["database"] = "fixture"

    def load(self, **changes):
        return cli.load_profile(json.dumps({**copy.deepcopy(self.cfg), **changes}).encode())

    def test_example_and_refusals(self):
        self.assertEqual(self.load()["host"], "shared")
        self.assertEqual(self.load(settings={"shared_buffers": "2GB"})["settings"], {"shared_buffers": "2GB"})
        check = self.cfg["batchChecks"][0]
        for changes in (dict(settings={"fsync": "off"}), dict(settings={"shared_buffers": "2G"}), dict(batchChecks=[]),
                        dict(batchChecks=[dict(check, sql="SELECT count(*) FROM a; DROP TABLE a")]),
                        dict(memorySharePercent=101), dict(host="maybe"), dict(unknown=1)):
            with self.assertRaises(Held, msg=changes):
                self.load(**changes)

    def test_every_reason_shown_has_an_explanation(self):
        self.assertIn("aspettare", cli.explained("RETURNED_TO_PREVIOUS:WORK_IN_PROGRESS:ingestion-runs"))
        self.assertEqual(cli.explained("UNKNOWN"), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
