"""Sizing rules and state machine, without Docker."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from platform_restart.profile import Held
from postgres_tuning import sizing
from postgres_tuning.host import Host
from postgres_tuning.operation import REST, Tuning, run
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

    def test_pin_that_postgresql_would_round_or_refuse(self):
        limits = {"shared_buffers": [8192, 128 * 1024, 8 * 1024 * GIB], "max_wal_size": [MIB, 2 * MIB, 2048 * 1024 * GIB],
                  "checkpoint_timeout": [1000, 30_000, 86_400_000], "random_page_cost": [None, 0.0, 1e308]}
        facts = machine(16 * GIB, limits=limits)
        for pins, problem in (({"shared_buffers": "1048577kB"}, ["SETTING_NOT_REPRESENTABLE:shared_buffers"]),
                              ({"max_wal_size": "4194305kB"}, ["SETTING_NOT_REPRESENTABLE:max_wal_size"]),
                              ({"random_page_cost": "12.123456"}, ["SETTING_NOT_REPRESENTABLE:random_page_cost"]),
                              ({"checkpoint_timeout": "10s"}, ["SETTING_OUT_OF_RANGE:checkpoint_timeout"]),
                              ({"shared_buffers": "1032MB", "random_page_cost": "1.25"}, [])):
            self.assertEqual(self.propose(facts, pins=pins)[2], problem, pins)

    def test_notation(self):
        for name, text in (("shared_buffers", "1GB"), ("work_mem", "1536kB"), ("checkpoint_timeout", "90s"),
                           ("random_page_cost", "1.1"), ("jit", "off")):
            self.assertEqual(sizing.show(name, sizing.parse(name, text)), text)
        for name, text in (("shared_buffers", "1G"), ("work_mem", "0MB"), ("jit", "off'; DROP"),
                           ("random_page_cost", "-1"), ("checkpoint_timeout", "15")):
            with self.assertRaises(ValueError):
                sizing.parse(name, text)
        self.assertEqual(sizing.observed("wal_buffers", "512", "8kB"), 4 * MIB)


RESTART_ONLY = {"shared_buffers", "wal_buffers", "max_connections", "max_locks_per_transaction"}
OTHERS = {"max_connections": 100, "max_locks_per_transaction": 64, "log_min_duration_statement": -1}


class FakeHost:
    """A database whose settings file, running values and failures are explicit. Every stop is recorded."""
    def __init__(self):
        self.file, self.live, self.busy = {}, {**DEFAULTS, **OTHERS}, []
        self.up, self.generation, self.refuse, self.cid = True, 0, None, "a" * 64
        self.command_line, self.log, self.crash, self.service, self.absent = set(), [], None, [], []
        self.silent, self.explicit, self.automatic = False, set(), {}
        self.unverified, self.conf = [], {}  # conf is postgresql.conf: the tool never writes it.
        self.engine_failures = 0

    @property
    def restarts(self):
        return self.log.count("RESTART")

    def bind(self):
        return self.frame()

    def frame(self):
        return dict(name="fixture", cid=self.cid, image="sha256:" + "b" * 64, status="running" if self.up else "exited",
                    startedAt=str(self.generation), networks={"n": dict(live="x", static=None)},
                    restartPolicy=dict(name="always", maximumRetryCount=0))

    def state(self, timeout=0):
        if not self.up or self.silent:
            raise Held("POSTGRES_QUERY_FAILED")
        rows = {k: [None, None, "postmaster" if k in RESTART_ONLY else "sighup",
                    "command line" if k in self.command_line else "default", None] for k in DEFAULTS}
        return dict(version=170004, superuser=True, recovery=False, alterSystem="on", dataDirectory="/data",
                    settings=rows, overrides=[], current={k: self.live[k] for k in DEFAULTS})

    def facts(self, frame, state):
        return machine(16 * GIB, current=state["current"])

    def snapshot(self):
        return {k: [str(v), "configuration file" if k in {**self.conf, **self.file} else "default"] for k, v in self.live.items()}

    def differences(self, state):
        return [dict(name=k, active=str(v), file=str(self.wanted(k))) for k, v in sorted(self.live.items())
                if k not in self.command_line
                and (v != self.wanted(k) or k in self.automatic and k in self.explicit and k not in self.file)]

    def wanted(self, name, file=None):
        return (self.file if file is None else file).get(name, self.conf.get(name, {**DEFAULTS, **OTHERS, **self.automatic}[name]))

    @staticmethod
    def pack(file):
        raw = json.dumps(file, sort_keys=True).encode()
        return raw, hashlib.sha256(raw).hexdigest()

    def read_conf(self, directory):
        return self.pack(self.file)

    def compose(self, archive, values):
        return self.pack({**json.loads(archive), **values})

    def write_conf(self, directory, archive, expected=None):
        if expected not in (None, self.pack(self.file)[1]):
            raise Held("CONFIGURATION_CHANGED")
        self.file = json.loads(archive)
        if self.crash == "write":
            raise KeyboardInterrupt

    def restore_conf(self, directory, archive):
        self.file = json.loads(archive)

    def load_file(self, names):
        for name in names:
            self.live[name] = self.wanted(name)
            (self.explicit.add if name in self.file else self.explicit.discard)(name)

    def reload(self):
        self.log.append("RELOAD")
        self.load_file(set(self.live) - RESTART_ONLY)

    def restart(self):
        if self.engine_failures:
            self.engine_failures -= 1
            raise Held("DOCKER_COMMAND_FAILED")
        self.log.append("RESTART")
        self.begin_again()
        if self.crash == "restart":
            raise KeyboardInterrupt

    def begin_again(self):
        """Also called alone: the container restarted by others."""
        self.generation += 1
        self.silent = False
        self.up = self.refuse is None or not self.refuse(self.file)
        if self.up:
            self.load_file(self.live)

    def rehearse(self, facts, state, archive):
        file = json.loads(archive)
        self.log.append("REHEARSE")
        if self.refuse and self.refuse(file):
            raise Held("REHEARSAL_FAILED")
        return self.rehearsed(file)

    def rehearsed(self, file):
        values = {k: self.wanted(k, file) for k in self.live}
        return dict(current={k: values[k] for k in DEFAULTS},
                    snapshot={k: [str(v), "configuration file" if k in {**self.conf, **file} else "default"] for k, v in values.items()})

    def checkpoint(self):
        pass

    def activity(self):
        self.log.append("CHECK")
        found = self.busy.pop(0) if self.busy and not isinstance(self.busy[0], str) else self.busy
        if found is KeyboardInterrupt:
            raise found
        return list(found)

    def not_applicable(self):
        return list(self.absent)

    def condition(self, seconds):
        seen = self.service.pop(0) if self.service else None
        if callable(seen):
            seen = seen()
        return seen or ("silent" if self.silent else "answering" if self.up else "down")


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

    def interrupted(self, crash, mode, *args):
        """The process dies right after the named step."""
        self.host.crash = crash
        with self.assertRaises(KeyboardInterrupt):
            self.go(mode, *args)
        self.host.crash = None

    def stops(self):
        return [entry for entry in self.host.log if entry in ("STOP", "RESTART")]

    # Nominal path

    def test_apply_never_writes_what_needs_a_restart(self):
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"]), ("PLANNED", []))
        result = self.go("apply", plan["planSha256"])
        self.assertEqual((result["waitingRestart"], result["restarted"]), (["shared_buffers", "wal_buffers"], False))
        self.assertNotIn("shared_buffers", self.host.file)
        self.assertEqual((self.host.live["max_wal_size"], self.stops()), (8 * GIB, []))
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
        self.assertEqual(self.host.restarts, 1)
        self.assertEqual(self.go("rollback", digest, True)["restarted"], True)
        self.assertEqual((self.host.file, self.host.live), ({}, {**DEFAULTS, **OTHERS}))
        self.assertEqual(self.go("rollback", digest)["status"], "ALREADY_PREVIOUS")

    def test_restart_fixes_wal_buffers_also_when_the_plan_keeps_it(self):
        self.cfg["settings"] = {"wal_buffers": "4MB"}
        self.go("restart", self.go("plan")["planSha256"])
        self.assertEqual(self.host.file["wal_buffers"], 4 * MIB)  # Left automatic, it would follow shared_buffers.

    # Approval and work in progress

    def test_work_in_progress_blocks_before_any_change(self):
        digest = self.go("plan")["planSha256"]
        self.host.busy = ["ingestion-runs"]
        self.held("WORK_IN_PROGRESS", "restart", digest)
        self.assertEqual((self.host.file, self.stops()), ({}, []))
        # The work starts only after the settings are written: they are taken back, no restart happens.
        self.host.busy = [[]] * 7 + [["ingestion-runs"]]
        self.held("RETURNED_TO_PREVIOUS:WORK_IN_PROGRESS", "restart", digest)
        self.assertEqual((self.host.file, self.stops(), self.host.up), ({}, [], True))

    def test_last_check_is_next_to_every_stop(self):
        digest = self.go("plan")["planSha256"]
        self.go("restart", digest)
        self.go("rollback", digest, True)
        self.assertEqual(len(self.stops()), 2)
        for index, entry in enumerate(self.host.log):
            if entry in ("STOP", "RESTART"):
                self.assertEqual(self.host.log[index - 1], "CHECK")

    def test_work_that_starts_during_a_rollback_stops_it(self):
        digest = self.go("plan")["planSha256"]
        self.go("restart", digest)
        installed = dict(self.host.file)
        self.host.log.clear()
        self.host.busy = [[]] * 7 + [["ingestion-runs"]]
        self.held("RETURNED_TO_PREVIOUS:WORK_IN_PROGRESS", "rollback", digest, True)
        self.assertEqual((self.host.file, self.stops()), (installed, []))
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")
        self.host.busy = []
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")

    def test_slow_probe_after_a_failed_apply_never_stops_the_database(self):
        digest = self.go("plan")["planSha256"]
        self.host.reload = unittest.mock.Mock(side_effect=Held("POSTGRES_QUERY_FAILED"))
        self.host.service, self.host.busy = ["silent"], ["ingestion-runs"]
        with self.assertRaises(Held):
            self.go("apply", digest)
        self.assertEqual((self.stops(), self.host.up), ([], True))
        del self.host.reload
        self.assertIn(self.go("apply", digest)["status"], ("APPLIED", "ALREADY_APPLIED"))
        self.assertEqual(self.stops(), [])

    def test_slow_probe_after_an_approval_not_yet_used_never_stops_the_database(self):
        digest = self.go("plan")["planSha256"]
        self.host.busy, self.host.service = [[]] * 7 + [["ingestion-runs"]], ["silent"]
        self.held("POSTGRES_NOT_ANSWERING", "restart", digest)
        self.assertEqual((self.stops(), self.host.up), ([], True))
        self.host.busy, self.host.service = ["ingestion-runs"], ["silent"]
        self.held("POSTGRES_NOT_ANSWERING", "restart", digest)
        self.held("WORK_IN_PROGRESS", "restart", digest)
        self.assertEqual((self.stops(), self.host.file), ([], {}))

    # Files that differ from the running values

    def test_waiting_values_hold_the_plan(self):
        for name, value in (("work_mem", 32 * MIB), ("shared_buffers", 512 * MIB), ("max_connections", 10 ** 9)):
            self.host.file = {name: value}
            plan = self.go("plan")
            self.assertEqual((plan["status"], plan["problems"]), ("HELD", ["FILE_DIFFERS_FROM_ACTIVE:" + name]))
            self.assertEqual(plan["differences"],
                             [dict(name=name, active=str(self.host.live[name]), file=str(value))])
            for mode in ("apply", "restart"):
                self.held("PLAN_HAS_PROBLEMS", mode, plan["planSha256"])
        self.assertEqual(self.stops(), [])

    def test_waiting_value_outside_the_settings_file_holds_every_change(self):
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        self.host.conf = {"max_connections": 200}
        for args in (("apply", digest), ("restart", digest), ("rollback", digest), ("rollback", digest, True)):
            self.held("FILE_DIFFERS_FROM_ACTIVE:max_connections", *args)
        self.assertEqual(self.go("verify", digest)["differences"][0]["name"], "max_connections")
        self.assertEqual(self.stops(), [])

    def test_restart_that_moves_another_value_is_reported(self):
        digest = self.go("plan")["planSha256"]
        real = self.host.restart
        def restart():
            self.host.conf = {"max_connections": 40}  # Edited by others at the last moment.
            real()
        self.host.restart = restart
        self.held("RETURN_NEEDS_RESTART", "restart", digest)
        self.assertEqual((self.host.file, self.stops(), self.host.up), ({}, ["RESTART"], True))

    def test_file_to_return_to_is_proven_before_the_restart(self):
        digest = self.go("plan")["planSha256"]
        self.host.refuse = lambda file: "shared_buffers" not in file
        self.held("REHEARSAL_FAILED", "restart", digest)
        self.assertEqual((self.host.file, self.stops()), ({}, []))

    # Return

    def unprovable(self, refuse):
        """The real server refuses what the rehearsal accepted."""
        self.host.refuse = refuse
        self.host.rehearse = lambda facts, state, archive: self.host.rehearsed(json.loads(archive))

    def test_failed_restart_returns_alone_and_keeps_the_reloadable_part(self):
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        applied = dict(self.host.file)
        self.unprovable(lambda file: "shared_buffers" in file)
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "restart", digest)
        self.assertEqual((self.host.up, self.host.restarts), (True, 2))
        self.assertEqual((self.host.file, self.host.live["shared_buffers"]), (applied, 128 * MIB))
        result = self.go("rollback", digest)
        self.assertEqual((result["status"], result["restarted"]), ("ROLLED_BACK", False))
        self.assertEqual((self.host.file, self.host.restarts), ({}, 2))

    def test_failed_rollback_restart_returns_to_the_values_in_service(self):
        digest = self.go("plan")["planSha256"]
        self.go("restart", digest)
        self.unprovable(lambda file: "shared_buffers" not in file)
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "rollback", digest, True)
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")

    def test_engine_that_refuses_is_asked_again_without_interrupting(self):
        digest = self.go("plan")["planSha256"]
        self.host.engine_failures = 1
        self.held("RETURNED_TO_PREVIOUS:DOCKER_COMMAND_FAILED", "restart", digest)
        self.assertEqual((self.host.file, self.stops()), ({}, []))
        self.unprovable(lambda file: self.host.restarts < 2)
        real = self.host.restart
        def restart():
            real()
            self.host.engine_failures = 2 if self.host.restarts == 1 else 0
        self.host.restart = restart
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "restart", digest)
        self.assertEqual((self.host.up, self.host.restarts), (True, 2))

    def test_failed_return_makes_one_attempt_for_each_command(self):
        digest = self.go("plan")["planSha256"]
        self.unprovable(lambda file: True)
        self.held("RETURN_FAILED", "restart", digest)
        self.assertEqual((self.tuning.journal()["phase"], self.host.restarts), ("return-failed", 2))
        self.held("RETURN_FAILED", "restart", digest)
        self.assertEqual(self.host.restarts, 3)
        self.host.refuse = None
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")
        self.assertEqual(self.host.restarts, 5)

    def test_return_that_needs_a_restart_waits_for_the_approval(self):
        digest = self.go("plan")["planSha256"]
        with unittest.mock.patch.object(self.tuning, "drift", side_effect=[[], [], ["max_connections"]]):
            self.held("RETURN_NEEDS_RESTART:shared_buffers,wal_buffers", "restart", digest)
        self.assertEqual((self.host.file, self.host.restarts, self.host.up), ({}, 1, True))
        for args in (("apply", digest), ("restart", digest), ("rollback", digest), ("close", digest)):
            with self.assertRaises(Held):
                self.go(*args)
        self.assertIn("OPERATION_TO_SETTLE:" + digest, self.go("plan")["problems"])
        self.host.busy = ["ingestion-runs"]
        self.held("WORK_IN_PROGRESS", "rollback", digest, True)
        self.assertEqual(self.host.restarts, 1)
        self.host.busy = []
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.host.live, self.host.restarts), ({**DEFAULTS, **OTHERS}, 2))

    def test_failed_rollback_of_a_half_return_does_not_forget_the_first_settings(self):
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        applied = dict(self.host.file)
        with unittest.mock.patch.object(self.tuning, "drift", side_effect=[[], [], ["max_connections"]]):
            self.held("RETURN_NEEDS_RESTART", "restart", digest)
        self.unprovable(lambda file: "jit" not in file)
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "rollback", digest, True)
        self.assertEqual((self.host.file, self.tuning.journal()["phase"]), (applied, "applied"))
        self.host.refuse = None
        self.assertEqual(self.go("rollback", digest)["status"], "ROLLED_BACK")
        self.assertEqual((self.host.file, self.host.live), ({}, {**DEFAULTS, **OTHERS}))

    # Interruptions

    def test_interrupted_run_is_settled_by_the_next_command(self):
        digest = self.go("plan")["planSha256"]
        self.interrupted("write", "apply", digest)
        self.assertEqual(self.go("plan")["problems"][-1], "OPERATION_TO_SETTLE:" + digest)
        self.assertEqual(self.go("apply", digest)["status"], "APPLIED")
        self.interrupted("write", "restart", digest)
        self.assertEqual(self.go("rollback", digest)["status"], "ROLLED_BACK")
        self.assertEqual(self.stops(), [])

        self.interrupted("restart", "restart", digest)
        self.assertEqual(self.go("restart", digest)["status"], "ALREADY_APPLIED")
        self.assertEqual((self.host.restarts, self.tuning.journal()["phase"]), (1, "restarted"))
        self.interrupted("restart", "rollback", digest, True)
        self.assertEqual(self.go("rollback", digest)["status"], "ALREADY_PREVIOUS")
        self.assertEqual(self.host.restarts, 2)

    def test_container_left_stopped_is_started_by_the_next_command(self):
        digest = self.go("plan")["planSha256"]
        self.interrupted("write", "apply", digest)
        self.host.up = False
        self.assertEqual(self.go("apply", digest)["status"], "APPLIED")
        self.assertEqual((self.host.up, self.host.restarts), (True, 1))

    def test_change_made_by_others_is_never_erased(self):
        digest = self.go("plan")["planSha256"]
        self.interrupted("write", "apply", digest)
        self.host.file["log_min_duration_statement"] = 500
        self.host.reload()
        for args in (("apply", digest), ("restart", digest), ("rollback", digest)):
            self.held("CONFIGURATION_CHANGED", *args)
        self.assertEqual(self.host.file["log_min_duration_statement"], 500)
        self.assertEqual(self.go("close", digest)["status"], "CLOSED")
        self.assertEqual(self.host.file["log_min_duration_statement"], 500)
        self.go("restart", self.go("plan")["planSha256"])
        self.assertEqual((self.host.file["log_min_duration_statement"], self.host.live["shared_buffers"]), (500, GIB))
        self.held("NOTHING_TO_CLOSE", "close", digest)

    def test_change_made_by_others_is_kept_aside_when_the_server_is_down(self):
        digest = self.go("plan")["planSha256"]
        self.interrupted("write", "apply", digest)
        self.host.file["max_connections"], self.host.up = 10 ** 9, False
        self.host.refuse = lambda file: "max_connections" in file
        self.assertEqual(self.go("apply", digest)["status"], "APPLIED")
        self.assertEqual(len(list(Path(self.cfg["receipts"]).glob("foreign-*"))), 1)

    def test_replaced_container_is_closed_by_the_tool(self):
        digest = self.go("plan")["planSha256"]
        self.interrupted("write", "apply", digest)
        self.host.reload()
        self.host.cid = "d" * 64
        self.assertEqual(self.go("plan")["problems"], ["OPERATION_ON_REPLACED_CONTAINER:" + digest])
        self.held("OPERATION_ON_REPLACED_CONTAINER", "rollback", digest)
        self.host.log.clear()
        self.assertEqual(self.go("close", digest)["containerReplaced"], True)
        self.assertEqual(self.host.log, [])
        plan = self.go("plan")
        self.assertEqual(plan["problems"], [])
        self.assertEqual(self.go("restart", plan["planSha256"])["status"], "RESTARTED")
        self.held("NOTHING_TO_ROLL_BACK", "rollback", digest)

    # Every phase and every observation has a way out

    def reach(self, phase):
        digest = self.go("plan")["planSha256"]
        if phase == "writing":
            self.interrupted("write", "apply", digest)
        elif phase == "approved":  # The process dies during the last look, before the restart.
            self.host.busy = [[]] * 7 + [KeyboardInterrupt]
            with self.assertRaises(KeyboardInterrupt):
                self.go("restart", digest)
        elif phase == "restarting":
            self.interrupted("restart", "restart", digest)
        elif phase == "return-pending":
            with unittest.mock.patch.object(self.tuning, "drift", side_effect=[[], [], ["max_connections"]]):
                self.held("RETURN_NEEDS_RESTART", "restart", digest)
        elif phase in ("return-failed", "returned"):
            rehearse = self.host.rehearse
            self.unprovable(lambda file: phase == "return-failed" or "shared_buffers" in file)
            self.held("RETURN", "restart", digest)
            self.host.refuse, self.host.rehearse = None, rehearse
        else:
            self.go("apply" if phase == "applied" else "restart", digest)
            if phase == "rolled-back":
                self.go("rollback", digest, True)
        self.assertEqual(self.tuning.journal()["phase"], "restarting" if phase == "approved" else phase)
        self.host.log.clear()
        return digest

    def see(self, observed):
        host = self.host
        if observed.startswith("foreign"):
            host.file["log_min_duration_statement"] = 500
            if host.up:
                host.reload()
                host.log.clear()
        if observed.endswith("stopped"):
            host.up = False
        elif not host.up:
            host.begin_again()  # return-failed: started by others.
        if observed == "others":
            host.service = [host.begin_again]
        elif observed == "silent":
            host.silent = True
        elif observed == "replaced":
            host.cid = "d" * 64
            host.begin_again()

    def leave(self, digest):
        """Follows what each refusal says to do. Nothing else is touched."""
        path, args = [], ("rollback", digest)
        for _ in range(4):
            down = not self.host.up
            self.host.busy = [] if args[-1] is True else ["ingestion-runs"]
            path.append(args[0] + (" --restart" if args[-1] is True else ""))
            restarts, mark = self.host.restarts, len(self.host.log)
            try:
                result = self.go(*args)
                reason = None
            except Held as error:
                result, reason = {}, str(error)
            log = self.host.log[mark:]
            self.assertLessEqual(log.count("RESTART"), 1)
            if "RESTART" in log and not down and not self.silent_after_restart:
                self.assertEqual((args[-1], log[log.index("RESTART") - 1]), (True, "CHECK"), path)
            if reason is None:
                self.assertEqual(result.get("restarted", False), self.host.restarts > restarts, path)
                return " > ".join(path)
            if reason.startswith("POSTGRES_NOT_ANSWERING"):
                path[-1], self.host.silent = "wait", False
            elif reason.startswith(("RETURN_NEEDS_RESTART", "RESTART_APPROVAL_REQUIRED")):
                path.pop()
                args = ("rollback", digest, True)
            elif reason.startswith(("CONFIGURATION_CHANGED", "OPERATION_ON_REPLACED", "POSTGRES_CONTAINER_CHANGED")):
                path.pop()
                args = ("plan",) if self.tuning.journal()["phase"] in REST else ("close", digest)
            else:
                self.fail(f"{path} {reason}")
        self.fail(path)

    WAYS = {
        # observed      answering, others, stopped, silent, foreign, foreign-stopped, replaced
        "writing":        ("rollback", "rollback", "rollback", "wait > rollback", "close", "rollback", "close"),
        "approved":       ("rollback", "rollback --restart", "rollback", "wait > rollback", "close", "rollback", "close"),
        "restarting":     ("rollback --restart", "rollback --restart", "rollback", "rollback", "close", "rollback", "close"),
        "return-pending": ("rollback --restart", "rollback", "rollback", "wait > rollback --restart", "close", "rollback",
                           "close"),
        "return-failed":  ("rollback", "rollback", "rollback", "rollback", "close", "rollback", "close"),
        "applied":        ("rollback", "rollback", "rollback", "wait > rollback", "plan", "rollback", "plan"),
        "restarted":      ("rollback --restart", "rollback --restart", "rollback", "wait > rollback --restart", "plan",
                           "rollback", "plan"),
        "returned":       ("rollback", "rollback", "rollback", "wait > rollback", "rollback", "rollback", "plan"),
        "rolled-back":    ("rollback", "rollback", "rollback", "wait > rollback", "rollback", "rollback", "plan"),
    }
    OBSERVED = ("answering", "others", "stopped", "silent", "foreign", "foreign-stopped", "replaced")

    def test_every_phase_and_observation_has_a_way_out(self):
        for phase, ways in self.WAYS.items():
            for observed, way in zip(self.OBSERVED, ways, strict=True):
                with self.subTest(phase=phase, observed=observed):
                    self.setUp()
                    digest = self.reach(phase)
                    self.see(observed)
                    # A database silent after an approved restart that did happen may be started again.
                    self.silent_after_restart = observed == "silent" and phase in ("restarting", "return-failed")
                    self.assertEqual(self.leave(digest), way)
                    self.assertTrue(self.host.up)
                    self.assertIn(self.tuning.journal()["phase"], REST)
                    self.assertEqual(self.host.file.get("log_min_duration_statement"),
                                     500 if observed == "foreign" else None)
                    if way.endswith("rollback") or "--restart" in way:
                        self.assertEqual(self.host.live["shared_buffers"], DEFAULTS["shared_buffers"])
                    if observed != "foreign":
                        self.assertEqual(self.host.differences(None), [])

    def test_apply_restarts_only_what_is_down(self):
        for phase in self.WAYS:
            for observed in ("answering", "others", "silent", "foreign", "replaced"):
                with self.subTest(phase=phase, observed=observed):
                    self.setUp()
                    digest = self.reach(phase)
                    self.see(observed)
                    self.host.busy = ["ingestion-runs"]
                    try:
                        self.go("apply", digest)
                    except Held:
                        pass
                    if (observed, phase) not in (("silent", "restarting"), ("silent", "return-failed")):
                        self.assertEqual(self.stops(), [])

    def test_automatic_value_does_not_block_the_return(self):
        # wal_buffers was automatic and equal to the value written by the plan.
        self.host.automatic = {"wal_buffers": 16 * MIB}
        self.host.live["wal_buffers"] = 16 * MIB
        self.cfg["settings"] = {"wal_buffers": "16MB"}
        digest = self.reach("return-pending")
        self.held("RETURN_NEEDS_RESTART:shared_buffers", "restart", digest)
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual(self.host.differences(None), [])

    def test_file_is_put_back_while_the_container_keeps_starting(self):
        digest = self.go("plan")["planSha256"]
        self.unprovable(lambda file: "shared_buffers" in file)
        real, tries = self.host.restore_conf, []
        def restore(*args):
            tries.append(1)
            self.host.generation += 1
            if len(tries) < 4:
                raise Held("DOCKER_COMMAND_FAILED")
            real(*args)
        self.host.restore_conf = restore
        self.held("RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY", "restart", digest)
        self.assertEqual((self.host.up, self.host.file, self.host.restarts), (True, {}, 2))

    def test_restart_is_told_also_by_a_refusal(self):
        digest = self.go("plan")["planSha256"]
        self.unprovable(lambda file: "shared_buffers" in file)
        with self.assertRaises(Held) as caught:
            self.go("restart", digest)
        self.assertEqual((caught.exception.restarted, caught.exception.restartedByOthers), (True, False))
        self.host.refuse = None
        self.host.service = [self.host.begin_again]
        result = self.go("rollback", digest)
        self.assertEqual((result["restarted"], result["restartedByOthers"]), (False, True))
        digest = self.reach("writing")
        self.host.up = False
        self.assertEqual(self.go("apply", digest)["restarted"], True)

    # Refusals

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

    def test_missing_table_is_said_and_cannot_appear_later(self):
        self.host.absent = ["udp-lots"]
        plan = self.go("plan")
        self.assertIn("BATCH_CHECK_NOT_APPLICABLE:udp-lots", plan["warnings"])
        self.assertEqual(self.go("restart", plan["planSha256"])["checksNotApplicable"], ["udp-lots"])
        self.host.absent = ["udp-lots", "ingestion-runs"]
        self.held("BATCH_CHECK_FAILED:ingestion-runs", "rollback", plan["planSha256"], True)
        self.assertEqual(self.host.restarts, 1)


class ConditionTest(unittest.TestCase):
    """The observation itself, with a scripted container: status, start generation, answer."""
    def observe(self, script, seconds=60):
        host, now, last = Host({}), [0.0], [None]
        host.cid = "a" * 64
        steps = iter(script)

        def inspect(cid):
            last[0] = next(steps, last[0])
            return dict(status=last[0][0], startedAt=last[0][1])

        def state(timeout):
            if last[0][2] == "empty":
                raise ValueError("no document")  # The client left without an error and without an answer.
            if not last[0][2]:
                raise Held("POSTGRES_QUERY_FAILED")
            return dict(recovery=False)

        def sleep(delay):
            now[0] += delay
        host.inspect, host.state = inspect, state
        return host.condition(seconds, clock=lambda: now[0], sleep=sleep)

    def test_conditions(self):
        up = lambda generation: ("running", generation, True)
        for title, script, expected in (
                ("answers", [up(1)], "answering"),
                ("restarted once by others", [up(1), up(1), ("exited", 1, False), up(2)], "answering"),
                ("restarted twice by others", [up(1), up(2), up(2), up(3)], "answering"),
                ("slow start", [("running", 1, False)] * 20 + [up(1)], "answering"),
                ("empty answer", [("running", 1, "empty"), up(1)], "answering"),
                ("stopped", [("exited", 1, False)], "down"),
                ("waiting for the restart policy", [("running", 1, False), ("restarting", 1, False)], "down"),
                ("starting over and over", [("running", n, False) for n in range(9)], "down"),
                ("silent", [("running", 1, False)], "silent"),
                ("silent after a restart by others", [up(1), ("running", 2, False)], "silent")):
            with self.subTest(title):
                self.assertEqual(self.observe(script), expected)

    def test_a_paused_container_is_never_taken_for_a_stopped_one(self):
        with self.assertRaisesRegex(Held, "POSTGRES_PAUSED"):
            self.observe([("running", 1, True), ("paused", 1, False)])
        self.assertEqual(self.observe([("paused", 1, False)] * 20 + [("running", 1, True)]), "answering")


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
                        dict(batchChecks=[dict(check, requires=["a.b') OR ('a"])]), dict(batchChecks=[dict(check, requires=[])]),
                        dict(memorySharePercent=101), dict(host="maybe"), dict(unknown=1)):
            with self.assertRaises(Held, msg=changes):
                self.load(**changes)

    def test_every_reason_shown_has_an_explanation(self):
        self.assertIn("aspettare", cli.explained("RETURNED_TO_PREVIOUS:WORK_IN_PROGRESS:ingestion-runs"))
        self.assertEqual(cli.explained("UNKNOWN"), "UNKNOWN")
        source = "".join((ROOT / f"tools/postgres_tuning/{name}.py").read_text(encoding="utf-8")
                         for name in ("sizing", "host", "operation"))
        reasons = set(re.findall(r'"([A-Z]+(?:_[A-Z]+)+)[:"]', source))
        internal = {"LC_ALL", "O_BINARY", "DOCKER_CONFIG", "DOCKER_API_VERSION", "OPEN_TRANSACTIONS", "ALREADY_APPLIED",
                    "RESTART_NOT_NEEDED", "ROLLED_BACK", "ALREADY_PREVIOUS", "NOTHING_TO_DO"}
        self.assertEqual(reasons - internal - set(cli.EXPLAIN), set())

    def test_example_watches_every_active_state(self):
        checks = {row["name"]: row for row in self.cfg["batchChecks"]}
        for state in ("PREFLIGHT", "RUNNING", "DRAINING", "VERTICAL_DRAINING"):
            self.assertIn(f"'{state}'", checks["ingestion-runs"]["sql"])
        # The modules always have these two tables: their absence is an error, not a missing feature.
        self.assertEqual([name for name, row in checks.items() if "requires" not in row],
                         ["ingestion-runs", "udp-materialization"])


if __name__ == "__main__":
    unittest.main()
