"""Opt-in: real throwaway PostgreSQL containers, created and removed here (prefix ouf-471-)."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from platform_restart.profile import Held
from postgres_tuning.host import Host
from postgres_tuning.operation import Tuning, run

IMAGE = os.environ.get("OUF_TEST_PG_IMAGE", "postgres:17-alpine")


class LocalHost(Host):
    """The test user's Engine replaces the pinned root binding. Everything else is the shipped code."""
    def verify(self):
        pass

    def engine(self):
        return ["docker"]

    def environment(self):
        return None


def docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", check=check).stdout.strip()


@unittest.skipUnless(os.environ.get("OUF_POSTGRES_TUNING_NATIVE") == "1", "opt-in Docker fixture")
class NativeTuning(unittest.TestCase):
    def boot(self, *command, options=()):
        name = "ouf-471-" + uuid.uuid4().hex[:10]
        self.addCleanup(docker, "rm", "-fv", name, check=False)
        docker("run", "-d", "--name", name, "--restart", "unless-stopped", "--memory", "1g", "--memory-swap", "1g", *options,
               "-e", "POSTGRES_USER=fixture_admin", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", IMAGE, *command)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cfg = dict(receipts=folder.name, container=name, user="fixture_admin", database="postgres",
                        socket="/var/run/postgresql", host="shared", storage="ssd", memorySharePercent=100,
                        minFreeMemoryMiB=256, minFreeDiskMiB=1024, quietSeconds=5, stopTimeoutSeconds=30,
                        healthTimeoutSeconds=40, settings={},
                        batchChecks=[dict(name="fixture-lots", database="postgres",
                                          sql="SELECT count(*) FROM lots WHERE state = 'RUNNING'")])
        self.host = LocalHost(self.cfg)
        limit = time.monotonic() + 120
        while True:  # The entrypoint's temporary server has no TCP listener.
            if subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1"], capture_output=True).returncode == 0:
                break
            self.assertLess(time.monotonic(), limit)
            time.sleep(0.5)
        self.host.bind()
        self.host.psql("CREATE TABLE lots(state text); INSERT INTO lots VALUES ('DONE');", write=True)
        self.tuning = Tuning(self.cfg, "p" * 64, "c" * 40, self.host)

    def go(self, mode, *args):
        return run(self.tuning, mode, *args)

    def held(self, *args):
        with self.assertRaises(Held) as caught:
            self.go(*args)
        return str(caught.exception)

    def show(self, name):
        return self.host.psql(f"SHOW {name};")

    def raw_conf(self):
        return self.host.run("exec", self.host.cid, "sh", "-c",
                             'cat "$PGDATA/postgresql.auto.conf"; stat -c "%u:%g:%a" "$PGDATA/postgresql.auto.conf"')

    def test_nominal_path_and_rollback(self):
        self.boot()
        before, started = self.raw_conf(), self.host.frame()["startedAt"]
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"], plan["activity"]), ("PLANNED", [], []))
        self.assertIn("lz4", plan["facts"]["walCompressionMethods"])
        self.assertEqual(self.raw_conf(), before)
        digest = plan["planSha256"]
        wanted = {row["name"]: row["proposed"] for row in plan["settings"]}

        applied = self.go("apply", digest)
        self.assertEqual(applied["status"], "APPLIED")
        self.assertEqual((self.show("wal_compression"), self.show("shared_buffers")), ("lz4", "128MB"))
        self.assertEqual(self.host.frame()["startedAt"], started)

        self.host.psql("UPDATE lots SET state = 'RUNNING';", write=True)
        self.assertEqual(self.held("restart", digest), "WORK_IN_PROGRESS:fixture-lots")
        self.host.psql("UPDATE lots SET state = 'DONE';", write=True)
        self.assertEqual(self.host.frame()["startedAt"], started)

        # A transaction of any client counts as work, also without a declared lot.
        client = threading.Thread(target=docker, kwargs=dict(check=False), args=("exec", self.cfg["container"], "psql", "-U", "fixture_admin",
                                  "-d", "postgres", "-c", "SELECT pg_sleep(60)"))
        client.start()
        time.sleep(4.5)
        self.assertEqual(self.held("restart", digest), "WORK_IN_PROGRESS:OPEN_TRANSACTIONS")
        self.host.psql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(60)' AND pid <> pg_backend_pid();", write=True)
        client.join()

        result = self.go("restart", digest)
        self.assertEqual((result["status"], result["restarted"]), ("RESTARTED", True))
        print("restart to healthy:", result["secondsToHealthy"], "s", file=sys.stderr)
        self.assertEqual(self.show("shared_buffers"), wanted["shared_buffers"])
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")
        self.assertEqual(self.go("plan")["status"], "NOTHING_TO_DO")

        self.host.psql("UPDATE lots SET state = 'RUNNING';", write=True)
        since = self.host.frame()["startedAt"]
        self.assertEqual(self.held("rollback", digest), "RESTART_APPROVAL_REQUIRED")
        self.assertEqual(self.held("rollback", digest, True), "WORK_IN_PROGRESS:fixture-lots")
        self.assertEqual(self.host.frame()["startedAt"], since)
        self.host.psql("UPDATE lots SET state = 'DONE';", write=True)
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.raw_conf(), self.show("shared_buffers"), self.show("jit")), (before, "128MB", "on"))
        self.assertEqual(self.host.psql("SELECT count(*) FROM lots;"), "1")
        self.host.psql("ALTER SYSTEM SET jit = 'off';", write=True)  # The restored file is still writable.

    def break_plan(self, digest):
        """ALTER SYSTEM accepts less than two WAL segments, the server then refuses to start."""
        plan = self.tuning.load(digest)
        rows = [dict(row, proposed="16MB") if row["name"] == "min_wal_size" else row for row in plan["settings"]]
        patches = [unittest.mock.patch.object(self.tuning, "load", return_value={**plan, "settings": rows}),
                   unittest.mock.patch("postgres_tuning.sizing.check", return_value=[])]
        for patch in patches:
            patch.start()
        return patches

    def test_wrong_value_is_stopped_by_the_rehearsal(self):
        self.boot()
        before = self.raw_conf()
        digest = self.go("plan")["planSha256"]
        self.addCleanup(unittest.mock.patch.stopall)
        self.break_plan(digest)
        self.assertEqual(self.held("restart", digest), "REHEARSAL_FAILED")
        self.assertEqual(self.raw_conf(), before)
        self.assertEqual(docker("exec", self.cfg["container"], "sh", "-c", "ls /tmp | grep -c ouf-rehearsal || true"), "0")

    def test_server_that_does_not_start_goes_back_alone(self):
        self.boot()
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        before = self.raw_conf()
        self.addCleanup(unittest.mock.patch.stopall)
        patches = self.break_plan(digest)
        began = time.monotonic()
        with unittest.mock.patch.object(self.tuning, "prove"):
            self.assertEqual(self.held("restart", digest), "RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY")
        print("failed restart and return:", round(time.monotonic() - began, 1), "s", file=sys.stderr)
        self.assertEqual((self.raw_conf(), self.show("shared_buffers"), self.show("wal_compression")),
                         (before, "128MB", "lz4"))
        self.assertEqual(self.host.psql("SELECT count(*) FROM lots;"), "1")
        for patch in patches:
            patch.stop()
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")

    def problems(self):
        plan = self.go("plan")
        return plan["problems"], {row["name"]: (row["active"], row["file"]) for row in plan["differences"]}

    def test_waiting_and_wrong_values_in_the_files_hold_the_plan(self):
        self.boot()
        started = self.host.frame()["startedAt"]
        before = self.go("plan")
        self.assertEqual((before["problems"], before["differences"]), ([], []))
        self.assertEqual([w for w in before["warnings"] if w.startswith("NOT_COMPARABLE")], [])
        # Reloadable but never reloaded, waiting for a restart, a text, and a line taken away.
        self.host.psql("ALTER SYSTEM SET work_mem = '32MB'; ALTER SYSTEM SET max_connections = 120;"
                       "ALTER SYSTEM SET log_line_prefix = 'secret ';", write=True)
        problems, differences = self.problems()
        self.assertEqual(problems, ["FILE_DIFFERS_FROM_ACTIVE:" + name
                                    for name in ("log_line_prefix", "max_connections", "work_mem")])
        self.assertEqual((differences["work_mem"], differences["max_connections"]), (("4MB", "32MB"), ("100", "120")))
        self.assertNotIn("secret", str(differences))
        self.host.psql("SELECT pg_reload_conf();", write=True)
        time.sleep(1)
        self.assertEqual(self.problems()[0], ["FILE_DIFFERS_FROM_ACTIVE:max_connections"])
        self.host.psql("ALTER SYSTEM RESET max_connections; ALTER SYSTEM RESET work_mem;", write=True)
        self.assertEqual(self.problems()[0], ["FILE_DIFFERS_FROM_ACTIVE:work_mem"])
        self.host.psql("SELECT pg_reload_conf();", write=True)
        time.sleep(1)
        self.assertEqual(self.problems()[0], [])
        self.host.run("exec", self.host.cid, "sh", "-c", """echo "max_connections = many" >> "$PGDATA/postgresql.conf" """)
        self.assertEqual(self.problems(), (["FILE_DIFFERS_FROM_ACTIVE:max_connections"],
                                           {"max_connections": ("100", "rifiutato da PostgreSQL")}))
        self.assertEqual(self.host.frame()["startedAt"], started)

    def test_values_of_others_survive_the_whole_path(self):
        self.boot()
        self.host.psql("ALTER SYSTEM SET log_line_prefix = '%m ''x'' '; SELECT pg_reload_conf();", write=True)
        digest = self.go("plan")["planSha256"]
        self.go("restart", digest)
        self.assertEqual((self.go("verify", digest)["status"], self.show("log_line_prefix")), ("VERIFIED", "%m 'x'"))
        self.host.psql("ALTER SYSTEM SET log_connections = on; SELECT pg_reload_conf();", write=True)
        self.assertEqual(self.held("rollback", digest, True), "CONFIGURATION_CHANGED")
        self.assertEqual(self.show("log_connections"), "on")

    def test_process_killed_around_the_restart(self):
        self.boot()
        digest = self.go("plan")["planSha256"]
        real = self.host.restart

        def killed():
            real()
            raise KeyboardInterrupt
        with unittest.mock.patch.object(self.host, "restart", side_effect=killed), self.assertRaises(KeyboardInterrupt):
            self.go("restart", digest)
        self.assertEqual(self.go("restart", digest)["status"], "ALREADY_APPLIED")
        # The file is ready, the restart never happened, and the machine stops the container.
        with unittest.mock.patch.object(self.host, "restart", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.go("rollback", digest, True)
        docker("stop", self.cfg["container"])
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.show("shared_buffers"), self.show("jit")), ("128MB", "on"))

    def test_restart_by_others_while_looking_is_not_a_database_that_is_down(self):
        self.boot()
        digest = self.go("plan")["planSha256"]
        real_write, real_state, seen = self.host.write_conf, self.host.state, []

        def killed(*args):
            real_write(*args)
            raise KeyboardInterrupt
        with unittest.mock.patch.object(self.host, "write_conf", side_effect=killed), \
                self.assertRaises(KeyboardInterrupt):
            self.go("apply", digest)
        self.host.psql("UPDATE lots SET state = 'RUNNING';", write=True)

        def state(*args):
            seen.append(1)
            result = real_state(*args)
            if len(seen) == 2:
                docker("restart", self.cfg["container"])  # By somebody else, between two looks.
            return result
        with unittest.mock.patch.object(self.host, "state", side_effect=state), \
                unittest.mock.patch.object(self.host, "restart") as ours:
            result = self.go("apply", digest)
        self.assertEqual((ours.call_count, result["restarted"], result.get("restartedByOthers")), (0, False, True))

    def test_command_line_value_is_never_waiting(self):
        self.boot("postgres", "-c", "max_connections=120")
        before = self.raw_conf()
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        # PostgreSQL itself marks the value as pending after the reload.
        self.assertEqual(self.host.psql("SELECT source, pending_restart FROM pg_settings WHERE name = 'max_connections'"),
                         "command line|t")
        self.assertEqual(self.go("plan")["problems"], [])
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.raw_conf(), self.show("max_connections")), (before, "120"))

    def half_way(self):
        """wal_buffers was automatic and equal to the value of the plan; the return is left halfway."""
        self.boot()
        self.host.psql("ALTER SYSTEM SET shared_buffers = '512MB';", write=True)
        docker("restart", self.cfg["container"])
        limit = time.monotonic() + 60
        while subprocess.run(["docker", "exec", self.cfg["container"], "pg_isready"], capture_output=True).returncode:
            self.assertLess(time.monotonic(), limit)
            time.sleep(0.5)
        self.cfg["settings"] = {"shared_buffers": "256MB", "wal_buffers": "16MB"}
        before = self.raw_conf()
        digest = self.go("plan")["planSha256"]
        with unittest.mock.patch.object(self.tuning, "drift", side_effect=[[], [], ["max_connections"]]):
            self.assertIn("RETURN_NEEDS_RESTART:", self.held("restart", digest))
        self.assertEqual((self.raw_conf(), self.show("shared_buffers"), self.show("wal_buffers")),
                         (before, "256MB", "16MB"))
        return digest, before

    def test_automatic_value_does_not_block_the_return(self):
        digest, before = self.half_way()
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.raw_conf(), self.show("shared_buffers")), (before, "512MB"))
        self.assertEqual(self.go("plan")["problems"], [])

    def test_container_stopped_halfway_is_started_and_closed(self):
        digest, _ = self.half_way()
        docker("stop", self.cfg["container"])
        result = self.go("rollback", digest)
        self.assertEqual((result["restarted"], self.show("shared_buffers")), (True, "512MB"))
        self.assertEqual(self.go("plan")["problems"], [])
        docker("stop", self.cfg["container"])  # At rest too: the previous settings bring it back.
        self.assertEqual(self.go("rollback", digest)["restarted"], True)

    def test_declared_checks_and_missing_tables(self):
        self.boot()
        example = json.loads((ROOT / "config/postgres-tuning/profile.example.json").read_text(encoding="utf-8"))
        self.cfg["batchChecks"] = [dict(row, database="postgres") for row in example["batchChecks"]]
        self.assertEqual(self.held("plan"), "BATCH_CHECK_FAILED")
        self.host.psql("""CREATE SCHEMA ouf_ingestion; CREATE SCHEMA ouf_udp;
            CREATE TABLE ouf_ingestion.ing_run(state text);
            CREATE TABLE ouf_udp.materialization_job(claimed_by text, lease_until timestamptz);""", write=True)
        plan = self.go("plan")
        self.assertEqual(plan["activity"], [])
        self.assertEqual([w for w in plan["warnings"] if w.startswith("BATCH")], sorted(
            "BATCH_CHECK_NOT_APPLICABLE:" + row["name"] for row in example["batchChecks"] if "requires" in row))
        self.host.psql("""INSERT INTO ouf_ingestion.ing_run VALUES ('VERTICAL_DRAINING'), ('PAUSED');
            CREATE TABLE ouf_udp.lot_candidate(state text, reason text, due timestamptz);
            INSERT INTO ouf_udp.lot_candidate VALUES ('READY', 'VERIFYING', now() + interval '5 min');
            CREATE TABLE ouf_udp.lot_ahead(lease timestamptz);
            INSERT INTO ouf_udp.lot_ahead VALUES (now() - interval '1 min');""", write=True)
        self.assertEqual(self.host.activity(), ["ingestion-runs", "udp-lot-publication"])

    def test_command_line_setting_is_reported(self):
        self.boot("postgres", "-c", "shared_buffers=64MB")
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"]),
                         ("HELD", ["SETTING_FIXED_AT_CONTAINER_START:shared_buffers"]))


if __name__ == "__main__":
    unittest.main()
