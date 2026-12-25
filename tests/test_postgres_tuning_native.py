"""Opt-in: real throwaway PostgreSQL containers, created and removed here (prefix ouf-471-)."""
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

    def rehearse(self, *args):
        if not getattr(self, "skip_rehearsal", False):
            super().rehearse(*args)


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
        self.assertEqual(self.held("restart", digest), "WORK_IN_PROGRESS")
        self.host.psql("UPDATE lots SET state = 'DONE';", write=True)
        self.assertEqual(self.host.frame()["startedAt"], started)

        # A transaction of any client counts as work, also without a declared lot.
        client = threading.Thread(target=docker, args=("exec", self.cfg["container"], "psql", "-U", "fixture_admin",
                                  "-d", "postgres", "-c", "SELECT pg_sleep(8)"))
        client.start()
        time.sleep(4.5)
        self.assertEqual(self.held("restart", digest), "WORK_IN_PROGRESS")
        client.join()

        result = self.go("restart", digest)
        self.assertEqual(result["status"], "RESTARTED")
        print("restart to healthy:", result["secondsToHealthy"], "s", file=sys.stderr)
        self.assertEqual(self.show("shared_buffers"), wanted["shared_buffers"])
        self.assertEqual(self.go("verify", digest)["status"], "VERIFIED")
        self.assertEqual(self.go("plan")["status"], "NOTHING_TO_DO")

        self.assertEqual(self.held("rollback", digest), "RESTART_APPROVAL_REQUIRED")
        self.assertEqual(self.go("rollback", digest, True)["status"], "ROLLED_BACK")
        self.assertEqual((self.raw_conf(), self.show("shared_buffers"), self.show("jit")), (before, "128MB", "on"))
        self.assertEqual(self.host.psql("SELECT count(*) FROM lots;"), "1")
        self.host.psql("ALTER SYSTEM SET jit = 'off';", write=True)  # The restored file is still writable.

    def test_wrong_value_is_stopped_by_the_rehearsal(self):
        self.boot()
        before = self.raw_conf()
        digest = self.go("plan")["planSha256"]
        plan = self.tuning.load(digest)
        with unittest.mock.patch.object(self.tuning, "load", return_value=self.broken(plan)), \
                unittest.mock.patch("postgres_tuning.sizing.check", return_value=[]):
            self.assertEqual(self.held("restart", digest), "REHEARSAL_FAILED")
        self.assertEqual(self.raw_conf(), before)
        self.assertEqual(docker("exec", self.cfg["container"], "sh", "-c", "ls /tmp | grep -c ouf-rehearsal || true"), "0")

    @staticmethod
    def broken(plan):
        """ALTER SYSTEM accepts less than two WAL segments, the server then refuses to start."""
        rows = [dict(row, proposed="16MB") if row["name"] == "min_wal_size" else row for row in plan["settings"]]
        return {**plan, "settings": rows}

    def test_server_that_does_not_start_goes_back_alone(self):
        self.boot()
        digest = self.go("plan")["planSha256"]
        self.go("apply", digest)
        before = self.raw_conf()
        plan = self.tuning.load(digest)
        self.host.skip_rehearsal = True
        began = time.monotonic()
        with unittest.mock.patch.object(self.tuning, "load", return_value=self.broken(plan)), \
                unittest.mock.patch("postgres_tuning.sizing.check", return_value=[]):
            self.assertEqual(self.held("restart", digest), "RETURNED_TO_PREVIOUS:POSTGRES_NOT_HEALTHY")
        print("failed restart and return:", round(time.monotonic() - began, 1), "s", file=sys.stderr)
        self.assertEqual((self.raw_conf(), self.show("shared_buffers"), self.show("wal_compression")),
                         (before, "128MB", "lz4"))
        self.assertEqual(self.host.psql("SELECT count(*) FROM lots;"), "1")
        self.host.skip_rehearsal = False
        self.assertEqual(self.go("restart", digest)["status"], "RESTARTED")

    def test_command_line_setting_is_reported(self):
        self.boot("postgres", "-c", "shared_buffers=64MB")
        plan = self.go("plan")
        self.assertEqual((plan["status"], plan["problems"]),
                         ("HELD", ["SETTING_FIXED_AT_CONTAINER_START:shared_buffers"]))


if __name__ == "__main__":
    unittest.main()
