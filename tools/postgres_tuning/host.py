"""Local Engine access to one PostgreSQL container. The container is never recreated."""
import hashlib
import io
import json
import subprocess
import tarfile
import time

from platform_restart.docker import Docker
from platform_restart.profile import Held, require

from . import sizing

AUTO_CONF = "postgresql.auto.conf"
FRAME = ('[{{json .Image}},{{json .HostConfig.Memory}},{{json .HostConfig.NanoCpus}},'
         '{{json .HostConfig.ShmSize}},{{json .RestartCount}}]')
# /proc/meminfo is the host's one also inside the container.
PROBE = r"""
set -eu
d="$1"
awk '/^MemTotal:/{print "memoryTotal", $2} /^MemAvailable:/{print "memoryAvailable", $2}' /proc/meminfo
echo "cpus $(nproc)"
echo "walDiskFree $(df -Pk "$d/pg_wal/." | awk 'NR==2{print $4}')"
echo "walBytes $(du -sk "$d/pg_wal/." | awk '{print $1}')"
echo "uid $(stat -c %u "$d")"
dev=$(stat -c %d "$d")
node="/sys/dev/block/$(( (dev >> 8) & 4095 )):$(( (dev & 255) | ((dev >> 12) & 1048320) ))"
for f in "$node/queue/rotational" "$node/../queue/rotational"; do
    if [ -r "$f" ]; then echo "rotational $(cat "$f")"; break; fi
done
"""
# A throwaway cluster started by the same binaries proves the values before any interruption.
REHEARSAL = r"""
set -eu
d=$(mktemp -d /tmp/ouf-rehearsal.XXXXXX)
trap 'pg_ctl -D "$d/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$d"' EXIT
trap 'exit 1' HUP INT TERM
initdb -D "$d/data" -N -A trust --wal-segsize="$1" >/dev/null
pg_ctl -D "$d/data" -w -t 60 -l "$d/log" -o "-c listen_addresses= -k $d $2" start >/dev/null
psql -XAtw -h "$d" -d postgres -c 'SELECT 1'
"""
EXTRA = ("max_connections", "hash_mem_multiplier", "max_parallel_workers_per_gather",
         "autovacuum_max_workers", "dynamic_shared_memory_type")
STATE = """
SELECT json_build_object(
  'version', current_setting('server_version_num')::int,
  'dataDirectory', current_setting('data_directory'),
  'walSegment', pg_size_bytes(current_setting('wal_segment_size')),
  'alterSystem', coalesce(current_setting('allow_alter_system', true), 'on'),
  'recovery', pg_is_in_recovery(),
  'superuser', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
  'settings', (SELECT json_object_agg(name, json_build_array(setting, unit, context, source, enumvals))
               FROM pg_settings WHERE name IN (%s)),
  'overrides', (SELECT coalesce(json_agg(DISTINCT split_part(item, '=', 1)), '[]')
                FROM pg_db_role_setting, unnest(setconfig) item))
""" % ",".join(f"'{name}'" for name in (*sizing.KINDS, *EXTRA))
# A dump, a migration or a module at work all keep a transaction open.
TRANSACTIONS = """
SELECT (SELECT count(*) FROM pg_stat_activity
        WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'
          AND state <> 'idle' AND xact_start < now() - interval '3 seconds')
     + (SELECT count(*) FROM pg_stat_progress_basebackup)
"""


class Host(Docker):
    def __init__(self, cfg):
        super().__init__(cfg)
        self.cid = None

    def engine(self):
        return [self.cfg["docker"]["path"], "--host", "unix://" + self.cfg["dockerSocket"]]

    def environment(self):
        return {"LC_ALL": "C", "DOCKER_CONFIG": self.cfg["receipts"], "DOCKER_API_VERSION": "1.44"}

    def run(self, *args, data=b"", timeout=60, reason="DOCKER_COMMAND_FAILED"):
        self.verify()
        try:
            return subprocess.run([*self.engine(), *args], input=data, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                                  start_new_session=True,  # Ctrl-C reaches neither us nor the client.
                                  env=self.environment()).stdout
        except subprocess.TimeoutExpired:
            raise Held("DOCKER_TIMEOUT") from None
        except (OSError, subprocess.CalledProcessError):
            raise Held(reason) from None

    def command(self, *args, deadline=None):
        # The inherited inspect() reads through the same bounded channel.
        return self.run(*args).decode("utf-8")

    def bind(self):
        """Resolve the name once, then address the container by its full ID."""
        self.cid = self.run("inspect", "--type", "container", "--format", "{{.Id}}", self.cfg["container"],
                            reason="POSTGRES_CONTAINER_NOT_FOUND").decode().strip()
        return self.frame()

    def frame(self):
        row = self.inspect(self.cid)
        require(row["name"] == self.cfg["container"], "POSTGRES_CONTAINER_CHANGED")
        image, memory, cpus, shm, restarts = json.loads(self.run(
            "inspect", "--type", "container", "--format", FRAME, self.cid))
        return {**row, "image": image, "memory": memory, "nanoCpus": cpus, "shm": shm, "restarts": restarts}

    def psql(self, sql, database=None, *, write=False, timeout=60, reason="POSTGRES_QUERY_FAILED"):
        options = "-c statement_timeout=0" if write else \
            "-c default_transaction_read_only=on -c statement_timeout=20s -c lock_timeout=3s"
        return self.run("exec", "-i", "-e", "PGOPTIONS=" + options, self.cid, "psql", "-XqAtw",
                        "-v", "ON_ERROR_STOP=1", "-h", self.cfg["socket"], "-U", self.cfg["user"],
                        "-d", database or self.cfg["database"], "-f", "-",
                        data=sql.encode(), timeout=timeout, reason=reason).decode("utf-8").strip()

    def state(self, timeout=60):
        state = json.loads(self.psql(STATE, timeout=timeout))
        state["current"] = {name: sizing.observed(name, *state["settings"][name][:2]) for name in sizing.KINDS}
        return state

    def facts(self, frame, state):
        rows = dict(line.split() for line in self.run(
            "exec", self.cid, "sh", "-c", PROBE, "probe", state["dataDirectory"],
            reason="HOST_PROBE_FAILED").decode().splitlines())
        value = {key: int(raw) for key, raw in rows.items()}
        extra = {name: state["settings"][name][0] for name in EXTRA}
        storage = self.cfg["storage"]
        if storage == "auto":
            # Virtual disks often declare themselves rotating: only "not rotating" is conclusive.
            storage = "ssd" if value.get("rotational") == 0 else "unknown"
        cpus = value["cpus"]
        if frame["nanoCpus"]:
            cpus = max(1, min(cpus, frame["nanoCpus"] // 10 ** 9))
        return dict(memoryTotal=value["memoryTotal"] * 1024, memoryAvailable=value["memoryAvailable"] * 1024,
                    memoryLimit=frame["memory"], cpus=cpus, shm=frame["shm"], storage=storage,
                    walDiskFree=value["walDiskFree"] * 1024, walBytes=value["walBytes"] * 1024,
                    walSegment=state["walSegment"], maxConnections=int(extra["max_connections"]),
                    hashMemMultiplier=float(extra["hash_mem_multiplier"]),
                    gatherWorkers=int(extra["max_parallel_workers_per_gather"]),
                    autovacuumWorkers=int(extra["autovacuum_max_workers"]),
                    dynamicSharedMemory=extra["dynamic_shared_memory_type"],
                    walCompressionMethods=state["settings"]["wal_compression"][4],
                    current=state["current"], uid=value["uid"])

    def read_conf(self, directory):
        """The archive keeps owner and mode, so putting it back is byte-exact."""
        archive = self.run("cp", f"{self.cid}:{directory}/{AUTO_CONF}", "-")
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            member = tar.getmember(AUTO_CONF)
            require(member.isreg(), "AUTO_CONF_NOT_REGULAR")
            return archive, hashlib.sha256(tar.extractfile(member).read()).hexdigest()

    def write_conf(self, directory, archive):
        self.run("cp", "-", f"{self.cid}:{directory}", data=archive)

    def alter(self, values):
        self.psql("".join(f"ALTER SYSTEM SET {name} = '{sizing.show(name, value)}';\n"
                          for name, value in values.items()), write=True, reason="ALTER_SYSTEM_FAILED")

    def reload(self):
        self.psql("SELECT pg_reload_conf();", write=True)

    def checkpoint(self):
        self.psql("CHECKPOINT;", write=True, timeout=900)

    def rehearse(self, uid, segment, values):
        options = " ".join(f"-c {name}={sizing.show(name, value)}" for name, value in values.items())
        out = self.run("exec", "-u", str(uid), self.cid, "timeout", "120", "sh", "-c", REHEARSAL, "rehearsal",
                       str(segment // sizing.MIB), options, timeout=150, reason="REHEARSAL_FAILED")
        require(out.strip() == b"1", "REHEARSAL_FAILED")

    def activity(self):
        """Names of what is at work now. Nothing listed means the database can be stopped."""
        busy = [] if self.psql(TRANSACTIONS) == "0" else ["OPEN_TRANSACTIONS"]
        for item in self.cfg["batchChecks"]:
            count = self.psql(item["sql"], item["database"], reason="BATCH_CHECK_FAILED")
            require(count.isdigit(), "BATCH_CHECK_FAILED")
            if count != "0":
                busy.append(item["name"])
        return busy

    def restart(self):
        seconds = self.cfg["stopTimeoutSeconds"]
        self.run("restart", "--time", str(seconds), self.cid, timeout=seconds + 60)

    def stop(self):
        seconds = self.cfg["stopTimeoutSeconds"]
        self.run("stop", "--time", str(seconds), self.cid, timeout=seconds + 60)

    def start(self):
        self.run("start", self.cid)

    def healthy(self, seconds, clock=time.monotonic, sleep=time.sleep):
        """Three consecutive answers from one start generation. A container that dies ends the wait."""
        limit = clock() + seconds
        generation, answers, down = None, 0, 0
        while clock() < limit:
            try:
                row = self.inspect(self.cid)
                down = 0 if row["status"] == "running" else down + 1
                if generation is not None and row["startedAt"] != generation:
                    return False
                generation = row["startedAt"]
                answers = answers + 1 if not self.state(10)["recovery"] else 0
            except Held:
                answers = 0
            if down >= 2:
                return False
            if answers >= 3:
                return True
            sleep(1)
        return False
