"""Local Engine access to one PostgreSQL container. The container is never recreated."""
import hashlib
import io
import json
import re
import shlex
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
# Replaces the settings file in one step, only if it is still the one that was read.
SWAP = r"""
set -eu
f="$1/postgresql.auto.conf"; t="$f.ouf"
digest() { sha256sum < "$1" | cut -c1-64; }
[ "$(digest "$f")" = "$2" ] || { echo CHANGED; exit 0; }
trap 'rm -f "$t"' EXIT
umask 077
cat > "$t"
[ "$(digest "$t")" = "$3" ]
chmod "$(stat -c %a "$f")" "$t"
sync "$t"
mv -f "$t" "$f"
sync "$1"
echo WRITTEN
"""
# What the server would read from its files at the next start. One name at a time, nothing is started.
FILE_VALUES = r"""
d="$1"; c="$2"; shift 2
for n; do
    if v=$(postgres -C "$n" -D "$d" -c "config_file=$c" 2>/dev/null); then echo "=$v"; else echo "!"; fi
done
"""
# A throwaway cluster started by the same binaries, with the real configuration file and the settings
# file that is about to be used, proves the start before any interruption.
REHEARSAL = r"""
set -eu
d=$(mktemp -d /tmp/ouf-rehearsal.XXXXXX)
trap 'pg_ctl -D "$d/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$d"' EXIT
trap 'exit 1' HUP INT TERM
initdb -D "$d/data" -N -A trust --wal-segsize="$1" >/dev/null
cat > "$d/data/postgresql.auto.conf"
own="-c data_directory=$d/data -c hba_file=$d/data/pg_hba.conf -c ident_file=$d/data/pg_ident.conf"
own="$own -c unix_socket_directories=$d"
pg_ctl -D "$d/data" -w -t 60 -l "$d/log" -o "$2 $own" start >/dev/null
psql -XAtqw -h "$d" -p 5432 -d postgres -c "$3"
"""
# Never shared with the real server: network, files, archive, system log.
ISOLATED = {"listen_addresses": "", "port": "5432", "external_pid_file": "", "ssl": "off", "archive_mode": "off",
            "logging_collector": "off", "log_destination": "stderr"}
OWN = {*ISOLATED, "data_directory", "hba_file", "ident_file", "unix_socket_directories", "config_file"}
# Texts leave the database only as digests: some hold passwords.
SNAPSHOT = """
SELECT json_object_agg(name, json_build_array(
  CASE vartype WHEN 'string' THEN encode(sha256(convert_to(coalesce(reset_val, ''), 'UTF8')), 'hex')
               ELSE reset_val END, source, unit, vartype, pending_restart)) FROM pg_settings
"""
FILES = """
SELECT coalesce(json_agg(json_build_array(name, sourceline, regexp_replace(sourcefile, '^.*/', ''),
                                          error IS NOT NULL)), '[]') FROM pg_file_settings
"""
STOPPED_SECONDS, LOOPING_STARTS = 5, 3
CONTROLLED = ("configuration file", "command line", "environment variable")
EXTRA = ("max_connections", "hash_mem_multiplier", "max_parallel_workers_per_gather",
         "autovacuum_max_workers", "dynamic_shared_memory_type")
STATE = """
SELECT json_build_object(
  'version', current_setting('server_version_num')::int,
  'dataDirectory', current_setting('data_directory'),
  'configFile', current_setting('config_file'),
  'walSegment', pg_size_bytes(current_setting('wal_segment_size')),
  'alterSystem', coalesce(current_setting('allow_alter_system', true), 'on'),
  'recovery', pg_is_in_recovery(),
  'superuser', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
  'settings', (SELECT json_object_agg(name, json_build_array(setting, unit, context, source, enumvals,
                                                             min_val, max_val))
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


def content(archive):
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        member = tar.getmember(AUTO_CONF)
        require(member.isreg(), "AUTO_CONF_NOT_REGULAR")
        return member, tar.extractfile(member).read()


class Host(Docker):
    def __init__(self, cfg):
        super().__init__(cfg)
        self.cid = None
        self.unverified = []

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

    def psql(self, sql, database=None, *, write=False, options=None, timeout=60, reason="POSTGRES_QUERY_FAILED"):
        if options is None:
            options = "-c statement_timeout=0" if write else \
                "-c default_transaction_read_only=on -c statement_timeout=20s -c lock_timeout=3s"
        return self.run("exec", "-i", "-e", "PGOPTIONS=" + options, self.cid, "psql", "-XqAtw",
                        "-v", "ON_ERROR_STOP=1", "-h", self.cfg["socket"], "-U", self.cfg["user"],
                        "-d", database or self.cfg["database"], "-f", "-",
                        data=sql.encode(), timeout=timeout, reason=reason).decode("utf-8").strip()

    def state(self, timeout=60):
        state = json.loads(self.psql(STATE, timeout=timeout))
        state["current"] = self.current(state["settings"])
        return state

    @staticmethod
    def current(rows):
        return {name: sizing.observed(name, *rows[name][:2]) for name in sizing.KINDS}

    def snapshot(self):
        """Every setting as [value, source, unit, type, pending], seen without options of this session."""
        return json.loads(self.psql(SNAPSHOT, options=""))

    def differences(self, state):
        """Settings whose value in the files is not the one in force. Texts are compared, never shown."""
        rows, live = json.loads(self.psql(FILES)), self.snapshot()
        names = {name.lower(): name for name in live}
        listed = {names.get(name.lower(), name) for name, *_ in rows if name}
        listed |= {name for name, row in live.items() if row[1] == "configuration file" or row[4]}
        self.unverified, compared = [], []
        for name in sorted(listed):
            source, pending = (live[name][1], live[name][4]) if name in live else ("default", False)
            # The files do not decide these. PostgreSQL marks the first two as pending, but no restart moves them.
            if source in CONTROLLED[1:] or source == "override" and not pending:
                continue
            if source not in (*CONTROLLED, "default", "override"):
                self.unverified.append(name)  # Hidden from this session by a role or database value.
            else:
                compared.append(name)
        directory = state["dataDirectory"]
        found = self.run("exec", "-u", self.owner(directory), self.cid, "sh", "-c", FILE_VALUES, "files", directory,
                         state["configFile"], *compared, timeout=120,
                         reason="FILE_VALUES_UNREADABLE").decode("utf-8").splitlines()
        require(len(found) == len(compared), "FILE_VALUES_UNREADABLE")
        if "!" in found:  # One wrong line hides the others: name what the server itself refuses.
            refused = {(names.get(name.lower(), name) if name else f"{file}:{line}")
                       for name, line, file, error in rows if error}
            return [dict(name=name, active=self.shown(name, live[name]) if name in live else "nessuno",
                         file="rifiutato da PostgreSQL") for name in sorted(refused or {"postgresql.conf"})]
        result = []
        for name, text in zip(compared, (line[1:] for line in found)):
            row = live.get(name, ["", "default", None, "string", False])
            value = hashlib.sha256(text.encode()).hexdigest() if row[3] == "string" else text
            if value == row[0]:
                continue
            if "." in name:
                self.unverified.append(name)  # Interpreted by an extension, not by the server alone.
                continue
            result.append(dict(name=name, active=self.shown(name, row), file=self.shown(name, [value, *row[1:]])))
        return result

    @staticmethod
    def shown(name, row):
        if row[3] == "string":
            return f"testo non mostrato, impronta {row[0][:12]}"
        if name in sizing.KINDS and not row[0].startswith("-"):
            return sizing.show(name, sizing.observed(name, *row[:1], row[2]))
        return row[0] + (f" x {row[2]}" if row[2] else "")

    def owner(self, directory):
        uid = self.run("exec", self.cid, "stat", "-c", "%u", directory, reason="HOST_PROBE_FAILED").decode().strip()
        require(uid.isdigit(), "HOST_PROBE_FAILED")
        return uid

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
                    limits={name: sizing.limits(name, unit, low, high) for name, (_, unit, _, _, _, low, high)
                            in state["settings"].items()
                            if name in sizing.KINDS and sizing.KINDS[name] != "word"},
                    current=state["current"], uid=value["uid"])

    def read_conf(self, directory):
        """The archive keeps owner and mode, so putting it back is byte-exact."""
        archive = self.run("cp", f"{self.cid}:{directory}/{AUTO_CONF}", "-")
        return archive, hashlib.sha256(content(archive)[1]).hexdigest()

    @staticmethod
    def compose(archive, values):
        """The settings file with these values, every other line untouched."""
        member, raw = content(archive)
        ours = re.compile(r"\s*(%s)\b" % "|".join(values), re.IGNORECASE)
        lines = [line for line in raw.decode("utf-8").splitlines() if not ours.match(line)]
        lines += [f"{name} = '{sizing.show(name, value)}'" for name, value in sorted(values.items())]
        raw = ("\n".join(lines) + "\n").encode("utf-8")
        member.size, stream = len(raw), io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as tar:
            tar.addfile(member, io.BytesIO(raw))
        return stream.getvalue(), hashlib.sha256(raw).hexdigest()

    def write_conf(self, directory, archive, expected):
        """On a server at work: the file changes in one step, and never over a change made by others."""
        raw = content(archive)[1]
        out = self.run("exec", "-i", "-u", self.owner(directory), self.cid, "sh", "-c", SWAP, "swap", directory,
                       expected, hashlib.sha256(raw).hexdigest(), data=raw, reason="SETTINGS_WRITE_FAILED")
        require(out.strip() == b"WRITTEN", "CONFIGURATION_CHANGED")

    def restore_conf(self, directory, archive):
        """On a server that is down: works also when the container is stopped."""
        self.run("cp", "-", f"{self.cid}:{directory}", data=archive)

    def reload(self):
        self.psql("SELECT pg_reload_conf();", write=True)

    def checkpoint(self):
        self.psql("CHECKPOINT;", write=True, timeout=900)

    def rehearse(self, facts, state, archive):
        fixed = json.loads(self.psql("SELECT coalesce(json_object_agg(name, reset_val), '{}') FROM pg_settings "
                                     "WHERE source = 'command line'"))
        values = {**{name: value for name, value in fixed.items() if name not in OWN}, **ISOLATED,
                  "config_file": state["configFile"]}
        options = " ".join(f"-c {name}={shlex.quote(value)}" for name, value in values.items())
        out = self.run("exec", "-i", "-u", str(facts["uid"]), self.cid, "timeout", "120", "sh", "-c", REHEARSAL,
                       "rehearsal", str(facts["walSegment"] // sizing.MIB), options, SNAPSHOT,
                       data=content(archive)[1], timeout=150, reason="REHEARSAL_FAILED")
        rows = json.loads(out)
        return dict(current=self.current({name: [rows[name][0], rows[name][2]] for name in sizing.KINDS}),
                    snapshot={name: row for name, row in rows.items() if name not in OWN})

    def checks(self):
        """Names at work now, and names whose tables this installation does not have."""
        busy = [] if self.psql(TRANSACTIONS) == "0" else ["OPEN_TRANSACTIONS"]
        absent, databases = [], {}
        for item in self.cfg["batchChecks"]:
            databases.setdefault(item["database"], []).append(item)
        for database, items in databases.items():
            script = ""
            for item in items:
                present = " AND ".join(f"to_regclass('{name}') IS NOT NULL" for name in item.get("requires", [])) or "true"
                script += (f"SELECT {present} AS present \\gset\n\\if :present\n{item['sql']};\n"
                           "\\else\nSELECT 'absent';\n\\endif\n")
            answers = self.psql(script, database, reason="BATCH_CHECK_FAILED").splitlines()
            require(len(answers) == len(items) and all(a.isdigit() or a == "absent" for a in answers),
                    "BATCH_CHECK_FAILED")
            busy += [item["name"] for item, answer in zip(items, answers) if answer not in ("0", "absent")]
            absent += [item["name"] for item, answer in zip(items, answers) if answer == "absent"]
        return busy, absent

    def activity(self):
        """Nothing listed means the database can be stopped."""
        return self.checks()[0]

    def not_applicable(self):
        return self.checks()[1]

    def restart(self):
        """One request: the Engine completes it even if this process dies. It also starts a stopped container."""
        seconds = self.cfg["stopTimeoutSeconds"]
        self.run("restart", "--time", str(seconds), self.cid, timeout=seconds + 60)

    def condition(self, seconds, clock=time.monotonic, sleep=time.sleep):
        """answering: three consecutive answers from one start. down: stopped for a while, or starting over
        and over. silent: neither, until the time is over. A single restart by others is just looked at again.
        A paused container is refused: its transactions are alive, and whoever paused it will let it go on."""
        limit, generation, answers, starts, stopped, paused = clock() + seconds, None, 0, 0, None, False
        while True:
            try:
                row = self.inspect(self.cid)
                if row["startedAt"] != generation:
                    starts, answers, generation = starts + (generation is not None), 0, row["startedAt"]
                paused = row["status"] == "paused"
                stopped = None if paused or row["status"] == "running" else clock() if stopped is None else stopped
                answers = answers + 1 if not self.state(10)["recovery"] else 0
            except (Held, ValueError):  # The client may also leave without an error and without an answer.
                answers = 0
            if answers >= 3:
                return "answering"
            if starts >= LOOPING_STARTS or stopped is not None and clock() - stopped >= STOPPED_SECONDS:
                return "down"
            if clock() >= limit:
                require(not paused, "POSTGRES_PAUSED")
                return "silent" if stopped is None else "down"
            sleep(1)
