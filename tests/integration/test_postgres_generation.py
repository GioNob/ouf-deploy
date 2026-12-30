"""Linux, local Docker and a preloaded PostGIS 17 image. No pull, no published ports."""
import io
from itertools import zip_longest
import json
import signal
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import prova_postgres
from test_module_release import Engine, OLD, NEW, PROFILE, artifact
from tools.module_release import bootstrap, flyway, generation, instance, operation, pg_capacity, postgres, recovery, return_operation
from tools.module_release.contract import Held, digest, validate_generation
from tools.module_release.docker import Docker

SOCKET = "/var/run/docker.sock"
CLI = ["/usr/bin/docker", "--host", "unix://" + SOCKET]
HISTORY = """
CREATE TABLE public.flyway_schema_history
(installed_rank int primary key, version varchar, script varchar, type varchar, checksum int, success boolean);
INSERT INTO public.flyway_schema_history VALUES (1,'1','V1__example.sql','SQL',17,true);
"""


JAVA = {"onboarding": ("ONB", "ouf_onboarding", 132, "135"),
        "udp": ("UDP", "ouf_udp", 95, "96"),
        "ingestion": ("ING", "ouf_ingestion", 39, "41"),
        "semantic": ("SEM", "ouf_sem", 61, "61")}


def mcp_checksums():
    # Independent wantChecksums in MCP internal/adapter/postgres/migrate_test.go.
    pins = Path(__file__).resolve().parents[1] / "fixtures/mcp-migrations-001-038.json"
    return json.loads(pins.read_bytes()) + [
        "05580d81f8d2da55ced7499c2dcda1eadc973488ad93d6fd693fe898cb92b695",
        "9fe8556bdc313fa29b5f32e5b78af959e01e18e9d0cf9da559a5dac698e54407",
        "c97d2b451ae7b3741989777e0e102b2bdab095a2f6ef4b66e4dc9a6342cf3468",
        "8e3d3138f17a2d54227095679101b9dde4b026089fd8d78daa886b0f3242732e",
        "c06082de5d67941a4be16aff0ffdafa17c0314fbb10c03301ad9b20a1dc8f66f",
    ]


def mcp_rows(directory):
    count = len(list(Path(directory).glob("*.sql")))
    rows = [dict(version=i, checksum=pin) for i, pin in enumerate(mcp_checksums()[:count], 1)]
    bootstrap.mcp_scripts(dict(sqlDirectory=directory, migrations=rows))
    return rows


def expect_status(result, expected):
    if result.get("status") != expected:
        raise prova_postgres.Unexpected(result)
    return result


def instance_resources(*, executor, real_sql):
    if executor or real_sql:
        roles = {m: ["fresh_"+m, m+"_writer"] for m in (*JAVA, "mcp")}
    else:
        roles = {"udp": ["fresh", "writer"]}
        if os.getenv("SEMANTIC_JAR"):
            roles["semantic"] = ["fresh_sem", "sem_writer"]
    if not executor and (real_sql or os.getenv("MCP_SQL_DIRECTORY")):
        roles["mcp"] = ["chat", "chat_writer"]
    return dict(databaseRoles=roles, **pg_capacity.preview({}))


def java_sql(module, directories, packaged=None):
    # Use the release reader for Flyway version ordering and checksums.
    roots = ["db/migration"] + (["db/lot"] if module == "udp" else [])
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as jar:
        for root, directory in zip(roots, directories, strict=True):
            for path in Path(directory).glob("*.sql"):
                jar.write(path, "BOOT-INF/classes/" + root + "/" + path.name)
    scripts = {}
    locations = ",".join("classpath:" + root for root in roots)
    rows = flyway.java_migrations(archive, scripts=scripts, locations=locations)
    # The rehearsal has the verified JAR from collect(). Standalone SQL tests
    # without release artifacts retain their independent inventory guard.
    if packaged is None:
        matches = rows and (len(rows), rows[-1]["version"]) == JAVA[module][2:]
    else:
        matches = rows and rows == packaged
    if not matches:
        error = ValueError("JAVA_INVENTORY_CHANGED")
        if packaged is not None and rows != packaged:
            actual, expected = next((a, b) for a, b in zip_longest(rows, packaged) if a != b)
            error.migration_version = (expected or actual)["version"]
        else:
            error.migration_version = rows[-1]["version"] if rows else None
        raise error
    return locations, rows, scripts


def docker(*args, data=None):
    return subprocess.check_output([*CLI, *args], input=data, stderr=subprocess.PIPE, timeout=90).decode().strip()


@unittest.skipUnless(sys.platform == "linux" and shutil.which(CLI[0]) and Path(SOCKET).is_socket(),
                     "requires local Linux Docker")
class SeparatePostgres(unittest.TestCase):
    def crash_before_proof(self, apply, profile, stamp, proof):
        # Kill the executor without unwinding context managers or flushing a
        # receipt. Docker/psql have already carried out the real effect.
        child = os.fork()
        if child == 0:
            original = operation.record
            def record(root, name, data):
                if name == proof:
                    os._exit(73)
                original(root, name, data)
            operation.record = record
            try:
                apply(profile, stamp)
            finally:
                os._exit(74)
        deadline = time.monotonic() + 180
        killed = False
        while True:
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid:
                break
            if time.monotonic() >= deadline:
                if killed:
                    self.fail(f"child did not exit after SIGKILL at {proof}")
                os.kill(child, signal.SIGKILL)
                killed = True
                deadline = time.monotonic() + 5
            time.sleep(0.1)
        self.assertEqual(os.waitstatus_to_exitcode(status), 73, proof)

    def release_cuts(self, database, docker_rt, previous, root, client, connection, password, rows, peer):
        # The application frame and gate are synthetic. The two servers, SQL
        # probes, credentials, history and the client network namespace are real.
        from tools.module_release import flyway, postgres
        p = json.loads(PROFILE.with_name("udp.example.json").read_bytes())
        key = root / "release.key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        p.update(database)
        p.update(container="fixture", inbox=str(root), nsenter="/usr/bin/nsenter",
                 fingerprintKeyFile=str(key), oldImage="sha256:" + "a"*64,
                 gate={"command": ["java", "-jar", "/app/app.jar"]},
                 readiness=dict(path="/actuator/health/readiness", functionsPath=None, port=8000, attempts=3, acceptStatus=[200], jsonStatus="UP"))
        p["migration"] = dict(database["migration"], rollbackCompatible=False)
        network, = database["networks"]
        p["networks"] = {network: dict(database["networks"][network], aliases=["fixture"])}
        p["ci"].update(workflow="ci.yml", pullRequest=2, runId=15, runAttempt=1, artifactId=17,
                       sourceCommit="b"*40, sourceTree="c"*40, imageName="udp",
                       manifestSchema="fixture.tested.v1", artifactPrefix="udp-artifact")
        blob = artifact(p, root)
        origin = p["migration"]["flyway"]["postgresCid"]

        def identity(profile, candidate, url, address):
            self.assertEqual(address, docker_rt.inspect(peer)["NetworkSettings"]["Networks"][network]["IPAddress"])
            return json.loads(docker(*connection, data=(password + "\n" + postgres.APPLICATION_SQL).encode()))

        for cut in ("first-exit", "approved"):
            rt = Engine(p, blob)
            rt.docs[OLD]["Mounts"] = []
            rt.docs[OLD]["Config"]["Env"] = previous["Config"]["Env"]
            net_id = docker_rt.inspect(client)["NetworkSettings"]["Networks"][network]["NetworkID"]
            rt.nets[network]["NetworkID"] = net_id
            rt.docs[OLD]["NetworkSettings"]["Networks"][network]["NetworkID"] = net_id
            inspect = rt.inspect
            def live(cid, missing=False):
                if cid in (origin, peer):
                    return docker_rt.inspect(cid)
                return inspect(cid, missing=missing)
            rt.inspect = live
            planned = operation.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            stamp = planned["planSha256"]
            journal = root / stamp
            if cut == "first-exit":
                start = rt.start
                def exit_before_inspect(cid):
                    start(cid)
                    docker("stop", "-t", "1", client)
                    rt.stop(cid)
                    raise KeyboardInterrupt
                with patch.object(rt, "start", exit_before_inspect), self.assertRaises(KeyboardInterrupt):
                    operation.apply(p, stamp, rt)
                self.assertFalse((journal / "candidate-epoch.json").exists())
                result = operation.apply(p, stamp, rt)
                self.assertEqual(result["status"], "ROLLED_BACK", result)
                self.assertTrue(rt.docs[OLD]["State"]["Running"])
                docker("start", client)
                continue

            with patch.object(postgres, "application_identity", identity), patch.object(flyway, "inventory", return_value=rows):
                stage = operation.apply(p, stamp, rt)
                self.assertEqual(stage["status"], "GATED", stage)
                with patch.object(generation, "launch", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    operation.migrate(p, stamp, stage["migrationSha256"], rt)
                claim = journal / "migration-review-consumed.json"
                before = claim.read_bytes()
                send, observe = rt.signal, flyway.observe
                reads = []
                def deliver(cid):
                    send(cid)
                    if cid == NEW:
                        docker(*connection, data=(password + "\nCREATE SCHEMA ouf_udp; CREATE EXTENSION pgcrypto WITH SCHEMA ouf_udp;\n" + HISTORY).encode())
                def timeout_once(*args, **kwargs):
                    if not kwargs.get("predecessor"):
                        reads.append(1)
                        if len(reads) == 1:
                            raise subprocess.TimeoutExpired("psql", 12)
                    return observe(*args, **kwargs)
                rt.signal = deliver
                with patch.object(flyway, "observe", timeout_once):
                    ready = recovery.resume(p, rt, recovery.proposal(p, rt))
                self.assertEqual(ready["status"], "READY", ready)
                self.assertEqual(len(reads), 2)
                self.assertEqual(rt.events.count("signal:2"), 1)
                self.assertEqual(claim.read_bytes(), before)
                self.assertFalse((journal / "migration-failure.json").exists())
                self.assertEqual(return_operation.run(p, stamp, rt)["status"], "ROLLED_BACK")

    def fresh_binding(self, db, stamp, client, migration, env, cmd):
        p = dict(journal=db["journal"], module=db["module"], dockerSocket=SOCKET,
                 ci={"publisherFormat": "acquisition-mcp"} if db["module"] == "mcp" else {},
                 networks={"test": {"ipv4": db["ip"]}}, readiness={"attempts": 2}, migration=migration,
                 generation=dict(mode="new", bootstrapSha256=stamp, database=db["database"],
                                 role=db["role"], observer="postgres", environment=env))
        validate_generation(p)
        rt = Docker(p)
        settings = rt.inspect(client)["NetworkSettings"]
        config = dict(Cmd=cmd, Entrypoint=[], Env=[k + "=" + v for k, v in generation.environment(p).items()])
        if "flyway" in migration:
            config["Env"].append("SPRING_FLYWAY_LOCATIONS=" + migration["flyway"]["locations"])
        candidate = dict(Id=client, NetworkSettings=settings, Config=config)
        pair = generation.plan_binding(p, rt, None, dict(config, HostConfig={}), {},
                                       networks=settings["Networks"])
        return p, rt, candidate, dict(generation=pair)

    def health_projection(self, target, expected_schema=None):
        from scripts.a5 import salute
        from tools.site_health import owners

        module = target["module"]
        peer = dict(postgresCid=target["postgresCid"], system=target["system"],
                    planSha256=target["instanceSha256"])
        batch = dict(instanceReceipt=peer, receipts={module: target})
        db, reader, sql = salute.grants(batch, module, os.urandom(32).hex(), strict=True)
        # Stesse migrazioni e stesso proprietario del prodotto. Qualifica senza ripieghi.
        self.assertTrue(sql.endswith("COMMIT;"))
        sql = sql.removesuffix("COMMIT;")
        guard = owners.verified(module, target["roleOid"])
        sql += f"""
SET LOCAL ROLE {reader};
SELECT 1 / ({guard})::int;
SELECT code,affected,oldest FROM {owners.projection(module)};
"""
        for spec in owners.SOURCES[module].values():
            sql += f"SELECT 1 / ({owners.compatible(spec)})::int;\n"+owners.query(spec, 900)+";\n"
        sql += f"""RESET ROLE;
SAVEPOINT acl;
REVOKE SELECT (oldest) ON {owners.projection(module)} FROM {reader};
SELECT 1 / (NOT ({guard}))::int;
ROLLBACK TO acl;
"""
        if expected_schema:
            sql += postgres.SQL+");\n"
        output = docker("exec", "-i", "-u", "postgres", peer["postgresCid"], "psql", "-XwqAt",
                        "-d", db, "-v", "ON_ERROR_STOP=1", "-f", "-", data=(sql+"ROLLBACK;").encode())
        if expected_schema:
            observed = postgres.observed_state(json.loads(output[output.index('{"databaseOid"'):]))
            self.assertEqual(digest(observed["schema"]), expected_schema)

    def java_round_trip(self, db, module, inventory, client, host):
        prefix, schema, _, _ = JAVA[module]
        locations, rows, scripts = inventory
        db = dict(db, module=module, database="fresh_" + module, role=module + "_writer", source=None)
        proposal = expect_status(bootstrap.plan(db), "PLANNED")
        stamp = proposal["planSha256"]
        target = expect_status(bootstrap.apply(db, stamp), "CREATED")
        key = "OUF_" + prefix + "_DB_"
        binding = dict(schema=schema, urlEnv=key+"URL", userEnv=key+"USER", passwordEnv=key+"PASSWORD",
                       locations=locations, effectiveDatasource="profile-env")
        env = {key+"URL": "jdbc:postgresql://" + host + "/" + db["database"], key+"USER": db["role"]}
        p, rt, candidate, plan = self.fresh_binding(db, stamp, client,
            dict(mode="spring-flyway", flyway=binding), env, ["java"])
        password = instance.password(Path(db["journal"]) / ("bootstrap-" + stamp))
        connection = ["exec", "-i", client, "sh", "-ec",
                      'read -r PGPASSWORD; export PGPASSWORD PGSSLMODE=verify-full PGSSLROOTCERT=/ca.crt; '
                      'host=$1 role=$2 database=$3; shift 3; '
                      'exec psql -XwqAt -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -h "$host" -U "$role" -d "$database" "$@"',
                      "client", host, db["role"], db["database"]]

        def execute(sql):
            return docker(*connection, "-f", "-", data=(password + "\n" + sql).encode())

        self.assertEqual(json.loads(execute(postgres.APPLICATION_SQL)),
                         {k: target[k] for k in ("database", "role", "databaseOid", "roleOid", "ip")}
                         | {"marker": "module-bootstrap/" + stamp})
        execute(f"CREATE SCHEMA {schema};\n" + HISTORY.split("INSERT")[0].replace("public.", schema + "."))
        proof = dict(historySha256=digest(rows), count=len(rows))
        # One transaction per version, as for transactional Flyway SQL. The
        # history row is committed only if the unmodified script succeeded.
        for rank, row in enumerate(rows, 1):
            name = row["script"]
            ledger = (f"INSERT INTO {schema}.flyway_schema_history VALUES "
                      f"({rank},'{row['version']}','{name}','SQL',{row['checksum']},true);")
            # -f - gives psql line numbers relative to the original SQL file.
            try:
                docker(*connection, "-1", "-c", f"SET search_path={schema},public", "-f", "-", "-c", ledger,
                       data=password.encode() + b"\n" + scripts[name])
            except subprocess.CalledProcessError as exc:
                exc.migration_version = row["version"]
                raise
            if module == "udp" and row["version"] == "3":
                with patch.object(flyway, "inventory", return_value=rows), self.assertRaises(generation.Retry):
                    generation.verify_final(p, rt, None, candidate, plan, proof)
        generation.verify_final(p, rt, None, candidate, plan, proof)
        self.health_projection(target)
        expected = {"udp": "pgcrypto", "semantic": "pg_trgm,pgcrypto"}.get(module, "")
        self.assertEqual(execute("""SELECT string_agg(e.extname,',' ORDER BY e.extname COLLATE "C")
            FROM pg_extension e JOIN pg_available_extension_versions v
            ON v.name=e.extname AND v.version=e.extversion
            WHERE v.trusted AND e.extowner=current_user::regrole AND e.extname<>'plpgsql'"""), expected)

    def mcp_round_trip(self, db, cid, directory, client, host):
        db = dict(db, module="mcp", database="chat", role="chat_writer", source=None)
        rows = mcp_rows(directory)
        proposal = expect_status(bootstrap.plan(db), "PLANNED")
        stamp = proposal["planSha256"]
        target = expect_status(bootstrap.apply(db, stamp), "CREATED")
        migration = dict(mode="dedicated", database=dict(urlEnv="MCP_DATABASE_URL"),
                         sqlDirectory=directory, migrations=rows)
        p = dict(dockerSocket=SOCKET, generation=dict(bootstrapSha256=stamp), migration=migration)

        def query(sql):
            return docker("exec", "-i", "-u", "postgres", cid, "psql", "-XwqAt", "-d", "chat",
                          "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-f", "-", data=sql.encode())

        privileges = """SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
            FROM pg_roles r WHERE rolname='chat_writer'"""
        run = subprocess.run

        def checked(args, *, input, **options):
            # Keep bootstrap's SQL intact. Line numbers refer to the assembled transaction.
            options["stderr"] = subprocess.PIPE
            try:
                return run([*args, "-v", "VERBOSITY=verbose", "-f", "-"], input=input, check=True, **options)
            except subprocess.CalledProcessError as exc:
                exc.migration_version = prova_postgres.mcp_version(exc.stderr, input, bootstrap.mcp_scripts(migration))
                raise

        for version in (4, 6, 12, 13, 32, *range(38, len(rows) + 1)):
            # Lose the client before the ledger insert. EOF rolls the transaction back.
            def cut(args, *, input, **options):
                prefix, marker, _ = input.partition(
                    f"INSERT INTO ouf_mcp.schema_migration(version,checksum) VALUES ({version},".encode())
                self.assertTrue(marker)
                checked(args, input=prefix, **options)
                raise TimeoutError

            with patch.object(bootstrap.subprocess, "run", side_effect=cut), self.assertRaises(TimeoutError):
                bootstrap.migrate_empty(p, target)
            self.assertEqual(query("SELECT to_regnamespace('ouf_mcp') IS NULL "
                                   "AND to_regrole('ouf_mcp_retention_owner') IS NULL"), "t")
            self.assertEqual(query(privileges), "t")
        # Independently pin the expected shape in a rolled-back rehearsal of
        # the qualified scripts, before committing on the empty database.
        def rehearse(args, *, input, **options):
            self.assertTrue(input.endswith(b"COMMIT;"))
            sql = input[:-7] + ("RESET ROLE;\n" + postgres.SQL + ");\nROLLBACK;").encode()
            options["stdout"] = subprocess.PIPE
            result = checked(args, input=sql, **options)
            state = postgres.observed_state(json.loads(result.stdout[result.stdout.index(b'{"databaseOid"'):]))
            migration["targetSchemaSha256"] = digest(state["schema"])
            return result

        with patch.object(bootstrap.subprocess, "run", side_effect=rehearse):
            self.assertTrue(bootstrap.migrate_empty(p, target))
        p, rt, candidate, plan = self.fresh_binding(db, stamp, client, migration,
            {"MCP_DATABASE_URL": "postgresql://chat_writer@" + host + "/chat"}, ["/usr/local/bin/ouf-mcp", "server"])
        generation.verify_empty(p, rt, None, plan, candidate)
        with patch.object(bootstrap.subprocess, "run", side_effect=checked):
            self.assertTrue(bootstrap.migrate_empty(p, target))
        generation.verify_final(p, rt, None, candidate, plan, dict(historySha256=digest(rows)))
        self.assertEqual(query("SELECT version,checksum FROM ouf_mcp.schema_migration ORDER BY version"),
                         "\n".join(f"{r['version']}|{r['checksum']}" for r in rows))
        self.assertEqual(query(privileges), "t")
        if len(rows) >= 42:
            self.assertEqual(query("""SET ROLE chat_writer;
                UPDATE ouf_mcp.iam_probe SET generation=generation WHERE singleton RETURNING generation;
                SELECT count(*) FROM ouf_mcp.iam_probe;"""), "0\n1")
        self.assertEqual(query("""SELECT count(*) FROM pg_proc p JOIN pg_roles r ON p.proowner=r.oid
            WHERE p.pronamespace='ouf_mcp'::regnamespace AND p.prosecdef AND NOT r.rolcanlogin
              AND NOT has_schema_privilege(r.oid,'ouf_mcp','CREATE')
              AND r.rolname IN ('ouf_mcp_retention_owner','ouf_mcp_operational_audit_owner')"""), "4")
        query("CREATE TABLE public.saved AS SELECT 712 AS marker")
        self.assertFalse(bootstrap.migrate_empty(p, target))
        self.assertEqual(query("SELECT marker FROM public.saved"), "712")
        self.assertEqual(query("SELECT count(*) FROM ouf_mcp.schema_migration"), str(len(rows)))
        self.health_projection(target, migration["targetSchemaSha256"])
        return rows, migration["targetSchemaSha256"]

    def semantic_round_trip(self, db, old, target, client, cert, jar):
        # Reuse the two disposable PG17 instances. Execute Flyway and the
        # actual package-private frame initializer from the qualified JAR.
        import zipfile
        sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "tools" / sub)
                        for sub in ("privileged_executor", "")]
        import semantic_database as semantic
        from module_release import flyway
        db = dict(db, module="semantic", database="fresh_sem", role="sem_writer")
        stamp = bootstrap.plan(db)["planSha256"]
        result = bootstrap.apply(db, stamp)
        self.assertEqual(result["status"], "CREATED", result)
        rows = flyway.java_migrations(jar)
        proof = semantic.full_inventory(rows)
        self.assertEqual(proof["count"], 55)  # regression fixture, never a deployment selector
        name, = Docker({"dockerSocket": SOCKET}).inspect(client)["NetworkSettings"]["Networks"]
        binding = dict(postgresCid=old, database="postgres", socket="/var/run/postgresql", schema="ouf_sem",
                       urlEnv="OUF_SEM_DB_URL", userEnv="OUF_SEM_DB_USER", passwordEnv="OUF_SEM_DB_PASSWORD",
                       effectiveDatasource="profile-env")
        p = dict(module="semantic", journal=db["journal"], dockerSocket=SOCKET, readiness={"attempts": 2},
                 networks={name: {"ipv4": db["ip"]}}, migration=dict(mode="spring-flyway", flyway=binding),
                 generation=dict(mode="new", database=db["database"], role=db["role"], observer="postgres",
                                 bootstrapSha256=stamp, environment=dict(OUF_SEM_DB_USER=db["role"],
                                 OUF_SEM_DB_URL="jdbc:postgresql://" + target + "/fresh_sem")))
        rt = Docker(p)
        previous = dict(NetworkSettings=rt.inspect(client)["NetworkSettings"], Mounts=[], Config=dict(
            Cmd=["java"], Entrypoint=[], Env=["OUF_SEM_DB_URL=jdbc:postgresql://" + name + "-old/postgres",
                                             "OUF_SEM_DB_USER=postgres", "OUF_SEM_DB_PASSWORD=unused-socket"]))
        candidate = generation.project(p, previous)
        request = dict(candidate["Config"], HostConfig={})
        pair = generation.plan_binding(p, rt, previous, request, {})
        plan = {"generation": pair}
        generation.verify_empty(p, rt, previous, plan, candidate)
        self.assertEqual(pair["destination"]["bootstrapReceiptSha256"], digest(result))
        for change in (dict(databaseOid="0"), dict(bootstrapReceiptSha256="0"*64)):
            wrong = dict(pair, destination=dict(pair["destination"], **change))
            with self.assertRaisesRegex(Held, "DESTINATION_CHANGED"):
                generation.verify_empty(p, rt, previous, {"generation": wrong}, candidate)
        # At the gate this empty database is correct. The very same observation
        # after a claimed successful startup must be terminal, never a retry.
        with self.assertRaisesRegex(Held, "^FLYWAY_HISTORY_UNPROVEN$"):
            generation.verify_ready(p, rt, previous, candidate, plan, proof)
        generation.verify_origin(p, rt, previous, plan)
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with zipfile.ZipFile(jar) as bundle:
            for entry in bundle.namelist():
                if entry.startswith(("BOOT-INF/classes/", "BOOT-INF/lib/")):
                    bundle.extract(entry, work)
        shutil.copyfile(cert, work / "ca.crt")
        (work / "Start.java").write_text("""
package it.comune.trieste.ouf.semantic.application;
import org.flywaydb.core.Flyway;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
public class Start {
  public static void main(String[] args) throws Exception {
    var ds = new DriverManagerDataSource(args[0], "sem_writer",
        new java.io.BufferedReader(new java.io.InputStreamReader(System.in)).readLine());
    Flyway.configure().dataSource(ds).schemas("ouf_sem").defaultSchema("ouf_sem").load().migrate();
    new DiscoveryFrame(JdbcClient.create(ds), "a".repeat(64)).initialize();
  }
}
""")
        password = instance.password(Path(db["journal"]) / ("bootstrap-" + stamp))
        queue = semantic.generation_queue({"socket": SOCKET, "queue": {"subjectTenants": {}}}, pair)
        for _ in range(2):
            docker("run", "--rm", "-i", "--pull=never", "--network", "container:" + client,
                   "-v", str(work) + ":/fixture:ro", "-w", "/fixture", "--entrypoint", "sh",
                   os.environ["SEMANTIC_JDK_IMAGE"], "-ec",
                   'cp="BOOT-INF/classes:BOOT-INF/lib/*"; javac -proc:none -cp "$cp" -d /tmp Start.java; '
                   'exec java -cp "/tmp:$cp" it.comune.trieste.ouf.semantic.application.Start "$1"',
                   "start", "jdbc:postgresql://" + target + "/fresh_sem?sslmode=verify-full&sslrootcert=/fixture/ca.crt",
                   data=(password + "\n").encode())
            generation.verify_ready(p, rt, previous, candidate, plan, proof)
            with self.assertRaises(Held):
                generation.verify_empty(p, rt, previous, plan, candidate)
            with self.assertRaises(Held):
                generation.verify_ready(p, rt, previous, candidate, plan, dict(proof, historySha256="0"*64))
            frame = semantic.active_frame(queue, pair["destination"]["databaseOid"])
            self.assertEqual((frame["generation"], frame["digest"], queue.snapshot()), (0, "a"*64, []))
            generation.verify_origin(p, rt, previous, plan)

    def test_certificate_rotation(self):
        self.round_trip(rotate=True)

    def test_round_trip(self):
        self.round_trip()

    @unittest.skipUnless("OUF_SQL_DIRECTORIES" in os.environ, "requires the five SQL inventories")
    def test_real_migrations(self):
        self.module = "postgres"
        try:
            directories = json.loads(os.environ["OUF_SQL_DIRECTORIES"])
            self.assertEqual(set(directories), {*JAVA, "mcp"})
            inventories = {"mcp": directories["mcp"]}
            history = os.getenv("OUF_SQL_HISTORY")
            for module in JAVA:
                self.module = module
                packaged = json.loads((Path(history)/f"{module}-history.json").read_bytes()) if history else None
                inventories[module] = java_sql(module, directories[module], packaged)
            self.module = "postgres"
            self.round_trip(inventories, fresh=os.getenv("OUF_D213_EMPTY") == "1")
        except Exception as exc:
            print(prova_postgres.diagnostic(self.module, exc), file=sys.stderr, flush=True)
            raise RuntimeError("PostgreSQL proof failed") from None

    def test_executor_databases(self):
        self.round_trip(executor=True)

    def executor_databases(self, root, profile, proposal):
        from ipaddress import IPv4Network
        from test_privileged_executor import Review, mandate, store
        import d213 as executor
        # The external review API and root custody on the temporary test directory
        # are simulated. The executor, engine, DDL and OID readbacks are real.
        f = Review()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.run["path"] = ".github/workflows/d213-databases.yml"
        stamp = proposal["planSha256"]
        network = IPv4Network(profile["subnet"])
        db = {m: dict(module=m, database="fresh_"+m, role=m+"_writer", source=None,
                      journal=str(root), instanceSha256=stamp, ip=str(network[i]))
              for i, m in enumerate(executor.MODULES, 5)}
        batch = dict(strategy="D-213", status="DRAFT", instance=profile, instancePlan=proposal["plan"],
                     databases=db, receipts={}, instanceReceipt=None)
        path = root / "batch.json"
        path.write_bytes(mandate.canonical(batch))
        f.cfg["d213"] = dict(path=str(path), sha256=mandate.digest(batch))
        req = dict(operation="d213-databases", until="2099-01-01T00:00:00Z", run="123", attempt="1", commit=f.cfg["commit"])
        parent = mandate.intent(req)
        with patch.object(store, "trusted", side_effect=lambda path, **kw: Path(path)):
            for phase, expected in (("plan", "PLANNED"), ("apply", "READY"), ("bootstrap", "CREATED")):
                req.update(phase=phase, digest=parent)
                for _ in range(10):
                    result = executor.execute(f.cfg, f.state, req, f.invoke(req))
                    if result["status"] != "RETRY":
                        break
                    time.sleep(2)
                self.assertEqual(result["status"], expected)
                parent = result["digest"]
            with patch.dict(f.run, run_attempt=2), patch.object(executor.bootstrap, "apply") as replay:
                self.assertEqual(executor.execute(f.cfg, f.state, req, f.invoke(req)), result)
                replay.assert_not_called()
            records = store.read(f.state / "123/bootstrap.result")
            self.assertEqual(mandate.digest(records), parent)
            self.assertEqual(store.read(f.state / "123/approvals"), ["apply"])
            peer = records["instanceReceipt"]
            self.assertNotEqual(peer["system"], peer["sourceSystem"])
            for module, p in db.items():
                receipt = records["bootstrapReceipts"][module]
                self.assertEqual(receipt, bootstrap.apply(p, receipt["planSha256"]))
                self.assertEqual(receipt["postgresCid"], peer["postgresCid"])
            self.assertEqual(instance.system_id(profile, profile["sourceCid"]), peer["sourceSystem"])

    def round_trip(self, inventories=None, *, executor=False, rotate=False, fresh=False):
        try:
            docker("info", "--format", "{{.ServerVersion}}")
        except subprocess.CalledProcessError:
            if "OUF_SQL_DIRECTORIES" in os.environ:
                raise
            self.skipTest("local Docker unavailable")
        image = docker("image", "inspect", "--format", "{{.Id}}",
                       os.getenv("POSTGIS_IMAGE", "postgis/postgis:17-3.5"))
        name = "pgtest-" + uuid.uuid4().hex[:12]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        net = docker("network", "create", "--internal", name)
        self.addCleanup(docker, "network", "rm", net)
        subnet = json.loads(docker("network", "inspect", net))[0]["IPAM"]["Config"][0]["Subnet"]
        if fresh:
            self.assertIsNotNone(inventories)
            old = None
            uid = docker("run", "--pull=never", "--network=none", "--rm", "--entrypoint", "id",
                         image, "-u", "postgres")
        else:
            old = docker("run", "-d", "--pull=never", "--network", name, "--user", "postgres",
                         "--name", name + "-old", "--entrypoint", "sh", image, "-ec",
                         "initdb -D /tmp/origin --auth-local=peer --auth-host=reject; "
                         "exec postgres -D /tmp/origin -c listen_addresses=''")
            self.addCleanup(docker, "rm", "-fv", old)
            for _ in range(60):
                ready = subprocess.run([*CLI, "exec", old, "pg_isready", "-U", "postgres"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5)
                if ready.returncode == 0:
                    break
                if ready.returncode not in (1, 2):
                    ready.check_returncode()
                time.sleep(1)
            else:
                raise prova_postgres.NotReady()
            # Seed only the disposable fixture, before taking the original snapshot.
            docker("exec", "-i", old, "psql", "-Xwq", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
                   "-v", "VERBOSITY=verbose", "-f", "-",
                   data=(HISTORY.replace("17,true", "21,true") + (
                       "CREATE SCHEMA ouf_sem; CREATE TABLE ouf_sem.flyway_schema_history AS "
                       "SELECT * FROM public.flyway_schema_history;" if os.getenv("SEMANTIC_JAR") else "")).encode())
            uid = docker("exec", old, "id", "-u", "postgres")
        target = name + "-new"
        cert, key = root / "server.crt", root / "server.key"
        subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-days", "1",
                        "-subj", "/CN=" + target, "-addext", "subjectAltName=DNS:" + target,
                        "-keyout", str(key), "-out", str(cert)], check=True, stderr=subprocess.DEVNULL, timeout=15)
        # The rehearsal inherits umask 077. postgres must read the public bind as its own UID.
        cert.chmod(0o444)
        key.chmod(0o600)
        os.chown(key, int(uid), -1)
        profile = dict(journal=str(root), dockerSocket=SOCKET, sourceCid=old, container=target,
                       network=name, subnet=subnet, volume=name + "-data", certFile=str(cert), keyFile=str(key),
                       **instance_resources(executor=executor, real_sql=inventories is not None))
        if fresh:
            profile["initialImage"] = image
        if rotate:
            from types import SimpleNamespace
            from tools.cert_autorenew import adapters, issue
            ca = root/"authority"
            ca.mkdir(mode=0o700)
            issue.certs.prepare_pair(ca, True, profile=SimpleNamespace(P256=True, HOST="fixture", LEAF_DAYS=90,
                CA_DAYS=365, TARGETS={"issuer.key": (None,)}, CA_NAME="Fixture"))
            uid = key.stat().st_uid
            tls = root/"postgres-tls"
            tls.mkdir(mode=0o755)
            cert = ca/"ca.pem"
            uri = "spiffe://fixture/ouf/postgres"
            def switch(which):
                issue.stage(ca, ca, issue.sha(cert), which, "postgres", target, uri=uri)
                for src, dst in (("server.pem", "server.crt"), ("server.key", "server.key")):
                    adapters.atomic(tls/dst, (ca/which/src).read_bytes(), uid)
            switch("initial")
            root = root/"journal"
            root.mkdir(mode=0o700)
            profile.update(journal=str(root), certFile=str(tls/"server.crt"), keyFile=str(tls/"server.key"))
        # Let the isolated bridge allocate a distinct client for each admitted role.
        # Pin its actual address before planning the server and keep the client alive.
        rt = Docker(dict(dockerSocket=SOCKET))
        clients = {}
        if not executor:
            profile["databaseClients"] = {}
            for module in profile["databaseRoles"]:
                client = docker("run", "-d", "--pull=never", "--network", name, "-v", str(cert) + ":/ca.crt:ro",
                                "--entrypoint", "sleep", image, "1800")
                self.addCleanup(docker, "rm", "-fv", client)
                clients[module] = client
                settings = rt.inspect(client)["NetworkSettings"]
                profile["databaseClients"][module] = settings["Networks"][name]["IPAddress"]
        # Test-only entrypoint, itself bound into the approved plan. Exit PID 1
        # on either side of real initdb, leaving the staging directory intact.
        def crash_once(edge):
            marker = '"$PGDATA.' + edge + '"'
            code = 71 if edge == "before" else 72
            return f'  if [ ! -e {marker} ]; then touch {marker}; exit {code}; fi\n'
        init = instance.INIT.replace("  gosu postgres sh", crash_once("before") + "  gosu postgres sh")
        init = init.replace("  printf", crash_once("after") + "  printf", 1)
        if not executor:
            self.enterContext(patch.object(instance, "INIT", init))
        proposal = expect_status(instance.plan(profile), "PLANNED")
        stamp = proposal["planSha256"]

        def cleanup_peer():
            # Only resources bearing this run's private creation label.
            intent = root / ("instance-" + stamp) / "volume-intent.json"
            if intent.is_file():
                label = "ouf.postgres.creation=" + json.loads(intent.read_bytes())["ouf.postgres.creation"]
                for cid in docker("ps", "-aq", "--no-trunc", "--filter", "label=" + label).split():
                    docker("rm", "-fv", cid)
                for volume in docker("volume", "ls", "-q", "--filter", "label=" + label).split():
                    docker("volume", "rm", volume)

        self.addCleanup(cleanup_peer)
        if executor:
            return self.executor_databases(root, profile, proposal)
        self.crash_before_proof(instance.apply, profile, stamp, "volume.json")
        self.crash_before_proof(instance.apply, profile, stamp, "created.json")
        cid = docker("inspect", "--format", "{{.Id}}", target)
        for edge, code in (("before", "71"), ("after", "72")):
            # Every RETRY is a wait: a slow machine may answer before the container has exited.
            deadline = time.monotonic() + 180
            while True:
                interrupted = instance.apply(profile, stamp)
                if interrupted.get("status") != "RETRY":
                    raise prova_postgres.Unexpected(interrupted)
                state, seen = docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", cid).split()
                if state == "exited" and seen == code:
                    break
                if state == "exited" and seen not in ("0", "71"):
                    raise prova_postgres.Unexpected(dict(reason=f"{edge.upper()}_EXIT_{seen}"))
                if time.monotonic() >= deadline:
                    raise prova_postgres.NotReady(interrupted.get("reason"))
                time.sleep(1)
        peer = instance.apply(profile, stamp)
        if peer.get("status") == "RETRY" and peer.get("reason") in ("POSTGRES_NOT_HEALTHY", "START_UNCONFIRMED"):
            raise prova_postgres.NotReady(peer.get("reason"))
        expect_status(peer, "READY")
        self.assertEqual(peer.get("postgresCid"), cid, peer)
        self.assertNotEqual(peer["system"], peer["sourceSystem"])
        docker("stop", "-t", "10", cid)
        self.assertEqual(peer, expect_status(instance.apply(profile, stamp), "READY"))
        self.assertEqual(docker("exec", cid, "sh", "-ec",
                         'test -f "$PGDATA.before" && test -f "$PGDATA.after"; '
                         'ls -d "$PGDATA".init.* | wc -l'), "2")
        client = clients["udp"]
        settings = rt.inspect(client)["NetworkSettings"]
        addresses = profile["databaseClients"]
        ip = addresses["udp"]
        db = dict(journal=str(root), instanceSha256=stamp, database="fresh", role="writer",
                  module="udp", source="postgres", ip=ip)
        # A module has a single bootstrap claim per instance. Keep the
        # synthetic UDP crash/return exercise on its own disposable pair.
        if inventories is not None:
            for module in JAVA:
                self.module = module
                self.java_round_trip(dict(db, ip=addresses[module]), module, inventories[module], clients[module], target)
            self.module = "mcp"
            rows, schema = self.mcp_round_trip(dict(db, ip=addresses["mcp"]), cid, inventories["mcp"], clients["mcp"], target)
            self.module = "postgres"
            if fresh:
                self.assertIsNone(peer["sourceCid"])
                self.assertIsNone(peer["sourceSystem"])
            else:
                self.assertEqual(docker("exec", "-i", old, "psql", "-XwqAt", "-d", "postgres",
                                        "-v", "VERBOSITY=verbose", "-v", "ON_ERROR_STOP=1", "-f", "-",
                                        data=b"SELECT checksum FROM flyway_schema_history;"), "21")
            if source := os.getenv("OUF_D213_SITE"):
                self.module = "mcp"
                # Emit only after migration, ACL and preserved-origin checks. No journal or secrets.
                from tools.site_profile import d213
                path = Path(source).resolve()
                site = d213.load(path)
                row = site["modules"]["mcp"]
                d213._package(dict(module="mcp", ci=row["ci"]), "mcp")
                facts = d213.contract.package(dict(ci=row["ci"], inbox=str(path.parent)))
                self.assertEqual(rows, d213.evidence_sql(row, facts, path.parent, root))
                proof = d213.schema_proof(row, rows, schema)
                pin = digest(proof)
                output = path.parent / (pin + ".json")
                if output.exists():
                    self.assertEqual(d213.load(output), proof)
                else:
                    d213._write(output, proof)
                print("MCP schemaProofSha256", pin)
            return
        if jar := os.getenv("SEMANTIC_JAR"):
            self.semantic_round_trip(dict(db, ip=addresses["semantic"]), old, target, clients["semantic"], cert, jar)
        if directory := os.getenv("MCP_SQL_DIRECTORY"):
            self.mcp_round_trip(dict(db, ip=addresses["mcp"]), cid, directory, clients["mcp"], target)
        planned = bootstrap.plan(db)
        self.assertEqual(planned["status"], "PLANNED", planned)
        approved = planned["planSha256"]
        self.crash_before_proof(bootstrap.apply, db, approved, "database.json")
        # A dead executor closes stdin to docker exec. The old backend may
        # still hold its advisory lock while that EOF is being propagated.
        for _ in range(20):
            result = bootstrap.apply(db, approved)
            if result.get("reason") != "BOOTSTRAP_BUSY":
                break
            time.sleep(0.5)
        self.assertEqual(result["status"], "CREATED", result)
        self.assertEqual(result["databaseOid"], docker("exec", "-u", "postgres", cid, "psql", "-XwqAt",
                         "-d", "postgres", "-c", "SELECT oid FROM pg_database WHERE datname='fresh'"))
        self.assertEqual(result, bootstrap.apply(db, approved))
        self.assertEqual(docker("exec", "-u", "postgres", cid, "psql", "-XwqAt", "-d", "postgres", "-c",
                         """SELECT NOT EXISTS(SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL)
                         AND NOT EXISTS(SELECT FROM pg_database WHERE datallowconn AND datname <> 'fresh'
                           AND has_database_privilege('writer', oid, 'CONNECT,TEMPORARY,CREATE'))
                         AND has_database_privilege('writer', 'fresh', 'CONNECT')"""), "t")
        binding = dict(postgresCid=old, database="postgres", socket="/var/run/postgresql", schema="public",
                       urlEnv="OUF_UDP_DB_URL", userEnv="OUF_UDP_DB_USER", passwordEnv="OUF_UDP_DB_PASSWORD")
        p = rt.p = dict(journal=str(root), dockerSocket=SOCKET, module="udp", readiness={"attempts": 2},
                        networks={name: {"ipv4": ip}}, migration=dict(mode="spring-flyway", flyway=binding),
                        generation=dict(mode="new", database="fresh", role="writer", observer="postgres",
                                        bootstrapSha256=approved, environment=dict(OUF_UDP_DB_USER="writer",
                                        OUF_UDP_DB_URL="jdbc:postgresql://" + target + "/fresh")))
        previous = dict(NetworkSettings=settings, Mounts=[], Config=dict(Cmd=["java"], Entrypoint=[],
            Env=["OUF_UDP_DB_URL=jdbc:postgresql://" + name + "-old/postgres", "OUF_UDP_DB_USER=postgres",
                 "OUF_UDP_DB_PASSWORD=unused-socket"]))
        candidate = generation.project(p, previous)
        request = dict(candidate["Config"], HostConfig={})
        plan = dict(generation=generation.plan_binding(p, rt, previous, request, {}))
        proof = dict(historySha256=digest([dict(version="1", script="V1__example.sql", type="SQL",
                                                checksum=17, success=True)]))
        with self.assertRaises(Held):
            generation.verify_final(p, rt, previous, candidate, plan, proof)
        password = instance.password(root / ("bootstrap-" + approved))
        connection = ["exec", "-i", client, "sh", "-ec",
                      'read -r PGPASSWORD; export PGPASSWORD PGSSLMODE=verify-full PGSSLROOTCERT=/ca.crt; '
                      'exec psql -XwqAt -v ON_ERROR_STOP=1 -h "$1" -U writer -d fresh', "client", target]
        rows = [dict(version="1", script="V1__example.sql", type="SQL", checksum=17, success=True)]
        if rotate:
            from tools.cert_autorenew.identity import fingerprint
            address = rt.inspect(cid)["NetworkSettings"]["Networks"][name]["IPAddress"]
            receipt = root/("instance-"+stamp)/"receipt.json"
            before = receipt.read_bytes()
            for which in ("a"*64, "initial"):
                switch(which)
                docker("kill", "--signal=HUP", cid)
                expected = fingerprint(tls/"server.crt")
                for _ in range(30):
                    served = subprocess.run(["openssl", "s_client", "-starttls", "postgres", "-connect",
                        address+":5432", "-CAfile", cert, "-no-CApath", "-no-CAstore", "-verify_return_error",
                        "-verify_hostname", target, "-servername", target], input=b"", capture_output=True, timeout=5)
                    if not served.returncode and issue.certs.fingerprint(served.stdout) == expected:
                        break
                    time.sleep(1)
                else:
                    self.fail("Leaf not served by new PostgreSQL")
                query = "BEGIN READ ONLY; SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid(); ROLLBACK;"
                self.assertEqual(docker(*connection, data=(password+"\n"+query).encode()), "t")
                self.assertEqual(receipt.read_bytes(), before)
                self.assertEqual(instance.system_id(profile, old), peer["sourceSystem"])
            return
        self.release_cuts(p, rt, previous, root, client, connection, password, rows, cid)
        for _ in range(2):
            generation.verify_final(p, rt, previous, candidate, plan, proof)
            docker("stop", "-t", "1", client)
            generation.verify_origin(p, rt, previous, plan)
            original = docker("exec", "-i", old, "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
                              data=b"BEGIN READ ONLY; SELECT checksum FROM flyway_schema_history; ROLLBACK;")
            self.assertEqual(original, "21")
            docker("start", client)
            candidate["NetworkSettings"] = rt.inspect(client)["NetworkSettings"]
            self.assertEqual(result, bootstrap.apply(db, approved))
            with self.assertRaisesRegex(Held, "DATABASE_NOT_EMPTY"):
                generation.verify_empty(p, rt, previous, plan, candidate)
            self.assertEqual(docker(*connection, data=(password + "\nSELECT count(*) FROM flyway_schema_history;").encode()), "1")
        for path in root.rglob("*.json"):
            self.assertNotIn(password.encode(), path.read_bytes())


if __name__ == "__main__":
    unittest.main()
