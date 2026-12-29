"""Two generations under the existing installation lock, with offline engines."""
from contextlib import contextmanager
import json
import os
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import patch

from test_module_release import NEW, OLD
from test_module_release_java import fixture
from tools.module_release import operation, return_operation, flyway


real_observe = flyway.observe
PG = "4"*64
PASSWORD = "f"*64


def boundaries(names):
    for name in names:
        for when in ("before", "after"):
            yield name, when


def interruption(effect, when):
    def interrupted(*args, **kwargs):
        if when == "after":
            effect(*args, **kwargs)
        raise KeyboardInterrupt
    return interrupted


def instance_profile(root, socket="/fixture", *, fresh=False, roles=None):
    from tools.module_release.contract import digest
    plan = dict(sourceCid="3"*64, sourceSystem="123", dockerSocket=socket, container="nextpg",
                operation="postgres-instance", networkId="1"*64)
    if fresh:
        image = "sha256:" + "b"*64
        plan.update(sourceCid=None, sourceSystem=None, image=image, initialImage=image)
    if roles:
        plan.update(databaseRoles=roles)
    stamp = digest(plan)
    directory = Path(root) / ("instance-" + stamp)
    directory.mkdir(exist_ok=True)
    (directory / "plan.json").write_text(json.dumps(plan))
    receipt = dict(plan, planSha256=stamp, status="READY", postgresCid=PG, system="456")
    (directory / "receipt.json").write_text(json.dumps(receipt))
    return stamp, receipt


def provision(p, facts, rt=None):
    from tools.module_release import bootstrap
    from tools.module_release.contract import digest
    p["readiness"]["functionsPath"] = None
    if p["module"] != "mcp":
        p["readiness"]["path"] = "/actuator/health/readiness"
    source = None if "install" in p else ("old" if p["module"] == "mcp" else p["module"])
    profile = dict(module=p["module"], source=source, role="writer", database="fresh",
                   ip=next(iter(p["networks"].values()))["ipv4"])
    profile["instanceSha256"], peer = instance_profile(p["journal"], p["dockerSocket"],
                                                    fresh=p["generation"].get("previousWritablePaths") == [])
    facts.update(system="456", extensions={"postgis": "public"} if p["module"] == "udp" else {})
    body = bootstrap.proposal(profile, peer)
    stamp = digest(body)
    p["generation"]["bootstrapSha256"] = stamp
    root = Path(p["journal"]) / ("bootstrap-" + stamp)
    root.mkdir()
    (root / "password").touch(mode=0o600)
    (root / "password").write_text(PASSWORD)
    if rt:
        rt.docs[PG] = dict(rt.docs["3"*64], Id=PG, Name="/nextpg")
    receipt = dict(body, status="CREATED", planSha256=stamp, roleOid="71", databaseOid="43")
    (root / "plan.json").write_text(json.dumps(body))
    (root / "receipt.json").write_text(json.dumps(receipt))
    facts.update(marker="module-bootstrap/" + stamp)
    if rt and "flyway" in p["migration"]:
        prefix = "OUF_UDP_DB_" if p["module"] == "udp" else "OUF_ING_DB_"
        db = p["migration"]["flyway"]
        db.update(urlEnv=prefix + "URL", userEnv=prefix + "USER", passwordEnv=prefix + "PASSWORD")
        config = rt.docs[OLD]["Config"]
        config["Env"] = [s.replace("APP_", prefix) for s in config["Env"]
                         if not s.startswith("SPRING_CONFIG_")]
        config["Env"].append(prefix + "PASSWORD=previous-secret")
        env = p["generation"]["environment"]
        p["generation"]["environment"] = {k.replace("APP_", prefix): v for k, v in env.items()}


def readonly_frame(rt):
    rt.docs[OLD]["Mounts"][0]["RW"] = False


def application(p, doc, url, address):
    return dict(database="fresh", role="writer", databaseOid="43", roleOid="71",
                marker="module-bootstrap/" + p["generation"]["bootstrapSha256"],
                ip=next(iter(p["networks"].values()))["ipv4"])


def database_reader(target):
    def read(rt, db, connection, port, *, source=False):
        if source:
            return dict(system="123", databaseOid="42", roleOid="70")
        return target
    return read


@contextmanager
def generations():
    with fixture("udp") as (p, rt, rows, history):
        readonly_frame(rt)
        key = Path(p["journal"]) / "key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        p["fingerprintKeyFile"] = str(key)
        p["migration"]["rollbackCompatible"] = False
        p["generation"] = dict(mode="new", database="fresh", role="writer", observer="observer",
                               environment={"APP_URL": "jdbc:postgresql://nextpg/fresh", "APP_USER": "writer"})
        facts = dict(system="123", databaseOid="43", roleOid="71", empty=True, exclusive=True)
        provision(p, facts, rt)
        target = []
        # Docker assigns a new StartedAt on every start, including recovery of
        # an interrupted restore signal. The base Engine uses a fixed string.
        start = rt.start

        def unique_start(cid):
            start(cid)
            rt.docs[cid]["State"]["StartedAt"] = str(len(rt.events))

        rt.start = unique_start
        signal = rt.signal

        def deliver(cid):
            signal(cid)
            if cid == NEW:
                target.extend(rows)
                facts["empty"] = False
                facts["extensions"]["pgcrypto"] = "ouf_udp"

        def observe(engine, doc, *, predecessor=False, binding=None, observer=None):
            return dict(peer="3"*64 if predecessor else binding["postgresCid"], db="42" if predecessor else "43", history=history if predecessor else target)

        rt.signal = deliver
        with patch.object(flyway, "observe", side_effect=observe), patch(
                "tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            yield p, rt, facts, target, history


class Generation(unittest.TestCase):
    def test_extensions_per_phase(self):
        from tools.module_release import generation
        from tools.module_release.contract import Held
        for module, initial, final in (
                ("udp", {"postgis": "public"}, {"postgis": "public", "pgcrypto": "ouf_udp"}),
                ("semantic", {}, {"pgcrypto": "public", "pg_trgm": "public"}),
                ("ingestion", {}, {}), ("onboarding", {}, {}), ("mcp", {}, {})):
            with self.subTest(module=module):
                check = generation.check_extensions
                check(module, initial, empty=True, final=False)
                check(module, final, empty=False, final=True)
                for empty, done in ((True, False), (False, False), (False, True)):
                    for bad in (dict(final, hstore="public"), dict(final, pgcrypto="wrong")):
                        with self.assertRaisesRegex(Held, "ADMIN_PREPARATION_CHANGED"):
                            check(module, bad, empty=empty, final=done)
                if initial != final:
                    check(module, initial, empty=False, final=False)
                    with self.assertRaisesRegex(Held, "ADMIN_PREPARATION_CHANGED"):
                        check(module, final, empty=True, final=False)
                    with self.assertRaisesRegex(Held, "ADMIN_PREPARATION_CHANGED"):
                        check(module, initial, empty=False, final=True)

    def test_complete_history_requires_all_extensions(self):
        with generations() as (p, rt, facts, *_):
            stamp = self.plan(p, rt)
            approval = operation.apply(p, stamp, rt)["migrationSha256"]
            signal = rt.signal
            def missing(cid):
                signal(cid)
                facts["extensions"] = {"postgis": "public"}
            rt.signal = missing
            result = operation.migrate(p, stamp, approval, rt)
            self.assertEqual(result["reason"], "ADMIN_PREPARATION_CHANGED", result)

    def test_interrupted_extensions_resume_once(self):
        from tools.module_release import generation
        with generations() as (p, rt, facts, target, _):
            stamp = self.plan(p, rt)
            migration = operation.apply(p, stamp, rt)["migrationSha256"]
            signal = rt.signal
            pending = []
            def partial(cid):
                signal(cid)
                if cid == NEW:
                    pending.append(target.pop())
                    facts["extensions"] = {"postgis": "public"}
            rt.signal = partial
            with patch.object(generation, "available", return_value=None):
                result = operation.migrate(p, stamp, migration, rt)
            self.assertEqual(result["status"], "RETRY", result)
            facts["extensions"]["pgcrypto"] = "ouf_udp"
            target.extend(pending)
            self.assertEqual(operation.migrate(p, stamp, migration, rt)["status"], "READY")
            self.assertEqual(rt.events.count("signal:2"), 1)

    def plan(self, p, rt):
        result = operation.plan(p, rt)
        self.assertEqual(result["status"], "PLANNED", result)
        self.assertEqual(result["plan"]["generation"]["mode"], "new")
        return result["planSha256"]

    def test_refuse_unsafe_target(self):
        for key, value, reason in (("system", "123", "SAME_POSTGRES_INSTANCE"), ("empty", False, "DATABASE_NOT_EMPTY"),
                                   ("exclusive", False, "DATABASE_IN_USE")):
            with self.subTest(key=key), generations() as (p, rt, facts, *_):
                facts[key] = value
                self.assertEqual(operation.plan(p, rt)["reason"], reason)
                self.assertNotIn("stop:1", rt.events)

    def test_spring_pin_survives_ordinary_release(self):
        with generations() as (p, rt, *_):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(stage["status"], "GATED", stage)
            cfg = rt.docs[NEW]["Config"]
            env = dict(item.split("=", 1) for item in cfg["Env"])
            pins = json.loads(env["SPRING_APPLICATION_JSON"])
            self.assertEqual(pins["ouf"]["udp"]["storage"], "private-marker")
            self.assertEqual(pins["spring"]["datasource"]["hikari"]["jdbc-url"], env["OUF_UDP_DB_URL"])
            for component, login in (("datasource", "username"), ("flyway", "user")):
                section = pins["spring"][component]
                self.assertEqual(section["url"], "jdbc:postgresql://nextpg/fresh?sslmode=verify-full")
                self.assertEqual(section[login], "writer")
                self.assertEqual(section["password"], PASSWORD)
            self.assertNotIn(PASSWORD, str(cfg["Cmd"] + cfg["Entrypoint"]))
            binding = dict(p["migration"]["flyway"], database="fresh", effectiveDatasource="profile-env")
            self.assertEqual(flyway.datasource(binding, cfg, predecessor=True)[1], "writer")
            env["SPRING_APPLICATION_JSON"] = env["SPRING_APPLICATION_JSON"].replace("nextpg", "oldpg")
            cfg["Env"] = [k + "=" + v for k, v in env.items()]
            with self.assertRaises(operation.Held):
                flyway.datasource(binding, cfg, predecessor=True)

    def test_ordinary_peer_socket(self):
        with generations() as (p, rt, *_):
            stage = operation.apply(p, self.plan(p, rt), rt)
            self.assertEqual(stage["status"], "GATED", stage)
            db = dict(p["migration"]["flyway"], database="fresh", postgresCid=PG)
            db.pop("effectiveDatasource", None)
            candidate = rt.inspect(NEW)
            with patch.object(flyway.subprocess, "run") as call:
                call.return_value = SimpleNamespace(returncode=0, stdout=b'{"databaseOid":"43","history":[]}')
                real_observe(rt, candidate, binding=db, predecessor=True)
                args = call.call_args.args[0]
                self.assertEqual(args[args.index("-U")+1], "postgres")
                self.assertEqual(args[args.index("-u")+1], "postgres")
                self.assertIn(b"READ ONLY", call.call_args.kwargs["input"])

    def test_conflicting_json_from_old(self):
        with generations() as (p, rt, *_):
            cfg = rt.docs[OLD]["Config"]
            cfg["Env"] = [s for s in cfg["Env"] if not s.startswith("SPRING_APPLICATION_JSON=")]
            cfg["Env"].append('SPRING_APPLICATION_JSON={"spring.flyway.url":"jdbc:postgresql://other/old"}')
            self.assertEqual(operation.plan(p, rt)["status"], "HELD")

    def test_no_inherited_spring_override(self):
        for item in ('SPRING_APPLICATION_JSON={"feature":true}', "SPRING_MAIN_ADD_COMMAND_LINE_PROPERTIES=false"):
            with self.subTest(item=item), generations() as (p, rt, *_):
                rt.docs[OLD]["Config"]["Env"].append(item)
                self.assertEqual(operation.plan(p, rt)["status"], "HELD")

    def test_ordinary_tls(self):
        binding = dict(schema="public")
        for query in ("sslmode=verify-full", "currentSchema=public&sslmode=verify-full"):
            self.assertTrue(flyway.valid_query(binding, query))
        self.assertFalse(flyway.valid_query(binding, "sslmode=require"))
        self.assertFalse(flyway.valid_query(dict(binding, generationPeer=True), ""))

    def test_old_credential_even_in_unrelated_variable(self):
        with generations() as (p, rt, *_):
            rt.docs[OLD]["Config"]["Env"].append("EXTRA=previous-secret")
            self.assertEqual(operation.plan(p, rt)["reason"], "OLD_DATABASE_CREDENTIALS")

    def test_old_history_changed_by_launch(self):
        with generations() as (p, rt, _, target, history):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            launch = rt.signal
            def wrong(cid):
                launch(cid)
                history.append(target[-1])
            rt.signal = wrong
            result = operation.migrate(p, stamp, stage["migrationSha256"], rt)
            self.assertEqual(result["status"], "HELD")
            self.assertFalse((Path(p["journal"]) / stamp / "receipt.json").exists())
            self.assertFalse(rt.docs[NEW]["State"]["Running"])
            self.assertFalse(rt.docs[NEW]["NetworkSettings"]["Networks"])
            self.assertEqual(rt.docs[NEW]["Name"], "/" + p["failedName"])
            self.assertFalse(rt.docs[OLD]["State"]["Running"])

    def test_same_oids_are_local_to_each_server(self):
        with generations() as (p, rt, facts, *_):
            reader = database_reader(facts)
            def same(engine, db, connection, port, *, source=False):
                if source:
                    return dict(system="123", databaseOid="43", roleOid="71")
                return reader(engine, db, connection, port)
            observe = flyway.observe.side_effect
            def history(*args, **kwargs):
                return dict(observe(*args, **kwargs), db="43")
            with patch("tools.module_release.postgres.generation_facts", side_effect=same), patch.object(
                    flyway, "observe", side_effect=history):
                self.plan(p, rt)

    def test_change_during_park_blocks_create(self):
        with generations() as (p, rt, facts, *_):
            stamp = self.plan(p, rt)
            stop = rt.stop
            def changed(cid):
                stop(cid)
                facts["system"] = "123"
            rt.stop = changed
            result = operation.apply(p, stamp, rt)
            self.assertEqual(result["reason"], "SAME_POSTGRES_INSTANCE", result)
            self.assertNotIn("create", rt.events)

    def test_repeat_and_return(self):
        with generations() as (p, rt, facts, target, history):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(stage["status"], "GATED", stage)
            self.assertEqual(operation.apply(p, stamp, rt), stage)
            self.assertIn("OUF_UDP_DB_USER=writer", rt.docs[NEW]["Config"]["Env"])
            self.assertIn("OUF_UDP_DB_USER=fixture", rt.docs[OLD]["Config"]["Env"])
            migrate = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
            ready = migrate()
            self.assertEqual(ready["status"], "READY", ready)
            self.assertEqual(ready, migrate())
            history[0]["checksum"] += 1
            self.assertEqual(return_operation.run(p, stamp, rt)["status"], "HELD")
            history[0]["checksum"] -= 1
            restored = return_operation.run(p, stamp, rt)
            self.assertEqual(restored["status"], "ROLLED_BACK", restored)
            self.assertEqual(restored, return_operation.run(p, stamp, rt))
            self.assertEqual(len(target), 2)
            self.assertEqual(rt.events.count("spring-flyway"), 1)

    def test_partial_history_of_available_application_rolls_back(self):
        for divergent in (False, True):
            with self.subTest(divergent=divergent), generations() as (p, rt, facts, target, history):
                stamp = self.plan(p, rt)
                stage = operation.apply(p, stamp, rt)
                deliver = rt.signal

                def partial(cid):
                    deliver(cid)
                    if cid == NEW:
                        target.pop()
                        if divergent:
                            target[0] = dict(target[0], checksum=-1)

                rt.signal = partial
                result = operation.migrate(p, stamp, stage["migrationSha256"], rt)
                self.assertEqual(result["rollback"], "ROLLED_BACK", result)
                self.assertEqual(result["reason"], "FLYWAY_HISTORY_UNPROVEN", result)
                self.assertEqual(len(target), 1)
                self.assertTrue(rt.docs[OLD]["State"]["Running"])

    def test_changed_destination_before_migration(self):
        with generations() as (p, rt, facts, *_):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            facts["databaseOid"] = "51"
            held = operation.migrate(p, stamp, stage["migrationSha256"], rt)
            self.assertEqual(held["rollback"], "ROLLED_BACK", held)
            self.assertNotIn("spring-flyway", rt.events)

    def test_wrong_approval_and_profile_change_do_not_release(self):
        with generations() as (p, rt, *_):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(operation.migrate(p, stamp, "0"*64, rt)["status"], "HELD")
            p["generation"]["environment"]["OUF_UDP_DB_USER"] = "other"
            self.assertEqual(operation.migrate(p, stamp, stage["migrationSha256"], rt)["status"], "HELD")
            self.assertEqual(return_operation.run(p, stamp, rt)["status"], "HELD")
            self.assertIn(NEW, rt.gates)

    def test_create_does_not_duplicate_a_renamed_candidate(self):
        with generations() as (p, rt, *_):
            stamp = self.plan(p, rt)
            with patch.object(rt, "create", side_effect=interruption(rt.create, "after")), self.assertRaises(KeyboardInterrupt):
                operation.apply(p, stamp, rt)
            rt.rename(NEW, "moved")
            self.assertEqual(operation.apply(p, stamp, rt).get("reason"), "CREATE_OWNER_CHANGED")
            self.assertEqual(rt.events.count("create"), 1)

    def test_recovery_before_create(self):
        from tools.module_release import recovery
        with generations() as (p, rt, *_):
            stamp = self.plan(p, rt)
            with patch.object(rt, "create", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                operation.apply(p, stamp, rt)
            result = recovery.resume(p, rt, recovery.proposal(p, rt))
            self.assertEqual(result["status"], "GATED", result)
            self.assertEqual(operation.apply(p, stamp, rt), result)

    def test_sql_routes_history_to_the_selected_database(self):
        from tools.module_release import postgres
        with fixture("ingestion") as (p, rt, rows, history):
            readonly_frame(rt)
            key = Path(p["journal"]) / "key"
            key.touch(mode=0o600)
            key.write_bytes(os.urandom(32))
            p["fingerprintKeyFile"] = str(key)
            p["migration"]["rollbackCompatible"] = False
            p["generation"] = dict(mode="new", database="fresh", role="writer", observer="observer",
                                   environment={"APP_URL": "jdbc:postgresql://nextpg/fresh", "APP_USER": "writer"})
            facts = dict(system="123")
            provision(p, facts, rt)
            reads = []
            def sql(command, *, input, **kwargs):
                user, name = command[-3], command[-1]
                reads.append((user, name))
                if "exec" in command:
                    self.assertIn(PG if name == "fresh" else "3"*64, command)
                self.assertIn(b"READ ONLY", input)
                self.assertEqual(command[-4::2], ["-U", "-d"])
                if input == postgres.APPLICATION_SQL.encode():
                    self.assertEqual((user, name), ("writer", "fresh"))
                    self.assertEqual(kwargs["env"]["PGSSLMODE"], "verify-full")
                    result = application(p, None, None, None)
                elif input == postgres.ORIGIN_SQL.encode():
                    self.assertEqual((user, name), ("observer", "ingestion"))
                    result = dict(system="123", databaseOid="42", roleOid="70")
                elif input == postgres.GENERATION_SQL.encode():
                    self.assertEqual((user, name), ("postgres", "fresh"))
                    self.assertIn("role=writer", command)
                    result = dict(system="456", databaseOid="43", roleOid="71", extensions={}, marker=facts["marker"],
                                  empty="spring-flyway" not in rt.events, exclusive=True)
                else:
                    self.assertEqual(input, flyway.SQL.encode())
                    if name == "ingestion":
                        self.assertEqual(user, "fixture")
                        result = dict(databaseOid="42", history=history)
                    else:
                        self.assertEqual((user, name), ("postgres", "fresh"))
                        self.assertIn("spring-flyway", rt.events)
                        marker = dict(type="SCHEMA", script='"schema_ingestion"', checksum=None,
                                      version=None, success=True)
                        result = dict(databaseOid="43", history=[marker, *rows])
                return SimpleNamespace(returncode=0, stdout=json.dumps(result).encode())

            with patch.object(flyway.subprocess, "run", side_effect=sql):
                stamp = self.plan(p, rt)
                stage = operation.apply(p, stamp, rt)
                self.assertEqual(stage["status"], "GATED", stage)
                ready = operation.migrate(p, stamp, stage["migrationSha256"], rt)
                self.assertEqual(ready["status"], "READY", ready)
                self.assertIn(("postgres", "fresh"), reads)
                reads.clear()
                self.assertEqual(return_operation.run(p, stamp, rt)["status"], "ROLLED_BACK")
                self.assertTrue(reads and all(name == "ingestion" for _, name in reads))

    def test_bootstrap(self):
        from tools.module_release import bootstrap
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            profile = dict(instanceSha256=instance_profile(root, roles=dict(udp=["fresh", "writer"]))[0],
                           module="udp", source="udp", ip="192.0.2.10",
                           database="fresh", role="writer", journal=root)
            facts = dict(system="456", roleOid=None, databaseOid=None, owner=None, safe=None, pristine=True, open=None, enabled=False, login=False)
            events = []

            def sql(query):
                if query == bootstrap.CATALOG:
                    return facts.copy()
                events.append(query)
                if "CREATE ROLE" in query:
                    facts.update(roleOid="71", safe=True)
                elif "CREATE DATABASE" in query:
                    facts.update(databaseOid="43", owner="71", open=False)
                    return
                else:
                    facts.update(open=True, enabled=True)
                raise KeyboardInterrupt

            self.enterContext(patch.object(bootstrap, "check_source"))
            self.enterContext(patch.object(bootstrap, "prepare_database", side_effect=lambda *a: facts.update(login=True)))
            stamp = bootstrap.plan(profile, sql)["planSha256"]
            self.assertEqual(bootstrap.apply(profile, "0"*64, sql)["status"], "HELD")
            self.assertEqual(events, [])
            for _ in range(2):
                with self.assertRaises(KeyboardInterrupt):
                    bootstrap.apply(profile, stamp, sql)
            ready = bootstrap.apply(profile, stamp, sql)
            self.assertEqual(ready["status"], "CREATED", ready)
            self.assertEqual(bootstrap.apply(profile, stamp, sql), ready)
            self.assertEqual(bootstrap.plan(profile, sql)["status"], "HELD")
            self.assertEqual(events, [bootstrap.ROLE, bootstrap.DATABASE, bootstrap.OPEN])
            for key in ("system", "roleOid", "databaseOid"):
                with self.subTest(key=key), patch.dict(facts, {key: "79"}):
                    self.assertEqual(bootstrap.apply(profile, stamp, sql)["status"], "HELD")
            self.assertEqual(len(events), 3)
