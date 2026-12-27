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


def instance_profile(root, socket="/fixture"):
    from tools.module_release.contract import digest
    plan = dict(sourceCid="3"*64, sourceSystem="123", dockerSocket=socket, container="nextpg",
                operation="postgres-instance", networkId="1"*64)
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
    source = None if "install" in p else ("old" if p["module"] == "mcp" else p["module"])
    profile = dict(module=p["module"], source=source, role="writer", database="fresh",
                   ip=next(iter(p["networks"].values()))["ipv4"])
    profile["instanceSha256"], peer = instance_profile(p["journal"], p["dockerSocket"])
    facts.update(system="456", extensions=["postgis"] if p["module"] == "udp" else [])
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

        def observe(engine, doc, *, predecessor=False, binding=None, observer=None):
            return dict(peer="3"*64 if predecessor else binding["postgresCid"], db="42" if predecessor else "43", history=history if predecessor else target)

        rt.signal = deliver
        with patch.object(flyway, "observe", side_effect=observe), patch(
                "tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            yield p, rt, facts, target, history


class Generation(unittest.TestCase):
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

    def test_partial_history_rolls_back(self):
        with generations() as (p, rt, facts, target, history):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            deliver = rt.signal

            def partial(cid):
                deliver(cid)
                if cid == NEW:
                    target.pop()

            rt.signal = partial
            result = operation.migrate(p, stamp, stage["migrationSha256"], rt)
            self.assertEqual(result["rollback"], "ROLLED_BACK", result)
            self.assertEqual(len(target), 1)
            self.assertTrue(rt.docs[OLD]["State"]["Running"])


    def test_interrupted_effects(self):
        for command, names in (("apply", ["load", "stop", "disconnect", "rename", "create", "start"]),
                               ("migrate", ["signal"]), ("return", ["stop", "disconnect", "rename",
                                                                     "connect", "start", "signal"])):
            for name, when in boundaries(names):
                with self.subTest(command=command, name=name, when=when), generations() as (p, rt, facts, target, history):
                    stamp = self.plan(p, rt)
                    apply = lambda: operation.apply(p, stamp, rt)
                    action = apply
                    if command != "apply":
                        stage = apply()
                        action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
                        if command == "return":
                            self.assertEqual(action()["status"], "READY")
                            action = lambda: return_operation.run(p, stamp, rt)
                    original = getattr(rt, name)

                    with patch.object(rt, name, side_effect=interruption(original, when)), self.assertRaises(KeyboardInterrupt):
                        action()
                    final = action()
                    if command == "apply":
                        self.assertEqual(final["status"], "GATED", final)
                    elif command == "migrate" and when == "before":
                        # A consumed USR1 is never replayed. Require automatic isolation.
                        self.assertEqual(final.get("rollback"), "ROLLED_BACK", final)
                        self.assertTrue(rt.docs[OLD]["State"]["Running"])
                    else:
                        self.assertEqual(final["status"], "READY" if command == "migrate" else "ROLLED_BACK", final)
                    self.assertEqual(action(), final)
                    self.assertLessEqual(rt.events.count("create"), 1)

    def test_changed_destination_before_migration(self):
        with generations() as (p, rt, facts, *_):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            facts["databaseOid"] = "51"
            held = operation.migrate(p, stamp, stage["migrationSha256"], rt)
            self.assertEqual(held["rollback"], "ROLLED_BACK", held)
            self.assertNotIn("spring-flyway", rt.events)

    def test_mcp_migrate_lost_reply_and_private_binding(self):
        self.mcp_interruption("reply")

    def test_mcp_migration_boundaries_and_partial_history(self):
        for point in ("migration-intent.json", "migration-complete.json", "partial", "checksum", "schema"):
            with self.subTest(point=point):
                self.mcp_interruption(point)

    def mcp_interruption(self, point):
        import test_module_release_mcp as mcp
        from tools.module_release.contract import digest
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        p, rt = case.p, case.rt
        readonly_frame(rt)
        key = p["migration"]["database"]["urlEnv"]
        rt.docs[OLD]["Config"]["Env"].append(key + "=postgresql://old@pg/old")
        rt.docs["3"*64] = dict(Id="3"*64, Name="/pg", State={"Running": True},
                                NetworkSettings={"Networks": rt.nets})
        p["generation"] = dict(mode="new", database="fresh", role="writer", observer="observer",
                               environment={key: "postgresql://writer@nextpg/fresh"})
        target = dict(databaseOid="43", tables=True, history=[], schema=["new table"])
        rt.database = lambda doc, binding=None: case.db if doc["Id"] == OLD else target
        items = [dict(version=i, checksum=str(i)*64) for i in (1, 2)]
        p["migration"].update(mode="dedicated", rollbackCompatible=False, migrations=items,
                              command=["/usr/local/bin/ouf-mcp", "migrate"],
                              targetSchemaSha256=digest([digest("new table")]))
        facts = dict(system="123", databaseOid="43", roleOid="71", empty=True, exclusive=True)

        provision(p, facts, rt)

        def migrate(cid, command):
            self.assertEqual(cid, NEW)
            rt.events.append("migrate")
            facts["empty"] = False
            target["history"] = [[r["version"], r["checksum"], "UTC"] for r in items]
            if point == "partial":
                target["history"].pop()
            if point == "checksum":
                target["history"][0][1] = "3"*64
            if point == "schema":
                target["schema"].append("different")
            if not point.endswith(".json"):
                raise KeyboardInterrupt

        original = operation.record
        def cut(directory, name, data):
            original(directory, name, data)
            if name == point:
                raise KeyboardInterrupt

        rt.migrate = migrate
        with patch("tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(stage["status"], "GATED", stage)
            action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
            with patch.object(operation, "record", side_effect=cut), self.assertRaises(KeyboardInterrupt):
                action()
            final = action()
            if point in ("reply", "migration-complete.json"):
                self.assertEqual(final["status"], "READY", final)
            else:
                self.assertEqual(final["rollback"], "ROLLED_BACK", final)
                self.assertEqual(action(), final)
                self.assertNotIn("signal:2", rt.events)
            self.assertEqual(rt.events.count("migrate"), int(point != "migration-intent.json"))
            self.assertEqual(return_operation.run(p, stamp, rt)["status"], "ROLLED_BACK")
            for path in (Path(p["journal"]) / stamp).glob("*.json"):
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())

    def test_journal_boundaries(self):
        phases = {
            "apply": ("plan", "baseline.private", "return-frame", "stop-intent", "create-intent",
                      "created", "create-proof", "start-intent", "candidate-epoch", "start-generation",
                      "migration-plan", "stage"),
            "migrate": ("migration-review-consumed", "release-signal", "receipt"),
            "return": ("return-intent", "park-epoch", "restore-stop-epoch", "restore-start",
                       "restore-generation", "restore-signal", "restore-dispatch", "return-receipt"),
        }
        for command, markers in phases.items():
            for marker in markers:
                with self.subTest(command=command, marker=marker), generations() as (p, rt, *_):
                    stamp = self.plan(p, rt)
                    root = Path(p["journal"]) / stamp
                    action = lambda: operation.apply(p, stamp, rt)
                    if command != "apply":
                        stage = action()
                        action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
                        if command == "return":
                            self.assertEqual(action()["status"], "READY")
                            action = lambda: return_operation.run(p, stamp, rt)
                    record = operation.record

                    def interrupt(directory, name, data):
                        record(directory, name, data)
                        if directory == root and name == marker + ".json":
                            raise KeyboardInterrupt

                    with patch.object(operation, "record", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                        action()
                    final = action()
                    self.assertIn(final.get("rollback", final["status"]), ("GATED", "READY", "ROLLED_BACK"), final)
                    self.assertEqual(action(), final)

    def test_wrong_approval_and_profile_change_do_not_release(self):
        with generations() as (p, rt, *_):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(operation.migrate(p, stamp, "0"*64, rt)["status"], "HELD")
            p["generation"]["environment"]["OUF_UDP_DB_USER"] = "other"
            self.assertEqual(operation.migrate(p, stamp, stage["migrationSha256"], rt)["status"], "HELD")
            self.assertEqual(return_operation.run(p, stamp, rt)["status"], "HELD")
            self.assertIn(NEW, rt.gates)

    def test_exited_after_signal(self):
        self.first_install("exited")

    def test_first_install_from_absence(self):
        self.first_install("after-signal")

    def test_first_install_lost_create(self):
        for cut in ("uncertain", "lost-create", "before-signal", "before-gate", "rw"):
            with self.subTest(cut=cut):
                self.first_install(cut)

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

    def test_foreign_install_after_intent(self):
        self.first_install("foreign")

    def test_late_install_race(self):
        self.first_install("name-race")

    def test_first_install_effects(self):
        for name, when in boundaries(("create", "start")):
            with self.subTest(name=name, when=when):
                self.first_install(name + ":" + when)

    def test_first_install_journal(self):
        for marker in ("plan", "install-intent", "created", "start-intent", "generation", "gate-run",
                       "install-migration", "signal", "receipt", "park-intent", "parked"):
            with self.subTest(marker=marker):
                self.first_install(marker + ".json")

    def first_install(self, cut):
        import test_module_install as first
        from tools.module_release import install_operation as install

        with generations() as (p, previous, facts, target, _):
            p["install"] = first.setup_profile(p["journal"])["install"]
            p["install"]["binds"] = []
            p["install"]["env"] = []
            p["networks"] = {"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}}
            del p["oldImage"]
            p["migration"]["flyway"]["database"] = "fresh"
            provision(p, facts)
            rt = first.Engine(p, previous.blob)
            pg = PG
            rt.docs[pg] = dict(Id=pg, State={"Running": True}, Name="/nextpg", NetworkSettings={"Networks": {
                "example-net": {"NetworkID": "1"*64, "IPAddress": "192.0.2.3"}}})
            signal = rt.signal

            def launch(cid):
                signal(cid)
                target.extend(flyway.reviewed_inventory(rt.inspect(cid), p["migration"]["flyway"]))
                facts["empty"] = False
                if not cut.endswith(".json") and ":" not in cut:
                    raise KeyboardInterrupt

            rt.signal = launch
            rt.cut = cut if cut in ("uncertain", "lost-create") else None
            if cut == "rw":
                p["install"]["binds"] = first.setup_profile(p["journal"])["install"]["binds"]
                with patch.object(install.frame_spec, "bind_facts", return_value=({}, {"ino": 42})):
                    for inventory in (None, ["/srv/fixture"], ["/srv/fixture/data/index"]):
                        if inventory:
                            p["generation"]["previousWritablePaths"] = inventory
                        self.assertIn("SEPARATE_WRITABLE_PATHS", install.plan(p, rt)["reason"])
                    p["generation"]["previousWritablePaths"] = ["/srv/fixture/old"]
                    self.assertEqual(install.plan(p, rt)["status"], "PLANNED")
                return
            planned = install.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            self.assertIsNone(planned["plan"]["generation"]["origin"])
            stamp = planned["planSha256"]
            if ":" in cut:
                name, when = cut.split(":")
                action = lambda: install.apply(p, stamp, rt)
                with patch.object(rt, name, side_effect=interruption(getattr(rt, name), when)), self.assertRaises(KeyboardInterrupt):
                    action()
                final = action()
                self.assertEqual(final["status"], "READY", final)
                self.assertEqual(action(), final)
                self.assertEqual(rt.events.count("create"), 1)
                self.assertEqual(rt.events.count("gate:1"), 1)
                return
            if cut.endswith(".json"):
                original = operation.record
                def interrupt(directory, name, data):
                    original(directory, name, data)
                    if name == cut:
                        raise KeyboardInterrupt

                action = lambda: install.apply(p, stamp, rt)
                if cut in ("park-intent.json", "parked.json"):
                    self.assertEqual(action()["status"], "READY")
                    action = lambda: install.rollback(p, stamp, rt)
                with patch.object(operation, "record", side_effect=interrupt), patch.object(
                        install, "record", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                    action()
                final = action()
                if cut in ("signal.json", "park-intent.json", "parked.json"):
                    self.assertEqual(final.get("rollback", final["status"]), "ROLLED_BACK", final)
                else:
                    self.assertEqual(final["status"], "READY", final)
                self.assertLessEqual(rt.events.count("create"), 1)
                return
            if cut == "foreign":
                create = rt.create
                with patch.object(rt, "create", side_effect=interruption(create, "after")), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                rt.docs[OLD]["Config"]["Labels"][install.LABEL] = "unrelated"
                self.assertEqual(install.apply(p, stamp, rt).get("reason"), "INSTALL_OWNER_CHANGED")
                self.assertNotIn("gate:1", rt.events)
                return
            if cut == "name-race":
                action = lambda: install.apply(p, stamp, rt)
                with patch.object(rt, "create", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    action()
                self.assertEqual(install.plan(p, rt, resume=stamp), planned)
                create = rt.create
                def conflict(name, req):
                    create(name, req)
                    raise operation.Held("ENGINE_REQUEST_FAILED")
                with patch.object(rt, "create", side_effect=conflict), self.assertRaises(KeyboardInterrupt):
                    action()
                self.assertEqual(action()["status"], "READY")
                self.assertEqual(rt.events.count("create"), 1)
                return
            if cut == "uncertain":
                absent = install.apply(p, stamp, rt)
                self.assertEqual(absent["reason"], "CREATE_UNCERTAIN", absent)
                self.assertFalse((Path(p["journal"]) / stamp / "parked.json").exists())
                self.assertEqual(absent, install.apply(p, stamp, rt))
                self.assertEqual(rt.events.count("create"), 2)
                rt.cut = None
                # Simulate the pending daemon request finishing after both calls.
                body = operation.read(Path(p["journal"]) / stamp, "plan.json")
                req = install.approved_request(p, p["ci"]["imageId"], rt.image_defaults(p["ci"]["imageId"]),
                    {n: dict(net, aliases=[], ips=[]) for n, net in body["preconditions"]["networks"].items()})
                req["Labels"][install.LABEL] = stamp
                rt.create(p["container"], req)
                with patch.object(rt, "create", side_effect=AssertionError), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                self.assertEqual(install.apply(p, stamp, rt)["status"], "READY")
                return
            if cut in ("before-signal", "before-gate"):
                stop_at = "prepare_signal" if cut == "before-signal" else "park_proof"
                with patch.object(install, stop_at, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                rt.docs[OLD]["State"].update(Status="exited", Running=False, Pid=0)
                final = install.apply(p, stamp, rt)
                self.assertEqual(final["status"], "ROLLED_BACK", final)
                self.assertFalse(target)
                return
            with self.assertRaises(KeyboardInterrupt):
                self.fail(install.apply(p, stamp, rt))
            self.assertEqual(rt.events.count("create"), 1)
            if cut == "exited":
                target.pop()
                rt.docs[OLD]["State"].update(Status="exited", Running=False, Pid=0)
                rt.docs[OLD]["NetworkSettings"]["Networks"]["example-net"].update(
                    IPAddress="", EndpointID="", NetworkID="")
                final = install.apply(p, stamp, rt)
                self.assertEqual(final["status"], "ROLLED_BACK", final)
                self.assertEqual(len(target), 1)
                return
            ready = install.apply(p, stamp, rt)
            self.assertEqual(ready["status"], "READY", ready)
            self.assertEqual(install.apply(p, stamp, rt), ready)
            self.assertEqual(install.rollback(p, stamp, rt)["status"], "ROLLED_BACK")
            self.assertEqual(len(target), 2)
            self.assertFalse(rt.docs[OLD]["State"]["Running"])

    def test_first_mcp_install_does_not_repeat_migration(self):
        import test_module_install as first
        import test_module_release_mcp as mcp
        from tools.module_release import install_operation as install
        from tools.module_release.contract import digest

        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        p = case.p
        del p["oldImage"]
        p["install"] = first.setup_profile(p["journal"])["install"]
        p["install"]["binds"] = []
        p["networks"] = {"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}}
        key = p["migration"]["database"]["urlEnv"]
        p["generation"] = dict(mode="new", database="fresh", role="writer", observer="observer",
                               environment={key: "postgresql://writer@nextpg/fresh"})
        target = dict(databaseOid="43", tables=True, history=[], schema=["new table"])
        rt = first.Engine(p, case.rt.blob)
        defaults = {}
        operation.package(p, image_defaults=defaults)
        rt.image_defaults = lambda image: defaults
        pg = PG
        rt.docs[pg] = dict(Id=pg, State={"Running": True}, Name="/nextpg", NetworkSettings={"Networks": {
            "example-net": {"NetworkID": "1"*64, "IPAddress": "192.0.2.3"}}})
        rt.database = lambda doc, binding=None: target
        p["migration"]["database"]["version"] = 0
        p["migration"].update(mode="dedicated", rollbackCompatible=False,
                              migrations=[dict(version=1, checksum="a"*64)],
                              command=["/usr/local/bin/ouf-mcp", "migrate"],
                              targetSchemaSha256=digest([digest("new table")]))
        facts = dict(system="123", databaseOid="43", roleOid="71", empty=True,
                     exclusive=True)

        provision(p, facts)

        def migrate(cid, command):
            rt.events.append("migrate")
            facts["empty"] = False
            target["history"] = [[1, "a"*64, "UTC"]]
            raise KeyboardInterrupt

        rt.migrate = migrate
        with patch("tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            planned = install.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            stamp = planned["planSha256"]
            with self.assertRaises(KeyboardInterrupt):
                self.fail(install.apply(p, stamp, rt))
            ready = install.apply(p, stamp, rt)
            self.assertEqual(ready["status"], "READY", ready)
            self.assertEqual(rt.events.count("migrate"), 1)
            self.assertEqual(install.rollback(p, stamp, rt)["status"], "ROLLED_BACK")
            for path in (Path(p["journal"]) / stamp).glob("*.json"):
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())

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
                    result = dict(system="456", databaseOid="43", roleOid="71", extensions=[], marker=facts["marker"],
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
            profile = dict(instanceSha256=instance_profile(root)[0],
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
