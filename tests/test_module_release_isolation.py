"""Offline regressions for the independent review of 674."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_module_release_generation import boundaries, interruption, generations, OLD, NEW, instance_profile
from tools.module_release import bootstrap as b, operation, recovery, docker


class Isolation(unittest.TestCase):
    roles = {"udp": ["fresh", "writer"]}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.enterContext(patch.object(b, "check_source"))
        stamp, self.peer = instance_profile(temp.name, roles=self.roles)
        self.p = dict(instanceSha256=stamp,
                      module="udp", source="udp", ip="192.0.2.10",
                      database="fresh", role="writer", journal=temp.name)
        self.facts = dict(system="456", roleOid=None, databaseOid=None, owner=None, safe=None,
                          open=False, enabled=False, login=False, pristine=True)
        self.events = []

    def sql(self, query):
        if query == b.CATALOG:
            return self.facts.copy()
        self.events.append(query)
        if query == b.ROLE:
            self.facts.update(roleOid="71", safe=True)
        elif query == b.DATABASE:
            self.facts.update(databaseOid="43", owner="71")
            raise KeyboardInterrupt
        else:
            self.facts.update(open=True)

    def test_all_bootstrap_boundaries(self):
        for event, when in boundaries(("role", "database", "open", "admin")):
            with self.subTest(event=event, when=when), tempfile.TemporaryDirectory() as journal:
                p = dict(self.p, journal=journal, instanceSha256=instance_profile(journal, roles=self.roles)[0])
                facts = self.facts.copy()
                calls = []
                def effect(step):
                    calls.append(step)
                    facts.update({"role": dict(roleOid="71", safe=True),
                                  "database": dict(databaseOid="43", owner="71"),
                                  "open": dict(open=True, enabled=True, pristine=False),
                                  "admin": dict(login=True)}[step])
                cut = True
                def dispatch(step):
                    if cut and step == event:
                        interruption(effect, when)(step)
                    effect(step)
                def sql(query):
                    if query == b.CATALOG:
                        return facts.copy()
                    dispatch({b.ROLE: "role", b.DATABASE: "database", b.OPEN: "open"}[query])
                stamp = b.plan(p, sql)["planSha256"]
                with patch.object(b, "prepare_database", side_effect=lambda *a: dispatch("admin")):
                    with self.assertRaises(KeyboardInterrupt):
                        b.apply(p, stamp, sql)
                    cut = False
                    final = b.apply(p, stamp, sql)
                    self.assertEqual(final["status"], "CREATED", final)
                    self.assertEqual(b.apply(p, stamp, sql), final)
                self.assertEqual(calls, ["role", "database", "open", "admin"])

    def test_unproven_database(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        with self.assertRaises(KeyboardInterrupt):
            b.apply(self.p, stamp, self.sql)
        for changes in (dict(pristine=False), dict(login=True), dict(safe=False), dict(owner="72"), dict(enabled=True)):
            with self.subTest(changes=changes), patch.dict(self.facts, changes):
                self.assertEqual(b.apply(self.p, stamp, self.sql)["status"], "HELD")
                self.assertNotIn(b.OPEN, self.events)

    def test_same_instance(self):
        self.facts["system"] = "123"
        self.assertEqual(b.plan(self.p, self.sql).get("reason"), "SAME_POSTGRES_INSTANCE")

    def test_unadmitted_role_never_opens_session(self):
        with patch.object(b, "session") as session:
            for change in (dict(module="semantic"), dict(role="other"), dict(database="other")):
                self.assertEqual(b.plan(dict(self.p, **change))["reason"], "DATABASE_ROLE_NOT_ADMITTED")
            session.assert_not_called()

    def test_admitted_role_is_bound_to_its_client_when_declared(self):
        peer = dict(self.peer, databaseClients={"udp": self.p["ip"]})
        with patch.object(b.instance, "approved", return_value=peer):
            self.assertEqual(b.plan(self.p, self.sql)["status"], "PLANNED")
            with patch.object(b, "session") as session:
                other = dict(self.p, ip="192.0.2.11")
                self.assertEqual(b.plan(other)["reason"], "DATABASE_ROLE_NOT_ADMITTED")
                session.assert_not_called()

    def test_unknown_database(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        with self.assertRaises(KeyboardInterrupt):
            b.apply(self.p, stamp, self.sql)
        # A recorded OID is immutable even if a replacement looks pristine.
        b.confirm(Path(self.p["journal"]) / ("bootstrap-" + stamp), "database.json", {"databaseOid": "43"})
        self.facts["databaseOid"] = "51"
        self.assertEqual(b.apply(self.p, stamp, self.sql)["status"], "HELD")
        self.assertNotIn(b.OPEN, self.events)

    def test_lock_contention(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        with patch.object(b.subprocess, "Popen") as start:
            proc = start.return_value
            proc.stdout.readline.side_effect = [b"f\n", b"END\n"]
            result = b.apply(self.p, stamp)
        self.assertEqual(result["status"], "RETRY")
        self.assertFalse(list(Path(self.p["journal"]).glob("bootstrap-*")))

    def test_unresponsive_session_is_killed_after_bounded_wait(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        with patch.object(b.subprocess, "Popen") as start:
            proc = start.return_value
            proc.stdout.readline.return_value = b""
            proc.wait.side_effect = [b.subprocess.TimeoutExpired("psql", 5), 0]
            self.assertEqual(b.apply(self.p, stamp)["status"], "RETRY")
            proc.kill.assert_called_once_with()
            self.assertEqual([call.kwargs for call in proc.wait.call_args_list], [{"timeout": 5}] * 2)

    def test_occupied_before_journal(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        self.facts.update(roleOid="123")
        result = b.apply(self.p, stamp, self.sql)
        self.assertEqual(result["reason"], "BOOTSTRAP_NAME_OCCUPIED")
        self.assertFalse(list(Path(self.p["journal"]).glob("bootstrap-*")))

    def test_disconnect(self):
        stamp = b.plan(self.p, self.sql)["planSha256"]
        def lost(query):
            if query == b.CATALOG:
                return self.sql(query)
            raise BrokenPipeError
        self.assertEqual(b.apply(self.p, stamp, lost)["status"], "RETRY")

    def test_session(self):
        import json
        self.enterContext(patch.object(b, "prepare_database"))
        stamp = b.plan(self.p, self.sql)["planSha256"]
        def row(**changes):
            self.facts.update(changes)
            return json.dumps(self.facts).encode() + b"\n"

        end = b"END\n"
        with patch.object(b.subprocess, "Popen") as start:
            proc = start.return_value
            proc.stdout.readline.side_effect = [
                b"t\n", end, row(), end, end, row(roleOid="71", safe=True), end,
                end, row(databaseOid="43", owner="71"), end, end, row(open=True, enabled=True), end, row(login=True), end]
            result = b.apply(self.p, stamp)
            self.assertEqual(result["status"], "CREATED", result)
            start.assert_called_once()
            queries = [call.args[0].decode().split("\n\\echo")[0] for call in proc.stdin.write.call_args_list]
            self.assertEqual(queries[1:], [b.CATALOG, b.ROLE, b.CATALOG, b.DATABASE, b.CATALOG, b.OPEN, b.CATALOG, b.CATALOG])

    def test_decoy(self):
        with generations() as (p, rt, *_):
            db = p["migration"]["flyway"]
            env = p["generation"]["environment"]
            rt.docs[OLD]["Config"]["Env"].append("DECOY=jdbc:postgresql://pg/udp")
            env["DECOY"] = env.pop(db["urlEnv"])
            db["urlEnv"] = "DECOY"
            self.assertEqual(operation.plan(p, rt).get("reason"), "ARTIFACT_DATABASE_ENV_REQUIRED")

    def test_mcp_decoy_and_conflicting_settings(self):
        from tools.module_release import contract, generation
        g = dict(mode="new", database="fresh", role="writer", observer="observer", bootstrapSha256="a"*64,
                 environment={"DECOY": "postgresql://writer@pg/fresh"})
        p = dict(module="mcp", ci={"publisherFormat": "acquisition-mcp"}, generation=g,
                 migration=dict(mode="dedicated", database={"urlEnv": "DECOY"}, migrations=[]))
        with self.assertRaisesRegex(contract.Held, "ARTIFACT_DATABASE_ENV_REQUIRED"):
            contract.validate_generation(p)
        key = p["migration"]["database"]["urlEnv"] = "MCP_DATABASE_URL"
        g["environment"][key] = g["environment"].pop("DECOY")
        contract.validate_generation(p)
        config = dict(Cmd=["/usr/local/bin/ouf-mcp", "server"],
                      Env=[key + "=" + g["environment"][key], "PGDATABASE=old"])
        with self.assertRaisesRegex(contract.Held, "COMPETING_DATABASE_CONFIG"):
            with patch.object(generation, "environment", return_value=g["environment"]):
                generation.application_config(p, config)

    def test_transient_probe(self):
        from test_module_release_generation import application
        with generations() as (p, rt, *_):
            stamp = operation.plan(p, rt)["planSha256"]
            with patch("tools.module_release.postgres.application_identity",
                       side_effect=[ConnectionError(), application(p, None, None, None)]) as probe:
                result = operation.apply(p, stamp, rt)
            self.assertEqual(result["status"], "GATED", result)
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(rt.events.count("create"), 1)

    def test_wrong_application_connection(self):
        with generations() as (p, rt, *_):
            stamp = operation.plan(p, rt)["planSha256"]
            with patch("tools.module_release.postgres.application_identity",
                       return_value={"databaseOid": "42"}) as probe:
                result = operation.apply(p, stamp, rt)
            self.assertNotEqual(result["status"], "GATED")
            self.assertEqual(result.get("rollback"), "ROLLED_BACK", result)
            self.assertFalse(operation.reviewed.lock_path(p).exists())
            probe.assert_called_once()
            self.assertNotIn("spring-flyway", rt.events)

    def test_busy_before_effects(self):
        self.facts["system"] = "123"
        stamp = b.proposal(self.p, self.peer)
        result = b.apply(self.p, b.digest(stamp), self.sql)
        self.assertEqual(self.events, [])
        self.assertEqual(result["reason"], "SAME_POSTGRES_INSTANCE")
        self.assertFalse(list(Path(self.p["journal"]).glob("bootstrap-*")))

    def test_receipt_for_other_module(self):
        from tools.module_release import generation
        from tools.module_release.contract import Held
        with generations() as (p, rt, facts, *_):
            with self.assertRaisesRegex(Held, "BOOTSTRAP_RECEIPT_MISMATCH"):
                generation.approved_target(dict(p, module="ingestion"), {"database": "udp"})

    def test_receipt(self):
        with generations() as (p, rt, facts, *_):
            facts["databaseOid"] = "99"
            self.assertEqual(operation.plan(p, rt).get("reason"), "BOOTSTRAP_RECEIPT_MISMATCH")

    def test_mounts(self):
        with generations() as (p, rt, *_):
            rt.docs[OLD]["Mounts"] = [dict(Type="bind", RW=True, Source=x, Destination=x)
                                      for x in ("/data", "/index")]
            reason = operation.plan(p, rt).get("reason", "")
            self.assertIn("/data", reason)
            self.assertIn("/index", reason)

    def test_missing_postgis(self):
        with generations() as (p, rt, facts, *_):
            facts["extensions"] = []
            self.assertEqual(operation.plan(p, rt)["reason"], "ADMIN_PREPARATION_CHANGED")

    def test_instance_changed_at_gate(self):
        for key in ("system", "roleOid"):
            with self.subTest(key=key), generations() as (p, rt, facts, *_):
                stamp = operation.plan(p, rt)["planSha256"]
                stage = operation.apply(p, stamp, rt)
                facts[key] = "123"
                result = operation.migrate(p, stamp, stage["migrationSha256"], rt)
                self.assertEqual(result["rollback"], "ROLLED_BACK", result)
                self.assertNotIn("spring-flyway", rt.events)

    def test_logging(self):
        for key in ("env", "env-regex"):
            with generations() as (p, rt, *_):
                name = "OUF_UDP_DB_PASSWORD"
                p["migration"]["flyway"]["passwordEnv"] = name
                rt.docs[OLD]["HostConfig"]["LogConfig"] = dict(Type="json-file", Config={key: name})
                self.assertEqual(operation.plan(p, rt).get("reason"), "REMOVE_PRIVATE_LOG_EXPORT")

    def test_recovery(self):
        with generations() as (p, rt, facts, target, *_):
            stamp = operation.plan(p, rt)["planSha256"]
            stage = operation.apply(p, stamp, rt)
            with patch.object(operation.reviewed, "unlock", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                operation.migrate(p, stamp, stage["migrationSha256"], rt)
            target.pop()
            result = recovery.resume(p, rt, recovery.proposal(p, rt))
            self.assertEqual(result["status"], "HELD")
            self.assertTrue(operation.reviewed.lock_path(p).exists())

    def test_same_image(self):
        with generations() as (p, rt, *_):
            doc = rt.docs[OLD]
            p["ci"]["imageId"] = doc["Image"]
            p["candidate"] = {"removeArgs": [p["gate"]["command"][-1]]}
            engine = docker.Docker(p)
            engine.candidate_cid = NEW
            with patch.object(docker.supervised_gate, "observed_process", side_effect=KeyboardInterrupt) as proc, self.assertRaises(KeyboardInterrupt):
                engine.process(doc, gated=False)
            self.assertEqual(proc.call_args.args[2], p["gate"]["command"])

    def test_no_pointer(self):
        import module_operation as a2
        from module_release import install_operation as install
        req = dict(module="udp", phase="apply", run="run", digest=a2.digest({}))
        op = a2.ModuleInstall({"modules": {"udp": {"container": "service"}}}, Path(self.p["journal"]), req)
        result = dict(status="ROLLED_BACK", planSha256=req["digest"])
        with patch.object(a2.operation, "confirm"), patch.object(a2, "intent", return_value="approved"), \
                patch.object(a2, "read", side_effect=[{"request": {"digest": "approved"}},
                    {"status": "PLANNED", "planSha256": req["digest"], "plan": {}}]), \
                patch.object(install, "engine") as engine, patch.object(install, "apply", return_value=result):
            self.assertEqual(op.execute({})["status"], "ROLLED_BACK")
            engine.return_value.inspect.assert_not_called()
