"""Dedicated migrations interrupted with and without a commit."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_module_release_generation import (OLD, NEW, PASSWORD, application, database_reader,
                                            operation, provision, readonly_frame, return_operation)
from module_generation_matrix import interrupt, matrix, Reads
from tools.module_release import recovery


@matrix("dedicated")
class Dedicated(unittest.TestCase):
    def plan(self, p, rt):
        result = operation.plan(p, rt)
        self.assertEqual(result["status"], "PLANNED", result)
        self.assertEqual(result["plan"]["generation"]["mode"], "new")
        return result["planSha256"]

    def test_empty_mcp_rejects_unqualified_admin_sql(self):
        from tools.module_release import bootstrap
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unsafe.sql"
            path.write_bytes(b"SELECT 1;")
            with self.assertRaises(operation.Held):
                bootstrap.admin_sql(dict(module="mcp", admin032=dict(path=str(path),
                    sha256=hashlib.sha256(path.read_bytes()).hexdigest())))

    def test_mcp_scripts_require_independent_pin_and_reviewed_bytes(self):
        from tools.module_release import bootstrap
        with tempfile.TemporaryDirectory() as directory:
            rows, inventory = [], hashlib.sha256()
            for version in range(1, 39):
                path = Path(directory) / f"{version:03d}_fixture.sql"
                body = f"SELECT {version};".encode()
                path.write_bytes(body)
                inventory.update(hashlib.sha256(body).digest())
                rows.append(dict(version=version, checksum=hashlib.sha256(body).hexdigest()))
            migration = dict(migrations=rows, sqlDirectory=directory)
            with self.assertRaisesRegex(operation.Held, "MCP_INVENTORY_CHANGED"):
                bootstrap.mcp_scripts(migration)
            with patch.object(bootstrap, "MCP_INVENTORY", inventory.hexdigest()):
                self.assertEqual(len(bootstrap.mcp_scripts(migration)), 38)
                path.write_bytes(b"SELECT 0;")
                with self.assertRaisesRegex(operation.Held, "MCP_INVENTORY_CHANGED"):
                    bootstrap.mcp_scripts(migration)

    def test_atomic_migration_resume(self):
        for point in ("migration-intent.json", "reply", "migration-complete.json"):
            with self.subTest(point=point):
                self.mcp_interruption(point, atomic=True)

    def test_mcp_migrate_lost_reply_and_private_binding(self):
        self.mcp_interruption("reply")

    def test_mcp_migration_boundaries_and_partial_history(self):
        for point in ("migration-intent.json", "migration-complete.json", "partial", "checksum", "schema"):
            with self.subTest(point=point):
                self.mcp_interruption(point)

    def mcp_interruption(self, point, boundary=None, atomic=False):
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
        def database(doc, binding=None):
            if doc["Id"] == OLD:
                return case.db
            if facts["empty"]:
                # Real SQL reads ouf_mcp.schema_migration, absent before exec.
                raise operation.Held("DATABASE_READ_FAILED")
            return target
        rt.database = database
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
            if boundary is None and not point.endswith(".json"):
                raise KeyboardInterrupt

        original = operation.record
        def cut(directory, name, data):
            original(directory, name, data)
            if name == point:
                raise KeyboardInterrupt

        rt.migrate = migrate
        if atomic:
            p["migration"]["sqlDirectory"] = str(case.root)
            self.enterContext(patch("tools.module_release.bootstrap.mcp_scripts", return_value=["SELECT 1;"]*2))
            self.enterContext(patch("tools.module_release.bootstrap.migrate_empty",
                                    side_effect=lambda *args: migrate(NEW, None) or True))
            rt.migrate = lambda *args: self.fail("unexpected native dispatch")
        with patch("tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            stamp = self.plan(p, rt)
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(stage["status"], "GATED", stage)
            action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
            if boundary:
                row, when, returning = boundary
                _, phase, effect, expected, restored = row
                journal = Path(p["journal"]) / stamp
                if isinstance(when, Reads):
                    when.run(self, rt, journal, action, lambda: recovery.resume(p, rt, recovery.proposal(p, rt)), expected)
                    self.assertEqual(rt.events.count("migrate"), 1)
                    return
                with interrupt(rt, journal, effect, when, phase), self.assertRaises(KeyboardInterrupt):
                    action()
                if returning:
                    result = return_operation.run(p, stamp, rt)
                else:
                    result = recovery.resume(p, rt, recovery.proposal(p, rt))
                expected = restored if returning or when == "before" else expected
                self.assertEqual(result.get("rollback", result["status"]), expected, result)
                self.assertEqual(rt.events.count("migrate"), int(when != "before"))
                self.assertEqual(return_operation.run(p, stamp, rt)["status"], restored)
                return
            with patch.object(operation, "record", side_effect=cut), self.assertRaises(KeyboardInterrupt):
                action()
            final = action()
            if atomic or point in ("reply", "migration-complete.json"):
                self.assertEqual(final["status"], "READY", final)
            else:
                self.assertEqual(final["rollback"], "ROLLED_BACK", final)
                self.assertEqual(action(), final)
                self.assertNotIn("signal:2", rt.events)
            self.assertEqual(rt.events.count("migrate"), int(atomic or point != "migration-intent.json"))
            self.assertEqual(return_operation.run(p, stamp, rt)["status"], "ROLLED_BACK")
            for path in (Path(p["journal"]) / stamp).glob("*.json"):
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())
