"""Offline Docker and PostgreSQL boundary tests for the separate instance."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.module_release import instance, bootstrap
from tools.module_release.contract import Held


class Engine:
    def __init__(self):
        self.volume = self.doc = self.cut = None
        self.events = []
        self.image = "sha256:" + "a"*64

    def inspect(self, name, missing=False):
        if name == "3"*64:
            return dict(Id=name, Image=self.image, State=dict(Running=True))
        return self.doc

    def effect(self, event):
        self.events.append(event)
        if self.cut == event:
            raise KeyboardInterrupt

    def api(self, method, path, body=None, **kw):
        if path.startswith("/networks/"):
            return dict(Name="net", Id="1"*64, Driver="bridge",
                        IPAM=dict(Config=[dict(Subnet="192.0.2.0/24")]))
        if method == "GET" and path.startswith("/volumes/"):
            return self.volume
        if path == "/volumes/create":
            self.volume = dict(body, CreatedAt="now")
            self.effect("volume")
            return self.volume
        assert path.startswith("/containers/create")
        self.request = body
        self.doc = dict(Id="4"*64, Name="/nextpg", Image=body["Image"], Config=body,
                        HostConfig=body["HostConfig"], State=dict(Status="created", Running=False),
                        NetworkSettings=dict(Networks={"net": dict(NetworkID="1"*64)}))
        self.effect("create")
        return self.doc

    def start(self, cid):
        self.doc["State"].update(Status="running", Running=True, Health=dict(Status="healthy"))
        self.effect("start")


class Instance(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.p = dict(journal=str(root), dockerSocket="/fixture", sourceCid="3"*64,
                      container="nextpg", volume="next-data", network="net", subnet="192.0.2.0/24",
                      memoryMiB=512, sharedBuffersMiB=128, maxConnections=50,
                      certFile=str(root/"cert"), keyFile=str(root/"key"))
        for key in ("certFile", "keyFile"):
            Path(self.p[key]).write_bytes(b"fixture")
        self.target = "456"
        self.enterContext(patch.object(instance, "system_id",
            side_effect=lambda p, cid: "123" if cid == "3"*64 else self.target))
        self.rt = Engine()

    def plan(self):
        result = instance.plan(self.p, self.rt)
        self.assertEqual(result["status"], "PLANNED", result)
        self.assertEqual(self.rt.events, [])
        self.assertEqual(result["plan"]["image"], self.rt.image)
        return result["planSha256"]

    def test_interrupted(self):
        for event in ("volume", "create", "start"):
            with self.subTest(event=event), tempfile.TemporaryDirectory() as journal:
                self.p["journal"] = journal
                self.rt = Engine()
                stamp = self.plan()
                self.rt.cut = event
                with self.assertRaises(KeyboardInterrupt):
                    instance.apply(self.p, stamp, self.rt)
                result = instance.apply(self.p, stamp, self.rt)
                self.assertEqual(result["status"], "READY", result)
                self.assertEqual(instance.apply(self.p, stamp, self.rt), result)
                self.assertEqual(self.rt.events, ["volume", "create", "start"])
                req = self.rt.request
                self.assertFalse(req["HostConfig"].get("PortBindings"))
                self.assertEqual(req["HostConfig"]["Memory"], 512 << 20)
                self.assertIn("scram-sha-256", str(req))
                password = (Path(journal)/("instance-"+stamp)/"password").read_text().strip()
                self.assertTrue(password)
                self.assertNotIn(password, str([result, req]))
                self.target = "123"
                self.assertEqual(instance.apply(self.p, stamp, self.rt)["reason"], "SAME_POSTGRES_INSTANCE")
                self.target = "456"

    def test_foreign_resources(self):
        stamp = self.plan()
        for attr in ("volume", "doc"):
            setattr(self.rt, attr, {"Labels": {}})
            self.assertEqual(instance.plan(self.p, self.rt)["status"], "HELD")
            self.assertEqual(instance.apply(self.p, stamp, self.rt)["status"], "HELD")
            setattr(self.rt, attr, None)
        self.assertFalse(self.rt.events)

    def test_volume_replaced_at_create(self):
        stamp = self.plan()
        effect = self.rt.effect
        def replace(event):
            effect(event)
            if event == "create":
                self.rt.volume = dict(self.rt.volume, Labels={})
        self.rt.effect = replace
        self.assertEqual(instance.apply(self.p, stamp, self.rt)["reason"], "VOLUME_CREATION_UNPROVEN")
        self.assertNotIn("start", self.rt.events)

    def test_changed_plan(self):
        stamp = self.plan()
        self.p["maxConnections"] += 1
        self.assertEqual(instance.apply(self.p, stamp, self.rt)["reason"], "PLAN_CHANGED")
        self.assertFalse(self.rt.events)


class Preparation(unittest.TestCase):
    def test_approved_sql_and_private_channel(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            sql = root / "032.sql"
            sql.write_bytes(b"CREATE SCHEMA ouf_mcp;")
            peer = dict(postgresCid="4"*64, sourceCid="3"*64, sourceSystem="123",
                        dockerSocket="/local", system="456", networkId="1"*64)
            spec = dict(module="mcp", database="fresh", role="writer", admin032={
                "path": str(sql), "sha256": hashlib.sha256(sql.read_bytes()).hexdigest()})
            secret = instance.password(root, create=True)
            with patch.object(bootstrap.subprocess, "run") as call:
                call.return_value.returncode = 0
                bootstrap.prepare_database(spec, peer, dict(login=False, databaseOid="43", roleOid="71"), root, "a"*64)
                args = call.call_args.args[0]
                self.assertIn(peer["postgresCid"], args)
                self.assertNotIn(peer["sourceCid"], args)
                self.assertNotIn(secret, str(args))
                query = call.call_args.kwargs["input"].decode()
                self.assertLess(query.index("pg_control_system"), query.index("CREATE SCHEMA"))
                self.assertLess(query.index("CREATE SCHEMA"), query.index("ALTER ROLE"))
                self.assertIn("purge_analysis_run_history", query)
                self.assertNotIn(secret, (root / "admin-intent.json").read_text())
                sql.write_bytes(b"SELECT 2;")
                with self.assertRaisesRegex(Held, "ADMIN_032_CHANGED"):
                    bootstrap.admin_sql(spec)
                self.assertEqual(call.call_count, 1)
        self.assertIn("CREATE EXTENSION postgis", bootstrap.admin_sql(dict(module="udp")))
        self.assertEqual("", bootstrap.admin_sql(dict(module="ingestion")))
