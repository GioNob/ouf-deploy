"""Offline Docker and PostgreSQL boundary tests for the separate instance."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_module_release_generation import boundaries, interruption
from tools.module_release import instance, bootstrap
from tools.module_release.contract import Held


class Engine:
    def __init__(self):
        self.volume = self.doc = self.cut = None
        self.events = []
        self.aliases = {}
        self.image = "sha256:" + "a"*64

    def inspect(self, name, missing=False):
        if name == "3"*64:
            return dict(Id=name, Name="/old", Image=self.image, State=dict(Running=True),
                        NetworkSettings=dict(Networks={"net": self.aliases}))
        if self.doc and name in (self.doc["Id"], self.doc["Name"][1:]):
            return self.doc

    def owned_containers(self, label, value):
        if self.doc and self.doc["Config"]["Labels"].get(label) == value:
            return {self.doc["Id"]}
        return set()

    def effect(self, event):
        self.events.append(event)
        if self.cut == event:
            raise KeyboardInterrupt

    def api(self, method, path, body=None, **kw):
        if path.startswith("/images/"):
            return {"Id":self.image}
        if path == "/containers/json?all=1":
            return [{"Id": "3"*64}] + ([{"Id": self.doc["Id"]}] if self.doc else [])
        if path.startswith("/networks/"):
            return dict(Name="net", Id="1"*64, Driver="bridge",
                        IPAM=dict(Config=[dict(Subnet="192.0.2.0/24")]))
        if method == "GET" and path.startswith("/volumes/"):
            return self.volume if self.volume and path == "/volumes/" + self.volume["Name"] else None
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

    def a5(self):
        names = ("onboarding", "udp", "ingestion", "semantic", "mcp", "iam")
        self.p.update(sourceCid=None, initialImage=self.rt.image, maxConnections=100,
                      databaseRoles={k: ["db_"+k, "role_"+k] for k in names},
                      evidenceRoles=dict(udp="evidence_udp", ingestion="evidence_ingestion"))

    def test_a5_connection_budget(self):
        self.a5()
        self.p["maxConnections"] = 79
        self.assertEqual(instance.plan(self.p, self.rt)["reason"], "POSTGRES_CONNECTION_BUDGET")
        self.assertFalse(self.rt.events)

    def test_a5_settings_and_no_restart(self):
        self.a5()
        stamp = self.plan()
        with patch.object(instance, "verify_settings") as verify:
            result = instance.apply(self.p, stamp, self.rt)
            self.assertEqual(result["status"], "READY", result)
            self.assertIn("max_wal_size=1024MB", result["settings"])
            self.assertEqual(instance.apply(self.p, stamp, self.rt), result)
            self.assertEqual(self.rt.events.count("start"), 1)
            self.assertEqual(verify.call_count, 2)

    def test_a5_paused_is_never_parked(self):
        self.a5()
        stamp = self.plan()
        with patch.object(instance, "verify_settings", side_effect=Held("POSTGRES_SETTINGS_DRIFT")):
            instance.apply(self.p, stamp, self.rt)
        self.rt.doc["State"].update(Status="paused", Paused=True)
        self.rt.stop = lambda cid: self.fail("stopped paused instance")
        self.assertEqual(instance.abandon(self.p, stamp, self.rt)["reason"], "POSTGRES_PAUSED")
        self.assertFalse((Path(self.p["journal"])/("instance-"+stamp)/"abandon-intent.json").exists())

    def test_a5_drift_returns_to_empty(self):
        self.a5()
        stamp = self.plan()
        with patch.object(instance, "verify_settings", side_effect=Held("POSTGRES_SETTINGS_DRIFT")):
            self.assertEqual(instance.apply(self.p, stamp, self.rt)["reason"], "POSTGRES_SETTINGS_DRIFT")
        self.assertFalse((Path(self.p["journal"])/("instance-"+stamp)/"receipt.json").exists())
        self.rt.stop = lambda cid: self.rt.doc["State"].update(Status="exited", Running=False, Pid=0)
        self.rt.disconnect = lambda *a: self.rt.doc["NetworkSettings"]["Networks"].clear()
        self.rt.rename = lambda cid, name: self.rt.doc.update(Name="/" + name)
        self.assertEqual(instance.abandon(self.p, stamp, self.rt)["status"], "ABANDONED")
        self.assertIsNotNone(self.rt.volume)
        self.assertFalse(self.rt.doc["NetworkSettings"]["Networks"])

    def test_no_origin(self):
        self.p.update(sourceCid=None, initialImage=self.rt.image)
        stamp = self.plan()
        self.rt.image = "sha256:" + "f"*64
        self.assertEqual(instance.apply(self.p, stamp, self.rt)["reason"], "POSTGRES_CHANGED")
        self.assertEqual(self.rt.events, [])
        self.rt.image = self.p["initialImage"]
        result = instance.apply(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertIsNone(result["sourceSystem"])
        instance.system_id.reset_mock()
        bootstrap.check_source(result)
        instance.system_id.assert_not_called()

    def test_repeated_abandonment_stops_before_creation(self):
        stamp = self.plan()
        root = Path(self.p["journal"]) / ("instance-" + stamp)
        root.mkdir()
        (root / "abandoned.json").write_bytes(b"{}")
        with patch.object(instance, "digest", side_effect=[stamp] * 5):
            self.assertEqual(instance.plan(self.p, self.rt).get("reason"), "JOURNAL_HISTORY_CHANGED")
        self.assertFalse(self.rt.events)

    def test_dns(self):
        stamp = self.plan()
        for key in ("Aliases", "DNSNames"):
            self.rt.aliases = {key: ["NEXTpg"]}
            self.assertEqual(instance.plan(self.p, self.rt).get("reason"), "ALIAS_UNAVAILABLE")
            self.assertEqual(instance.apply(self.p, stamp, self.rt).get("reason"), "ALIAS_UNAVAILABLE")
        self.assertFalse(self.rt.events)

    def test_all_boundaries(self):
        for event, when in boundaries(("password", "volume", "create", "start")):
            with self.subTest(event=event, when=when), tempfile.TemporaryDirectory() as journal:
                self.p["journal"] = journal
                self.rt = Engine()
                stamp = self.plan()
                def apply():
                    return instance.apply(self.p, stamp, self.rt)
                if event == "password":
                    owner, method = instance.os, "replace"
                elif event == "start":
                    owner, method = self.rt, "start"
                else:
                    owner, method = self.rt, "api"
                original = getattr(owner, method)
                def dispatch(*args, **kwargs):
                    if method == "api" and (args[0] != "POST" or not args[1].startswith(
                            "/volumes/" if event == "volume" else "/containers/")):
                        return original(*args, **kwargs)
                    return interruption(original, when)(*args, **kwargs)
                with patch.object(owner, method, side_effect=dispatch), self.assertRaises(KeyboardInterrupt):
                    apply()
                final = apply()
                self.assertEqual(final["status"], "READY", final)
                self.assertEqual(apply(), final)
                self.assertEqual(self.rt.events, ["volume", "create", "start"])

    def test_password_not_published_on_write_failure(self):
        root = Path(self.p["journal"])
        with patch.object(instance.secrets, "token_hex", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            instance.password(root, create=True)
        self.assertTrue((root / "password-intent.json").exists())
        self.assertFalse((root / "password").exists())
        self.assertEqual(len(instance.password(root, create=True)), 64)

    def test_initdb_boundaries(self):
        for step, when in boundaries(("initdb",)):
            with self.subTest(when=when), tempfile.TemporaryDirectory() as journal:
                self.p["journal"] = journal
                self.rt = Engine()
                stamp = self.plan()
                reconcile = instance.reconcile
                def cut(root, name, intent, observe, perform, **kwargs):
                    if name == step:
                        perform = interruption(perform, when)
                    return reconcile(root, name, intent, observe, perform, **kwargs)
                with patch.object(instance, "reconcile", side_effect=cut), self.assertRaises(KeyboardInterrupt):
                    instance.apply(self.p, stamp, self.rt)
                self.assertEqual(instance.apply(self.p, stamp, self.rt)["status"], "READY")
                self.assertEqual(self.rt.events, ["volume", "create", "start"])

    def test_initdb_private_input(self):
        # postgres cannot reopen the root-only bind via /dev/stdin.
        self.assertIn("cat | initdb", instance.INIT)

    def test_restart_and_init(self):
        stamp = self.plan()
        self.rt.cut = "start"
        with self.assertRaises(KeyboardInterrupt):
            instance.apply(self.p, stamp, self.rt)
        self.rt.cut = None
        self.rt.doc["State"].update(Status="exited", Running=False, Pid=0)
        final = instance.apply(self.p, stamp, self.rt)
        self.assertEqual(final["status"], "READY", final)
        self.assertEqual(self.rt.events, ["volume", "create", "start", "start"])
        root = Path(self.p["journal"]) / ("instance-" + stamp)
        self.assertTrue((root / "initdb.json").exists())
        self.assertIn("mktemp -d", instance.INIT)
        self.assertIn("mv ", instance.INIT)
        self.assertEqual(instance.abandon(self.p, stamp, self.rt)["status"], "HELD")

    def test_abandon_volume_only(self):
        stamp = self.plan()
        self.rt.cut = "volume"
        with self.assertRaises(KeyboardInterrupt):
            instance.apply(self.p, stamp, self.rt)
        self.assertEqual(instance.abandon(self.p, "0"*64, self.rt)["status"], "HELD")
        result = instance.abandon(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "ABANDONED", result)
        self.assertEqual(result["volume"], self.rt.volume["Name"])
        self.assertEqual(self.rt.events, ["volume"])
        self.assertEqual(instance.plan(self.p, self.rt)["status"], "PLANNED")

    def test_abandon(self):
        stamp = self.plan()
        self.rt.cut = "start"
        with self.assertRaises(KeyboardInterrupt):
            instance.apply(self.p, stamp, self.rt)
        self.rt.doc["State"]["Health"]["Status"] = "unhealthy"
        self.rt.stop = lambda cid: self.rt.doc["State"].update(Status="exited", Running=False, Pid=0)
        self.rt.disconnect = lambda *a: self.rt.doc["NetworkSettings"]["Networks"].clear()
        self.rt.rename = lambda cid, name: self.rt.doc.update(Name="/" + name)
        with patch.object(self.rt, "rename", side_effect=interruption(self.rt.rename, "after")), self.assertRaises(KeyboardInterrupt):
            instance.abandon(self.p, stamp, self.rt)
        result = instance.abandon(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "ABANDONED", result)
        self.assertEqual(instance.abandon(self.p, stamp, self.rt), result)
        self.assertEqual(instance.apply(self.p, stamp, self.rt)["status"], "HELD")
        self.assertNotEqual(self.rt.doc["Name"], "/nextpg")
        self.assertFalse(self.rt.doc["NetworkSettings"]["Networks"])
        self.assertIsNotNone(self.rt.volume)
        replacement = instance.plan(self.p, self.rt)
        self.assertEqual(replacement["status"], "PLANNED", replacement)
        self.assertNotEqual(replacement["planSha256"], stamp)
        self.assertNotEqual(replacement["plan"]["volume"], self.rt.volume["Name"])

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
            setattr(self.rt, attr, {"Labels": {}, "Id": "5"*64, "Name": "/nextpg" if attr == "doc" else "next-data"})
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
    def test_empty_mcp_and_private_channel(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            sql = root / "032.sql"
            sql.write_bytes(b"CREATE SCHEMA ouf_mcp;")
            peer = dict(postgresCid="4"*64, sourceCid="3"*64, sourceSystem="123",
                        dockerSocket="/local", system="456", networkId="1"*64)
            spec = dict(module="mcp", database="fresh", role="writer", admin032={
                "path": str(sql), "sha256": hashlib.sha256(sql.read_bytes()).hexdigest()})
            with self.assertRaisesRegex(Held, "INVALID_ADMIN_032"):
                bootstrap.admin_sql(spec)
            del spec["admin032"]
            secret = instance.password(root, create=True)
            with patch.object(bootstrap.subprocess, "run") as call:
                call.return_value.returncode = 0
                bootstrap.prepare_database(spec, peer, dict(login=False, databaseOid="43", roleOid="71"), root, "a"*64)
                args = call.call_args.args[0]
                self.assertIn(peer["postgresCid"], args)
                self.assertNotIn(peer["sourceCid"], args)
                self.assertNotIn(secret, str(args))
                query = call.call_args.kwargs["input"].decode()
                self.assertLess(query.index("pg_control_system"), query.index("ALTER ROLE"))
                self.assertNotIn("CREATE SCHEMA", query)
                self.assertNotIn("purge_analysis_run_history", query)
                self.assertNotIn(secret, (root / "admin-intent.json").read_text())
                self.assertEqual(call.call_count, 1)
        self.assertIn("CREATE EXTENSION postgis", bootstrap.admin_sql(dict(module="udp")))
        self.assertEqual("", bootstrap.admin_sql(dict(module="ingestion")))
