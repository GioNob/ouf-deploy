"""Solo doppi locali, nemmeno un client reale."""
import copy
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import unittest
from unittest.mock import patch

import test_capture as old
from capture import survey, live, transfer
from capture.contract import Held, canonical, sha


def realm():
    return dict(realm="lab", enabled=True, passwordPolicy="length(14)", ssoSessionIdleTimeout=600,
                clients=[dict(clientId="web", protocolMappers=[dict(name="tenant")])],
                clientScopes=[dict(name="openid")], groups=[dict(name="writers")],
                roles=dict(realm=[dict(name="editor")]), requiredActions=[dict(alias="UPDATE_PASSWORD")],
                authenticationFlows=[dict(alias="browser", authenticationExecutions=[dict(priority=10)])],
                users=[dict(username="person", realmRoles=["editor"], groups=["/writers"])],
                components={}, nuovoParametro=42)


def observations():
    gateway = {kind: {"x": {"id": "x", "nuovoParametro": 1}} for kind in live.GATEWAY}
    gateway["routes"]["x"].update(uri="/example", plugins={"limit-count": {"count": 10}})
    return dict(keycloak={"lab": realm()}, gateway=gateway,
                **{name: {"item": {"nuovoParametro": 7}} for name in live.REQUIRED - {"keycloak", "gateway"}})


class Survey(unittest.TestCase):
    def setUp(self):
        fixture = old.CaptureTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.f = fixture
        self.live = observations()
        self.cfg = fixture.cfg
        self.cfg["survey"] = dict(scope="essenziale", run="1"*32, iamDatabase="example",
            roots=[str(fixture.source)], denied=[str(fixture.private)], rules=[
                ["file", "*/approvals/*", "prova", "approvazioni"],
                ["file", "*/journal/*", "prova", "rilasci"],
                ["file", "*/payload", "dati", "storage"],
                ["volume", "*", "ricreabile", "volume"],
                ["file", "*/config", "configurazione", "proxy"]],
            public=[], defaults={}, sources={}, destination={"mode": "local"})
        fixture.observation["parameters"] = {c["name"]: {"Env": {"PASSWORD": old.SECRET}}
                                             for c in fixture.observation["containers"]}
        fixture.observation["volumes"][0][3] = str(fixture.root / "volume")
        self.raw = b"\xfflegacy\t\r\n"
        for name in ("approvals", "journal"):
            d = fixture.source / name
            d.mkdir()
            (d / "old.receipt").write_bytes(self.raw)
        (fixture.source / "config").write_text("password=" + old.SECRET)
        (fixture.source / "payload").write_text("object")
        for family in survey.FILE_REQUIRED - {"approvazioni", "rilasci", "proxy"}:
            if family == "gateway-file":
                family += ".json"
                (fixture.source / family).write_bytes(canonical(self.live["gateway"]))
            else:
                (fixture.source / family).write_text("nuovoParametro = 1")
            self.cfg["survey"]["rules"].append(["file", "*/"+family, "configurazione", family.removesuffix(".json")])
        fixture.profile.write_bytes(canonical(self.cfg))
        observe = patch.object(live, "collect", side_effect=lambda *a: copy.deepcopy(self.live))
        self.observe = observe.start()
        self.addCleanup(observe.stop)

    def test_unknown_and_key_boundary(self):
        surprise = self.f.source / "sorpresa"
        surprise.write_text("test")
        plan, digest = self.f.plan()
        self.assertIn("sorpresa", plan["inventory"]["report"])
        self.assertIn("CAPTURE_UNCLASSIFIED", plan["reasons"])
        with self.assertRaises(Held):
            self.f.apply(digest)
        surprise.unlink()
        (self.f.source / "journal" / "issuer.key").write_text(old.SECRET)
        plan, _ = self.f.plan()
        self.assertFalse(any("issuer.key" in p or "never-transfer" in p for p in plan["files"]))
        self.assertNotIn(old.SECRET, plan["inventory"]["report"])

    def test_scope_and_roundtrip(self):
        plan, digest = self.f.plan()
        self.assertEqual([], plan["reasons"])
        self.assertNotIn(str(self.f.source / "payload"), plan["files"])
        report = plan["inventory"]["report"]
        self.assertIn("formato", report)
        self.assertNotIn(old.SECRET, report)
        self.assertTrue(report.startswith("Solo sul server"))
        self.assertIn("segreto, presente", report)
        self.assertEqual([], list(self.f.output.iterdir()))
        original = old.writer.produce
        def fail(host, cfg, p, family, *args):
            if family == "host-files":
                raise OSError()
            original(host, cfg, p, family, *args)
        with patch.object(old.writer, "produce", fail), self.assertRaises(OSError):
            self.f.apply(digest)
        first = self.f.output / "postgres.age"
        before = first.stat().st_mtime_ns
        doc = self.f.apply(digest)
        self.assertEqual(first.stat().st_mtime_ns, before)
        self.assertGreaterEqual(self.observe.call_count, 3)
        self.assertNotIn("images-1", doc["archives"])
        self.assertNotIn("etcd", doc["archives"])
        def decrypt(binary, identity, source, path, row):
            data = bytes(x ^ 17 for x in source.read_bytes().split(b"\n", 1)[1])
            self.assertEqual(sha(data), row["plainSha256"])
            path.write_bytes(data)
        with patch.object(old.reader, "decrypt", decrypt):
            with old.reader.open_verified(self.f.output, self.f.entries, "dummy") as opened:
                restored = json.loads(opened["docker-inventory"].read_bytes())
                from capture.lab import compare_replay, resources
                replayed = {}
                for group, name, raw in resources(restored["live"]["gateway"]):
                    replayed.setdefault(group, {})[name] = json.loads(raw)
                imported = json.loads(canonical(list(restored["live"]["keycloak"].values())))
                compare_replay(self.live, {r["realm"]: r for r in imported}, replayed)
                for key in ["keycloak", "gateway"]:
                    self.assertEqual(live.normal(key, restored["live"][key]), live.normal(key, self.live[key]))
                with tarfile.open(opened["host-files"]) as tar:
                    found = [tar.extractfile(m).read() for m in tar if m.name.endswith(".receipt")]
                    self.assertEqual(found, [self.raw, self.raw])
                del restored["live"]["gateway"]["routes"]["x"]
                with self.assertRaises(Held):
                    survey.reconcile(restored, opened, doc)
            summary = old.reader.verify(self.f.output, self.f.entries, "dummy")
            self.assertEqual(summary["docker-inventory"]["liveCounts"],
                             summary["docker-inventory"]["archiveCounts"])
            first.write_bytes(b"corrupt")
            with self.assertRaisesRegex(Held, "CIPHER_MISMATCH"):
                old.reader.verify(self.f.output, self.f.entries, "dummy")
        self.cfg["survey"]["scope"] = "completo"
        plan, _ = self.f.plan()
        self.assertIn(str(self.f.source / "payload"), plan["files"])
        self.assertIn("images-1", plan["families"])

    def test_family_counts_and_new_parameters(self):
        plan, _ = self.f.plan()
        inv = plan["inventory"]
        for family in self.live:
            self.assertTrue(any(r["component"] == family and "nuovoParametro" in r["name"]
                                for r in inv["parametersList"]), family)
        for family in self.live:
            with self.subTest(family=family):
                with patch.dict(self.live, {family: {}}), self.assertRaisesRegex(Held, family):
                    self.f.plan()
        del self.live["keycloak"]["lab"]["users"]
        with self.assertRaisesRegex(Held, "keycloak"):
            self.f.plan()

    def test_cleanup_refuses_foreign_files(self):
        self.f.output = self.f.root / self.cfg["survey"]["run"]
        self.f.output.mkdir()
        self.cfg["outputDir"] = str(self.f.output)
        self.cfg["survey"]["destination"]["mode"] = "pull"
        self.f.profile.write_bytes(canonical(self.cfg))
        _, digest = self.f.plan()
        self.f.apply(digest)
        checksum = old.digest_file(self.f.output / "manifest.json")
        extra = self.f.output / "foreign"
        extra.touch()
        with self.assertRaises(Held):
            transfer.cleanup(self.f.host, self.cfg, digest, "0"*64)
        with self.assertRaisesRegex(Held, "FOREIGN_FILE"):
            transfer.cleanup(self.f.host, self.cfg, digest, checksum)
        self.assertTrue(extra.exists())
        self.assertTrue((self.f.output / "manifest.json").exists())
        extra.unlink()
        transfer.cleanup(self.f.host, self.cfg, digest, checksum)
        self.assertEqual(list(self.f.output.iterdir()), [])
        self.assertTrue((self.f.source / "config").exists())



    def test_pull_resume_verifies_before_retirement(self):
        _, digest = self.f.plan()
        self.f.apply(digest)
        src = self.f.output
        dest = self.f.root / "pc"
        dest.mkdir()
        config = copy.deepcopy(self.cfg)
        config["outputDir"] = "/stage/" + config["survey"]["run"]
        config["survey"]["destination"] = dict(mode="pull", host="fixture", folder=str(dest),
                                               identity="fake", age="fake")
        self.f.profile.write_bytes(canonical(config))
        calls = []
        def remote(d, op, *args):
            calls.append(op)
            return json.dumps(dict(status="COMPLETE", planSha256=digest,
                                   manifestSha256=old.digest_file(src / "manifest.json")))
        fail = [True]
        def scp(argv):
            name = argv[-2].rsplit("/", 1)[-1]
            calls.append(name)
            raw = (src / name).read_bytes()
            Path(argv[-1]).write_bytes(raw)
            if name == "host-files.age" and fail[0]:
                fail[0] = False
                raise OSError()
        def verify(folder, *a):
            calls.append("verify")
            return old.reader.verify(folder, self.f.entries)
        with patch.object(transfer, "remote", remote), patch.object(transfer, "execute", scp), \
                patch.object(transfer, "verify", verify):
            with self.assertRaises(OSError):
                transfer.pull(self.f.profile, "apply", digest)
            self.assertNotIn("retire", calls)
            transfer.pull(self.f.profile, "apply", digest)
            self.assertEqual(calls[-2:], ["verify", "retire"])
            self.assertEqual(calls.count("docker-inventory.age"), 1)

    def test_deny_inline_and_stream_signing_keys(self):
        self.f.observation["parameters"]["fixture-pg"]["Env"]["R3_PRIVATE_KEY"] = old.SECRET
        with self.assertRaisesRegex(Held, "D072"):
            self.f.plan()


class Readers(unittest.TestCase):
    def test_gateway_difference_and_defaults(self):
        obj = {"resources": [{"kind": "routes", "id": "r", "body": {"uri": "/old"}}]}
        self.assertEqual(live.gateway_file(obj), {"routes": {"r": {"uri": "/old"}}})
        self.assertTrue(live.differences(live.gateway_file(obj), {"routes": {"r": {"uri": "/new"}}}))
        self.assertEqual(live.differences(live.gateway_file(obj), live.gateway_file(obj)), [])

    def test_realm_private_keys_never_exported(self):
        data = realm()
        data["components"] = {"org.keycloak.keys.KeyProvider": [
            {"config": {"privateKey": [old.SECRET], "priority": ["100"]}}]}
        self.assertNotIn(old.SECRET, str(live.realm_export(data)))
        stream = io.BytesIO()
        filter_ = live.DumpFilter(stream)
        data = ("COPY public.component_config (id, name, value) FROM stdin;\n"
                "1\tprivateKey\t"+old.SECRET+"\n2\tpriority\t100\n\\.\n").encode()
        for b in data:
            filter_.write(bytes([b]))
        filter_.finish()
        self.assertNotIn(old.SECRET.encode(), stream.getvalue())
        self.assertIn(b"priority", stream.getvalue())


class MoreReaders(unittest.TestCase):
    def test_live_gateway_incomplete(self):
        import base64
        from types import SimpleNamespace
        def encoded(raw):
            return base64.b64encode(raw).decode()
        doc = {"count": 1, "kvs": [{"key": encoded(b"/gw/routes/demo"), "value": encoded(b'{"new":3}')}]}
        fake = SimpleNamespace(read=lambda *a: json.dumps(doc))
        self.assertEqual(live.etcd(fake, "fixture", "/gw/")["routes"]["demo"]["new"], 3)
        doc["more"] = True
        with self.assertRaises(Held):
            live.etcd(fake, "fixture", "/gw/")

    def test_realm_paging_and_mapping(self):
        expected = realm()
        user = dict(id="1", username="tester")
        pages = {"": [{"realm": "lab"}], "/lab/users/count": 1, "/lab/clients-count": 1,
                 "/lab/users?first=0&max=100&briefRepresentation=false": [user],
                 "/lab/users/1": user, "/lab/users/1/groups?first=0&max=100": [{"path": "/writers"}],
                 "/lab/users/1/groups?first=1&max=100": [],
                 "/lab/users/1/role-mappings": dict(clientMappings={"web": {"mappings": [{"name": "a"}]}}),
                 "/lab/partial-export?exportClients=true&exportGroupsAndRoles=true": expected}
        def fake(binding, path, method):
            return copy.deepcopy(pages[path.removeprefix("/admin/realms")])
        with patch.object(live, "api", fake):
            result = live.realms({})["lab"]["users"][0]
            self.assertEqual(result["groups"], ["/writers"])
            self.assertEqual(result["clientRoles"], {"web": ["a"]})
            pages["/lab/users/count"] = 2
            pages["/lab/users?first=1&max=100&briefRepresentation=false"] = []
            with self.assertRaises(Held):
                live.realms({})

    def test_roundtrip_rebuild_and_detect_drift(self):
        from capture.lab import compare_replay, resources
        data = observations()
        result = {}
        for kind, key, raw in resources(data["gateway"]):
            result.setdefault(kind, {})[key] = json.loads(raw)
        realms = {r["realm"]: r for r in json.loads(canonical(list(data["keycloak"].values())))}
        compare_replay(data, realms, result)
        result["routes"]["x"]["plugins"]["limit-count"]["count"] += 1
        with self.assertRaises(Held):
            compare_replay(data, realms, result)
        realms["lab"]["users"][0]["groups"] = []
        with self.assertRaises(Held):
            compare_replay(data, realms, data["gateway"])

    def test_volatile_settings(self):
        with patch.object(live, "command", return_value="kernel.random.uuid = time\nkernel.new = 1\n"):
            self.assertEqual(live.kernel(), {"kernel.new": "1"})

    def test_sources_and_defaults(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "module.json"
            obj = {"resources": [{"kind": "routes", "id": "r", "body": {"uri": "/new"}}]}
            src.write_bytes(canonical(obj))
            name = "gateway/routes/r/uri"
            s = dict(sources={"gateway": [str(src)]}, defaults={name: "/old"}, public=[name])
            rows = survey.compare(s, {"gateway": live.gateway_file(obj)}, [])
            self.assertEqual(rows[0]["default"], "diverso")
            self.assertEqual(rows[0]["source"], "riprodotto")
            self.assertEqual(rows[0]["display"], '"/new"')


class Contracts(unittest.TestCase):
    def test_example_profile_and_rule_guard(self):
        from capture import contract
        cfg = contract.read_json(contract.ROOT / "config/capture-profile-v2.example.json")
        with patch.object(contract, "private_dir"), patch.object(contract, "custody"):
            cfg["recipients"] = ["age1" + "q"*58]
            contract.survey_profile(cfg, PurePosixPath("/profile"))
            cfg["survey"]["rules"].append(["table", "*", "perdi", "invalid"])
            with self.assertRaises(Held):
                contract.survey_profile(cfg, PurePosixPath("/profile"))

    def test_stopped_container_and_unused_image(self):
        cfg = {"survey": {}, "postgres": dict(container="db", database="meta", user="read"),
               "etcd": dict(container="kv")}
        host = old.Host(cfg)
        def read(*a):
            if a[0] == "ps":
                self.assertIn("-a", a)
                return "db\nkv\nold"
            if a[:2] in (("volume", "ls"), ("network", "ls")):
                return ""
            if a[:2] == ("image", "ls"):
                return "unused"
            if a[:2] == ("image", "inspect"):
                if a[-1] == "unused":
                    return '[{"Id":"unused","Size":3}]'
                return '["main",3,["tag"]]'
            if a[:2] == ("container", "inspect"):
                if "--format" in a:
                    return json.dumps([a[-1], "/"+a[-1], "main", []])
                return json.dumps([dict(Id=a[-1], Config=dict(Env=["EXTRA=one"], MacAddress="legacy"),
                    HostConfig=dict(Additional=2), NetworkSettings=dict(Networks={}), Mounts=[],
                    Path="application", Args=[], State=dict(Status="exited"))])
            if "psql" in a:
                return '[["meta",true,1]]'
            return '[{"Status":{"dbSize":1}}]'
        host.read = read
        inv = host.inventory()
        self.assertIn("unused", inv["images"])
        self.assertEqual(inv["parameters"]["old"]["Config"], {"Env": {"EXTRA": ["one"]}})
        self.assertEqual(inv["parameters"]["old"]["HostConfig"]["Additional"], 2)

    def test_workflow_names_only(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / "job.yml"
            workflow.write_text("environment:\n  name: lab\nenv:\n  EXTRA: " + old.SECRET +
                                "\n  FIELD: $" + "{{ vars.PARAMETER }}\n  VALUE: $" + "{{ secrets.HIDDEN }}\n")
            actions = live.workflows(tmp)
            self.assertTrue({"environment.lab", "env.EXTRA", "vars.PARAMETER", "secrets.HIDDEN"} <= actions.keys())
            self.assertNotIn(old.SECRET, str(actions))
