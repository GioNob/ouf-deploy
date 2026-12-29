"""Solo doppi locali, nemmeno un client reale."""
import copy
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import unittest
from unittest.mock import patch

import test_capture as old
from capture import survey, live, transfer, sources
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
        self.cfg["survey"] = dict(scope="completo", omissions={"file " + str(fixture.private): "D072",
            "volume fixture-volume": "fixture vuota"}, run="1"*32, iamDatabase="example",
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

    def verified_inventory(self):
        def decrypt(binary, identity, source, path, row):
            raw = bytes(x ^ 17 for x in source.read_bytes().split(b"\n", 1)[1])
            self.assertEqual((len(raw), sha(raw)), (row["plainBytes"], row["plainSha256"]))
            path.write_bytes(raw)
        with patch.object(old.reader, "decrypt", decrypt):
            with old.reader.open_verified(self.f.output, self.f.entries, "dummy") as opened:
                return json.loads(opened["docker-inventory"].read_bytes())

    def test_caddy_material_in_encrypted_host_files_only(self):
        from capture import acme
        store = self.f.source/"caddy-data"
        key = store/"caddy/certificates/ca/api.ouf.test/api.ouf.test.key"
        key.parent.mkdir(parents=True)
        key.write_bytes(b"-----BEGIN PRIVATE KEY-----\nfixture\n")
        key.with_suffix(".crt").write_bytes(b"fixture certificate")
        unrelated = key.parent/"other.key"
        unrelated.write_bytes(b"unrelated")
        self.cfg["survey"]["rules"].insert(0, ["file",store.as_posix()+"/caddy/*","dati",acme.FAMILY])
        self.f.profile.write_bytes(canonical(self.cfg))
        with patch.object(acme, "store", return_value=store):
            plan, digest = self.f.plan()
            self.assertEqual(plan["files"][str(key)]["family"], acme.FAMILY)
            self.assertNotIn(str(unrelated), plan["files"])
            self.assertNotIn("BEGIN PRIVATE", str(plan["inventory"]))
            self.f.apply(digest)
        inv = self.verified_inventory()
        self.assertEqual(inv["fileIndex"][str(key)]["sha256"], sha(key.read_bytes()))
        self.assertNotIn(b"BEGIN PRIVATE", (self.f.output/"host-files.age").read_bytes())

    def test_decision_survives_growth_and_rotation_with_original_approval(self):
        journal = self.f.source / "journal"
        log = journal / "current.log"
        log.write_text("start")
        plan, digest = self.f.plan()
        approval = self.f.root / "approved.txt"
        approval.write_text(plan["inventory"]["report"] + "\nStima byte " + str(plan["estimatedBytes"]) +
                            "\nPiano SHA256 " + digest + "\n", encoding="utf-8")
        self.f.observation["databases"][0][2] += 50000
        self.f.observation["etcdBytes"] += 500
        self.f.observation["images"]["image-1"]["size"] += 200
        self.live["gateway"]["routes"]["x"]["update_time"] = 100
        (journal / "old.receipt").unlink()
        log.write_text("start\nanother line")
        receipt = journal / "second.receipt"
        receipt.write_bytes(canonical({"schema": "ouf.example"}))
        (journal / "other.log").write_text("extra")
        fresh, second = self.f.plan()
        self.assertEqual(second, digest)
        self.assertNotEqual(plan["estimatedBytes"], fresh["estimatedBytes"])
        self.assertNotEqual(plan["inventory"]["counts"], fresh["inventory"]["counts"])
        with patch.object(old.writer, "custody"):
            doc = old.writer.apply(self.f.host, self.cfg, self.f.entries, self.f.profile, old.COMMIT,
                                   digest, approval=approval)
        self.assertEqual(doc["families"], fresh["families"])
        inv = self.verified_inventory()
        self.assertEqual(inv["fileIndex"], fresh["files"])
        self.assertEqual(inv["fileIndex"][str(log)]["sha256"], sha(log.read_bytes()))
        self.assertIn(str(receipt), inv["fileIndex"])
        members = doc["archives"]["host-files"]["members"]
        self.assertEqual(members, survey.member_index(fresh["files"]))
        self.assertNotIn(str(receipt), str(members))
        members[sha(str(receipt).encode())] = "0"*64
        (self.f.output / "manifest.json").write_bytes(canonical(doc))
        with self.assertRaisesRegex(Held, "CENSUS_MISMATCH"):
            self.verified_inventory()

    def test_changed_decisions_name_objects_without_values(self):
        obs = self.f.observation
        self.cfg["survey"]["rules"][3][1] = "fixture-volume"
        self.f.profile.write_bytes(canonical(self.cfg))
        plan, digest = self.f.plan()
        self.assertNotIn(old.SECRET, str(plan["decision"]))
        container = dict(obs["containers"][0], name="nuovo-pg", cid="different")
        obs["containers"].append(container)
        obs["parameters"][container["name"]] = {}
        obs["volumes"].append(["senza-regola", "local", "local", ""])
        obs["databases"].append(["nuova_banca", True, 12])
        obs["databases"].pop(2)
        self.live["gateway"]["routes"]["x"]["plugins"]["limit-count"]["count"] += 1
        self.live["keycloak"]["lab"]["enabled"] = False
        # A secret stays on the server and is regenerated: its value is no part of the decision.
        obs["parameters"]["fixture-pg"]["Env"]["PASSWORD"] = "different-hidden-value"
        obs["parameters"]["fixture-pg"]["Env"]["MODE"] = "different-visible-value"
        with self.assertRaises(Held) as err:
            self.f.apply(digest)
        message = str(err.exception)
        self.assertNotIn("PASSWORD", message)
        for item in ("nuovo-pg aggiunto", "senza-regola", "nuova_banca aggiunto", "template1 rimosso",
                     "MODE aggiunto", "limit-count/count modificato", "lab/enabled modificato"):
            self.assertIn(item, message)
        for value in (old.SECRET, "different-hidden-value", "different-visible-value"):
            self.assertNotIn(value, message)
        self.assertFalse(list(self.f.output.iterdir()))

    def test_unparseable_config_and_container_identity_are_bound(self):
        config = self.f.source / "gateway-file.json"
        config.write_bytes(b"{bad")
        _, digest = self.f.plan()
        config.write_bytes(b"{new")
        self.assertNotEqual(digest, self.f.plan()[1])
        with self.assertRaisesRegex(Held, "gateway-file.json modificato"):
            self.f.apply(digest)
        config.write_bytes(b"{bad")
        self.f.observation["containers"][0]["cid"] = "changed"
        with self.assertRaisesRegex(Held, "contenitore .* modificato"):
            self.f.apply(digest)

    def test_resume_keeps_dump_counts_and_refreshes_incomplete_pair(self):
        tables = {"example/public/"+k: 1 for k in live.IAM_TABLES}
        self.live["keycloak"] = dict(mode="postgres", tables=tables, realms=["lab"])
        _, digest = self.f.plan()
        tables["example/public/client"] = 2
        self.assertEqual(digest, self.f.plan()[1])
        original = old.writer.produce

        def fail(host, cfg, p, family, *args):
            if family == "host-files":
                raise OSError()
            return original(host, cfg, p, family, *args)

        real_stream = self.f.host.stream
        def dump(args, sink):
            if "pg_dump" in args and args[-1] == "example":
                for path, n in tables.items():
                    sink.write(b"COPY public." + path.split("/")[-1].encode() + b" (id) FROM stdin;\n" +
                               b"1\n" * n + b"\\.\n")
            if "pg_dump" in args:
                sink.write(b"-- PostgreSQL database dump complete\n")
            elif "pg_dumpall" not in args:
                real_stream(args, sink)

        with patch.object(old.writer, "produce", fail), patch.object(self.f.host, "stream", dump), \
                self.assertRaises(OSError):
            self.f.apply(digest)
        partial = json.loads((self.f.output / "manifest.partial.json").read_bytes())
        tables["example/public/client"] = 3
        receipt = self.f.source / "journal" / "new.receipt"
        receipt.write_bytes(self.raw)
        self.f.observation["databases"][0][2] += 8000
        with patch.object(self.f.host, "stream", dump):
            doc = self.f.apply(digest)
        self.assertNotEqual(doc["archives"]["postgres"], partial["archives"]["postgres"])
        inv = self.verified_inventory()
        self.assertEqual(inv["counts"]["keycloak.client"], 3)
        self.assertIn(str(receipt), inv["fileIndex"])
        self.live["keycloak"]["realms"] = ["other"]
        with self.assertRaisesRegex(Held, "realm lab rimosso"):
            self.f.apply(digest)

    def test_copy_retries_and_never_commits_unstable_file(self):
        path = self.f.source / "journal" / "old.receipt"
        _, digest = self.f.plan()
        original = old.writer.CheckedSource.read
        changes = []

        def changing(reader, size):
            chunk = original(reader, size)
            if chunk.startswith(self.raw) and len(changes) < survey.ATTEMPTS:
                path.write_bytes(path.read_bytes() + b"x")
                changes.append(True)
            return chunk

        # Only mutate the journal member, identified by its unique synthetic payload.
        (self.f.source / "approvals" / "old.receipt").write_bytes(b"other")
        with patch.object(old.writer.CheckedSource, "read", changing):
            with self.assertRaisesRegex(Held, "instabile.*old.receipt"):
                self.f.apply(digest)
            self.assertEqual(len(changes), survey.ATTEMPTS)
            self.assertFalse((self.f.output / "manifest.json").exists())
            self.assertFalse((self.f.output / "host-files.age").exists())
            changes.pop()
            self.assertTrue(self.f.apply(digest)["sealed"])
        self.assertEqual(self.verified_inventory()["fileIndex"][str(path)]["sha256"], sha(path.read_bytes()))

    def test_fresh_limits_prevent_publication(self):
        _, digest = self.f.plan()
        db = self.f.observation["databases"][0]
        db[2] += 1024**3
        with self.assertRaisesRegex(Held, "maxTotalGiB"):
            self.f.apply(digest)
        db[2] -= 1024**3
        with patch.object(old.shutil, "disk_usage", return_value=old.SimpleNamespace(free=0)):
            with self.assertRaisesRegex(Held, "Spazio libero"):
                self.f.apply(digest)
        self.assertFalse(list(self.f.output.iterdir()))

    def test_cli_status_reopens_private_decision(self):
        cli = old.cli
        args = old.SimpleNamespace(mode="plan", profile=self.f.profile, measure=False)
        with patch.object(cli.sys, "flags", old.SimpleNamespace(isolated=1)), \
                patch.object(cli.sys, "platform", "linux"), \
                patch.object(cli.os, "geteuid", return_value=0, create=True), \
                patch.object(cli.os, "setpriority", create=True), \
                patch.object(cli.os, "PRIO_PROCESS", 0, create=True), patch.object(cli.os, "umask"), \
                patch.object(cli, "custody"), patch.object(cli, "profile", return_value=self.cfg), \
                patch.object(cli, "Host", side_effect=lambda cfg: copy.copy(self.f.host)), \
                patch.dict(cli.os.environ, {"OUF_CAPTURE_COMMIT": old.COMMIT}):
            report, code = cli.run(args)
            self.assertEqual(code, 0)
            args.plan_sha256 = report.splitlines()[-1].split()[-1]
            ref = cli.reference_path(self.cfg, args.plan_sha256)
            self.assertNotIn(old.SECRET, ref.read_text())
            self.assertEqual(sha(ref.read_bytes()), args.plan_sha256)
            self.assertFalse(list(self.f.output.iterdir()))
            args.mode = "status"
            self.live["gateway"]["routes"]["another"] = {"uri": "/new"}
            with self.assertRaisesRegex(Held, "routes another"):
                cli.run(args)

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

    def test_late_decision_and_receipt_reconciled_and_repeatable(self):
        path = self.f.source / "journal" / "decision.receipt"
        table = "policy/public/decisions"
        self.cfg["survey"]["links"] = [["*/decision.receipt", "receiptId", table, "receipt_id"]]
        self.f.profile.write_bytes(canonical(self.cfg))
        self.f.observation["databases"].append(["policy", True, 400])
        self.live["tables"] = {table: "dati"}
        _, digest = self.f.plan()
        original = old.writer.produce
        stream = self.f.host.stream
        rows = [b"1\tapproved\n"]

        def sql(args, sink):
            if args[-1] == "policy":
                sink.write(b"COPY public.decisions (receipt_id, decision) FROM stdin;\n")
                sink.write(b"".join(rows) + b"\\.\n-- PostgreSQL database dump complete\n")
            else:
                stream(args, sink)

        def copy_and_receive(host, cfg, plan, family, *args):
            original(host, cfg, plan, family, *args)
            if family == "host-files" and not path.exists():
                rows.append(b"2\trevoked\n")
                path.write_bytes(canonical(dict(schema="ouf.fixture", receiptId=2)))

        args = (self.f.host, self.cfg, self.f.entries, self.f.profile, old.COMMIT)
        with patch.object(self.f.host, "stream", sql), patch.object(old.writer, "produce", copy_and_receive):
            doc = self.f.apply(digest)
            self.assertTrue(doc["sealed"])
            self.assertFalse(doc["complete"])
            inv = self.verified_inventory()
            self.assertIsNone(inv["fileIndex"][str(path)]["eventAt"])
            self.assertEqual(inv["fileIndex"][str(path)]["fileTimeNs"], path.stat().st_mtime_ns)
            self.assertEqual(old.writer.changes(*args, doc), {})
            rows[1] = b"2\tapproved\n"
            self.assertEqual(old.writer.changes(*args, doc)["postgres"], [sha(table.encode())])
            rows[1] = b"2\trevoked\n"
            path.write_bytes(canonical(dict(schema="ouf.fixture", receiptId=2, eventAt="2026-01-01T10:00:00Z")))
            self.assertIn(sha(str(path).encode()), old.writer.changes(*args, doc)["files"])
        dump = (self.f.output / "postgres.age").read_bytes().split(b"\n", 1)[1]
        self.assertIn(b"1\tapproved\n2\trevoked\n", bytes(v ^ 17 for v in dump))

    def test_copy_link_refuses_unrelated_record(self):
        index = live.CopyIndex({"receipt": {"links": [["db/public/proof", "id", sha(b"2")]]}})
        for row in (b"-- ouf-database db\n", b"COPY public.proof (id) FROM stdin;\n", b"1\n", b"\\.\n"):
            index.line(row)
        with self.assertRaisesRegex(Held, "RECEIPT_SQL_MISMATCH"):
            index.finish({})

    def test_sqlite_wal_while_writer_active(self):
        import sqlite3
        from contextlib import closing
        path = self.f.source / "journal" / "episodes"
        with closing(sqlite3.connect(path)) as writer:
            writer.execute("PRAGMA journal_mode=wal")
            writer.execute("CREATE TABLE state (v INTEGER)")
            writer.execute("INSERT INTO state VALUES (1)")
            writer.commit()
            writer.execute("INSERT INTO state VALUES (2)")
            plan, _ = self.f.plan()
            self.assertFalse(plan["reasons"])
            self.assertNotIn(str(path) + "-wal", plan["files"])
            writer.commit()
            buf = io.BytesIO()
            old.writer.pack_files(plan, buf)
        target = self.f.root / "restored.db"
        with tarfile.open(fileobj=io.BytesIO(buf.getvalue())) as archive:
            target.write_bytes(archive.extractfile(path.as_posix().lstrip("/")).read())
        with closing(sqlite3.connect(target)) as restored:
            self.assertEqual(restored.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(restored.execute("SELECT * FROM state").fetchall(), [(1,)])

    def test_new_sibling_and_service_dependency(self):
        sibling = self.f.root / "ouf-unseen"
        sibling.mkdir()
        (sibling / "unknown").touch()
        other = self.f.root / "local-tool"
        other.touch()
        observed = sources.discover({}, self.f.output, [self.f.root])
        self.assertIn(str(sibling), observed)
        with patch.object(sources, "discover", return_value=observed):
            self.assertIn("CAPTURE_UNCLASSIFIED", self.f.plan()[0]["reasons"])
        if old.os.name == "posix":
            self.assertIn(str(other), sources.discover({"unit": {"ExecStart": "path=" + str(other)}},
                                                       self.f.output, []))

    def test_omissions_must_be_named_and_explained(self):
        self.cfg["survey"]["omissions"] = {}
        self.assertIn("Esclusione senza motivo", self.f.plan()[0]["reasons"])

    def test_anonymous_and_old_volumes(self):
        for name in ("f" * 64, "previous"):
            folder = self.f.root / name
            folder.mkdir()
            (folder / "only").write_bytes(b"object")
            self.f.observation["volumes"].append([name, "local", "local", str(folder)])
        self.cfg["survey"]["rules"][3][1] = "fixture-volume"
        plan, _ = self.f.plan()
        self.assertFalse(plan["reasons"])
        self.assertEqual([6, 6], [i["bytes"] for i in plan["inventory"]["items"]
                                  if i["kind"] == "volume" and i["name"] != "fixture-volume"])
        self.assertIn(str(folder / "only"), plan["files"])

    def test_embedded_binding_and_filtered_restore(self):
        from capture import lab
        root = self.f.root / "iam-data"
        db = root / "h2" / "keycloakdb.mv.db"
        db.parent.mkdir(parents=True)
        db.write_bytes(b"synthetic h2")
        c = dict(name="iam", mounts=[["bind", str(root), sources.IAM_PATH, True]], image="sha256:" + "a"*64)
        inv = dict(containers=[c], parameters={"iam": dict(State="running")})
        s = dict(keycloak=dict(mode="iam-data", container="iam"))
        with self.assertRaisesRegex(Held, "IAM_STOP"):
            sources.iam_binding(inv, s)
        inv["parameters"]["iam"]["State"] = "exited"
        lock = db.with_name("keycloakdb.lock.db")
        lock.write_bytes(b"")
        with self.assertRaisesRegex(Held, "NOT_QUIESCENT 2 .lock.db"):
            sources.iam_binding(inv, s)
        lock.rename(db.with_name("keycloakdb.trace.db"))
        binding = sources.iam_binding(inv, s)
        data = realm()
        data["components"] = {"x.KeyProvider": [{"config": {"privateKey": [old.SECRET]}}]}
        with patch.object(self.f.host, "read", return_value=json.dumps([data])):
            realms = sources.export_iam(self.f.host, binding)
        self.assertNotIn(old.SECRET, str(realms))
        with patch.object(lab, "keycloak", return_value=copy.deepcopy(realms)) as restored:
            lab.restore_iam(dict(live={"keycloak": binding}, iamExport=realms))
            restored.return_value["lab"]["users"] = []
            with self.assertRaisesRegex(Held, "IAM_RESTORE"):
                lab.restore_iam(dict(live={"keycloak": binding}, iamExport=realms))

    def test_iam_data_round_trip_keeps_users_not_physical_store(self):
        db = self.f.root / "iam-data" / "h2" / "keycloakdb.mv.db"
        db.parent.mkdir(parents=True)
        db.write_bytes(b"synthetic h2")
        inv = self.f.observation
        inv["containers"].append(dict(name="iam", cid="embedded", image="sha256:" + "a"*64,
                                      mounts=[["bind", str(db.parent.parent), sources.IAM_PATH, True]]))
        inv["parameters"]["iam"] = dict(State="exited")
        self.cfg["survey"].update(iamDatabase="", keycloak=dict(mode="iam-data", container="iam"))
        self.f.profile.write_bytes(canonical(self.cfg))
        plan, digest = self.f.plan()
        self.assertNotIn(str(db), plan["files"])
        self.assertFalse(plan["reasons"])
        with patch.object(self.f.host, "read", return_value=json.dumps([realm()])):
            self.f.apply(digest)
        recovered = self.verified_inventory()
        self.assertEqual(recovered["iamExport"]["lab"]["users"], realm()["users"])

    def test_open_needs_whole_copy_and_right_identity(self):
        _, digest = self.f.plan()
        doc = self.f.apply(digest)
        folder = self.f.root / "pc"
        old.shutil.copytree(self.f.output, folder)
        checksum = old.digest_file(folder / "manifest.json")
        def decrypt(binary, identity, source, path, row):
            if identity != "right":
                raise Held("DECRYPT_FAILED")
            path.write_bytes(bytes(v ^ 17 for v in source.read_bytes().split(b"\n", 1)[1]))
        with patch.object(old.reader, "decrypt", decrypt):
            with self.assertRaisesRegex(Held, transfer.DOWNLOADED):
                transfer.open_copy(folder, "wrong", "age", checksum)
            self.assertEqual(transfer.open_copy(folder, "right", "age", checksum)["status"], transfer.OPENED)
            archive = folder / "postgres.age"
            archive.write_bytes(archive.read_bytes()[:-1])
            with self.assertRaisesRegex(Held, transfer.DOWNLOADED):
                transfer.open_copy(folder, "right", "age", checksum)
        self.assertEqual(doc["custody"], transfer.SERVER)

    def test_scope_and_roundtrip(self):
        plan, digest = self.f.plan()
        self.assertEqual([], plan["reasons"])
        self.assertIn(str(self.f.source / "payload"), plan["files"])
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
        self.assertIn("images-1", doc["archives"])
        self.assertIn("etcd", doc["archives"])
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
                with patch.dict(self.live, {family: {}}):
                    plan, _ = self.f.plan()
                    self.assertTrue(plan["reasons"])
                    self.assertIn(family, str(plan["inventory"]["issues"]))
        del self.live["keycloak"]["lab"]["users"]
        self.assertIn("keycloak", str(self.f.plan()[0]["inventory"]["issues"]))

    def test_pull_resume_verifies_without_retirement(self):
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
            return json.dumps(dict(status=transfer.SERVER, planSha256=digest,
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
            self.assertEqual(calls[-1], "verify")
            self.assertNotIn("retire", calls)
            self.assertEqual(calls.count("docker-inventory.age"), 1)

    def test_deny_inline_and_stream_signing_keys(self):
        self.f.observation["parameters"]["fixture-pg"]["Env"]["R3_PRIVATE_KEY"] = old.SECRET
        plan, _ = self.f.plan()
        self.assertFalse(plan["reasons"])
        self.assertIn("D072", plan["inventory"]["report"])
        self.assertNotIn(old.SECRET, str(plan["inventory"]["parameters"]["fixture-pg"]["Env"]["R3_PRIVATE_KEY"]))

    def test_reviewed_report_required_for_approval(self):
        plan, digest = self.f.plan()
        approved = self.f.root / "approved.txt"
        text = (plan["inventory"]["report"] + "\nStima byte " + str(plan["estimatedBytes"]) +
                "\nPiano SHA256 " + digest + "\n")
        args = (self.f.host, self.cfg, self.f.entries, self.f.profile, old.COMMIT, digest)
        with patch.object(old.cli, "custody"), patch.object(old.writer, "custody"):
            approved.write_text(text.replace("Solo sul server", "Solo sul server ALTERATO"), encoding="utf-8")
            with self.assertRaisesRegex(Held, "APPROVED_REPORT_CHANGED"):
                old.writer.apply(*args, approval=approved)
            approved.write_text(text, encoding="utf-8")
            self.assertEqual(old.cli.approved(approved), digest)
            self.assertEqual(old.writer.apply(*args, approval=approved)["planSha256"], digest)

    def test_fetch_published_only(self):
        _, digest = self.f.plan()
        self.f.apply(digest)
        src = self.f.output
        dest = self.f.root / "pc"
        dest.mkdir()
        config = dict(minFreeMiB=1, survey=dict(destination=dict(mode="pull", host="fixture",
                      folder=str(dest), identity="fake", age="fake")))
        self.f.profile.write_bytes(canonical(config))
        run = self.cfg["survey"]["run"]
        status = json.dumps(dict(status=transfer.SERVER, planSha256=digest, outputDir="/stage/"+run,
                                 run=run, manifestSha256=old.digest_file(src / "manifest.json")))

        def scp(argv):
            Path(argv[-1]).write_bytes((src / argv[-2].rsplit("/", 1)[1]).read_bytes())

        with patch.object(transfer, "remote", return_value=status) as remote, \
                patch.object(transfer, "execute", scp), patch.object(transfer, "verify", return_value={}) as check:
            self.assertEqual(transfer.OPENED, transfer.pull(self.f.profile, "fetch")["status"])
            check.assert_called_once_with(dest / run, self.f.entries, "fake", "fake")
            remote.assert_called_once_with(config["survey"]["destination"], "published")

    def test_files_and_gateway_problems_do_not_mask_each_other(self):
        # A binary opaque document, two independent format errors, and a conflicting route.
        source = self.f.source
        for name, raw in [("opaque.json", b"[]"), ("invalid.json", b'{"a":NaN}'),
                          ("other.json", b'{"routes":[{"id":"x","uri":"/diff"}]}')]:
            (source / name).write_bytes(raw)
            self.cfg["survey"]["rules"].append(["file", "*/"+name, "configurazione", "gateway-file"])
        plan, _ = self.f.plan()
        issues = plan["inventory"]["issues"]
        for name in ("opaque.json", "invalid.json", "other.json"):
            self.assertIn(name, str(issues))
            self.assertIn(str(source / name), plan["files"])
        self.assertTrue(any("other.json" in i["object"] and i["blocking"] for i in issues))

    def test_resume_space_only_remaining_families(self):
        plan, digest = self.f.plan()
        original = old.writer.produce

        def fail(host, cfg, p, family, *args):
            if family == "host-files":
                raise OSError()
            original(host, cfg, p, family, *args)

        with patch.object(old.writer, "produce", fail), self.assertRaises(OSError):
            self.f.apply(digest)
        space = self.cfg["minFreeMiB"] * 1024**2 + plan["families"]["host-files"]["estimate"] + 10240
        with patch.object(old.shutil, "disk_usage", return_value=old.SimpleNamespace(free=space)):
            self.assertEqual(self.f.plan()[1], digest)
            self.assertTrue(self.f.apply(digest)["sealed"])

    def test_opaque_key_material_and_harmless_private_filename(self):
        path = self.f.source / "journal" / "partial.json"
        path.write_bytes(b'{"privateKey":"opaque-fixture",')
        other = path.with_name("pgp.receipt")
        other.write_bytes(b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
        certificate = path.with_name("ca.pem")
        certificate.write_bytes(b"-----BEGIN CERTIFICATE-----fixture")
        config = path.with_name("private-settings.json")
        config.write_bytes(b'{"privateKeyFile":"/local/only"}')
        plan, _ = self.f.plan()
        self.assertNotIn(str(path), plan["files"])
        self.assertNotIn(str(other), plan["files"])
        self.assertIn(str(config), plan["files"])
        self.assertIn(str(certificate), plan["files"])

    def test_key_with_no_rule_and_gateway_ssl(self):
        path = self.f.source / "opaque"
        path.write_bytes(b"-----BEGIN PRIVATE KEY-----fixture")
        self.live["gateway"]["ssls"]["x"]["key"] = "-----BEGIN PRIVATE KEY-----fixture"
        plan, _ = self.f.plan()
        self.assertFalse(plan["reasons"])
        self.assertNotIn(str(path), plan["files"])
        self.assertNotIn(b"-----BEGIN PRIVATE KEY", canonical(plan))
        self.assertIn("opaque", str(plan["inventory"]["issues"]))
        self.cfg["survey"]["scope"] = "completo"
        plan, _ = self.f.plan()
        self.assertFalse(plan["reasons"])
        self.assertNotIn("etcd", plan["families"])
        self.assertIn("etcd", str(plan["inventory"]["issues"]))

    def test_db_counts_and_required_sessions(self):
        self.live["keycloak"] = dict(mode="postgres", tables={"iam/public/"+k: 1 for k in live.IAM_TABLES})
        self.assertFalse(self.f.plan()[0]["reasons"])
        del self.live["keycloak"]["tables"]["iam/public/offline_user_session"]
        plan, _ = self.f.plan()
        self.assertTrue(plan["reasons"])
        self.assertIn("offline_user_session", str(plan["inventory"]["issues"]))

    def test_one_pass_diagnostics(self):
        root = self.f.source
        big = root / "journal" / "big"
        big.write_bytes(bytes(1024**2 + 1))
        import os
        os.link(root / "config", root / "linked")
        (root / "journal" / "empty").touch()
        self.live.update(storage={}, proxy={})
        self.cfg["survey"]["roots"].append(str(root / "missing"))
        plan, digest = self.f.plan()
        self.observe.assert_called_once()
        self.assertTrue(plan["reasons"])
        issues = plan["inventory"]["issues"]
        for item in ("big", "config", "linked", "empty", "storage", "proxy", "missing"):
            self.assertTrue(any(item in i["object"] and i["reason"] and i["action"]
                                and i["blocking"] for i in issues), item)
        self.f.profile.write_bytes(canonical(self.cfg))
        with self.assertRaises(Held):
            self.f.apply(digest)
        self.assertFalse(list(self.f.output.iterdir()))

    def test_november_opaque_config_and_keys(self):
        root = self.f.source
        receipt = root / "journal" / "receipt.json"
        receipt.write_bytes(b'{"schema":"ouf.release.v1"}')
        config = root / "gateway-file.json"
        config.write_bytes(b"{broken\\xff\r\n")
        key = root / "journal" / "unsuspected"
        key.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----fixture")
        plan, _ = self.f.plan()
        self.assertFalse(plan["reasons"])
        for p in (receipt, config):
            self.assertEqual(sha(p.read_bytes()), plan["files"][str(p)]["sha256"])
        self.assertNotIn(str(key), plan["files"])
        for part in ("plan.json", "successorFrameSha256", config.name, key.name):
            self.assertIn(part, str(plan["inventory"]["issues"]))
        buf = io.BytesIO()
        old.writer.pack_files(plan, buf)
        with tarfile.open(fileobj=io.BytesIO(buf.getvalue())) as archive:
            self.assertEqual([config.read_bytes()], [archive.extractfile(m).read()
                             for m in archive if m.name.endswith(config.name)])

    def test_all_source_conflicts(self):
        paths = []
        for n in (1, 2):
            path = self.f.root / f"s{n}.json"
            path.write_bytes(canonical({"a": n, "b": n}))
            paths.append(str(path))
        paths.append(str(self.f.root / "absent.json"))
        self.cfg["survey"]["sources"]["proxy"] = paths
        with patch.object(survey, "custody"):
            plan, _ = self.f.plan()
        for part in ("proxy/a", "proxy/b", "absent.json"):
            self.assertIn(part, str(plan["inventory"]["issues"]))
        self.assertTrue(plan["reasons"])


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
    def test_outside_etcd_keys_survive_d072(self):
        import base64
        def encoded(data):
            return base64.b64encode(data).decode()
        doc = {"count": 2, "kvs": [{"key": encoded(b"/other/record"), "value": encoded(b"external")},
                                   {"key": encoded(b"/other/privateKey"), "value": encoded(b"fixture")}]}
        fake = old.SimpleNamespace(read=lambda *a: json.dumps(doc), direct_etcd={"fixture"})
        inventory = {}
        sizes = []
        def classify(kind, ref, size):
            sizes.append(size)
            return "dati", "etcd"
        live.etcd(fake, "fixture", "/gateway/", inventory=inventory, classify=classify)
        self.assertEqual(inventory["etcdMode"], "logical-d072")
        self.assertEqual(sizes, [len(b"/other/recordexternal")])
        self.assertEqual(list(inventory["etcdExtra"].values()), doc["kvs"][:1])

    def test_writable_layer_exclusive_file_and_deleted_entry(self):
        from contextlib import nullcontext
        import base64
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w") as archive:
            for name in ("only", "base", "private.key", "data/mounted"):
                info = tarfile.TarInfo(name)
                info.size = 3
                archive.addfile(info, io.BytesIO(b"abc"))
        payload.seek(0)
        proc = old.SimpleNamespace(stdout=payload, wait=lambda: 0, poll=lambda: 0)
        host = old.SimpleNamespace(read=lambda *a: "A /only\nA /private.key\nD /old\nA /data/mounted",
                                   process=lambda *a, **kw: nullcontext(proc))
        c = dict(name="lab", cid="id", rwBytes=9, mounts=[["bind", "src", "/data", True]])
        layer = sources.layer(host, c, 10, lambda *a: ("dati", "layer"), live.fail)
        self.assertEqual(set(layer), {"/only", "/private.key", "/old"})
        self.assertEqual(base64.b64decode(layer["/only"]["content"]), b"abc")
        self.assertEqual(layer["/old"]["op"], "D")
        self.assertNotIn("content", layer["/private.key"])

    def test_iam_database_reads_realm_names(self):
        host = old.SimpleNamespace(cfg={"survey": {"iamDatabase": "iam", "keycloak": {"mode": "postgres"}}})

        def sql(host, cid, db, query):
            if "FROM pg_tables" in query:
                return [dict(schemaname="public", tablename="realm")]
            if 'FROM "public"."realm"' in query:
                return [{"n": 2}] if "count(*)" in query else [{"name": "lab"}, {"name": "master"}]
            return []

        with patch.object(live, "sql", sql):
            data = live.databases(host, "fixture", {"databases": [["iam", True, 10]]}, None)
        self.assertEqual(data["keycloak"]["realms"], ["lab", "master"])
        self.assertEqual(data["keycloak"]["tables"], {"iam/public/realm": 2})

    def test_bad_etcd_resources_are_individually_identified(self):
        from base64 import b64encode
        from types import SimpleNamespace
        def row(name, value):
            return {"key": b64encode(("/gw/routes/" + name).encode()).decode(), "value": b64encode(value).decode()}
        doc = {"count": 3, "kvs": [row("first", b"invalid"), row("second", b"{"), row("ok", b'{"ok":1}')]}
        fake = SimpleNamespace(read=lambda *a: json.dumps(doc))
        issues = []
        data = live.etcd(fake, "fixture", "/gw/", lambda *args: issues.append(args))
        self.assertEqual(list(data["routes"]), ["ok"])
        self.assertEqual([p[0] for p in issues], ["/gw/routes/first", "/gw/routes/second"])

    def test_iam_dump_coverage(self):
        tables = {"iam/public/client": 1, "iam/public/realm": 1}
        stream = io.BytesIO()
        filtered = live.DumpFilter(stream, tables)
        filtered.write(b"COPY public.client (id) FROM stdin;\n1\n\\.\n")
        with self.assertRaisesRegex(Held, "IAM_DUMP"):
            filtered.finish()
        filtered.write(b"COPY public.realm (id) FROM stdin;\n1\n\\.\n")
        filtered.finish()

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
                    self.fail("v2 must project each container from a single inspection")
                return json.dumps([dict(SizeRw=0, Id=a[-1], Name="/"+a[-1], Image="main", Config=dict(Env=["EXTRA=one"], MacAddress="legacy"),
                    HostConfig=dict(Additional=2), NetworkSettings=dict(Networks={
                        n: dict(IPAddress="", Aliases=["old"], IPAMConfig=dict(IPv4Address=ip))
                        for n, ip in (("apps", "10.1.0.2"), ("files", "10.2.0.2"))}), Mounts=[],
                    Path="application", Args=[], State=dict(Status="exited"))])
            if "psql" in a:
                return '[["meta",true,1]]'
            return '[{"Status":{"dbSize":1}}]'
        host.read = read
        inv = host.inventory()
        self.assertIn("unused", inv["images"])
        stopped = next(row for row in inv["containers"] if row["name"] == "old")
        self.assertEqual(stopped["networks"], {"apps": ["10.1.0.2", ["old"]], "files": ["10.2.0.2", ["old"]]})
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
