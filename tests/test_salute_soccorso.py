"""Soccorso, proiezioni operative e ripresa senza dipendenze esterne."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.site_health import checks, monitor, owners, cli, site
from tools.collaudo import main, report, readers, prove_data
from scripts.a5 import ripristina as backup, diagnostics


class Operazioni(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root/"stato"

    def test_owner_projections(self):
        for module, signals in {
            "onboarding": ["TERM_PLAN", "DISCOVERY", "PROFILE", "VISIBILITY", "STAGING"],
            "mcp": ["CSV_TARGET_WAIT", "CSV_VOCABULARY_WAIT", "MCP_ANALYSIS_WAIT",
                    "MCP_RECEIPT_WAIT", "MCP_CLAIM_WAIT", "MCP_BATCH_WAIT",
                    "MCP_MANDATE_WAIT", "MCP_SOURCE_READ_WAIT"],
            "semantic": ["CODELIST_V2"], "udp": ["LOT_REFERENCE"],
            "ingestion": ["CODELIST_STORAGE"]}.items():
            for code in signals:
                self.assertIn(code, owners.signals(module))
        with patch.object(owners, "database", return_value={"TERM_PLAN": [5000, 100]}):
            rows = owners.attention("onboarding", {}, 200)
        self.assertEqual(sum(r.level for r in rows.values()), 1)
        self.assertIn("5000", rows["TERM_PLAN"].cause)

    def test_long_outage(self):
        mail = Mock(side_effect=monitor.Uncertain)
        for i in range(101):
            rows = {"a": checks.Result(int(i%2 == 0), "attesa"),
                    "b": checks.Result(int(i > 1), "altra")}
            monitor.update(self.path, rows, {}, 100+i*3600, mail)
        data = monitor.previous(self.path)
        self.assertLessEqual(len(data["pending"]), 16)
        self.assertEqual(len(set(c.kwargs["message_id"] for c in mail.call_args_list)), 1)
        mail.side_effect = None
        for i in range(10):
            monitor.update(self.path, rows, {}, 500000+i, mail)
        data = monitor.previous(self.path)
        self.assertFalse(data["pending"])
        self.assertEqual(set(data["sent"]), {"a", "b"})

    def test_mail_opt_in(self):
        monitor.save(self.path, {"modules": {}})
        with patch.object(cli, "CONFIG", self.path), patch.object(cli, "STATE", self.root/"monitor"), \
                patch.object(monitor, "deliver") as send:
            with self.assertRaises(ValueError):
                cli.test_mail()
            send.assert_not_called()
            cli.configure_mail("smtp.invalid", 465, "a@a.invalid", "b@b.invalid")
            cli.test_mail()
            self.assertEqual(send.call_args.args[0]["To"], "b@b.invalid")
            self.assertEqual(json.loads(self.path.read_bytes())["modules"], {})

    def test_coverage(self):
        r = report.Report("prova")
        r.add(1, "test", report.OK)
        self.assertEqual(r.result()["codice"], 0)
        r.add(8, "percorso", report.UNKNOWN, "limite")
        self.assertEqual(r.result()["codice"], 3)
        r.add(1, "test", report.UNKNOWN, report.WAIT)
        self.assertEqual(r.result()["codice"], 75)
        r.add(1, "test", report.BAD)
        self.assertEqual(r.result()["codice"], 2)

    def test_receipt(self):
        r = report.Report("prova")
        r.pins["distinta"] = "a"*64
        self.path.write_text("Fine "+"a"*64+" "+"b"*64+"\n")
        main.application(r, self.path)
        self.assertEqual(r.result()["codice"], 0)
        self.assertEqual(r.pins["lotto"], "b"*64)
        self.path.write_text("Fine "+"c"*64+" "+"b"*64+"\n")
        main.application(r, self.path)
        self.assertEqual(r.result()["codice"], 2)

    def test_secret(self):
        try:
            raise ValueError("NEVER_RENDER")
        except ValueError as exc:
            text = diagnostics.stop("consegna", exc)
        for word in ("consegna", "controllo", "azione", "test_secret"):
            self.assertIn(word, text)
        self.assertNotIn("NEVER_RENDER", text)

    def test_linux_timer(self):
        with patch.object(backup.subprocess, "run") as call:
            backup.linux_timer("demo", ["-I", "-B", "a b", "preleva"], self.root)
            original = (self.root/"ouf-prelievo-demo.service").read_bytes()
            backup.linux_timer("demo", ["-I", "-B", "a b", "preleva"], self.root)
            self.assertEqual(original, (self.root/"ouf-prelievo-demo.service").read_bytes())
            self.assertIn(b'"a b"', original)
            self.assertIn("Persistent=true", (self.root/"ouf-prelievo-demo.timer").read_text())
            self.assertIn("--user", call.call_args.args[0])

    def test_materials(self):
        info = {"revision": "a"*40, "backup": {"recipients": ["test"]},
                "receiptKeys": {"/key": "aa"}}
        rescue = backup.host.materials(info)
        self.assertEqual(rescue["revision"], info["revision"])
        self.assertNotIn("/key", str(rescue))
        self.assertEqual(len(rescue["signatures"]), 1)
        with self.assertRaises(backup.Held):
            backup.host.verify_signatures(rescue, {})


    def test_attention_failure_does_not_close_an_incident(self):
        reader = site.Site(dict(modules=owners.SOURCES), {}, 300)
        reader.receipts = {"onboarding": {}}
        with patch.object(owners, "database", side_effect=ValueError):
            rows = reader.incidents()
        self.assertEqual(rows["Lettore attese onboarding"].level, 1)
        self.assertNotIn("onboarding TERM_PLAN", rows)

    def test_reader_scope(self):
        for module in owners.MODULES:
            sql = readers.health_grants(prove_data.GRANTS, module, {})
            for requirement in ("IS NOT DISTINCT FROM", "shobj_description", "g.sub>0",
                                "NOT g.is_grantable", owners.projection(module), "pg_auth_members"):
                self.assertIn(requirement, sql)
            self.assertNotIn("checkpoint", sql)
            self.assertEqual(sql.count("("), sql.count(")"))
            self.assertNotIn("$1", owners.view_sql(module))

    def test_receipt_limits_are_explicit(self):
        r = report.Report("prova")
        r.limit(7, "memoria", "limite dichiarato")
        self.assertEqual(r.result()["codice"], 3)
        r.add(1, "controllo", report.OK)
        self.assertEqual(r.result()["codice"], 0)
        self.assertEqual(r.result()["aree"]["Segreti"][report.UNKNOWN], 1)

    def test_uncertain_test_mail(self):
        with patch.object(cli, "CONFIG", self.path), patch.object(cli, "STATE", self.root/"monitor"), \
                patch.object(monitor, "deliver", side_effect=[monitor.Uncertain, None]) as send:
            monitor.save(self.path, {"modules": {}})
            cli.configure_mail("relay.invalid", 465, "a@a.invalid", "b@b.invalid")
            with self.assertRaises(monitor.Uncertain):
                cli.test_mail()
            cli.test_mail()
            self.assertEqual(send.call_args_list[0], send.call_args_list[1])

    def test_preflight_has_no_restore_effect(self):
        h = backup.host
        data = {"rescue": {}, "backup": {"minFreeMiB": 1}, "receiptKeys": {}}
        with patch.object(h, "JOURNAL", self.path), patch.object(h, "STAGE", self.root/"stage"), \
                patch.object(h, "destination", return_value=("demo", self.root, {}, [self.path], "id")), \
                patch.object(h.m, "host_requirements") as network, patch.object(h.m, "runtime_args", side_effect=AssertionError("media non ancora estratti")), \
                patch.object(h.shutil, "which", return_value="tool"), patch.object(h.cold, "begin") as begin:
            h.preflight(data, Mock(size=1))
            network.assert_called_once()
            with self.assertRaisesRegex(backup.Held, "RESTORE_SPACE"):
                h.preflight(data, Mock(size=1 << 60))
            begin.assert_not_called()

    def test_pc_no_ack_before_fetch(self):
        identity = self.root/"key"
        identity.write_bytes(b"fixture")
        identity.chmod(0o600)
        folder = self.root/"downloads"
        folder.mkdir(mode=0o700)
        doc = dict(run="run", revision="a"*40, rescue=dict(revision="a"*40),
                   archives={"docker-inventory": dict(plainBytes=1024, cipherBytes=1024)})
        data = dict(generation="demo", run="run", rescue=doc["rescue"])
        with patch.object(backup.transfer, "ssh", return_value=json.dumps(
                dict(folder="0"*20, pin="1"*64))) as ssh, patch.object(backup.transfer, "execute") as scp, \
                patch.object(backup.cold, "manifest", return_value=doc), patch.object(backup.cold, "open_inventory", return_value=data) as opened, \
                patch.object(backup.shutil, "which", return_value="tool"), patch.object(backup.host, "inventory"):
            backup.workstation("host", "demo", folder, identity, "age")
            self.assertTrue(opened.call_args.kwargs["off_host"])
            self.assertEqual(scp.call_count, 2)
            self.assertEqual(ssh.call_count, 1)
            self.assertEqual(ssh.call_args.args[-1], "ultima")
            self.assertFalse(list(folder.iterdir()))


    def test_receipt_wait_uses_one_queue_episode(self):
        reader = site.Site(dict(modules=owners.SOURCES), {}, 300)
        reader.receipts = {"mcp": {}}
        with patch.object(owners, "database", side_effect=lambda m,r,q,h:
                          {"MCP_RECEIPT_WAIT": [600, 100]} if "ouf_health_attention" in q else [0,None]):
            rows = reader.incidents()
        self.assertIn("600", rows["Lavori fermi mcp"].cause)
        self.assertEqual(sum(r.level for r in rows.values()), 1)

    def test_retention_and_missing_source(self):
        mail = Mock(side_effect=monitor.Uncertain)
        monitor.update(self.path, {"a":checks.Result(1, "fermo")}, {}, 100, mail)
        monitor.update(self.path, {"b":checks.Result(1, "fermo")}, {}, 101, mail)
        monitor.update(self.path, {}, {}, 102+monitor.RETENTION, mail)
        first, summary = monitor.previous(self.path)["pending"]
        self.assertEqual(first["id"], mail.call_args.kwargs["message_id"])
        self.assertEqual(summary["changes"], {"b": 1})
        self.assertIn("aperto", summary["text"])


    def test_packages_must_be_verified_in_the_archive(self):
        pin = dict(sha256="a"*64)
        machine = dict(paths=dict(bundle="/opt/demo-media/pacchetti"),
                       docker=pin, containerd=pin, packages={"tool": pin})
        checked = backup.host.executables("demo", machine)
        for file in ("tool.deb", "docker.tgz", "containerd.tgz"):
            self.assertEqual(checked["opt/demo-media/pacchetti/"+file], pin["sha256"])
