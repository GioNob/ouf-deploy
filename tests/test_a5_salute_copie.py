"""Installazione e interruzioni, senza servizi, rete o dati del sito."""
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import campione, consegna, services, salute, ripristina as backup, sito_freddo as host
from tools.module_release import contract, instance
from tools.site_health import owners, checks, site, cli


class Automatic(unittest.TestCase):
    def setUp(self):
        # Ownership belongs to root on the site. These tests run as an ordinary user.
        self.enterContext(patch("os.fchown", create=True))

    def test_last_step_all_profiles(self):
        for kind in ("keycloak-ouf", "existing-iam"):
            for cfg in ({}, {"tls": {}}):
                site = type("Site", (), dict(c=dict(iamKind=kind), cfg=cfg))
                self.assertEqual(services.steps(site)[-2:], ("avvio", "salute"))
        self.assertEqual(consegna.model()["backupRecipient"], "")

    def test_readers(self):
        self.assertEqual(set(owners.SOURCES), set(owners.MODULES))
        self.assertEqual(owners.SOURCES["ingestion"]["incidents"]["table"], "ouf_ingestion.runtime_issue")
        self.assertEqual(owners.SOURCES["mcp"]["queue"]["values"], ["UNKNOWN"])
        for name, sources in owners.SOURCES.items():
            for spec in sources.values():
                self.assertIn("count(*)", owners.query(spec, 900))
                with patch.object(owners, "database", side_effect=subprocess.CalledProcessError(
                        1, [], stderr=b'ERROR:  42P01: relation private missing')):
                    result = owners.observe(name, {}, spec, "incidenti", 1)
                    self.assertEqual(result.level, 1)
                    self.assertIn("tabella", result.cause)
                    self.assertNotIn("private", result.cause)

    def test_grants_bound_to_database_and_projection(self):
        for module, sources in owners.SOURCES.items():
            peer = dict(postgresCid="a"*64, system="1", planSha256="b"*64)
            receipt = dict(module=module, status="CREATED", system="1", postgresCid=peer["postgresCid"],
                           instanceSha256=peer["planSha256"], planSha256="c"*64,
                           database="db", databaseOid=1, roleOid=2)
            batch = dict(instanceReceipt=peer, receipts={module:receipt})
            db, user, sql = salute.grants(batch, module, "0"*64)
            spec = sources["incidents"]
            columns = ",".join(owners.shape(spec))
            self.assertEqual(sql.count("GRANT SELECT"), 1)
            self.assertIn(f"GRANT SELECT ({columns}) ON {spec['table']} TO {user}", sql)
            self.assertIn("default_transaction_read_only=on", sql)
            self.assertIn("pg_auth_members", sql)
            self.assertIn("atttypid", sql)
            self.assertNotIn("GRANT ALL", sql)
            hba = instance.hba_rules(dict(databaseRoles={module:[db,"app"]}, subnet="192.0.2.0/24"))
            self.assertIn(f'hostssl "db" "{user}" 192.0.2.1/32 scram-sha-256', hba)
            receipt["system"] = "2"
            with self.assertRaises(services.Stop):
                salute.grants(batch, module, "0"*64)

    def test_repeat_health_readers_after_postgres_restart(self):
        peer = dict(postgresCid="a"*64, system="1", planSha256="b"*64, journal="lab",
                    container="demo-pg", network="apps", networkId="c"*64, subnet="192.0.2.0/24")
        receipts = {name:dict(module=name, status="CREATED", system="1", postgresCid=peer["postgresCid"],
                              instanceSha256=peer["planSha256"], planSha256="d"*64,
                              database="demo", databaseOid=1, roleOid=2) for name in owners.MODULES}
        batch = dict(instanceReceipt=peer, receipts=receipts)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root/"pg_service.conf"
        endpoint = dict(NetworkID=peer["networkId"], IPAddress="192.0.2.10")
        self.enterContext(patch.object(instance, "approved", return_value=peer))
        self.enterContext(patch.object(instance, "system_id", return_value="1"))
        engine = self.enterContext(patch.object(instance, "Docker"))
        engine.return_value.inspect.return_value = dict(Id=peer["postgresCid"],
                                                        NetworkSettings=dict(Networks=dict(apps=endpoint)))
        self.enterContext(patch.object(salute.profile, "custody"))
        self.enterContext(patch.object(salute, "checked_file"))
        self.enterContext(patch.object(salute.base, "key", return_value=b"0"*64))
        execute = self.enterContext(patch.object(salute.lettura, "execute"))
        salute.readers(root, batch, root)
        first = path.read_bytes()
        endpoint["IPAddress"] = "192.0.2.11"
        salute.readers(root, batch, root)
        second = path.read_bytes()
        self.assertEqual(second, first.replace(b"192.0.2.10", b"192.0.2.11"))
        self.assertEqual(second.count(b"hostaddr=192.0.2.11"), len(owners.MODULES))
        with patch.dict(endpoint, NetworkID="e"*64), self.assertRaises(services.Stop):
            salute.readers(root, batch, root)
        self.assertEqual(path.read_bytes(), second)
        execute.reset_mock()
        changed = second.replace(b"verify-full", b"disable", 1)
        path.write_bytes(changed)
        endpoint["IPAddress"] = "192.0.2.12"
        with self.assertRaises((services.Stop, ValueError)):
            salute.readers(root, batch, root)
        self.assertEqual(path.read_bytes(), changed)
        execute.assert_not_called()

    def test_repeat_health_keeps_initial_volume_inventory(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = root/"health/sito.json"
        live = root/"servizi/live/d213.json"
        live.parent.mkdir(parents=True)
        live.write_text(json.dumps(dict(status="CREATED", recovery=dict(reserveMiB=2048),
                                        transport=dict(inbox=str(root/"inbox")))))
        self.enterContext(patch.object(cli, "CONFIG", cfg))
        self.enterContext(patch.object(services.recovery, "COMMANDS", root))
        self.enterContext(patch.object(salute.profile, "custody"))
        self.enterContext(patch.object(salute.profile, "private_dir"))
        self.enterContext(patch.object(salute, "checked_file"))
        self.enterContext(patch.object(salute, "readers"))
        storage = root/"storage"
        storage.mkdir()
        backup = dict(directory=str(storage))
        salute.configure(root, root, backup)
        initial = cfg.read_bytes()
        storage.rmdir()
        salute.configure(root, root, backup)
        self.assertEqual(cfg.read_bytes(), initial)
        self.assertIn(str(storage), json.loads(initial)["volumes"])

    def test_installer_always_starts_monitor(self):
        batch = {"status":"CREATED"}
        cfg = SimpleNamespace(root=Path("demo"), live=Path("live"), local=True,
                              state=dict(done=dict(apertura=contract.digest(batch))),
                              cfg={}, c=dict(iamKind="keycloak-ouf",generation="demo"))
        with patch.object(site,"load",return_value=batch), patch.object(services,"load",return_value=batch), \
                patch.object(salute,"configure") as configure, \
                patch.object(services,"install_units") as units, patch.object(services,"run") as run, \
                patch.object(services,"enabled") as enabled, patch.object(backup,"schedule") as schedule, \
                patch.object(salute.subprocess,"run"):
            salute.install(cfg)
            schedule.assert_not_called()
            self.assertIn("chiave pubblica",configure.call_args.args[-1]["disabled"])
            self.assertEqual(len(units.call_args.args[0]), 2)
            enabled.assert_called_with("ouf-salute.timer")
            run.assert_called_with("systemctl","start","ouf-salute.service",wait=True)
            cfg.cfg["backupRecipient"] = "age1"+"x"*58
            salute.install(cfg)
            self.assertIsNone(schedule.call_args.args[0]["sample"])
            self.assertEqual(configure.call_args.args[-1], dict(directory=str(backup.ROOT)))

    def test_module_probe_reports_failure_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/"servizi/live"
            folder.mkdir(parents=True)
            from test_site_health_sources import module_profile
            batch = dict(status="CREATED", transport=dict(inbox=str(root/"inbox")),
                         recovery=dict(reserveMiB=2048), instance=dict(network="lab"),
                         receipts=dict.fromkeys(owners.MODULES,{}), modules={k:module_profile(k, "lab") for k in owners.MODULES})
            (folder/"d213.json").write_text(json.dumps(batch))
            config = cli.template(root)
            for online, level in ((True,0),(False,2),(True,0)):
                with patch.object(owners,"database",return_value=[0,None]), \
                        patch.object(site.controller,"http_ready",side_effect=[True]*5+[online]):
                    rows = site.Site(config,{},1000).modules()
                    self.assertEqual(max(row.level for row in rows.values()),level)
                    self.assertEqual(rows["Disponibilità mcp"].level,level)

    def test_sample_selection_partial_and_sql_failure(self):
        batch = dict(instanceReceipt={}, receipts=dict.fromkeys(("onboarding","udp"),dict(database="demo")))
        asset = b"00000000-0000-0000-0000-000000000001"
        with patch.object(campione, "sql", side_effect=[b"",asset,b"",b""]):
            self.assertEqual(campione.choose(batch), dict(asset=asset.decode()))
        with patch.object(campione, "sql", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            campione.choose(batch)

    def test_public_csv_resolves_site_defaults(self):
        source = services.REPO/"profiles/row-model/open-data-settings.example.json"
        data = json.loads(source.read_bytes())["openData"]
        data.pop("fileStem", None)
        cfg = dict(root="demo", domain="synthetic", gatewayPort=443, access=dict(openData=data))
        with patch.object(campione.ssl, "create_default_context"), \
                patch.object(campione.http.client, "HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value.__enter__.return_value
            response.status, response.length = 200, 0
            response.headers.get_content_type.return_value = "text/csv"
            response.__iter__.return_value = [b"field\n", b"value\n"]
            campione.public(cfg, "demo")
            self.assertEqual(https.return_value.request.call_args.args[1], "/opendata/demo/dati.csv")

    def test_bootstrap_template_with_missing_or_changed_table(self):
        with patch.object(owners,"database",side_effect=subprocess.CalledProcessError(
                1, [], stderr=b"ERROR:  42804: private detail")):
            row = owners.observe("udp", {}, owners.SOURCES["udp"]["incidents"], "incidenti", 1)
        self.assertIn("tipi cambiati",row.cause)
        self.assertEqual(row.level,1)
        self.assertNotIn("private",row.cause)

    def test_unconfigured_and_off_host(self):
        self.assertIsNone(backup.automatic("demo", ""))
        now = 300000
        receipt = dict(folder=f"{now*1000000:020d}", pin="a"*64)
        self.assertEqual(checks.copies(receipt, None, now).level, 1)
        ack = dict(receipt, captured=now, when=now)
        self.assertEqual(checks.copies(receipt, ack, now).level, 0)
        self.assertEqual(checks.copies(receipt, dict(ack,pin="b"*64), now).level, 1)
        self.assertEqual(checks.copies(receipt, ack, now+48*3600).level, 1)

    def test_empty_site(self):
        with patch.object(campione, "sql", return_value=b"") as query:
            batch = dict(instanceReceipt={}, receipts=dict.fromkeys(("onboarding","udp"),dict(database="demo")))
            self.assertEqual(campione.choose(batch), {})
            self.assertEqual(query.call_count, 4)

    def test_published_copy_and_actual_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = dict(directory=tmp)
            now = 300000
            run = f"{now*1000000:020d}"
            folder = root/run
            folder.mkdir()
            doc = dict(physical="a5",sealed=True,archives={})
            for name in ("host-files","docker-inventory"):
                (folder/(name+".age")).write_bytes(b"x")
                doc["archives"][name] = dict(cipherBytes=1)
            (folder/"manifest.json").write_text(json.dumps(doc))
            self.assertEqual(site.copies(spec,now).level,1)
            with patch.multiple(backup,ROOT=root,ACK=root/"prelevata.json"), \
                    patch.object(backup.cold,"manifest",return_value=dict(
                        revision="a"*40,openingSha256=backup.sha(b"a"*64))), patch.object(backup.time,"time",return_value=now):
                backup.acknowledge(run,backup.status()["pin"],"a"*64)
            self.assertEqual(site.copies(spec,now).level,0)
            (folder/"host-files.age").write_bytes(b"")
            with self.assertRaises(ValueError):
                site.copies(spec,now)

    def test_one_line_pc_schedule(self):
        from xml.etree import ElementTree as xml
        def register(command, **kwargs):
            self.assertEqual(command[0:4],["schtasks.exe","/Create","/TN","OUF-prelievo-demo"])
            task = xml.parse(command[-1])
            self.assertIn("07:30",task.findtext(".//{*}StartBoundary"))
            self.assertEqual("InteractiveToken",task.findtext(".//{*}LogonType"))
            args = task.findtext(".//{*}Arguments")
            self.assertIn("preleva example /opt/demo-deploy/scripts/a5/ripristina.py",args)
            self.assertIn("copie locali",args)
            self.assertNotIn("programma-prelievo",args)
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup.sys,"platform","win32"), \
                patch.object(backup.shutil,"which",return_value="age"), \
                patch.object(subprocess,"check_output",return_value=b'"demo","S-1-0-0"'), \
                patch.object(subprocess,"run",side_effect=register) as scheduler:
            identity = Path(tmp)/"placeholder"
            identity.touch()
            backup.run(["programma-prelievo","example","demo",str(Path(tmp)/"copie locali"),str(identity)])
            scheduler.assert_called_once()

    def test_power_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            partial = root/".in-corso"
            partial.mkdir()
            (partial/"host-files.age").touch()
            (root/"manifest.json").touch()
            with patch.object(backup,"ROOT",root), patch.object(backup,"private_dir"), patch.object(host,"command") as run:
                backup.discard_partial()
                backup.discard_partial()
                self.assertFalse(partial.exists())
                self.assertTrue((root/"manifest.json").exists())
                run.assert_not_called()
        units = backup.units(Path("/opt/demo/scripts/a5/ripristina.py"))
        unit = units[host.UNITS/(backup.NAME+"-ripresa.service")].decode()
        self.assertIn("After="+host.BOOT, unit)
        self.assertNotIn("Before="+host.BOOT, unit)
        self.assertIn("Persistent=no", units[host.UNITS/(backup.NAME+".timer")].decode())
