"""Installazione e interruzioni, senza servizi, rete o dati del sito."""
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import campione, consegna, services, salute, ripristina as backup, sito_freddo as host
from tools.module_release import contract, instance
from tools.site_health import owners, checks, site, cli, monitor


class Richiesta(unittest.TestCase):
    def test_modello(self):
        p = consegna.model()
        self.assertIs(p["backupNightly"], False)
        with self.assertRaisesRegex(consegna.Stop, "backupRecipient"):
            consegna.validate(dict(p, backupNightly=True))

    def test_posta_facoltativa(self):
        p = consegna.model()
        self.assertEqual(p["smtp"], {})
        with self.assertRaisesRegex(consegna.Stop, "smtp"):
            consegna.validate(dict(p, smtp=dict(host="relay.test")))
        for bad in (dict(encryption="plain"), dict(password=""), dict(To=[]), dict(user="a")):
            with self.assertRaises(ValueError):
                monitor.validate_mail(dict({"host":"relay.test","From":"a@example.test","To":"b@example.test"}, **bad))

    def test_riavvio(self):
        with patch.object(backup, "before_event") as before, patch.object(backup.subprocess, "run") as system, patch.object(backup, "CONFIG"):
            before.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                backup.run(["evento", "riavvia", "--con-copia"])
            before.assert_called_once_with(True)
            system.assert_not_called()
            before.side_effect = None
            backup.run(["evento", "spegni"])
            before.assert_called_with(False)
            self.assertEqual(system.call_args.args[0][-1], "poweroff")

    def test_attivazione_esplicita(self):
        with patch.object(backup, "locked"), patch.object(backup, "config", return_value={}), \
                patch.object(backup, "schedule") as schedule, patch.object(backup, "CONFIG"):
            backup.run(["evento", "programma"])
            schedule.assert_called_once_with({})

    def test_ripristino(self):
        with patch.object(backup, "prepare") as prepare, patch.object(backup, "schedule") as schedule:
            backup.restore_profile({})
            prepare.assert_called_once()
            schedule.assert_not_called()
            backup.restore_profile(dict(nightly=True))
            schedule.assert_called_once()

    def test_senza_archivio(self):
        with tempfile.TemporaryDirectory() as folder:
            spec = dict(directory=str(Path(folder)/"in-attesa"), nightly=False)
            self.assertEqual(site.copies(spec, 1000).level, 0)

    def test_copia_pubblicata(self):
        from contextlib import nullcontext
        result = dict(pin="a"*64, folder="0"*20, revision="b"*40)
        with patch.object(backup, "CONFIG"), patch.object(backup, "locked", return_value=nullcontext()), \
                patch.object(backup, "private_dir"), patch.object(host, "RESUME") as marker, \
                patch.object(backup,"save_site",return_value=result) as save, patch("builtins.print") as output:
            marker.exists.return_value = False
            backup.run(["evento", "salva"])
            save.assert_called_once_with(timer=False)
            self.assertEqual(json.loads(output.call_args.args[0]), result)

    def test_posta(self):
        cfg = dict(host="relay.test", From="uno@example.test", To=["due@example.test"],
                   substitute="tre@example.test", encryption="starttls", user="utente")
        with self.assertRaises(ValueError):
            monitor.validate_mail(cfg)
        cfg["passwordFile"] = "/etc/ouf/posta"
        with patch.object(monitor, "password", return_value=""), patch.object(monitor.smtplib, "SMTP") as smtp:
            server = smtp.return_value
            server.send_message.return_value = {}
            monitor.deliver(cfg, "prova", message_id="<test@example.test>")
            server.starttls.assert_called_once()
            server.login.assert_called_once()
            msg = server.send_message.call_args.args[0]
            self.assertIn("tre@example.test", str(msg["Cc"]))

    def test_aggiornamento(self):
        import runpy
        installer = runpy.run_path("scripts/install-ouf-a2.py")
        with patch.object(backup.subprocess, "run") as call, patch.object(Path, "is_file", return_value=True):
            installer["before_change"](True)
            call.assert_called_once_with(["/usr/local/sbin/ouf-copia", "prima", "--con-copia"], check=True)

    def test_fermo(self):
        from tools.site_profile import recovery
        files = recovery.launchers(dict(python="python", receipts="/a", incidents="/b",
                                        checksum="sha256sum", profileSha256="b"*64))
        stop = files[recovery.COMMANDS/"ouf-spegni"]
        self.assertIn(b"ouf-copia prima --con-copia", stop)
        self.assertIn(b"OUF_COLD_COPY", stop)
        self.assertIn("--con-copia", Path("scripts/a5/installa.sh").read_text(encoding="utf-8"))

    def test_evento(self):
        with patch.object(backup, "run", return_value="Ripresa completata") as save, self.assertRaises(backup.Held):
            backup.before_event(True)
        save.assert_called_once_with(["salva"], manual_copy=True)


class Night(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 500000
        self.state = root/"salute.json"
        self.spec = dict(directory=str(root))
        self.mail = []
        self.enterContext(patch.object(site, "STATE", root))
        self.enterContext(patch.object(site, "COPY_ROOT", root))
        self.enterContext(patch.multiple(backup, ROOT=root, ACK=root/"prelevata.json"))
        self.enterContext(patch.multiple(host, RESUME=root/host.RESUME.name, JOURNAL=root/host.JOURNAL.name))
        self.enterContext(patch.object(host.recovery, "COPY_PAUSE", root/"pause"))
        self.enterContext(patch.object(host.recovery, "stopping", return_value=False))
        self.enterContext(patch.object(host, "custody"))
        self.command = self.enterContext(patch.object(host, "command", side_effect=lambda *a, **kw:
                                         "inactive" if "show" in a else ""))
        self.enterContext(patch.object(host.os, "sync", create=True))
        self.enterContext(patch.object(backup.cold, "verify_archives"))
        self.timer = self.enterContext(patch.object(subprocess, "run", return_value=SimpleNamespace(
            stdout="ActiveState=active\nUnitFileState=enabled\n")))
        for name in ("maintenance", "releases", "clock_health"):
            self.enterContext(patch.object(site, name, return_value=checks.Result(0, "ok")))
        self.enterContext(patch.object(site.Site, "disk", return_value=checks.Result(0, "ok")))
        self.enterContext(patch.object(Path, "read_text", return_value=""))
        self.enterContext(patch.object(checks, "memory", return_value=checks.Result(0, "ok")))
        self.generation = self.enterContext(patch.object(site.Site, "generation", return_value=checks.Result(0, "ok")))
        self.enterContext(patch.object(site.Site, "incidents", lambda reader: reader.rows))
        self.seal(root/".in-corso")
        backup.publish(root/".in-corso", dict(keep=3))
        run = backup.list_runs()[0]
        self.ack = dict(folder=run, pin=backup.digest_file(root/run/"manifest.json"),
                        captured=self.now, when=self.now)
        backup.save(backup.ACK, self.ack)
        backup.integrity(self.ack, self.now)

    def seal(self, path, *args, **kwargs):
        path.mkdir()
        archives = {}
        for name in ("host-files", "docker-inventory"):
            (path/(name+".age")).write_bytes(b"x")
            archives[name] = dict(cipherBytes=1)
        backup.save(path/"manifest.json", dict(physical="a5", sealed=True, archives=archives))
        os.utime(path/"manifest.json", (self.now, self.now))

    def sample(self, level, phrase):
        reader = site.Site(dict(root=str(self.root), backup=self.spec), {}, self.now)
        rows = reader.collect()
        monitor.update(self.state, rows, {}, self.now, lambda body, **kw: self.mail.append(body))
        code, text = monitor.read(self.state, self.now)
        self.assertEqual(code, level, text)
        self.assertIn(phrase, text)
        return monitor.previous(self.state)["sent"]

    def test_avviso_recente(self):
        with patch.object(backup.time, "time", return_value=self.now), patch("builtins.print") as output:
            backup.before_event(False)
            self.assertIn("ultima", output.call_args_list[0].args[0])
            self.assertIn("--con-copia", output.call_args_list[1].args[0])
        with patch.object(backup.time, "time", return_value=self.now+48*3600), patch("builtins.print") as output:
            backup.before_event(False)
            self.assertIn("Nessuna copia recente", output.call_args_list[0].args[0])

    def test_richiesta(self):
        self.spec["nightly"] = False
        self.now += 3*86400
        self.sample(0, "copie su richiesta")
        self.sample(0, monitor.date(self.ack["captured"]))
        self.spec = dict(disabled="chiave pubblica assente")
        self.sample(0, "copie su richiesta")

    def test_whole_night(self):
        self.sample(0, "OUF — sano")
        self.now += 3600
        self.generation.reset_mock()
        partial = self.root/".in-corso"

        def capture(*args, **kwargs):
            os.utime(host.RESUME, (self.now, self.now))
            backup.save(host.recovery.COPY_PAUSE, dict(action="copy"))
            with patch.object(cli, "STATE", self.state), patch.object(cli.time, "time", return_value=self.now), \
                    patch("builtins.print") as output:
                status = cli.execute("leggi")
                self.assertIn("OUF — manutenzione", output.call_args.args[0])
                self.assertEqual(status, 0)
            self.sample(0, "OUF — manutenzione")
            self.seal(partial)
            self.sample(0, "copia notturna")

        def retry(seconds):
            self.command.assert_any_call("systemctl", "start", "ouf-salute.timer", wait=True, timeout=15)
            self.now += seconds
            self.sample(2, "riaccensione fallita")
            self.generation.assert_called()

        with patch.object(host.time, "time", side_effect=lambda:self.now), \
                patch.object(host.cold, "seal", side_effect=capture), \
                patch.object(host, "wake", side_effect=[TimeoutError, TimeoutError, None]) as wake, \
                patch.object(host.time, "sleep", side_effect=retry):
            host.capture_locked({}, partial, dict(enabled=[host.BOOT, "ouf-salute.timer"]), (1, 2))
            self.assertEqual(wake.call_count, 3)
        backup.publish(partial, dict(keep=3))
        self.sample(0, "in attesa di prelievo")
        backup.integrity(self.ack, self.now)
        self.assertEqual(self.sample(0, "OUF — sano"), {})
        self.assertEqual(len(self.mail), 2)

    def test_failed_attempt_does_not_replace_yesterdays_success(self):
        self.now += 86400
        backup.integrity(self.ack, self.now)
        with patch.object(backup, "config", side_effect=backup.Held("CAPTURE_FREE_SPACE")), \
                patch.object(backup.time, "time", return_value=self.now), self.assertRaises(backup.Held):
            backup.save_site()
        self.assertEqual(site.load(backup.ACK), self.ack)
        self.sample(1, "CAPTURE_FREE_SPACE")
        with patch.object(backup, "config"), patch.object(backup, "cipher", return_value=dict(minFreeMiB=0,keep=3)), \
                patch.object(host, "backup", side_effect=lambda cfg,path,*,timer:self.seal(path)), \
                patch.object(backup, "status"), patch.object(backup.time, "time", return_value=self.now):
            backup.save_site()
        self.assertEqual(self.sample(0, "in attesa di prelievo"), {})
        self.assertEqual(len(self.mail), 2)

    def test_deferral_does_not_move_deadline_or_erase_failure(self):
        with patch.object(backup.time,"time",side_effect=lambda:self.now), \
                patch.object(backup,"capture",side_effect=host.MirrorBusy):
            for delay in (0, 900, 6*3600-901):
                self.now += delay
                with self.assertRaises(host.MirrorBusy):
                    backup.save_site()
                self.assertIsNone(site.attempt(self.root, self.now))
            self.now += 1
            self.sample(1,"copia rinviata")
            backup.save(self.root/"tentativo.json", dict(state="FAILED",since=self.now,failure="ENCRYPT"))
            with self.assertRaises(host.MirrorBusy):
                backup.save_site()
            self.sample(1,"ENCRYPT")

    def test_long_capture_grace_starts_at_publication(self):
        self.now += 86400
        self.seal(self.root/".in-corso")
        captured = self.now
        self.now += 65*60
        with patch.object(backup.time, "time", return_value=self.now):
            backup.publish(self.root/".in-corso", dict(keep=3))
        self.assertEqual(int(backup.list_runs()[-1])//1000000, captured)
        self.assertIsNone(site.integrity(self.root, self.now+60))
        self.assertEqual(site.integrity(self.root, self.now+3600).level, 1)

    def test_no_manifest_three_wake_failures(self):
        def retry(seconds):
            self.now += seconds
            result = site.night(self.root, self.now)
            self.assertFalse(result.maintenance)
            self.assertEqual(result.level, 2)
            self.assertIn("READINESS_NOT_UP", result.cause)
        with patch.object(host.cold, "seal", side_effect=backup.Held("CAPTURE_FREE_SPACE")), \
                patch.object(host, "wake", side_effect=[backup.Held("READINESS_NOT_UP")]*3+[None]), \
                patch.object(host.time, "time", side_effect=lambda:self.now), \
                patch.object(host.time, "sleep", side_effect=retry) as wait, self.assertRaises(backup.Held):
            host.capture_locked({}, self.root, dict(enabled=[host.BOOT]), (1, 2))
        self.assertEqual(wait.call_count, 3)
        self.assertFalse(host.RESUME.exists())

    def test_existing_episode_survives_pause(self):
        path = self.root/"integrita.json"
        row = site.load(path)
        backup.save(path, dict(row, ok=False))
        opened = self.sample(1, "copia alterata")
        backup.save(host.RESUME, [host.BOOT])
        os.utime(host.RESUME, (self.now, self.now))
        self.assertEqual(self.sample(0, "manutenzione"), opened)
        host.RESUME.unlink()
        backup.save(path, row)
        self.assertEqual(self.sample(0, "OUF — sano"), {})
        self.assertEqual(len(self.mail), 2)

    def test_integrity_episode(self):
        path = self.root/"integrita.json"
        row = site.load(path)
        backup.save(path, dict(row, ok=False))
        self.assertIn("Integrità copie", self.sample(1, "copia alterata"))
        self.sample(1, "copia alterata")
        backup.save(path, row)
        self.assertEqual(self.sample(0, "OUF — sano"), {})
        self.assertEqual(len(self.mail), 2)
        self.assertIn("apertura · Integrità copie", self.mail[0])
        self.assertIn("chiusura · Integrità copie", self.mail[1])
        for change in (dict(copies={}), dict(when=self.now+1), dict(when=self.now-90001), dict(ok=1)):
            backup.save(path, dict(row, **change))
            self.sample(1, "Integrità copie")

    def test_deadline_and_restore(self):
        backup.save(host.RESUME, [host.BOOT])
        os.utime(host.RESUME, (self.now-21601, self.now-21601))
        self.sample(1, "oltre il tempo previsto")
        host.RESUME.unlink()
        backup.save(host.JOURNAL, dict(finished=False, pending="services"))
        self.sample(1, "ricostruzione a metà")
        backup.save(host.JOURNAL, dict(finished=True, pending=None))
        self.assertEqual(self.sample(0, "OUF — sano"), {})

    def test_timer_and_custody(self):
        self.timer.return_value.stdout = "ActiveState=inactive\nUnitFileState=enabled\n"
        self.sample(1, "copie spente")
        backup.ACK.unlink()
        self.assertIn("mai aperta con la chiave del custode", site.copies(self.spec, self.now).cause)
        backup.save(backup.ACK, self.ack)
        self.assertIn("copia vecchia", site.copies(self.spec, self.now+172800).cause)

    def test_installed_schedule_supersedes_old_runner_assumption(self):
        self.spec = dict(disabled="la copia fisica richiede runner e Keycloak locali")
        backup.save(self.root/"profilo.json", dict(nightly=True))
        self.sample(0, "copia notturna e controllo orario programmati")
        self.assertEqual(self.timer.call_count, 2)

    def test_programma_dopo_consegna(self):
        self.spec["nightly"] = False
        backup.save(self.root/"profilo.json", dict(nightly=True))
        self.sample(0, "copia notturna e controllo orario programmati")

    def test_manifest_drift_and_missing_check(self):
        path = self.root/self.ack["folder"]/"manifest.json"
        original = path.read_bytes()
        path.write_bytes(original+b" ")
        self.assertIn("Integrità copie", self.sample(1, "copia alterata"))
        path.write_bytes(original)
        (self.root/"integrita.json").unlink()
        self.now += 3600
        self.assertIn("Integrità copie", self.sample(1, "verifica di integrità assente"))
        backup.integrity(self.ack, self.now)
        self.assertEqual(self.sample(0, "OUF — sano"), {})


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
            self.assertEqual(sql.count("GRANT SELECT"), 2)
            self.assertIn("SET LOCAL ROLE", sql)
            self.assertIn("security_barrier=true", sql)
            self.assertIn("GRANT SELECT (code,affected,oldest) ON "+owners.projection(module), sql)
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
        configured = dict(json.loads(initial), smtp=dict(host="relay.example", to="a@example.org"))
        cfg.write_text(json.dumps(configured, indent=2))
        salute.configure(root, root, backup)
        self.assertEqual(json.loads(cfg.read_bytes()), configured)
        self.assertEqual(salute.receipt(configured), contract.digest(json.loads(initial)))
        cfg.write_text(json.dumps(dict(configured, reserveMiB=999)))
        with self.assertRaises((services.Stop, ValueError)):
            salute.configure(root, root, backup)

    def test_installer_always_starts_monitor(self):
        batch = {"status":"CREATED"}
        cfg = SimpleNamespace(root=Path("demo"), live=Path("live"), local=True,
                              state=dict(done=dict(apertura=contract.digest(batch))),
                              cfg={}, c=dict(iamKind="keycloak-ouf",generation="demo"))
        with patch.object(site,"load",return_value=batch), patch.object(services,"load",return_value=batch), \
                patch.object(salute,"configure") as configure, \
                patch.object(services,"install_units") as units, patch.object(services,"run") as run, \
                patch.object(services,"enabled") as enabled, patch.object(backup,"schedule") as schedule, patch.object(backup,"prepare") as prepare, \
                patch.object(salute.subprocess,"run"):
            salute.install(cfg)
            schedule.assert_not_called()
            self.assertIn("chiave pubblica",configure.call_args.args[-1]["disabled"])
            self.assertEqual(len(units.call_args.args[0]), 2)
            enabled.assert_called_with("ouf-salute.timer")
            run.assert_called_with("systemctl","start","ouf-salute.service",wait=True)
            cfg.cfg["backupRecipient"] = "age1"+"x"*58
            salute.install(cfg)
            schedule.assert_not_called()
            prepare.assert_called_once()
            self.assertFalse(configure.call_args.args[-1]["nightly"])
            cfg.cfg["backupNightly"] = True
            salute.install(cfg)
            self.assertIsNone(schedule.call_args.args[0]["sample"])
            self.assertEqual(configure.call_args.args[-1], dict(directory=str(backup.ROOT)))
            cfg.local = False
            cfg.c["iamKind"] = "existing-iam"
            salute.install(cfg)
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
                with patch.object(owners,"database",side_effect=lambda m,r,q,h: {} if "ouf_health_attention" in q else [0,None]), \
                        patch.object(site.controller,"http_ready",side_effect=[True]*5+[online]):
                    rows = site.Site(config,{},1000).modules()
                    self.assertEqual(max(row.level for row in rows.values()),level)
                    self.assertEqual(rows["Disponibilità mcp"].level,level)

    def test_published_draft_is_a_witness(self):
        # UDP a7c2d48f OpenDataState.java:241-255,371-375. APPROVE non azzera draft.
        import sqlite3
        from contextlib import closing
        batch = dict(instanceReceipt={}, receipts={k:dict(database=k) for k in ("onboarding","udp")})
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                ATTACH DATABASE ':memory:' AS ouf_udp;
                CREATE TABLE ouf_udp.open_data(partition_id,status);
                CREATE TABLE ouf_udp.open_data_edition(id,partition_id,name,state,draft,published_at);
                CREATE TABLE ouf_udp.open_data_file(edition_id,format,obsolete);
                INSERT INTO ouf_udp.open_data VALUES ('p','ACTIVE');
                INSERT INTO ouf_udp.open_data_edition VALUES (1,'p','comuni','READY',true,NULL);
                INSERT INTO ouf_udp.open_data_file VALUES (1,'csv',false);
            """)
            def read(peer, name, statement, key):
                # SQLite richiede una proiezione esplicita nella EXISTS.
                row = db.execute(statement.replace("SELECT FROM", "SELECT 1 FROM")).fetchone() if key == "slug" else None
                return row[0].encode() if row else b""
            with patch.object(campione, "sql", side_effect=read):
                self.assertEqual(campione.choose(batch), {})
                db.execute("UPDATE ouf_udp.open_data_edition SET state='PUBLISHED',published_at=CURRENT_TIMESTAMP")
                self.assertEqual(campione.choose(batch), {"slug":"comuni"})
                db.execute("UPDATE ouf_udp.open_data_file SET obsolete=true")
                self.assertEqual(campione.choose(batch), {})

    def test_categorized_udp_witness(self):
        # UDP a7c2d48f, V40__identity_category_scope.sql:68-82. Senza lock V39
        # la vista nasconde la riga di GovernedIdentityResolutionService.java:72.
        import sqlite3
        from contextlib import closing
        obj = "00000000-0000-0000-0000-000000000001"
        batch = dict(instanceReceipt={}, receipts={k:dict(database=k) for k in ("onboarding","udp")})
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                ATTACH DATABASE ':memory:' AS ouf_udp;
                CREATE TABLE ouf_udp.urban_object_record(urban_object_id,category_iri,status,current_revision_id,updated_at);
                CREATE VIEW ouf_udp.urban_object AS SELECT * FROM urban_object_record WHERE category_iri IS NULL;
            """)
            db.execute("INSERT INTO ouf_udp.urban_object_record VALUES (?,?, 'ACTIVE', ?, CURRENT_TIMESTAMP)",
                       (obj, "urn:demo:category", obj))
            def read(peer, name, statement, key):
                if key == "object":
                    row = db.execute(statement).fetchone()
                    return row[0].encode() if row else b""
                if key == obj:
                    self.assertIn("ouf_udp.urban_object_record o", statement)
                    self.assertIn("r.revision_id=o.current_revision_id", statement)
                    return b"a"*64
                return b""
            with patch.object(campione, "sql", side_effect=read):
                sample = campione.choose(batch)
                self.assertEqual(sample, {"object":obj})
                campione.rows(batch, sample)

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
            self.assertEqual([call.args[:2] for call in https.return_value.request.call_args_list],
                             [(verb, "/opendata/demo/dati.csv") for verb in ("HEAD", "GET")])
            response.status = 503
            with self.assertRaises(TimeoutError):
                campione.public(cfg, "demo")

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
            self.assertIn("alterata", site.copies(spec,now).cause)

    def test_one_line_pc_schedule(self):
        from xml.etree import ElementTree as xml
        def register(command, **kwargs):
            self.assertEqual(command[0:4],["schtasks.exe","/Create","/TN","OUF-prelievo-demo"])
            task = xml.parse(command[-1])
            self.assertIn("07:30",task.findtext(".//{*}StartBoundary"))
            self.assertEqual("InteractiveToken",task.findtext(".//{*}LogonType"))
            args = task.findtext(".//{*}Arguments")
            self.assertIn("preleva example demo --ultima",args)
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
