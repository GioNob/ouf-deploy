"""Guasti riproducibili senza rete, servizi o privilegi."""
from contextlib import contextmanager, ExitStack
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from scripts.a5 import ripristina as cli, sito_freddo as host, machine
from capture import cold
from capture.contract import Held, digest_file, sha, canonical


class Guasti(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.use = stack.enter_context
        self.root = Path(self.use(tempfile.TemporaryDirectory()))
        self.use(patch.multiple(cli, ROOT=self.root, ACK=self.root/"ack"))
        self.use(patch.multiple(host, RESUME=self.root/"resume", JOURNAL=self.root/"journal",
                                UNITS=self.root, STAGE=self.root/"stage"))
        self.use(patch.object(host.recovery, "COPY_PAUSE", self.root/"pause"))
        self.use(patch.object(host, "custody"))
        self.use(patch.object(cli, "private_dir"))
        self.use(patch.object(host.os, "sync", create=True))
        self.info = dict(enabled=[host.BOOT,"ouf-guardian.timer"])
        self.pin = "a"*64

    def test_exact_confirmation(self):
        record = dict(folder="1"*20,pin=self.pin,when=cli.time.time(),captured=cli.time.time())
        cli.save(cli.ACK,record)
        with patch.object(cli,"locked",return_value=ExitStack()), patch.object(cli,"integrity"):
            for folder,pin in [(record["folder"],"b"*64),("2"*20,self.pin)]:
                self.assertEqual(cli.main(["controlla","--attesa",folder,pin]),2)
            self.assertEqual(cli.run(["controlla","--attesa",record["folder"],self.pin]),record)

    def test_clone_custody_before_preflight(self):
        with patch.object(cli,"locked",return_value=ExitStack()), patch.object(cli,"private_identity"), \
                patch.object(cli,"custody") as check, patch.object(cli,"ROOT",self.root/"absent"), \
                patch.object(cli.cold,"opened") as opened, patch.object(host,"preflight"):
            opened.return_value.__enter__.return_value = ({},None)
            cli.run(["controlla-destinazione",str(self.root),"key",self.pin,"--age",sys.executable])
            check.assert_any_call(cli.SCRIPT)

    def test_iam_pins(self):
        paths = {k:str(self.root/k) for k in ("chain","certificate")}
        for name,path in paths.items():
            Path(path).write_text(name)
        info = dict(paths=[],machine=dict(iamKind="existing-iam"))
        info["iam"] = host.iam_inventory(paths)
        host.verify_iam(info)
        Path(paths["chain"]).write_text("different")
        with self.assertRaises(Held):
            host.verify_iam(info)

    def test_auxiliary_inactive(self):
        for state in ("ActiveState=inactive\nType=notify\nResult=success",
                      "ActiveState=failed\nType=oneshot\nResult=exit-code", ""):
            with self.subTest(state), patch.object(host,"command",return_value=state):
                with self.assertRaises(BlockingIOError):
                    host.auxiliaries(self.info["enabled"])

    def test_finished_oneshot(self):
        with patch.object(host,"command",return_value="Type=oneshot\nResult=success\nActiveState=inactive"):
            host.auxiliaries(self.info["enabled"])

    def test_code_only(self):
        from scripts.a5 import destinazione
        code = self.root/"tools/example.py"
        code.parent.mkdir()
        code.touch()
        (self.root/"private").touch()
        with patch.object(Path,"chmod",autospec=True) as chmod:
            destinazione.normalize_checkout(self.root, ["tools/example.py"])
            chmod.assert_any_call(code,0o644)
            self.assertNotIn(self.root/"private",[c.args[0] for c in chmod.call_args_list])

    def test_realign_checks_installed_packages(self):
        from scripts.a5 import services
        item = object.__new__(services.Host)
        item.site = dict(access=dict(codeRoot=str(self.root)))
        rev = "f"*40
        with patch.object(services,"REPO",self.root), patch.object(services,"trusted",return_value=self.root), \
                patch.object(services,"run",side_effect=[rev,"","tools/fixture.py\0"]), \
                patch("scripts.a5.destinazione.normalize_checkout") as normalize, \
                patch("tools.site_profile.operations.check_code_root") as verify:
            item.realign_checkout(rev)
            normalize.assert_called_once_with(self.root,["tools/fixture.py"])
            self.assertEqual({Path(c.args[0]).name for c in verify.call_args_list},
                             {"cert_autorenew","site_profile","storage","site_health","capture"})

    def test_separate_emergency(self):
        doc = Path("docs/OUF_CERTIFICATI.md").read_text(encoding="utf8")
        for block in doc.split("```")[1::2]:
            self.assertFalse("ouf-certificati rinnova" in block and "ouf-certificati ritorna" in block)

    def test_interrupted_stop(self):
        recovery = host.recovery
        lock = self.use(patch.object(recovery, "lock_marker"))
        for phase in ("requested","running","stopped","cancelled"):
            with self.subTest(phase):
                marker = recovery.request_stop(self.root)
                if phase != "requested":
                    marker = recovery.begin_stop(marker)
                if phase in ("stopped","cancelled"):
                    recovery.finish_stop(marker, phase == "stopped")
                if phase in ("requested","running"):
                    lock.side_effect = BlockingIOError
                    recovery.reconcile_stops(self.root)
                    self.assertTrue(recovery.stopping(self.root))
                    lock.side_effect = None
                recovery.reconcile_stops(self.root)
                self.assertEqual(recovery.stopping(self.root),phase=="stopped")
                stopped = self.root/"stopped"
                recovery.resume_after_stop(self.root, stopped.stat() if stopped.exists() else None)

    def test_registered_runner(self):
        from scripts.a5 import destinazione
        key = "age1"+"x"*58
        with patch.object(cli, "prepare") as prepare, patch.object(cli, "schedule") as schedule, patch.object(cli.subprocess, "run"):
            destinazione.install_backup(dict(generation="test",iamKind="keycloak-ouf"),
                                        dict(runner=dict(archive="runner.tgz"),backupRecipient=key))
            schedule.assert_not_called()
            prepare.assert_called_once()
            destinazione.install_backup(dict(generation="test"), dict(backupRecipient=key, backupNightly=True))
            schedule.assert_called_once_with(cli.automatic("test",key))
        with patch.object(cold.subprocess, "Popen") as process:
            process.return_value.__enter__.return_value.stdout.read.return_value = b""
            process.return_value.__enter__.return_value.wait.return_value = 0
            cold.pack(["/srv/test"],io.BytesIO())
            self.assertIn("--exclude=srv/*/runner.token", process.call_args.args[0])

    def test_manual_backup_with_registered_runner(self):
        media = self.root/"media"
        media.mkdir()
        (media/"ingressi").mkdir()
        cli.save(media/"macchina.json",dict(iamKind="keycloak-ouf",generation="test"))
        cli.save(media/"servizi.json",dict(runner=dict(archive="runner.tgz")))
        cli.save(media/"ingressi/a2Base.json",dict(commit="b"*40))
        for name in ("runner.token","ca.pem","truststore","servizi/etcd-data/member/snap/db",
                     "servizi/live/d213.json","store/data/file"):
            (self.root/name).parent.mkdir(exist_ok=True,parents=True)
            (self.root/name).touch()
        (self.root/"inbox").mkdir()
        cli.save(self.root/"inbox/sito.json",dict(access=dict(iamKind="keycloak-ouf",
                 storage=dict(root=str(self.root/"store"),dataDir="data"))))
        cfg = dict(generation="test",sample={},recipients=[],keep=3,minFreeMiB=0)
        for obj, name, result in [
                (host,"generation",self.root),(host,"private_dir",None),(host,"revision","b"*40),
                (host,"roots",dict(paths=[str(media)])),(host,"transfer",{}),
                (machine,"validate",None),(machine,"Host",SimpleNamespace(machine=self.pin)),
                (machine,"accounts",dict(runner=[773,774])),(machine,"material_groups",[]),
                (host,"catalogue",{}),(host.campione,"measure",{}),(host,"command","1 total"),
                (host,"verify_site",None),(cold,"verify_archives",None)]:
            self.use(patch.object(obj,name,return_value=result))
        with patch.object(host,"stopped_copy",return_value=self.pin) as copy:
            self.assertEqual(host.backup(cfg,self.root/"copy"),self.pin)
            copy.assert_called_once()

    def test_external_iam_does_not_invent_sixth_database(self):
        units = [host.BOOT]
        data = dict(generation="test",machine=dict(iamKind="existing-iam"),
                    paths=host.selected("test",units),units=units,enabled=units,
                    sample={},backup=dict(generation="test",sample=None),
                    receiptKeys={},catalogue=dict(databases=["a","b","c","d","e"],images={"pg":"image"},
                        generation={},policySha256=self.pin,receiptKeysSha256=sha(canonical({}))),
                    witnesses=dict.fromkeys(cli.CHECKS,self.pin))
        host.inventory(data)
        with self.assertRaisesRegex(Held,"SIGNATURE_INVENTORY"):
            host.inventory(dict(data,receiptKeys={"/etc/ouf/keys/udp.der":"00"}))
        with self.assertRaisesRegex(Held,"SIGNATURE_INVENTORY"):
            host.inventory({k:v for k,v in data.items() if k != "receiptKeys"})
        with self.assertRaisesRegex(Held,"SIGNATURE_INVENTORY"):
            host.inventory(dict(data,catalogue={k:v for k,v in data["catalogue"].items() if k!="generation"}))
        data["machine"]["iamKind"] = "keycloak-ouf"
        with self.assertRaises(Held):
            host.inventory(data)

    def test_pending_resume_never_reenters_capture(self):
        host.RESUME.touch()
        with patch.object(cli,"locked"), patch.object(host,"resume") as resume, patch.object(cli,"save_site") as save:
            cli.run(["salva"])
            resume.assert_called_once()
            save.assert_not_called()

    def test_every_retained_cipher_checked(self):
        for i in range(3):
            self.folder(str(i).zfill(20))
        with patch.object(cold,"verify_archives") as verify:
            cli.integrity({},5)
            self.assertEqual(verify.call_count,3)

    def test_schedule_with_runner_checks_enabled_units(self):
        from scripts.a5 import destinazione, services
        self.use(patch.object(cli,"CONFIG",self.root/"profilo.json"))
        self.use(patch.object(cli,"custody"))
        self.use(patch.object(cli,"digest_file",return_value=self.pin))
        self.use(patch.object(cli,"cipher"))
        self.use(patch.object(cli,"config",side_effect=cli.read_json))
        systemd = (b"ActiveState=active\nSubState=waiting\nResult=success\nUnitFileState=enabled\n")
        self.use(patch.object(cli.subprocess,"run",
                              return_value=cli.subprocess.CompletedProcess([],0,stdout=systemd)))
        units = self.use(patch.object(services,"install_units"))
        system = self.use(patch.object(services,"run",return_value="enabled"))
        # Keep the real state check. A double hid a unit type it refused.
        enabled = self.use(patch.object(services,"enabled",wraps=services.enabled))
        cfg = dict(runner=dict(archive="runner.tgz"),backupRecipient="age1"+"x"*58)
        destinazione.install_backup(dict(generation="test"),cfg)
        enabled.assert_called_once_with(cli.NAME+"-riaccendi.path")
        system.assert_any_call("systemctl", "disable", "--now", cli.NAME+".timer", cli.NAME+"-controllo.timer")
        self.assertIn(Path("/usr/local/sbin/ouf-copia"), units.call_args.args[0])
        enabled.reset_mock()
        cfg["backupNightly"] = True
        destinazione.install_backup(dict(generation="test"),cfg)
        self.assertIn(host.UNITS/(cli.NAME+"-riaccendi.path"),units.call_args.args[0])
        self.assertEqual([x.args[0] for x in enabled.call_args_list],
                         [cli.NAME+"-riaccendi.path",cli.NAME+".timer",cli.NAME+"-controllo.timer"])
        from scripts.a5 import diagnostics
        for path in units.call_args.args[0]:
            if path.parent == host.UNITS:
                self.assertRegex(path.name,"^"+diagnostics.UNIT_NAME+"$")
        enabled.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            destinazione.install_backup(dict(generation="test"),cfg)

    @unittest.skipIf(os.name == "posix" and os.geteuid() != 0, "Serve root per verificare proprietà e permessi dei file")
    def test_notice_survives(self):
        host.notice(self.root/"notice",True)
        self.assertIn("ripristina", (self.root/"notice").read_text())
        self.assertNotIn("rilancia", (self.root/"notice").read_text())
        host.notice(self.root/"notice",False)
        self.assertFalse((self.root/"notice").exists())

    def test_revocation_does_not_hold_wake(self):
        from tools.site_health import site
        policy = self.root/"journal/policy/status.json"
        policy.parent.mkdir(parents=True)
        self.use(patch.object(host,"current_boot",return_value="boot"))
        def command(*args, **kwargs):
            if "ouf-permessi-csv.service" in args:
                cli.save(policy, dict(state="REVIEW", reason="Permesso tecnico revocato o identità di servizio diversa"))
                raise TimeoutError
            return "ActiveState=active"
        cli.save(host.RESUME, [host.BOOT,"ouf-permessi-csv.service","ouf-guardian.timer"])
        with patch.object(host, "command", side_effect=command) as run, \
                patch.object(host.time,"sleep", side_effect=AssertionError("retry")):
            with self.assertRaises(host.IncompleteCoverage):
                host.restart_until_ready((1,2))
            self.assertEqual(cli.read_json(host.RESUME)["pending"],["ouf-permessi-csv.service"])
            run.side_effect = None
            run.return_value = "ActiveState=active"
            host.restart_until_ready((1,2))
        self.assertFalse(host.RESUME.exists())
        self.assertEqual(sum("/usr/local/sbin/ouf-accendi" in c.args for c in run.call_args_list),1)
        self.assertEqual(cli.read_json(policy)["state"], "REVIEW")
        self.assertIn("revocato", site.permissions(self.root).cause)
        self.assertEqual(sum("ouf-guardian.timer" in call.args and "start" in call.args for call in run.call_args_list), 1)

    def test_pc_identity_before_delivery(self):
        from scripts.a5 import consegna
        identity = self.root/"identity"
        identity.touch()
        kit = self.root/"kit"
        kit.mkdir()
        cli.save(kit/"servizi.json",dict(backupRecipient="age1"+"x"*58))
        args = ["verifica-prelievo", str(kit), str(identity)]
        with patch.object(consegna,"build"), patch.object(cli.subprocess,"check_output") as derive, \
                patch.object(cli.transfer,"ssh",side_effect=AssertionError):
            derive.return_value = b"age1"+b"y"*58+b"\n"
            self.assertEqual(cli.main(args),2)
            derive.return_value = b"age1"+b"x"*58+b"\n"
            self.assertEqual(cli.main(args),0)
            self.assertEqual(derive.call_args.args[0][:2], ["age-keygen","-y"])

    @unittest.skipIf(os.name == "posix" and os.geteuid() != 0, "Serve root per verificare proprietà e permessi dei file")
    def test_finished_cleanup_needs_no_media(self):
        machine = self.pin
        self.use(patch.multiple(host, ISSUE=self.root/"issue", NOTICE=self.root/"motd"))
        for path in (host.ISSUE,host.NOTICE):
            host.notice(path,True)
        cli.save(host.JOURNAL,dict(binding=[self.pin,machine,[]],finished=True,pending=None))
        with patch.object(host,"digest_file",return_value=machine), patch.object(cold,"opened") as opened:
            with self.assertRaises(Held):
                host.cleanup_finished("f"*64)
            self.assertTrue(host.ISSUE.exists())
            self.assertTrue(host.cleanup_finished(self.pin))
            self.assertFalse(host.ISSUE.exists() or host.NOTICE.exists())
            opened.assert_not_called()

    def test_production_reader_required_before_verified(self):
        from scripts.a5 import lettura
        from tools.site_profile import ontopia_refresh as refresh
        from tools.site_profile import ontopia_check
        batch = dict(ontopia=dict(policy=dict(weekly={}, manifestSha256=self.pin),tenant="test"),receipts={})
        service = dict(semanticService="semantic",runner=dict(archive="runner.tgz"))
        active = dict(manifestSha256=self.pin,frameGeneration=0,baseEpoch=1,frame="frame",
                      commit="a"*40,labelsSha256=self.pin,licenseSha256=self.pin)
        self.use(patch.object(refresh.ontopia,"weekly"))
        self.use(patch.object(refresh.Update,"read",return_value=dict(active=active,previous=None,reason="OK")))
        reader = self.use(patch.object(lettura,"service"))
        self.use(patch.object(ontopia_check,"publication",side_effect=TimeoutError))
        with self.assertRaises(TimeoutError):
            host.mirror(self.root,batch,service,verify=True)
        reader.return_value.__exit__.assert_called_once()

    def test_install_power_cut_reuses_pinned_kit(self):
        from scripts.a5 import ripresa, services
        kit = self.root/"kit"
        kit.mkdir()
        (kit/"SHA256SUMS").write_bytes(b"fixture")
        (kit/"installa.sh").write_bytes(b"launcher")
        machine = self.root/"id"
        machine.write_bytes(b"machine")
        self.use(patch.multiple(ripresa,MACHINE=machine,MARKER=host.RESUME))
        self.use(patch.object(ripresa,"trusted"))
        self.use(patch.object(services,"install_units"))
        self.use(patch.object(services,"run",return_value="enabled"))
        self.use(patch("tools.platform_restart.profile.sync_dir"))
        pin = ripresa.digest(kit/"SHA256SUMS")
        ripresa.arm("INSTALL",kit,pin,"a"*40,launcher=ripresa.digest(kit/"installa.sh"))
        row = cli.read_json(host.RESUME)
        launch = self.use(patch.object(ripresa.subprocess,"call",side_effect=[75,0]))
        with self.assertRaises(cli.SiteHeld):
            ripresa.arm("INSTALL",kit,pin,"b"*40,launcher=row["launcher"])
        for key in ("pin","machine","launcher"):
            with self.assertRaises(ValueError):
                ripresa.dispatch(dict(row,**{key:"f"*64}))
        launch.assert_not_called()
        for result in (75,0):
            self.assertEqual(ripresa.dispatch(row),result)
        self.assertEqual(launch.call_args.kwargs["cwd"],kit)
        ripresa.transition(host.RESUME,"IDLE")
        self.assertFalse(host.RESUME.exists())

    def test_real_ssh_recipients(self):
        from scripts.a5 import consegna
        if not cli.shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen assente")
        kit = self.root/"kit"
        kit.mkdir()
        a, b = self.root/"a", self.root/"b"
        for key in (a,b):
            cli.subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],
                               timeout=15,check=True,capture_output=True)
        cli.save(kit/"servizi.json",dict(backupRecipient=a.with_suffix(".pub").read_text().strip()))
        with patch.object(consegna,"build"), patch.object(cli.transfer,"ssh",side_effect=AssertionError):
            cli.verify_recipient(kit,a,"age-keygen")
            with self.assertRaisesRegex(Held,"RECIPIENT_MISMATCH"):
                cli.verify_recipient(kit,b,"age-keygen")

    def test_safe_failure_from_start_receipt(self):
        for raw, reason in [(b"FERMO GENERATION_CID_DRIFT dettagli privati","GENERATION_CID_DRIFT"),
                (b'{"status":"HELD","reason":"READINESS_NOT_UP","container":"demo-udp","details":"private"}',
                 "READINESS_NOT_UP demo-udp")]:
            with patch.object(host.subprocess,"run",return_value=SimpleNamespace(returncode=1,stdout=raw)), \
                    self.assertRaises(host.WakeFailure) as result:
                host.command("/usr/local/sbin/ouf-accendi")
            self.assertEqual(str(result.exception),reason)

    def test_boot_dispatcher(self):
        unit = cli.units(Path("/opt/test"))[host.UNITS/(cli.NAME+"-ripresa.service")]
        self.assertIn(b"ripresa.py", unit)
        self.assertNotIn(b" scarta", unit)
        self.assertIn(b"TimeoutStartSec=infinity", unit)

    def test_closed_before_verification(self):
        calls = self.use(patch.object(host,"command"))
        self.use(patch.object(host,"read_json",return_value={}))
        self.use(patch.object(host,"storage_identity"))
        self.use(patch.object(machine,"runtime_args",return_value=["runtime"]))
        self.use(patch.object(Path,"symlink_to"))
        self.use(patch.object(Path,"is_symlink",return_value=True))
        self.use(patch.object(os,"readlink",return_value=host.BOOT))
        host.activate(dict(paths=dict(root="test",bundle="bundle")),self.info["enabled"])
        self.assertFalse(any("enable" in c.args for c in calls.call_args_list))

    def folder(self,name):
        path = self.root/name
        path.mkdir()
        for item in ["manifest.json","host-files.age","docker-inventory.age"]:
            (path/item).write_bytes(b"x")
        return path

    def test_public_pin_is_not_proof(self):
        folder = self.folder("0"*20)
        doc = dict(openingSha256=sha(self.pin.encode()))
        with patch.object(cold,"manifest",return_value=doc):
            with self.assertRaises(Held):
                cli.acknowledge(folder.name,self.pin,"0"*64)
            self.assertFalse(cli.ACK.exists())
            cli.acknowledge(folder.name,self.pin,self.pin)
            self.assertEqual(cli.read_json(cli.ACK)["folder"],folder.name)

    def test_no_opening_no_retirement(self):
        first = self.folder("0"*20)
        cli.publish(self.folder(".in-corso"),dict(keep=1))
        self.assertTrue(first.exists())
        with patch.object(cold,"verify_archives"), self.assertRaisesRegex(Held,"OFFHOST_OVERDUE"):
            cli.monitor()

    def test_no_plain_archive(self):
        data = dict(paths=["/srv/site"],run="test",origin=self.pin,opening=self.pin)
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w") as archive:
            archive.addfile(tarfile.TarInfo("srv/site"))
        files = [canonical(data),raw.getvalue()]
        doc = dict(data, openingSha256=sha(self.pin.encode()), archives={name:dict(plainBytes=len(body),plainSha256=sha(body),
                   counts=dict(roots=1)) for name,body in zip(cold.FAMILIES,files)})
        def process(*args,**kwargs):
            child = Mock(stdout=io.BytesIO(files.pop(0)))
            child.wait.return_value = 0
            return context(child)
        @contextmanager
        def context(child):
            yield child
        self.use(patch.object(cold,"manifest",return_value=doc))
        self.use(patch.object(cold,"valid_cipher"))
        self.use(patch.object(cold.subprocess,"Popen",process))
        with cold.opened(self.root,self.pin,None,work=self.root):
            self.assertEqual(list(self.root.iterdir()),[])

    def test_incompatible_before_journal(self):
        self.use(patch.object(host,"inventory"))
        self.use(patch.object(host,"digest_file",return_value=self.pin))
        self.use(patch.object(machine,"runtime"))
        begin = self.use(patch.object(cold,"begin",side_effect=AssertionError("journal")))
        self.use(patch.object(host,"revision",create=True,return_value="a"*40))
        with self.assertRaisesRegex(Held,"REVISION"):
            host.restore(dict(generation="test",paths=[],revision="b"*40),None,self.pin,None)
        begin.assert_not_called()

    def test_partial_retirement(self):
        protected = self.folder("0"*20)
        cli.save(cli.ACK,dict(folder=protected.name,pin=digest_file(protected/"manifest.json")))
        old = self.folder("1".zfill(20))
        def crash(path):
            (path/"host-files.age").unlink()
            raise TimeoutError
        with patch.object(cli.shutil,"rmtree",crash), self.assertRaises(TimeoutError):
            cli.publish(self.folder(".in-corso"),dict(keep=1))
        self.assertNotIn(old.name,cli.list_runs())
        for i in range(4):
            cli.discard_partial()
            path = self.folder(".in-corso")
            os.utime(path/"manifest.json",(10000000000+i,)*2)
            cli.publish(path,dict(keep=1))
        self.assertIn(protected.name,cli.list_runs())
        self.assertEqual(len(cli.list_runs()),2)

    @unittest.skipIf(os.name == "posix" and os.geteuid() != 0, "Serve root per verificare proprietà e permessi dei file")
    def test_gate_persists_until_open(self):
        rules = self.root/"rules"
        drop = host.UNITS/"docker.service.d/90-ouf-ripristino.conf"
        self.use(patch.object(host,"RULES",rules))
        self.use(patch.object(host,"read_json",return_value=dict(gatewayPort=443,iamPort=8443,
                                    access=dict(iamKind="keycloak-ouf"),recovery={})))
        with patch.object(host,"command") as run:
            for _ in range(2):
                host.ingress(self.root,True)
                self.assertIn("ExecStartPre",drop.read_text())
                self.assertIn("prerouting",rules.read_text())
                self.assertIn("8443",rules.read_text())
            host.ingress(self.root,False)
            self.assertFalse(drop.exists())
            self.assertFalse(rules.exists())
            self.assertIn("destroy table",run.call_args.args[1])

    def test_files_before_stamp(self):
        path = self.folder("0"*20)
        with patch.object(cli.os,"fsync",side_effect=OSError), self.assertRaises(OSError):
            cli.pc_archive(self.root,path,digest_file(path/"manifest.json"))
        self.assertFalse((path/"verificata.sha256").exists())

    def test_busy_hourly_deferred(self):
        with patch.object(cli,"locked",side_effect=BlockingIOError):
            for _ in range(2):
                self.assertEqual(cli.main(["controlla"]),75)
        unit = cli.units(Path("/opt/test"))[host.UNITS/(cli.NAME+"-controllo.service")]
        self.assertNotIn(b"OnFailure",unit)

    def test_daily_check(self):
        path = self.folder("0"*20)
        verify = self.use(patch.object(cold,"verify_archives"))
        cli.integrity({},5)
        cli.integrity({},3605)
        self.assertEqual(verify.call_count,1)
        cli.integrity({},86405)
        self.assertEqual(verify.call_count,2)
        (path/"manifest.json").write_bytes(b"y")
        cli.integrity({},86406)
        self.assertEqual(verify.call_count,3)

    def test_same_size_corruption(self):
        now = 300000
        path = self.folder(f"{now*1000000:020d}")
        cli.save(cli.ACK,dict(folder=path.name,pin=digest_file(path/"manifest.json"),when=now,captured=now))
        doc = dict(archives={k:dict(cipherBytes=1,cipherSha256=sha(b"x")) for k in cold.FAMILIES})
        self.use(patch.object(cold,"manifest",return_value=doc))
        self.use(patch.object(cli.time,"time",return_value=now))
        (path/"host-files.age").write_bytes(b"y")
        with self.assertRaisesRegex(Held,"CIPHER_MISMATCH"):
            cli.monitor()
        self.assertFalse(cli.read_json(self.root/"integrita.json")["ok"])

    def test_actual_mirror_bytes(self):
        from tools.site_profile import ontopia_refresh as refresh
        def snapshot(parent, byte):
            path = self.root/parent/"temp"
            path.mkdir(parents=True)
            (path/"manifest.json").write_bytes(canonical(dict(commit="b"*40,formatVersion=2,
                topConceptLinksPreserved=True,files={"x":"y"},artifactSha256=sha(byte),closureSha256=sha(byte))))
            for name in ("resources.json","closure.json","LICENSE"):
                (path/name).write_bytes(byte)
            item = refresh.ontopia.inventory(path)
            path.rename(path.parent/item["manifestSha256"])
            return item
        previous = snapshot("ontopia",b"1")
        active = snapshot("ontopia-updates",b"2")
        batch = dict(ontopia=dict(policy=dict(weekly={},manifestSha256=previous["manifestSha256"])))
        service = dict(semanticService="semantic",runner={})
        cli.save(self.root/"ontopia-updates/release.json",dict(service="semantic",local=False,
                 binding=refresh.contract.digest(batch["ontopia"]),active=active,previous=previous))
        with patch.object(refresh.ontopia,"weekly"):
            self.assertEqual(host.mirror(self.root,batch,service)["active"],active)
            release = self.root/"ontopia-updates/release.json"
            row = cli.read_json(release)
            candidate = snapshot("ontopia-updates",b"candidate")
            (self.root/"ontopia-updates"/candidate["manifestSha256"]/"resources.json").write_bytes(b"damaged")
            (self.root/"servizi/live").mkdir(parents=True)
            cli.save(self.root/"servizi/live/d213.json",batch)
            cli.save(self.root/"servizi.json",service)
            info = dict(self.info,generation="test",paths=[str(self.root)],catalogue=dict(mirror=dict(
                active=active,previous=previous)))
            with patch.object(host,"generation",return_value=self.root), patch.object(host,"command") as command:
                for reason in ("SWITCH","RETURN"):
                    cli.save(release,dict(row,reason=reason,candidate=dict(inventory=candidate)))
                    with self.assertRaises(host.MirrorBusy):
                        host.capture_locked({},self.root,info,(1,2))
                    with patch("tools.platform_restart.identity.maintenance_lock",side_effect=BlockingIOError), \
                            patch.object(host,"LOCK_WAIT",0), \
                            self.assertRaises(host.MirrorBusy):
                        host.stopped_copy({},self.root,info)
                command.assert_not_called()
            cli.save(release,row)
            (self.root/"ontopia-updates"/active["manifestSha256"]/"resources.json").write_bytes(b"3")
            with self.assertRaisesRegex(ValueError,"resources"):
                host.mirror(self.root,batch,service)

    def test_mounted_program_files_are_in_the_copy(self):
        from pathlib import PurePosixPath as Posix
        from tools.site_profile import foundation
        code = Path(foundation.__file__).resolve().parents[2]
        root = Posix("/srv/site")
        assets = Posix("/opt/site-deploy")/foundation.ASSETS.relative_to(code).as_posix()
        for target in foundation.LUA:
            self.assertTrue(host.covered(assets/Posix(target).name, root))
            self.assertFalse(host.covered(assets/Posix(target).name, Posix("/srv/other")))
        for path, expected in {"/srv/site/ca.pem":True, "/opt/ouf-a2/state":True, "/usr/bin/docker-proxy":True,
                               "/srv/site-2/ca.pem":False, "/etc/passwd":False, "/usr/bin/docker":False}.items():
            self.assertEqual(host.covered(Posix(path), root), expected, path)

    def test_copy_waits_for_short_maintenance(self):
        from contextlib import nullcontext
        tries = [BlockingIOError(), BlockingIOError(), nullcontext((1,2))]
        with patch("tools.platform_restart.identity.maintenance_lock",side_effect=tries) as lock, \
                patch.object(host.time,"sleep") as sleep, patch.object(host,"capture_locked",return_value="pin") as copy, \
                patch.object(host,"generation"), patch.object(host,"verify_site"):
            self.assertEqual(host.stopped_copy({},self.root,dict(generation="test")),"pin")
        self.assertEqual((lock.call_count,sleep.call_count),(3,2))
        self.assertEqual(copy.call_args.args[-1],(1,2))

    def test_slow_site_after_restart_keeps_the_copy(self):
        from contextlib import nullcontext
        slow = [TimeoutError(), host.subprocess.TimeoutExpired("docker",1), None]
        info = dict(generation="test")
        with patch("tools.platform_restart.identity.maintenance_lock",side_effect=lambda **kw: nullcontext((1,2))), \
                patch.object(host.time,"sleep") as sleep, patch.object(host,"capture_locked",return_value="pin") as copy, \
                patch.object(host,"generation"), patch.object(host,"verify_site",side_effect=slow) as verify:
            self.assertEqual(host.stopped_copy({},self.root,info),"pin")
            self.assertEqual((verify.call_count,sleep.call_count,copy.call_count),(3,2,1))
            # A real difference is not a wait, and a site that never answers is not a success.
            verify.side_effect = host.Held("CATALOGUE_DRIFT")
            with self.assertRaisesRegex(host.Held,"CATALOGUE_DRIFT"):
                host.stopped_copy({},self.root,info)
            verify.side_effect = TimeoutError
            with patch.object(host,"VERIFY_WAIT",0), self.assertRaises(TimeoutError):
                host.stopped_copy({},self.root,info)

    def test_gateway_is_read_in_small_pages_of_one_revision(self):
        import base64
        encoded = lambda text: base64.b64encode(text.encode()).decode()
        names = [f"/apisix/routes/{n:03d}" for n in range(252)]
        calls = []
        def etcd(*args, wait):
            options = dict(a.split("=",1) for a in args if a.startswith("--"))
            start, end = args[args.index("get")+1:args.index("get")+3]
            calls.append(options)
            found = [n for n in names if start <= n < end]
            page = found[:int(options["--limit"])]
            # A change during the reading is invisible at the first revision.
            return json.dumps(dict(header=dict(revision=7+len(calls)),count=len(found),more=len(found)>len(page),
                                   kvs=[dict(key=encoded(n),value=encoded("v"+n)) for n in page]))
        with patch.object(host,"command",side_effect=etcd):
            rows = host.gateway_rows("etcd")
        self.assertEqual(rows,{encoded(n):encoded("v"+n) for n in names})
        self.assertTrue(all(int(c["--limit"]) <= 16 for c in calls))
        self.assertNotIn("--rev",calls[0])
        self.assertEqual({c["--rev"] for c in calls[1:]},{"8"})
        row = dict(key=encoded(names[0]),value="")
        for broken in (dict(count=0), dict(count=2,kvs=[row]), dict(count=2,kvs=[row],more=True)):
            answer = json.dumps(dict(broken,header=dict(revision=1)))
            with self.subTest(broken), patch.object(host,"command",return_value=answer), \
                    self.assertRaisesRegex(host.Held,"GATEWAY_PARTIAL"):
                host.gateway_rows("etcd")

    def test_current_mirror(self):
        from tools.site_profile import ontopia_refresh as refresh
        info = dict(services=dict(semanticService="semantic",runner={}))
        batch = dict(ontopia=dict(policy=dict(weekly={})))
        with patch.object(refresh.ontopia,"weekly"), patch.object(refresh.Update,"read",
                side_effect=ValueError("resources")), self.assertRaisesRegex(ValueError,"resources"):
            host.mirror(self.root,batch,info["services"])

    def test_explicit_ids_and_conflict(self):
        names = dict(runnerAccount="worker",custodian="owner")
        cfg = dict(names, paths=dict(runner="worker-home",custodian="owner-home"))
        ids = dict(runner=[773,774],custodian=[1773,1774])
        missing = Mock(side_effect=KeyError)
        self.use(patch.dict(sys.modules, pwd=SimpleNamespace(getpwnam=missing,getpwuid=missing),
                            grp=SimpleNamespace(getgrnam=missing,getgrgid=lambda n: object() if n==1774 else missing())))
        run = self.use(patch.object(machine,"run"))
        with self.assertRaises(machine.Stop):
            machine.accounts(cfg,True,apply=True,expected=ids)
        run.assert_not_called()
        sys.modules["grp"].getgrgid = missing
        run.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            machine.accounts(cfg,True,apply=True,expected=ids)
        self.assertIn("774",run.call_args.args)

    def test_account_creation_after_interrupted_group(self):
        users, groups = {}, {}
        def lookup(rows, name):
            if name not in rows:
                raise KeyError
            return rows[name]
        pwd = SimpleNamespace(getpwnam=lambda k:lookup(users,k),getpwuid=lambda k:lookup(users,k))
        grp = SimpleNamespace(getgrnam=lambda k:lookup(groups,k),getgrgid=lambda k:lookup(groups,k))
        self.use(patch.dict(sys.modules,pwd=pwd,grp=grp))
        self.use(patch.object(os,"getgrouplist",create=True,side_effect=lambda n,g:[g]))
        self.use(patch.object(machine,"publish_directory",side_effect=lambda p,fn:p.mkdir()))
        self.use(patch.object(machine,"private_directory"))
        cfg = dict(runnerAccount="worker",custodian="owner",
                   paths=dict(runner=str(self.root/"worker"),custodian=str(self.root/"owner")))
        ids = dict(runner=[773,774],custodian=[1773,1774])
        def execute(tool,*args):
            name = args[-1]
            gid = int(args[args.index("--gid")+1])
            if tool == "groupadd":
                self.assertNotIn(gid,groups)
                groups[name] = groups[gid] = SimpleNamespace(gr_gid=gid,gr_name=name)
                if name == "worker":
                    raise InterruptedError
            else:
                uid = int(args[args.index("--uid")+1])
                users[name] = users[uid] = SimpleNamespace(pw_name=name,pw_uid=uid,pw_gid=gid,
                    pw_dir=str(args[args.index("--home-dir")+1]),pw_shell=args[args.index("--shell")+1])
        self.use(patch.object(machine,"run",side_effect=execute))
        with self.assertRaises(InterruptedError):
            machine.accounts(cfg,True,apply=True,expected=ids)
        self.assertEqual(machine.accounts(cfg,True,apply=True,expected=ids),ids)
        self.assertEqual(machine.accounts(cfg,True),ids)

    def test_services_reuse_original_plan_on_new_machine(self):
        from scripts.a5 import services
        c = dict(generation="test",paths=dict(root="site",bundle="bundle"))
        origin = "a"*64
        plan = machine.seed.digest(machine.seed.canonical([origin,c]))
        state = dict(plan=plan,done=dict.fromkeys(machine.STEPS,True),pending=None)
        receipt = dict(binding=[self.pin,sha(b"new"),[]],finished=True,transfer=dict(origin=origin,plan=plan))
        marker = self.root/"state"
        marker.touch()
        host.JOURNAL.touch()
        self.use(patch.multiple(machine,STATE=marker,RESTORE=host.JOURNAL))
        self.use(patch.object(machine,"validate"))
        self.use(patch.object(machine.seed,"private_record",side_effect=lambda p:state if p == marker else receipt))
        owner = SimpleNamespace(c=c)
        with patch.object(Path,"read_bytes",return_value=b"new"):
            services.Host.machine(owner)
            self.assertEqual(owner.owner,plan)
            self.assertEqual(owner.machine_done,state["done"])
        with patch.object(Path,"read_bytes",return_value=b"third"), self.assertRaises(machine.Stop):
            services.Host.machine(owner)

    def test_verified_transfer(self):
        c = dict(generation="test")
        old, new = "b"*64,"c"*64
        plan = machine.seed.digest(machine.seed.canonical([old,c]))
        receipt = dict(binding=[self.pin,new,[]],finished=True,transfer=dict(origin=old,plan=plan))
        self.use(patch.object(machine.seed,"private_record",return_value=receipt))
        self.use(patch.object(machine,"RESTORE",host.JOURNAL,create=True))
        host.JOURNAL.touch()
        self.assertEqual(machine.plan_origin(c,new,dict(plan=plan)),old)
        with self.assertRaises(machine.Stop):
            machine.plan_origin(c,"d"*64,dict(plan=plan))
        receipt["finished"] = False
        with self.assertRaises(machine.Stop):
            machine.plan_origin(c,new,dict(plan=plan))
