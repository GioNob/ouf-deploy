"""D-238. Solo file sintetici e doppi, nessun accesso a servizi o motori."""
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE)]
import controlla_supporto as audit
import custode_macchina as custode
import macchina_guest as guest
import prova_macchina as bench
import test_prova_macchina as fixture
from scripts.a5 import consegna, destinazione, endpoints, ingresso, lettura, machine, ripresa, services
from tools.module_release import postgres
from tools.site_profile import access

PIN = "a"*64


class Lab(unittest.TestCase):
    def test_java_options_are_not_an_exception(self):
        opts = b"Picked up JAVA_TOOL_OPTIONS: -XX:+ExitOnOutOfMemoryError -XX:OnOutOfMemoryError=ERROR\n"
        with patch.object(guest.sp, "run", return_value=SimpleNamespace(stdout=opts)) as logs:
            self.assertEqual(guest.stopped("x"), ["Servizio terminato"])
            logs.return_value.stdout += b"Caused by: java.lang.OutOfMemoryError: PRIVATE"
            self.assertEqual(guest.stopped("x"), ["OutOfMemoryError"])

    def test_guardian_and_profile_failures_are_visible_without_values(self):
        row = guest.diagnostics([])
        row.update(riavvio=[dict(reason="PROFILE_HASH_CHANGED", path="private")],
                   guardiano=[dict(reason="BOOT_UNCONFIRMED", role="private")],
                   unita={"ouf-certificati@udp.service": dict(Result="exit-code", Environment="private")})
        shown = bench.diagnosis(json.dumps(row))
        self.assertEqual(shown["riavvio"], [dict(reason="PROFILE_HASH_CHANGED")])
        self.assertEqual(shown["guardiano"], [dict(reason="BOOT_UNCONFIRMED")])
        self.assertIn("ouf-certificati@udp.service", shown["unita"])
        self.assertNotIn("private", json.dumps(shown))

    def test_failed_service_still_fails_systemd_check(self):
        with patch.object(guest, "run", side_effect=["running", "active", "ouf-platform-start.service failed"]), \
                patch.object(guest, "inventory") as inventory:
            self.assertEqual(guest.check(False, True, self.work, "-"), 20)
            inventory.assert_not_called()

    def test_recurring_jobs_do_not_hide_a_complete_boot(self):
        for state, target, done in (("starting","active",True), ("running","active",True),
                                    ("starting","inactive",False), ("degraded","active",False)):
            with self.subTest(state=state, target=target), \
                    patch.object(guest, "run", side_effect=[state, target, ""]), \
                    patch.object(guest, "inventory", side_effect=ValueError):
                # 21 is the next check: the boot itself has been accepted.
                self.assertEqual(guest.check(False, True, self.work, "-"), 21 if done else 20)

    def test_failed_boot_closed_diagnosis_both_sides(self):
        draft = self.work/"servizi/draft"
        draft.mkdir(parents=True)
        (draft/"d213.json").write_text(json.dumps(dict(recovery=dict(services=dict(ingestion=dict(name="private"))))))
        (self.work/"journal").mkdir()
        (self.work/"journal/servizi.json").write_bytes(b'{"done":')
        end = "2027-01-01T06:26:40.123456789Z"
        def command(args, **kw):
            self.assertNotIn("Env", str(args))
            if args[0] == "systemctl":
                raw = ("Id=ouf-platform-start.service\nActiveState=failed\nSubState=failed\n"
                       "Result=start-limit-hit\nNRestarts=7\nExecMainStatus=2\nEnvironment=PRIVATE\n"
                       "\nId=ouf-guardian.timer\nActiveState=active\nSubState=waiting\nResult=success")
            elif args[0] == "journalctl":
                code = "GATE_HELD" if "ouf-platform-start.service" in args else "DOCKER_TIMEOUT"
                raw = 'PRIVATE\n'+json.dumps(dict(reason=code, role="udp", message="PRIVATE",
                                                gateReason="PID1_COMMAND_MISMATCH"))
            elif args[1] == "ps":
                raw = "private exited"
            elif args[1] == "inspect":
                raw = "/private 137 "+end
            else:
                raise subprocess.TimeoutExpired(args, 1)
            return SimpleNamespace(stdout=raw.encode(), returncode=0)
        with patch.object(guest.sp, "run", side_effect=command), patch("builtins.print") as output:
            guest.diagnose(self.work)
        raw = output.call_args.args[0]
        self.assertNotIn("PRIVATE", raw)
        row = json.loads(raw)
        shown = bench.diagnosis(raw)
        unit = shown["unita"]["ouf-platform-start.service"]
        self.assertEqual(unit, dict(ActiveState="failed", SubState="failed", Result="start-limit-hit",
                                    NRestarts=7, ExecMainStatus=2))
        self.assertEqual(shown["uscite"]["ingestion"], dict(ExitCode=137, FinishedAt=end))
        self.assertEqual(shown["riavvio"][-1]["gateReason"], "PID1_COMMAND_MISMATCH")
        self.assertEqual(shown["guardiano"][-1]["reason"], "DOCKER_TIMEOUT")
        for field in ("unita", "uscite", "riavvio", "guardiano"):
            self.assertIn(field, row)
        poisoned = raw.replace("failed", "PRIVATE").replace(end, "PRIVATE").replace("DOCKER_TIMEOUT", "PRIVATE")
        self.assertNotIn("PRIVATE", json.dumps(bench.diagnosis(poisoned)))

    def test_silent_restart_reaches_the_diagnosis(self):
        profile, state = self.work/"profile.json", self.work/"guardian.json"
        profile.write_text(json.dumps(dict(generation=dict(roles=dict(udp="private-udp", iam="private-iam")))))
        state.write_text(json.dumps(dict(services={"private-udp":dict(count=1), "private-iam":dict(count=0)})))
        with patch.object(guest, "PROFILE", profile), patch.object(guest, "GUARDIAN", state), \
             patch.object(guest, "observation", return_value=""):
            data = guest.service_diagnosis()
        self.assertEqual(data["guardiano"], [dict(role="udp", reason="SERVICE_RESTARTED")])

    def test_synthetic_dns_serves_the_uplink_outside_the_guest_resolver(self):
        cfg = dict(dnsName="vm.test", domain="api.test", iamHost="iam.test", address="10.0.2.15/24")
        seed = machine.seed
        # Il controllo introdotto da c5accceb non consulta /etc/hosts.
        with patch.object(seed, "dns_servers", return_value=[]), self.assertRaisesRegex(seed.Held, "SEED_DNS"):
            seed.site_dns(cfg, "10.0.2.15", "eth0")
        seen = []
        def exchange(server, query, until):
            seen.append(query[12:-4])
            return guest.dns_answer(cfg, query)
        with patch.object(seed, "dns_servers", return_value=[None]), patch.object(seed, "dns_exchange", exchange):
            seed.site_dns(cfg, "10.0.2.15", "eth0")
            self.assertEqual(len(set(seen)), 3)
            with self.assertRaises(seed.Held):
                seed.site_dns(cfg, "10.0.2.16", "eth0")
        with self.assertRaises(ValueError):
            guest.dns_answer(dict(cfg, domain="example.org"), b"")

    def test_guest_dns_isolated_and_reused(self):
        cfg = dict(dnsName="vm.test", domain="api.test", iamHost="iam.test", address="10.0.2.15/24")
        def command(*args):
            if args[:4] == ("ip", "-j", "-4", "addr"):
                return json.dumps([dict(ifname="ens3", addr_info=[dict(local="10.0.2.15")])])
        statuses = [SimpleNamespace(returncode=rc) for rc in (3, 0, 0, 0)]
        with patch.object(guest, "run", side_effect=command) as issued, patch.object(guest.shutil, "which", return_value=True), \
                patch.object(guest.sp, "run", side_effect=statuses) as checked:
            guest.lab_dns(cfg)
            guest.lab_dns(cfg)
        servers = [call.args for call in issued.call_args_list if call.args[0] == "systemd-run"]
        self.assertEqual(len(servers), 1)
        self.assertIn("--property=NetworkNamespacePath=/run/netns/banco", servers[0])
        self.assertEqual(checked.call_args.args[0], ["resolvectl", "dns", "ens3", "192.0.2.2"])

    def test_lab_session_checks_identity_without_a_clock_sample(self):
        identity = "0"*12+"4"+"0"*3+"8"+"0"*15
        cfg = dict(dnsName="banco.vm.test")
        params = dict(runner=False, ambiente="laboratorio", custode="laboratorio")
        (self.work/"SHA256SUMS").write_bytes(b"x")
        pin = hashlib.sha256(b"x").hexdigest()
        with patch.object(guest, "MEDIA", self.work), patch.object(guest, "read", side_effect=lambda p:
                    params if p.name == "parametri.json" else cfg), \
                patch.object(guest.Path, "read_text", return_value=identity), \
                patch.object(guest.os, "uname", return_value=Mock(nodename="banco.vm.test"), create=True), \
                patch.object(guest.time, "clock_settime", create=True) as moved, \
                patch.object(guest.os, "replace") as saved:
            guest.lab_session(identity, pin)
            with self.assertRaises(ValueError):
                guest.lab_session(identity, "f"*64)
            moved.assert_not_called()
            saved.assert_not_called()

    def test_dns_setup_failure_is_visible_before_the_first_journal(self):
        cfg = dict(paths=dict(bundle=str(self.work/"packages")))
        with patch.object(guest, "LAB", self.work), patch.object(guest, "LOG", self.work/"log"), \
                patch.object(guest, "mount"), patch.object(guest.os, "umask"), patch.object(guest, "lab_session"), \
                patch.object(guest, "read", return_value=cfg), \
                patch.object(guest, "lab_dns", side_effect=FileNotFoundError("/privato")):
            self.assertEqual(guest.install(False, "-", identity="test"), 2)
            line = guest.LOG.read_text()
        self.assertNotIn("privato", line)
        self.assertIn("DNS", bench.diagnosis(json.dumps(guest.diagnostics([line.strip()])))["motivo"])

    def test_late_failure_not_reported_as_installed(self):
        journal = self.work/"journal"
        journal.mkdir()
        (journal/"servizi.json").write_text(json.dumps(dict(done=dict(avvio=True), pending="salute")))
        log = self.work/"log"
        log.write_text(services.diagnostics.stop("salute", PermissionError()), encoding="utf-8")
        with patch.object(guest, "LOG", log), patch("builtins.print") as output:
            guest.diagnose(self.work)
        shown = bench.diagnosis(output.call_args.args[0])
        self.assertEqual(shown["fase"], "salute")
        self.assertEqual(shown["motivo"], "Permessi insufficienti")

    def test_docker_installer_stop_uses_only_fixed_reason_and_line(self):
        host = object.__new__(machine.Host)
        host.c, host.progress = {}, {}
        args = ["/bin/bash", "install-docker.sh", "--local"]
        result = subprocess.CompletedProcess(args, 1, b"", b"/privato\nOUF_DOCKER 103\n")
        with patch.object(machine, "runtime_args", return_value=args), patch.object(subprocess, "run", return_value=result):
            with self.assertRaises(machine.Stop) as caught:
                host.execute("docker")
        line = services.diagnostics.stop("docker", caught.exception)
        self.assertIn("install-docker.sh:103", line)
        self.assertNotIn("privato", line)
        self.assertIn("Punto install-docker.sh:103", bench.diagnosis(json.dumps(guest.diagnostics([line])))["giornale"])

    def test_real_machine_child_and_private_output(self):
        with self.assertRaises(machine.Stop) as caught:
            destinazione.prepare(Path(machine.__file__), self.work/"privato", 30)
        self.assertRegex(caught.exception.refused, r"machine\.py:[0-9]+")
        self.assertNotIn("privato", str(caught.exception))
        bad = b"/private/error\nPunto /private/name:1\n"
        with self.assertRaises(machine.Stop) as caught:
            services.diagnostics.check_child(subprocess.CompletedProcess([], 2, bad, bad))
        self.assertNotIn("private", str(caught.exception))

    def test_machine_failure_omits_the_package_and_path(self):
        try:
            machine.packages(dict(packages={"segreto":dict(version="segreto")}), self.work, {})
        except machine.Stop as exc:
            result = services.diagnostics.stop("macchina", exc)
        self.assertIn("Pacchetto Debian assente o diverso dalla distinta", result)
        self.assertNotIn("segreto", result)

    def test_child_stop_survives_both_ci_filters(self):
        d = services.diagnostics
        for program, rc, error, expected in (
                ("machine.py", 2, machine.seed.Held("SEED_DNS_UNAVAILABLE"), "SEED_DNS_UNAVAILABLE"),
                ("services.py", 75, TimeoutError("TLS_INITIAL_PENDING"), "TLS_INITIAL_PENDING"),
                ("services.py", 2, PermissionError("/root/privato"), "Permessi insufficienti")):
            try:
                raise error
            except Exception as exc:
                line = d.stop("prepara", exc, wait=rc == 75)
                point = d.position(exc)
            result = subprocess.CompletedProcess([program], rc, b"/root/privato", (line+"\n/root/privato").encode())
            try:
                d.check_child(result)
            except (machine.Stop, TimeoutError) as fault:
                self.assertEqual(d.transient(fault), rc == 75)
                outer = d.stop("consegna", fault, wait=rc == 75)
            else:
                self.fail("fermata persa")
            data = guest.diagnostics([outer])
            shown = bench.diagnosis(json.dumps(data))
            self.assertIn(expected, shown["motivo"])
            self.assertIn("Punto "+point, shown["giornale"])
            self.assertNotIn("privato", outer + json.dumps(data))
            self.assertNotIn("privato", json.dumps(bench.diagnosis(json.dumps(dict(data, detail="/root/privato")))))

    def setUp(self):
        self.enterContext(patch.object(os, "fchown", create=True))
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_offline_catalog_report_after_every_boot(self):
        vm = fixture.Fake()
        banco = bench.Bench(self.work, "qemu", {"qemu": vm.engine})
        (self.work/"macchina.json").write_text(json.dumps(dict(dnsName="host.example.test", address="10.0.2.15/24",
                                                               paths=dict(root="/srv/demo"), meaningVerification=True)))
        banco.create(bench.parser().parse_args(["crea","--consegna",str(self.work)]))
        self.assertEqual(banco.s["ram"], 16384)
        for event in ("installa", "riavvia", "stacca"):
            banco.save(event=event)
            with patch.object(vm, "ssh", return_value=(0, PIN+" 12.5 attesa")):
                self.assertEqual(banco.verify(20), 0)
                self.assertEqual(bench.report(banco.s)["destinazioniCataloghi"], "attesa")
        for missing in ("", " falso"):
            with patch.object(vm, "ssh", return_value=(0, PIN+" 12.5"+missing)), self.assertRaises(ValueError):
                banco.verify(20)

    def test_synthetic_round_trip_and_vote_barrier(self):
        vm = fixture.Fake()
        banco = bench.Bench(self.work, "qemu", {"qemu": vm.engine})
        kit = self.work/"kit"
        kit.mkdir()
        (kit/"SHA256SUMS").write_bytes(b"synthetic")
        (kit/"macchina.json").write_text(json.dumps(dict(dnsName="host.example.test", address="10.0.2.15/24", custodian="laboratorio",
                                                           paths=dict(root="/srv/demo"))))
        def go(*args):
            command = bench.parser().parse_args(list(args))
            banco.save(command=command.command)
            return banco.execute(command)
        go("immagine")
        go("crea", "--consegna", str(kit), "--custode-sintetico")
        for stage in ("deposito", "materiali", "iam"):
            args = ("installa", "--stacca-durante", stage)
            with patch.object(vm, "ssh", return_value=(255, "APPROVATO iam "+PIN)):
                self.assertEqual(go(*args), 75)
                self.assertNotIn("votes", banco.s)
            vm.status = 75
            self.assertEqual(go(*args), 75)
            vm.status = 0
            self.assertEqual(go(*args), 0)
            with self.assertRaises(ValueError):
                go(*args)
        with self.assertRaises(ValueError):
            go("installa")
        self.assertEqual(set(custode.VOTES), bench.VOTES)
        for key in bench.VOTES:
            with patch.object(vm, "ssh", return_value=(75, "APPROVATO "+key+" "+PIN)):
                self.assertEqual(go("installa"), 75)
        go("installa")
        go("verifica")
        for event in ("riavvia", "riavvia", "stacca"):
            go(event)
            go("verifica")
        record = bench.report(banco.s)
        self.assertTrue(record["staccoVerificato"])
        self.assertEqual(record["tagli"], ["deposito","materiali","iam"])
        self.assertEqual(len(record["secondiDalBoot"]), 4)
        self.assertEqual(vm.events.count("cut"), 4)
        vm.digest = "b"*64
        with self.assertRaises(ValueError):
            go("verifica")

    def test_iam_cut_waits_for_running_keycloak(self):
        (self.work/"journal").mkdir()
        (self.work/"journal/servizi.json").write_text(json.dumps(dict(pending="iam")))
        (self.work/"servizi/draft").mkdir(parents=True)
        (self.work/"servizi/draft/d213.json").write_text(json.dumps(
            dict(recovery=dict(services=dict(iam=dict(name="lab-iam"))))))
        with patch.object(guest, "run", side_effect=["", PIN]) as ps:
            self.assertFalse(guest.effect(self.work, "iam"))
            ps.assert_not_called()
            (self.work/"servizi/keycloak.conf").touch()
            self.assertFalse(guest.effect(self.work, "iam"))
            self.assertTrue(guest.effect(self.work, "iam"))
            self.assertIn("name=^/lab-iam$", ps.call_args.args)

    def test_pending_alone_is_never_an_effect(self):
        for p in ("journal", "servizi/draft", "state"):
            (self.work/p).mkdir(parents=True)
        for phase, filename in (("deposito", "storage"), ("materiali", "m8-init")):
            (self.work/"journal/servizi.json").write_text(json.dumps(dict(pending=phase)))
            (self.work/"servizi/draft"/(filename+".json")).write_text(json.dumps(dict(root=str(self.work))))
            self.assertFalse(guest.effect(self.work, phase))
            if phase == "deposito":
                (self.work/"cid").write_text(PIN)
            else:
                (self.work/"generation").touch()
                self.assertFalse(guest.effect(self.work, phase))
                (self.work/"state/operations.db").touch()
            self.assertTrue(guest.effect(self.work, phase))

    def test_machine_and_site_guard(self):
        c = dict(iamKind="keycloak-ouf", dnsName="host.lab.test", domain="api.lab.test",
                 iamHost="id.lab.test", custodian="laboratorio")
        cfg = dict(runner=dict(mode="locale", ambiente="laboratorio", custode="laboratorio"))
        ident = uuid.uuid4()
        args = [ident.hex, str(ident), ident.hex, c["dnsName"], c, cfg]
        custode.guard(*args)
        params = dict(runner=False, ambiente="laboratorio", custode="laboratorio")
        custode.guard(*args, variant="laboratorio", params=params)
        with self.assertRaises(ValueError):
            custode.guard(*args, variant="produzione-locale", params=params)
        for change in (dict(runner=True), dict(ambiente="produzione"), dict(custode="mario_rossi")):
            with self.assertRaises(ValueError):
                custode.guard(*args, params=params | change)
        for index, value in enumerate([uuid.uuid4().hex, str(uuid.uuid4()), "other", "other",
                                       dict(c, domain="api.invalid"), dict(runner=dict(mode="github"))]):
            copy = args.copy()
            copy[index] = value
            with self.assertRaises(ValueError):
                custode.guard(*copy)

    def test_vote_binds_phase_source_and_digest(self):
        work = Path("/lab")
        msg = f"Verificare il piano A2 /lab/draft/a2.json e depositare {PIN} in /lab/a2-draft.sha256"
        name, source, pin = custode.request(msg, work, "a2")
        for line, stage in ((msg,"moduli"), (msg+"\n"+msg,"a2"), (msg.replace("in /lab","in /tmp"),"a2")):
            with self.assertRaises(ValueError):
                custode.request(line, work, stage)
        host = SimpleNamespace(work=work)
        files = {"module":{"action":"install"}}
        with patch.object(services, "run", return_value=json.dumps(dict(files=files, planSha256=PIN))):
            with self.assertRaises(ValueError):
                custode.calculate(host, name, source)
        actual = custode.digest(files)
        with patch.object(services, "run", return_value=json.dumps(dict(files=files, planSha256=actual))):
            self.assertEqual(custode.calculate(host, name, source), actual)
            with self.assertRaises(ValueError):
                custode.calculate(host, name, Path("/other"))
        host.work = self.work
        with patch.object(custode, "calculate", return_value=actual), patch.object(machine.seed, "sync_directory"):
            with self.assertRaises(ValueError):
                custode.approve(host, (name, source, pin))
            self.assertFalse(list(self.work.iterdir()))
            custode.approve(host, (name, source, actual))
            self.assertEqual((self.work/"a2-draft.sha256").read_text().strip(), actual)
            with self.assertRaises(FileExistsError):
                custode.approve(host, (name, source, actual))

    def test_iam_module_gateway_bootstrap_and_human(self):
        change = dict(additions=["città"])
        delta = dict(change, approvalSha256=custode.iam_digest(change))
        self.assertEqual(custode.iam_pin(PIN,[delta]), custode.digest(dict(plan=PIN,changes=[delta["approvalSha256"]])))
        with self.assertRaises(ValueError):
            custode.iam_pin(PIN, [dict(delta,additions=[])])
        host = SimpleNamespace(plan=PIN, created=self.work, work=self.work)
        module = dict(module="udp", version=1)
        for role, job, filename, record in (
            ("bootstrap","banche","apply.result",dict(parent=PIN, plans={})),
            ("gateway","gateway","gateway.plan",dict(stage="AVVIO")),
            ("apertura","apertura","gateway.plan",dict(stage="APERTO")),
            ("udp","udp","plan",dict(plan=module, planSha256=custode.digest(module), status="PLANNED"))):
            source = services.A2/"state"/custode.local_a2.number(PIN, job)/filename
            with patch.object(services, "private", return_value=record):
                self.assertEqual(custode.calculate(host, "rilascio-"+role, source),
                                 custode.digest(record.get("plan", record)))
        record["plan"]["version"] += 1
        with patch.object(services, "private", return_value=record), self.assertRaises(ValueError):
            custode.calculate(host, "rilascio-udp", source)
        target = self.work/"authorization.json"
        plan = dict(bundle={}, bundleSha256=custode.digest({}), proposals=[dict(arguments={},sha256=custode.digest({}))])
        batch = dict(access=dict(files={target.name:PIN}))
        host.state = {"done":{"banche":custode.digest(batch)}}
        with patch.object(services,"private",side_effect=[batch,plan]*3), patch.object(machine,"checked_file",return_value=PIN):
            pin = custode.calculate(host, "human-active", target)
            with patch.object(custode, "humans", side_effect=TimeoutError), self.assertRaises(TimeoutError):
                custode.approve(host, ("human-active", target, pin))
            self.assertFalse((self.work/"human-active.sha256").exists())
            plan["proposals"][0]["arguments"]["x"] = 1
            with self.assertRaises(ValueError):
                custode.calculate(host,"human-active",target)

    def test_clock_requires_kernel_sync_even_in_lab(self):
        for custodian in ("laboratorio", "other"):
            cfg = dict(custodian=custodian, dnsName="guest.lab.test")
            with patch.object(machine, "run", side_effect=["no", "yes"]), \
                    patch.object(machine.seed, "private_record", side_effect=AssertionError):
                with self.assertRaisesRegex(TimeoutError, "Attesa sincronizzazione orologio"):
                    machine.clock(cfg)
                machine.clock(cfg)

    def test_dns_and_control_required(self):
        c = dict(address="192.0.2.8/24",dnsName="b.test",domain="a.test",iamHost="i.test")
        a = dict(privateHost="p.test",privatePort=9443,exchangeHost="e.test",m8Host="m.test",m8Ip="192.0.2.4",
                 control=dict(container="control",port=8080,enabled=False))
        site = dict(access=a,domain=c["domain"],modules={})
        entries = consegna.local_hosts(c, site, dict(addresses=dict(gateway="192.0.2.3",
            public="192.0.2.5",iam="192.0.2.6")))
        self.assertIn(b"192.0.2.5 a.test\n",entries)
        self.assertIn(b"192.0.2.6 i.test\n",entries)
        self.assertIn(b"192.0.2.3 e.test\n",entries)
        key = "ouf.gateway.operations.summary"
        body = dict(uri="/internal/capabilities/v1/execute/"+key,upstream=dict(nodes=[dict(host="control",port=8080)]))
        source = dict(resources=[dict(kind="routes",id="execute-"+key,body=body)])
        with self.assertRaises(ValueError):
            access.transport(site,source)
        self.assertNotIn("status",body)
        with self.assertRaises(ValueError):
            access.transport(dict(site,domain="example.org"),source)
        a["control"].pop("enabled")
        body["methods"] = ["POST"]
        with self.assertRaises(ValueError):
            access.transport(site,source)

    def test_jdk_loaded_and_inspected_before_storage(self):
        site = dict(access=dict(storage=dict(renewal=dict(clients={"udp":dict(image=PIN)}))),
                    modules={"udp":dict(ci=dict(imageId=PIN))})
        calls = []
        def run(args, **kw):
            calls.append(args[2])
            # The ID is present before loading, but the content is not.
            return SimpleNamespace(returncode=0,stdout=PIN.encode()+(b" amd64\n" if len(calls)>1 else b" \n"))
        with patch.object(destinazione.subprocess, "run",side_effect=run), \
             patch.object(destinazione.tempfile,"TemporaryFile",return_value=io.BytesIO()), \
             patch.object(destinazione.contract,"package") as package:
            destinazione.load_images(self.work,site,dict(images={}))
            self.assertEqual(calls,["inspect","load","inspect"])
            package.assert_called_once()
            site["modules"]["udp"]["ci"]["imageId"] = "other"
            with self.assertRaises(machine.Stop):
                destinazione.load_images(self.work,site,dict(images={}))

    def test_temporary_reader_released_on_wait(self):
        peer = dict(postgresCid=PIN,system="1",network="net",networkId=PIN,subnet="192.0.2.0/24",
                    container="demo",journal="/journal",planSha256=PIN,dockerSocket="/run/mock")
        row = dict(status="CREATED",postgresCid=PIN,system="1",module="semantic",database="demo_sem",
                   instanceSha256=PIN,planSha256=PIN,databaseOid="3",roleOid="4")
        batch = dict(instanceReceipt=peer,receipts=dict(semantic=row))
        net = dict(NetworkID=PIN, IPAddress="192.0.2.3")
        doc = dict(Id=PIN,NetworkSettings=dict(Networks=dict(net=net)))
        with patch.object(lettura.instance,"approved",return_value=peer), \
             patch.object(lettura.instance,"system_id",return_value="1"), \
             patch.object(lettura.ontopia,"file_hash",return_value=PIN), \
             patch.object(lettura.instance,"Docker") as rt, patch.dict(os.environ, PGSERVICEFILE="before"), \
             patch.object(subprocess,"run",return_value=SimpleNamespace(returncode=0,stderr=b"")) as run:
            rt.return_value.inspect.return_value=doc
            with patch.object(lettura, "VOLATILE", self.work), self.assertRaises(TimeoutError), \
                    lettura.service(self.work,batch,"semantic","catalog"):
                file = Path(os.environ["PGSERVICEFILE"])
                if sys.platform == "linux":
                    self.assertEqual(file.parent, Path("/proc")/str(os.getpid())/"fd")
                else:
                    self.assertEqual(file.parent, self.work)
                    self.assertTrue(file.is_file())
                self.assertNotEqual(os.environ["PGSERVICEFILE"], "before")
                if os.name == "posix":
                    text = Path(os.environ["PGSERVICEFILE"]).read_text()
                    self.assertIn("sslmode=verify-full",text)
                    self.assertIn("default_transaction_read_only=on",text)
                raise TimeoutError
            self.assertEqual(os.environ["PGSERVICEFILE"],"before")
            before, grant, revoke = [c.kwargs["input"] for c in run.call_args_list]
            self.assertEqual(before, revoke)
            self.assertIn(b"GRANT SELECT ON ouf_sem.", grant)
            self.assertNotIn(b"GRANT ALL",grant)
            self.assertIn(b"NOLOGIN PASSWORD NULL",revoke)
            self.assertIn(b"REVOKE SELECT",revoke)
            self.assertFalse(list(self.work.iterdir()))
            row["database"] = "bad;"
            with self.assertRaises(machine.Stop):
                lettura.grants(batch,"semantic",PIN)

    def test_database_probe_uses_pinned_ca(self):
        bind = dict(target="/trust/ca.pem",source="/demo/root.pem",sha256=PIN)
        p = dict(generation=dict(role="reader",database="demo"),migration={},nsenter="/bin/nsenter",
                 install=dict(binds=[bind]))
        with patch.object(subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=b"{}")) as run:
            postgres.application_identity(p,dict(State=dict(Pid=1)),SimpleNamespace(hostname="db",port=1,password=None),"192.0.2.3")
            env = run.call_args.kwargs["env"]
            self.assertEqual((env["PGSSLMODE"],env["PGSSLROOTCERT"]),("verify-full",bind["source"]))

    def test_the_rehearsal_follows_the_custody_step_of_the_guide(self):
        media, lab = self.work/"supporto", self.work/"prova"
        media.mkdir(), lab.mkdir()
        guide = (consegna.REPO/"docs/INSTALLARE_OUF.md").read_text(encoding="utf-8")
        self.assertIn(ripresa.CUSTODY_COPY, guide)
        (media/"INSTALLARE_OUF.md").write_text(guide, encoding="utf-8")
        with patch.object(guest, "MEDIA", media), patch.object(guest, "LAB", lab), \
                patch.object(guest.os, "sync", create=True), \
                patch.object(guest.sp, "check_output", return_value="/root/consegna.Ab12Cd34\n") as copy:
            self.assertEqual(guest.custody(), Path("/root/consegna.Ab12Cd34"))
            self.assertEqual(guest.custody(), Path("/root/consegna.Ab12Cd34"))
            copy.assert_called_once()
            self.assertEqual(copy.call_args.kwargs["cwd"], media)
            (lab/"consegna").unlink()
            copy.return_value = "/tmp/altrove\n"
            with self.assertRaises(ValueError):
                guest.custody()
            self.assertFalse((lab/"consegna").exists())

    def test_journal_diagnostic_through_services_and_both_filters(self):
        import contextlib
        from tools.platform_restart import identity
        with tempfile.TemporaryDirectory() as private, patch.object(identity, 'custody'):
            try:
                identity.read_head(Path(private)/"gateway-head")
            except FileNotFoundError as cause:
                error = identity.journal_error(cause)
        error.a5_phase = "moduli"
        out = io.StringIO()
        with (patch.object(services, "require", side_effect=error),
              contextlib.redirect_stderr(out), contextlib.redirect_stdout(out)):
            self.assertEqual(services.main(["prepara", "private"]), 2)
        point = error.refused
        self.assertRegex(point, r"^FileNotFoundError (profile|identity).py:[0-9]+$")
        context = "Contesto journal="+point.replace(" ", " source=")+" missing=gateway-head"
        self.assertNotIn(private, out.getvalue())
        lines = out.getvalue().splitlines()
        bad = [context+"/secret", context+" value=private", context.replace("gateway-head", PIN)]
        guest_result = guest.diagnostics(lines+bad)
        custody = guest.diagnostics(["Fase moduli", "Custode sintetico: decisione rifiutata",
                                     "Punto custode_macchina.py:199 ingresso.py:556"])
        self.assertEqual("custode", custody["reason"])
        self.assertIn("Punto custode_macchina.py:199 ingresso.py:556", bench.diagnosis(json.dumps(custody))["giornale"])
        self.assertEqual(guest_result["code"], "RELEASE_JOURNAL_UNVERIFIED")
        self.assertEqual(guest_result["log"], [context, "Punto "+point])
        guest_result["log"].extend(bad)
        shown = bench.diagnosis(json.dumps(guest_result))["giornale"]
        self.assertEqual([line for line in shown if line.startswith(("Contesto ", "Punto "))],
                         [context, "Punto "+point])

    def test_redaction_both_sides_and_archive(self):
        marker = "DO_NOT_PRINT"
        obj = guest.diagnostics(["Fase iam", "Fermo. "+marker, "Fase "+marker, "password="+marker])
        obj["containers"] = {"iam":"running","postgres":marker,marker:"running"}
        obj["log"].append(marker)
        report = bench.diagnosis(json.dumps(obj))
        self.assertNotIn(marker,json.dumps(report))
        self.assertEqual(report["contenitori"],dict(iam="running"))
        failed = guest.diagnostics(["Fase catalogo", "Fermo. Verificare i permessi del lettore "+marker])
        self.assertEqual(bench.diagnosis(json.dumps(failed))["motivo"], "accesso SQL del lettore rifiutato")
        self.assertNotIn(marker,json.dumps(failed))
        where = ["Posizione services.py 565 KeyError", "Posizione /etc/"+marker+" 1 KeyError", "Posizione a.py 1 "+marker+"=x"]
        self.assertEqual(bench.diagnosis(json.dumps(guest.diagnostics(where)))["giornale"], where[:1])
        # The last word of the installer must leave the machine: where, never what.
        for exc, point in ((ValueError(marker), "test_macchina_completa.py:"), (consegna.Stop(marker), "a.py:3 b.py:41")):
            if isinstance(exc, consegna.Stop):
                exc.refused = point
            try:
                raise exc
            except Exception as caught:
                line = consegna.diagnostics.stop("consegna", caught)
            shown = bench.diagnosis(json.dumps(guest.diagnostics(["Piano PostgreSQL {", line, line+marker+"\n"])))
            self.assertTrue(any(row.startswith("Punto "+point) for row in shown["giornale"]), shown)
            self.assertNotIn(marker, json.dumps(shown))
        self.assertEqual(bench.diagnosis(json.dumps(dict(guest.diagnostics([]), log=["Punto /etc/"+marker])))["giornale"], [])
        rejected = guest.diagnostics([*where, "Motivo POSTGRES_MEMORY_BUDGET", "Motivo "+marker+"=x"])
        self.assertEqual(bench.diagnosis(json.dumps(rejected))["motivo"], "POSTGRES_MEMORY_BUDGET")
        self.assertNotIn(marker, json.dumps(rejected))
        self.assertNotIn(marker, json.dumps(bench.diagnosis(json.dumps(dict(rejected, code=marker)))))
        held = ["Codice "+x for x in ("GATEWAY_ROUTE_MISSING", "HELD/KeyError@store.py:41", marker, marker+"=x",
                                      "/etc/"+marker, "GATEWAY_DRIFT")]
        self.assertEqual([x for x in bench.diagnosis(json.dumps(guest.diagnostics(held)))["giornale"] if x.startswith("Codice")],
                         ["Codice GATEWAY_ROUTE_MISSING", "Codice HELD/KeyError@store.py:41",
                          "Codice GATEWAY_DRIFT"])
        where = "Contesto stage=write-get resource=routes/execute-ouf.system.status http=400 fields=plugins.limit-count,uris[0]"
        held = [where, where+" "+marker+"=x", "Contesto "+marker, "Contesto stage=write resource=routes/x fields=/etc/"+marker]
        self.assertEqual(bench.diagnosis(json.dumps(guest.diagnostics(held)))["giornale"], [where])
        with patch.object(guest.sp, "run", return_value=SimpleNamespace(stdout=b"ERROR PRIVATE\nPSQLException: PRIVATE")):
            causes = guest.stopped("fixture")
        self.assertEqual(causes, ["PSQLException", "ERROR"])
        obj["stopped"] = {"iam": [*causes, marker]}
        self.assertEqual(bench.diagnosis(json.dumps(obj))["spenti"]["iam"], causes)
        path = self.work/"public.zip"
        with zipfile.ZipFile(path,"w") as archive:
            archive.writestr("nested/.env",b"synthetic")
        self.assertEqual(audit.examine((path,"inbox/public.zip")), "segnalazione sulle fonti")
        path.write_text("PASSWORD="+marker)
        self.assertIn("riservati",audit.examine((path,"ingressi/example.json")))
        path.write_text("synthetic")
        self.assertEqual(audit.examine((path,"ingressi/example.json")),"senza segnalazioni")

    def test_certificate_summary_requires_every_row(self):
        items = {role:{"level":None} for role in (*bench.ROLES, "ca", "storage-ca", "authorization")}
        items["postgres"] = dict(level="da verificare")
        def status():
            return (json.dumps(dict(items=items), indent=2)+"\npostgres da verificare.\n").encode()
        with self.assertRaises(ValueError):
            guest.certificate_status(75, status())
        items["postgres"] = dict(level=None)
        good = lambda: json.dumps(dict(items=items)).encode()
        guest.certificate_status(0, good())
        for value in (dict(level=7), dict(level="da verificare"), dict(level=None,phase="in attesa")):
            with patch.dict(items,{"gateway":value}), self.assertRaises(ValueError):
                guest.certificate_status(0, good())
        with self.assertRaises(ValueError):
            guest.certificate_status(75, status())

    def test_permissions_are_read_from_their_own_observation(self):
        cfg = dict(root=str(self.work), generation="lab", policy=dict(target=dict(database="new"), bundle="b", version=2))
        (self.work/"tls.json").write_text(json.dumps(dict(inventory=cfg)))
        folder = self.work/"journal/policy"
        folder.mkdir(parents=True)
        good = dict(cfg["policy"], temporary=[], completedAt=datetime.now(timezone.utc).isoformat())
        (folder/"status.json").write_text(json.dumps(good))
        guest.policy_status(self.work)
        for value in (dict(state="REVIEW", completedAt=good["completedAt"]), dict(good, version=1),
                      dict(good, completedAt="2026-01-01T00:00:00Z"), dict(good, temporary=[good["completedAt"]])):
            (folder/"status.json").write_text(json.dumps(value))
            with self.subTest(value=value), self.assertRaises((KeyError, ValueError)):
                guest.policy_status(self.work)

    def test_probe_failure_survives_without_private_details(self):
        with patch.object(guest,"inventory",return_value=PIN), patch.object(guest,"run",side_effect=["running","active",""]), \
             patch.object(guest,"site_checks",side_effect=guest.ProbeFailure(35)):
            self.assertEqual(guest.check(False,True,self.work,"-"),35)
            self.assertIn("ouf-rilasci",bench.ERRORS[35])

    def test_two_distinct_human_decisions(self):
        from scripts.a5 import ingresso
        host = SimpleNamespace(created=self.work, work=self.work, plan=PIN, local=True)
        probe = self.enterContext(patch.object(services,"bootstrap_state",return_value=(False,True)))
        prepare = self.enterContext(patch.object(ingresso,"prepare"))
        self.enterContext(patch.object(services,"private",side_effect=lambda f:json.loads(Path(f).read_bytes())))
        path = self.work/"authorization.json"
        plan = dict(bundle={})
        ingresso.save(path,plan)
        votes = []
        for final in (False,True):
            with self.assertRaises(TimeoutError):
                services.Host.authorization(host,final)
            prepare.assert_called_once_with(host)
            prepare.reset_mock()
            if final:
                ingresso.save(self.work/"attiva.json",dict(installation=PIN,result=dict(action="ALIGNED"),
                                                            proposal=dict(state="PUBLISHED")))
            else:
                with self.assertRaises(TimeoutError):
                    ingresso.vote(host,"pubblica",plan,None)
                review = json.loads((self.work/"pubblica.review.json").read_bytes())
                ingresso.vote(host,"pubblica",plan,services.contract.digest(review))
            vote = services.contract.digest(dict(stage="active" if final else "bootstrap",
                                                 installation=PIN,authorization=plan))
            target = self.work/("human-active.sha256" if final else "human-bootstrap.sha256")
            target.write_text(vote)
            with patch.object(machine,"checked_file"):
                if not final:
                    # The synthetic custodian has already used the same work
                    # directory to record the laboratory observation.
                    (self.work/"bootstrap-scope.removed").write_bytes(services.contract.digest({"bundle":{}}).encode())
                    for seen in [(True, False), (False, False)]:
                        probe.return_value = seen
                        with self.assertRaises(TimeoutError):
                            services.Host.authorization(host, final)
                    self.assertTrue((self.work/"bootstrap-scope.verified").exists())
                    self.assertFalse((self.work/"bootstrap-session.verified").exists())
                probe.return_value = (False, not final)
                services.Host.authorization(host,final)
                self.assertTrue((self.work/"bootstrap-session.verified").exists())
            votes.append(vote)
        self.assertNotEqual(*votes)
        path.write_text('{"bundle":{"version":3}}')
        with patch.object(machine,"checked_file"), self.assertRaises(machine.Stop):
            services.Host.authorization(host,True)

    def test_seal_never_skips_current_publication_or_changed_output(self):
        from tools.site_profile import ontopia_check
        host = SimpleNamespace(cfg=dict(semanticService="reader"),site={},work=self.work,plan=PIN,state=dict(done={},pending=None),
                               draft=self.work/"draft", created=self.work/"created", live=self.work/"live")
        host.draft.mkdir()
        host.live.mkdir()
        (host.draft/"d213.json").write_text("{}")
        batch = dict(instanceReceipt={},receipts={},ontopia=dict(phase="ACKED",epoch=2),
                     recovery=dict(services={},reserveMiB=2048))
        (host.live/"d213.json").write_text(json.dumps(batch))
        (self.work/"live.files").write_text(custode.digest([PIN,consegna.hashes(host.live)]))
        records = dict(instanceReceipt={},bootstrapReceipts={})
        with patch.object(machine,"checked_file"), patch.object(services.recovery,"check_memory"), \
             patch.object(services.d213,"database_result",return_value=records), \
             patch.object(ontopia_check,"publication",side_effect=[TimeoutError,dict(epoch=3),dict(epoch=2)]) as read:
            with self.assertRaises(TimeoutError):
                services.Host.compile(host,host.live)
            with self.assertRaises(machine.Stop):
                services.Host.compile(host,host.live)
            self.assertEqual(services.Host.compile(host,host.live),batch)
            (host.live/"foreign").touch()
            with self.assertRaises(machine.Stop):
                services.Host.compile(host,host.live)
            self.assertEqual(read.call_count,3)

    def test_etcd_and_gateway_use_bound_addresses_and_listener(self):
        host = Mock(draft=self.work,root=self.work,work=self.work,site=dict(network="unused",
            access=dict(privateHost="private.test",exchangeHost="exchange.test",privatePort=9443,storage={},control=dict(sources={}),
                        certificates=dict(gateway=dict(uid=123))),
            recovery=dict(gateway=512,etcd=dict(name="data",network="store",port=3001,memoryMiB=128)),
            gatewayPort=443))
        host.a2 = dict(gateway=dict(keyFile=str(self.work/"key"),host="127.0.0.1",port=2001))
        host.c = dict(network="primary", generation="demo")
        host.cfg = dict(addresses=dict(etcd="192.0.2.9",gateway="192.0.2.10",public="192.0.2.11"),images=dict(etcd="image",apisix=endpoints.base.APISIX_IDS[0]))
        host.site["postgres"] = dict(network="primary")
        app = endpoints.Services(host)
        app.start = Mock(return_value=PIN)
        app.data = Mock(return_value=self.work)
        table = dict(test=1)
        with patch.object(endpoints,"request",return_value=(200,b'{"health":true}')), \
             patch.object(endpoints.base,"gateway_env",return_value=[]), patch.object(endpoints.base,"key",return_value=b"synthetic"), \
             patch.object(endpoints.base,"put"), patch.object(endpoints.base,"wait_directory"), patch.object(endpoints.base,"apisix",return_value=(dict(apisix={}),{})), \
             patch.object(endpoints,"load",side_effect=lambda p: {"m8-init.json":dict(root=str(self.work)),
                 "gateway.json":dict(resources=[]),"tls.json":table}[p.name]), \
             patch.object(endpoints.ssl,"create_default_context",return_value=Mock()), \
             patch.object(endpoints.runtime,"inspect",return_value=[PIN]), \
             patch.object(endpoints.runtime,"publish_listener",side_effect=[ConnectionRefusedError,None]) as listener:
            self.assertEqual(app.etcd(None),PIN)
            args = app.start.call_args.args[1]
            self.assertIn("--entrypoint",args)
            self.assertIn("--listen-client-urls=http://192.0.2.9:3001",args)
            with patch.object(endpoints.time, "sleep"):  # The refused listener is awaited in place.
                self.assertEqual(app.apisix(True,None),PIN)
            self.assertEqual(listener.call_count,2)
            listener.assert_called_with(table)

            listener.side_effect = None
            bad = endpoints.ssl.SSLCertVerificationError()
            with patch.object(endpoints, "request", side_effect=[bad, (404,b"")]) as tls, \
                    patch.object(endpoints.time, "sleep"):
                self.assertEqual(app.apisix(True,PIN), PIN)
                self.assertEqual(tls.call_count, 2)
                self.assertEqual(tls.call_args_list[0], tls.call_args_list[1])
            with patch.object(endpoints, "request", side_effect=bad), patch.object(endpoints,"READY_SECONDS",0), \
                    self.assertRaises(endpoints.ssl.SSLCertVerificationError):
                app.apisix(True,PIN)
            with patch.object(endpoints.runtime,"inspect",return_value=["other"]), self.assertRaises(machine.Stop):
                app.apisix(True,PIN)

    def test_guest_selects_installation(self):
        from contextlib import redirect_stdout
        row = dict(area="Token", punto="rinnovo esempio", esito="non verificabile", motivo="attesa")
        result = dict(versione="ouf.collaudo.v1", codice=75, aree={}, attese=1, incomplete=0,
                      controlli=[row, dict(row, esito="conforme")])
        with patch.object(guest, "BOOT") as boot, patch.object(guest, "read", return_value=dict(access=dict(codeRoot="."))), \
                patch.object(guest.sp, "run", return_value=Mock(stdout=json.dumps(result),returncode=75)) as run:
            boot.read_text.return_value = "boot"
            for phase, mode in (("-", "leggi"), ("prova","installazione")):
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(guest.main("collaudo","completa","boot",phase,str(self.work),"-","-"), 75)
                self.assertEqual(json.loads(out.getvalue())["righe"], [list(row.values())])
                self.assertEqual(run.call_args.args[0][-3], mode)

    def test_collector_after_boot(self):
        from tools.site_profile import control
        app = endpoints.Services.__new__(endpoints.Services)
        app.h = Mock(state=dict(done=dict(gateway="gw",etcd="etcd")))
        app.s = dict(root=str(self.work), dockerSocket="local", access=dict(installationId="lab",control=dict(uid=1)))
        app.a, app.root = app.s["access"], self.work
        app.start = Mock()
        failed = subprocess.CompletedProcess([],0,b"ActiveState=failed\nSubState=failed\nResult=exit-code\n")
        ok = subprocess.CompletedProcess([],0,b"ActiveState=inactive\nSubState=dead\nResult=success\n")
        class Observed(Exception):
            pass
        self.enterContext(patch.object(services,"install_units"))
        self.enterContext(patch.object(services,"enabled"))
        self.enterContext(patch.object(endpoints.time,"sleep"))
        self.enterContext(patch.object(control,"args",side_effect=Observed))
        (self.work/"control-store").mkdir()
        db = control.sqlite3.connect(self.work/"control-store"/control.STORE)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE gateway_operational_collector_state(source,last_observed_at)")
        for source in ("APISIX","ETCD"):
            db.execute("INSERT INTO gateway_operational_collector_state VALUES(?,?)",(source,"1970-01-01T00:01:39+00:00"))
        db.commit()
        self.enterContext(patch.object(endpoints.time,"time",return_value=101))
        def checks():
            yield failed
            yield ok  # sample still predates failure
            db.execute("UPDATE gateway_operational_collector_state SET last_observed_at=? WHERE source='ETCD'",
                       ("1970-01-01T00:01:41+00:00",))
            db.commit()
            yield ok
        with patch.object(services.subprocess,"run",side_effect=checks()) as probe, self.assertRaises(Observed):
            app.control(dict(cid="same"))
        self.assertEqual(probe.call_count,3)
        with patch.object(services.subprocess,"run",return_value=failed), patch.object(endpoints,"READY_SECONDS",0), \
                self.assertRaises(services.ProbeFailed):
            app.control(dict(cid="same"))

    def test_workflow_no_exports(self):
        import yaml
        doc = yaml.safe_load((REPO/".github/workflows/prova-macchina-completa.yml").read_text(encoding="utf-8"))
        triggers = doc.get("on",doc.get(True))
        self.assertEqual(set(triggers), {"push", "workflow_dispatch"})
        self.assertEqual(triggers["push"]["branches-ignore"], ["main"])
        job, = doc["jobs"].values()
        self.assertEqual(job["runs-on"],"ubuntu-24.04")
        self.assertLessEqual(job["timeout-minutes"],360)
        self.assertEqual(next(s["timeout-minutes"] for s in job["steps"]
                              if s.get("name")=="Collaudo con prove di rifiuto"),122)
        first, after_cut = [step["run"] for step in job["steps"] if step.get("name", "").startswith("Collaudo in lettura")]
        self.assertEqual(first, after_cut)
        self.assertIn("for n in 1 2 3 4 5", first)
        self.assertIn("rc != 75 || n == 5", first)
        self.assertIn(".difformi", first)
        self.assertIn("all(. == 0)", first)
        self.assertIn("sleep 30", first)
        cases = job["strategy"]["matrix"]["include"]
        self.assertEqual([case["percorso"] for case in cases], ["installazione", "aggiornamenti"])
        for case in cases:
            limits = {"${{ matrix."+key+" }}": case[key] for key in ("installa", "raccolta")}
            steps = [step for step in job["steps"] if "matrix.percorso" not in step.get("if", "")
                     or step["if"] == "matrix.percorso == '"+case["percorso"]+"'"]
            times = [limits.get(t, t) for t in (step["timeout-minutes"] for step in steps)]
            self.assertTrue(all(isinstance(t, int) and t > 0 for t in times))
            if case["percorso"] == "aggiornamenti":
                self.assertLessEqual(sum(times), job["timeout-minutes"])
                commands = "\n".join(step.get("run", "") for step in steps)
                import re
                self.assertEqual(re.findall(r'"\$PROVA" (aggiorna|verifica|riavvia|ritorno|copia)\b', commands),
                                 ["verifica", "aggiorna", "verifica", "riavvia", "verifica", "ritorno", "copia", "verifica"])
        self.assertNotIn("upload-artifact",json.dumps(job))
        self.assertEqual(json.dumps(job).count("github.token"),1)
        commands = "\n".join(step.get("run","") for step in job["steps"])
        self.assertNotIn("console.log",commands)
        self.assertIn("riavvia riavvia stacca",commands)
        self.assertIn("--custode-sintetico",commands)
        from tools.site_profile import minima
        self.assertGreater(job["env"]["RAM"], minima.minimum_mib(caddy=False, live=True))
        self.assertIn('"$KIT" modello --cataloghi', commands)
        self.assertIn('.destinazioniCataloghi == "attesa"', commands)
        for key in ("bridge", "uplink", "resolver", "exclude_cidrs"):
            self.assertIn(".liveCatalog."+key+"=", commands)
        for cmd in ("modello","raccogli","componi","controlla"):
            self.assertIn('"$KIT" '+cmd,commands)


class Custody(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(os, "fchown", create=True))
        work = self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        plan = dict(roles={"amministratore":"admin"}, confirmations=1, bundle={}, bundleSha256=custode.digest({}),
                    proposals=[dict(arguments={}, sha256=custode.digest({}))])
        batch = dict(access=dict(files={"authorization.json":"file"}), receipts=dict(onboarding={}))
        done = dict.fromkeys(services.STEPS[:services.STEPS.index("moduli")])
        done["banche"] = custode.digest(batch)
        site = dict(realm="r", domain="p.test", iamHost="i.test", access=dict(codeRoot=str(custode.REPO)))
        cfg = dict(iam=dict(admin="admin", callback="callback"))
        self.host = SimpleNamespace(work=work, created=work, root=work, plan="installation", site=site, cfg=cfg,
            inputs=dict(routes={}), state=dict(plan="installation", pending="moduli", done=done),
            errors=[], local=True, c={})
        for name, value in (("authorization",plan), ("d213",batch)):
            ingresso.save(work/(name+".json"), value)
        self.enterContext(patch.object(services, "private", side_effect=lambda p: json.loads(Path(p).read_bytes())))
        self.enterContext(patch.object(services.m, "checked_file", return_value="file"))
        self.enterContext(patch.object(ingresso, "probe", return_value=True))
        self.module = dict(workflow="module-install.yml", step="udp", done=False)
        self.steps = [dict(done=True, workflow="gateway-release.yml") for _ in range(5)]+[self.module]
        self.enterContext(patch.object(services.window, "window", return_value=dict(steps=self.steps)))

    def review(self):
        return custode.decide(self.host, "Ingresso amministrativo verificato. Usare ingresso.py")

    def test_journal_after_avvio(self):
        with patch.object(custode, "approve", side_effect=lambda h,r:r[0]) as vote:
            self.assertIsNone(self.review())
            ingresso.prepare(self.host)
            self.steps[4]["done"] = False
            self.assertIsNone(self.review())
            self.steps[4]["done"] = True
            self.assertEqual(self.review(), "human-bootstrap")
            with patch.object(services.m, "checked_file", return_value="substitution"), self.assertRaises(ValueError):
                self.review()
            self.assertEqual(vote.call_count, 1)

    def test_only_the_enrolled_administrator_can_publish(self):
        uid = str(uuid.uuid4())
        ingresso.save(self.work/"identita.json", dict(id=uid, roles=["amministratore"]))
        session = Mock(public="public", issuer="issuer", clients=dict(ths="client"))
        scopes = [ingresso.step.ADMIN]
        result = dict(sub=uid, iss=session.issuer, azp="client", scope=" ".join(scopes), exp=4102444800)
        def issued(*_):
            return dict(access_token="h."+base64.urlsafe_b64encode(json.dumps(result).encode()).decode().rstrip("=")+".s")
        session.authorize.side_effect = issued
        self.assertEqual(custode.login(self.host,session,"ths",scopes,None), issued()["access_token"])
        session.send.assert_not_called()
        session.authorize.assert_called_once_with(scopes,"amministratore","ths","public/login/oauth2/code/ouf-ths")
        for change in (dict(sub=str(uuid.uuid4())),dict(iss="other"),dict(azp="other"),dict(scope="")):
            with patch.dict(result,change), self.assertRaises(ingresso.Check):
                custode.login(self.host,session,"ths",scopes,None)

    def test_publication_interrupted_then_active(self):
        ingresso.prepare(self.host)
        ingresso.save(self.work/"identita.json", dict(id=str(uuid.uuid4()), roles=["amministratore"]))
        session = Mock(internal="internal", public="public")
        session.project.return_value = dict(bootstrap=False)
        self.enterContext(patch.object(custode, "people", return_value=session))
        self.enterContext(patch.object(ingresso.lettura, "service"))
        self.enterContext(patch.object(ingresso.ontopia_check, "query", return_value=dict(proposals=[dict(state="PUBLISHED")])))
        self.enterContext(patch.object(ingresso, "retire"))
        self.enterContext(patch.object(ingresso, "verified_token", return_value="issued"))
        now = self.enterContext(patch.object(ingresso.step.time, "time", return_value=100))
        publish = dict(action="HUMAN_PUBLISH", path="publish", body={})
        self.enterContext(patch.object(ingresso.step, "next_action", side_effect=[
            publish, publish, dict(action="REMOVE_TEMPORARY_SCOPE"), dict(action="CLOSE_BOOTSTRAP_SESSION"),
            dict(action="PREPARE")]))
        self.enterContext(patch.object(ingresso.step, "advance", side_effect=[
            dict(action="HUMAN_THS", approvalPath="card", revision=1, proposedHash="hash"), dict(action="ALIGNED")]))
        with self.assertRaises(TimeoutError):
            self.review()
        self.assertFalse((self.work/"human-bootstrap.sha256").exists())
        now.return_value += 60
        session.send.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.review()
        self.assertTrue((self.work/"pubblica.decision.json").exists())
        now.return_value += 60
        self.assertEqual(self.review()[0], "human-bootstrap")
        self.assertEqual(session.send.call_count, 1)
        self.assertEqual([c.args[1] for c in ingresso.retire.call_args_list],
                         ["REMOVE_TEMPORARY_SCOPE","CLOSE_BOOTSTRAP_SESSION"])
        self.assertIsNone(self.review())
        self.module["done"] = True
        self.assertIsNone(self.review())
        with patch.object(services, "bootstrap_state", return_value=(False,True)):
            services.Host.authorization(self.host, False)
            self.assertEqual(self.review()[0], "human-active")
            services.Host.authorization(self.host, True)
        session.execute.assert_called_once()
        self.assertTrue((self.work/"ingresso.ristretto").exists())
