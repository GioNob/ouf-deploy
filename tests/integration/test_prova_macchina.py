"""Solo doppi. Non avvia processi, non apre socket e non richiede privilegi."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prova_macchina as bench
import macchina_guest as guest
import macchina_motori as motors


class Fake:
    def __init__(self):
        self.events = []
        self.current = 1
        self.alive = False
        self.ack = True
        self.status = 0
        self.digest = "a"*64
        self.freeze = False

    def engine(self, work, state):
        self.s = state
        return self

    def image(self):
        self.events.append("image")

    def create(self, args):
        self.events.append("create")
        self.alive = True

    def boot(self, previous=None):
        if not self.alive or previous == str(self.current):
            raise TimeoutError()
        return str(self.current)

    def cut(self):
        self.events.append("cut")
        self.alive = False

    def start(self):
        self.events.append("start")
        self.alive = True
        self.current += 1

    def ssh(self, action, phase="-", cut=None, timeout=None):
        self.events.append((action, phase))
        if self.s["boot"] != str(self.current):
            return 2, ""
        if action == "reboot":
            if not self.freeze:
                self.current += 1
            return 255, ""
        if action == "verifica":
            return self.status, self.digest+" 8.5"+getattr(self, "notice", "")
        if cut and self.ack and self.status == 0:
            cut()
        return self.status, ""

    def destroy(self):
        self.events.append("destroy")
        self.alive = False


class Scenario(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.vm = Fake()
        self.engines = dict(qemu=self.vm.engine, hyperv=self.vm.engine)

    def cli(self, *args, rc=0):
        out = io.StringIO()
        with redirect_stdout(out):
            actual = bench.main(["--lavoro", str(self.work), *args], self.engines)
        self.assertEqual(actual, rc, (args, out.getvalue()))
        return json.loads(out.getvalue())

    def ready(self):
        self.cli("immagine")
        self.cli("crea", "--minima")

    def before_cut(self):
        self.cli("installa")
        self.cli("verifica")
        for _ in range(2):
            self.cli("riavvia")
            self.cli("verifica")

    def test_start_order_is_a_notice_that_survives_in_the_report(self):
        self.ready()
        self.cli("installa", "--stacca-durante", "deposito")
        self.cli("installa")
        self.assertEqual(self.cli("verifica")["ordineAvvio"], "-")
        self.vm.notice = " fuori-ordine"
        self.cli("riavvia")
        self.assertEqual(self.cli("verifica")["ordineAvvio"], "diverso")
        self.vm.notice = ""
        self.cli("riavvia")
        record = self.cli("verifica")
        self.assertEqual((record["stato"], record["ordineAvvio"]), ("verificata", "diverso"))

    def test_complete_reopen_each_command(self):
        self.ready()
        r = self.cli("installa", "--stacca-durante", "deposito")
        self.assertEqual(r["faseInterrotta"], "deposito")
        self.assertEqual(r["stato"], "installazione")
        self.before_cut()
        self.cli("stacca")
        self.assertFalse(self.cli("diagnosi")["staccoVerificato"])
        r = self.cli("verifica")
        self.assertTrue(r["staccoVerificato"])
        self.assertEqual(r["riavvii"], 2)
        self.assertEqual(r["secondiDalBoot"], dict(installazione=8.5, riavvio1=8.5, riavvio2=8.5, stacco=8.5))
        self.assertEqual(self.vm.events.count("cut"), 2)
        self.assertEqual(self.vm.events.count("start"), 2)
        self.assertEqual(self.vm.events.count(("reboot", "-")), 2)
        self.assertEqual(self.vm.events.count(("installa", "-")), 1)
        self.cli("stacca", rc=2)
        self.cli("distruggi")
        self.cli("distruggi")
        self.assertEqual(self.vm.events.count("destroy"), 1)

    def test_no_repair_or_skipping(self):
        self.cli("crea", "--minima", rc=2)
        self.ready()
        self.cli("stacca", rc=2)
        self.cli("installa")
        self.cli("riavvia", rc=2)
        self.cli("verifica")
        self.cli("installa", rc=2)
        self.cli("riavvia")
        self.cli("riavvia", rc=2)
        self.vm.digest = "b"*64
        self.cli("verifica", rc=2)
        self.cli("riavvia", rc=2)
        self.assertEqual(self.vm.events.count(("installa", "-")), 1)
        self.assertEqual(self.vm.events.count(("reboot", "-")), 1)

    def test_no_cut_without_progress(self):
        self.ready()
        self.vm.ack = False
        self.cli("installa", "--stacca-durante", "deposito", rc=2)
        self.cli("installa", rc=2)
        self.cli("verifica", rc=2)
        self.assertNotIn("cut", self.vm.events)

    def test_no_cut_without_writes(self):
        self.ready()
        self.before_cut()
        self.vm.ack = False
        self.cli("stacca", rc=2)
        self.assertNotIn("cut", self.vm.events)
        self.cli("verifica")
        self.assertFalse(self.cli("diagnosi")["staccoVerificato"])

    def test_wait_and_error(self):
        self.ready()
        self.vm.status = 75
        self.cli("installa", "--stacca-durante", "deposito", rc=75)
        self.assertEqual(self.cli("diagnosi")["esito"], "attesa")
        self.vm.status = 2
        self.cli("installa", rc=2)
        self.vm.status = 0
        self.cli("installa")
        self.cli("installa")
        self.assertEqual(self.vm.events.count("cut"), 1)

    def test_timeout_and_resume_without_second_reboot(self):
        self.ready()
        self.cli("installa")
        self.cli("verifica")
        self.vm.freeze = True
        self.cli("riavvia", rc=2)
        self.assertEqual(self.cli("diagnosi")["riavvii"], 0)
        self.vm.current += 1
        self.cli("riavvia")
        self.assertEqual(self.vm.events.count(("reboot", "-")), 1)
        self.cli("verifica")

    def test_create_resume_without_replacing_disk(self):
        self.cli("immagine")
        with patch.object(self.vm, "boot", side_effect=TimeoutError()):
            self.cli("crea", "--minima", rc=2)
        self.cli("crea", "--minima")
        self.assertEqual(self.vm.events.count("create"), 1)

    def test_resume_after_power_loss(self):
        self.ready()
        self.before_cut()
        with patch.object(self.vm, "start", side_effect=TimeoutError()):
            self.cli("stacca", rc=2)
        self.assertEqual(self.cli("diagnosi")["stato"], "spenta")
        self.cli("stacca")
        self.assertEqual(self.vm.events.count("cut"), 1)
        self.vm.status = 23
        with patch.object(bench.time, "monotonic", side_effect=[0, 1000]):
            self.cli("verifica", rc=2)
        self.assertEqual(self.cli("diagnosi")["esito"], "postgres")
        self.assertFalse(self.cli("diagnosi")["staccoVerificato"])

    def test_complete_delivery_and_hyperv_use_same_controls(self):
        self.cli("immagine", "--motore", "hyperv")
        folder = self.work/"synthetic"
        folder.mkdir()
        (folder/"macchina.json").write_text(json.dumps(dict(dnsName="vm.test", paths=dict(root="/opt/test"))))
        self.cli("crea", "--consegna", str(folder), "--switch", "Lab")
        self.cli("installa", "--stacca-durante", "pacchetti")
        self.before_cut()
        self.cli("stacca")
        self.assertEqual(self.cli("verifica")["prova"], "completa")

    def test_collaudo_only_after_verification_and_closed_counts(self):
        self.cli("immagine", "--motore", "hyperv")
        folder = self.work/"synthetic"
        folder.mkdir()
        (folder/"macchina.json").write_text(json.dumps(dict(dnsName="vm.test", paths=dict(root="/opt/test"))))
        self.cli("crea", "--consegna", str(folder), "--switch", "Lab")
        self.cli("installa")
        self.cli("collaudo", rc=2)
        self.cli("verifica")
        for code, row in ((0, [1,0,0]), (75, [0,0,1]), (2, [0,1,0])):
            with patch.object(self.vm, "ssh", return_value=(code, json.dumps(dict(conteggi=[row]*9, righe=[])))):
                result = self.cli("collaudo", rc=code)
                self.assertEqual(list(result["collaudo"]["Rotte"].values()), row)
                self.assertEqual(result["stato"], "verificata")
        with patch.object(self.vm, "ssh", return_value=(0, json.dumps(dict(conteggi=[["NEVER_RENDER",0,0]]*9)))):
            self.assertNotIn("NEVER_RENDER", str(self.cli("collaudo", rc=2)))
        row = ["Rotte", "rotta x", "difforme", "motivo"]
        doc = dict(conteggi=[[1,1,0]]*9, attese=0, incomplete=2, righe=[row])
        with patch.object(self.vm, "ssh", return_value=(2, json.dumps(doc))) as ssh:
            result = self.cli("collaudo", "prova", rc=2)["collaudo"]
            self.assertEqual(ssh.call_args.args, ("collaudo", "prova"))
            self.assertEqual((result["attese"], result["incomplete"]), (0, 2))
            self.assertNotIn("righe", result)
            state = self.work/"stato.json"
            state.write_text(json.dumps(json.loads(state.read_bytes()) | dict(synthetic=True)))
            self.assertEqual(self.cli("collaudo", "prova", rc=2)["collaudo"]["righe"], [" · ".join(row)])
            self.assertEqual(self.cli("collaudo", rc=2)["collaudo"]["righe"], [" · ".join(row)])
            limit = ["Certificati", "applicazione udp senza certificato", "non verificabile",
                     "nessuna lettura protetta riuscita con certificato e token validi"]
            doc = dict(conteggi=[[1,0,1]]*9, attese=0, incomplete=1, righe=[limit])
            ssh.return_value = (3, json.dumps(doc))
            self.assertEqual(self.cli("collaudo", "prova")["collaudo"]["estranee"], [])
            for change in ({1:"applicazione mcp senza certificato"}, {3:"HTTP 400"}, {0:"Rotte"}):
                other = [change.get(i, v) for i, v in enumerate(limit)]
                ssh.return_value = (3, json.dumps(doc | dict(righe=[limit, other])))
                result = self.cli("collaudo", "prova", rc=3)["collaudo"]
                self.assertEqual(result["estranee"], [" · ".join(other)])
            row[1] = "NEVER_RENDER\n"
            ssh.return_value = (2, json.dumps(doc))
            self.assertNotIn("NEVER_RENDER", str(self.cli("collaudo", "prova", rc=2)))

    def test_action_failure_survives_diagnosis_without_stderr(self):
        self.ready()
        state = self.work/"stato.json"
        initial = dict(json.loads(state.read_bytes()), state="verificata", mode="completa", synthetic=True, recovered=False)
        point = "Posizione module_operation.py 605 Held"
        for cmd, updates in (("aggiorna", ""), ("ritorno", "riavvio"), ("copia", "ritorno"), ("stacca", "")):
            with self.subTest(cmd=cmd):
                state.write_text(json.dumps(dict(initial, updates=updates, reboots=2 if cmd == "stacca" else 0)))
                with patch.object(self.vm, "ssh", return_value=(2, point+" Codice FINGERPRINT_CONTEXT_REQUIRED")):
                    for command, rc in ((cmd, 2), ("diagnosi", 0)):
                        summary = self.cli(command, rc=rc)
                        self.assertEqual(summary["posizione"], point)
                        self.assertEqual(summary["motivo"], "FINGERPRINT_CONTEXT_REQUIRED")
                        self.assertEqual(summary["esito"], "errore")
        for value in (point+" Codice NEVER_RENDER", "Posizione /private/NEVER_RENDER.py 1 Held"):
            state.write_text(json.dumps(dict(initial, updates="riavvio")))
            with patch.object(self.vm, "ssh", return_value=(2, value)):
                self.assertNotIn("NEVER_RENDER", str(self.cli("ritorno", rc=2))+state.read_text())

    def test_stdin_position_matches_guest_source(self):
        out = io.StringIO()
        with patch.object(sys, "argv", ["-", "scrivi", "minima", "wrong", "-", "-", "-", "-"]), \
                patch.object(Path, "read_text", return_value="boot"), redirect_stdout(out), self.assertRaises(SystemExit) as stopped:
            exec(compile(motors.GUEST, "<stdin>", "exec"), {"__name__":"__main__"})
        self.assertEqual(stopped.exception.code, 2)
        where = out.getvalue().strip()
        self.assertRegex(where, r"^Posizione macchina_guest\.py [0-9]+ ValueError$")
        line = int(where.split()[2])
        self.assertEqual(Path(guest.__file__).read_text(encoding="utf-8").splitlines()[line-1].strip(),
                         "require(boot == current)")

    def test_diagnostics_positive_list(self):
        self.ready()
        with patch.object(self.vm, "ssh", side_effect=RuntimeError("DONOTPRINT")):
            with redirect_stderr(io.StringIO()) as err:
                failure = self.cli("installa", rc=2)
            self.assertTrue(failure["motivo"])
            self.assertNotIn("DONOTPRINT", err.getvalue()+json.dumps(failure))
        state = self.work/"stato.json"
        state.write_text(json.dumps(json.loads(state.read_bytes()) | dict(root="DONOTPRINT", seconds={"x": "DONOTPRINT"})))
        self.assertNotIn("DONOTPRINT", json.dumps(self.cli("diagnosi")))

    def test_iso_source_and_image_pin(self):
        folder = motors.source(self.work, None)
        raw = (folder/"installa.sh").read_bytes()
        self.assertEqual((folder/"SHA256SUMS").read_text(), hashlib.sha256(raw).hexdigest()+"  installa.sh\n")
        self.assertNotIn(b"\r", raw)
        self.assertIn("debian-13-generic-amd64-", motors.pin()[0])
        with self.assertRaises(ValueError):
            motors.verify_image(folder/"installa.sh")

    def test_qemu_offline_persistent_media(self):
        vm = motors.Qemu(self.work, dict(id="1"*32, port=2222, ram=3072))
        with patch.object(motors, "run") as run:
            vm.start(True)
            vm.start()
            prep, offline = (call.args for call in run.call_args_list)
        self.assertIn("kvm", offline)
        self.assertEqual(prep[:-1], offline[:-1])
        self.assertIn("restrict=on", offline[-1])
        self.assertIn("127.0.0.1:2222-:22", offline[-1])
        self.assertIn("file=consegna.iso,if=virtio,format=raw,readonly=on", offline)
        self.assertIn("StrictHostKeyChecking=yes", vm.client())


class Probes(unittest.TestCase):
    def test_open_transaction_precedes_signal_and_writes_continue(self):
        output = io.StringIO()
        with patch.object(guest.sp, "Popen") as start, redirect_stdout(output):
            pg = start.return_value.__enter__.return_value
            pg.stdin = io.StringIO()
            pg.stdout.readline.side_effect = ["1\n", "2\n", "3\n", "4\n", ""]
            with self.assertRaises(ValueError):
                guest.writes(True, "a"*32)
        committed, ongoing = pg.stdin.getvalue().split("COMMIT;\nBEGIN;")
        self.assertIn("VALUES (0)", committed)
        self.assertIn("VALUES (4) RETURNING", ongoing)
        self.assertNotIn("COMMIT", ongoing)
        self.assertEqual(output.getvalue(), "TAGLIO\n")

    def test_guest_requires_exact_committed_row(self):
        with patch.object(guest, "inventory", return_value="a"*64), patch.object(guest, "web"):
            for value in ("", "1", "0\n1", "0\n2"):
                with patch.object(guest, "run", side_effect=["running", "active", "", value]):
                    self.assertEqual(guest.check(True, True, None, "a"*32), 23)

    def test_order_and_failed_units(self):
        with patch.object(guest, "run", side_effect=["running", "active", "failed.service"]):
            self.assertEqual(guest.check(True, True, None, "-"), 20)
        for second, ordered in ((400, True), (200, False), (300, False)):
            states = ["active", "enabled", "success", "123", "aa true no 71", "bb true no 72"]
            with self.subTest(second=second), patch.object(guest, "run", side_effect=states), \
                    patch.object(guest, "launched", side_effect=lambda pid: {71:300, 72:second}[pid]):
                if ordered:
                    self.assertEqual(len(guest.inventory(True, True)), 64)
                else:
                    with self.assertRaises(ValueError):
                        guest.inventory(True, True)

    def test_a_working_site_is_not_refused_for_the_order_of_its_start(self):
        # Every other requirement still refuses: only the order becomes a notice.
        profile = dict(generation=dict(active=dict(a="aa", b="bb")))
        for alive, refused in (("true", False), ("false", True)):
            answers = ["enabled","active"]*2+["","enabled","enabled","success","123",
                                              "aa true no 71", f"bb {alive} no 72"]
            notices = []
            with self.subTest(alive=alive), patch.object(guest, "run", side_effect=answers), \
                    patch.object(guest.sp, "run", return_value=Mock(returncode=0, stdout=b"")), \
                    patch.object(guest, "certificate_status"), patch.object(guest, "policy_status"), \
                    patch.object(guest, "read", return_value=profile), \
                    patch.object(guest, "expected_levels", return_value=[["a"],["b"]]), \
                    patch.object(guest, "launched", side_effect=lambda pid: {71:300, 72:200}[pid]):
                if refused:
                    with self.assertRaises(ValueError):
                        guest.inventory(False, True, self, notices=notices)
                else:
                    guest.inventory(False, True, self, notices=notices)
                    self.assertEqual(notices, ["fuori-ordine"])

    def test_start_order_ignores_a_clock_moved_during_the_boot(self):
        # Measured on 2027-01-02: first synchronization -0.71 s between two levels.
        # Wall times said 12:27:19.489 and then 12:27:19.243 on a healthy site.
        line = "{} (a b) c) S " + " ".join(["0"]*18) + " {} 0 0"
        with patch.object(guest.Path, "read_text", lambda path: line.format(path.parent.name, {"71":1650,"72":1700}[path.parent.name])):
            self.assertLess(guest.launched(71), guest.launched(72))
        with self.assertRaises(ValueError):
            guest.launched(0)

    def test_failed_check_names_its_point(self):
        with tempfile.TemporaryDirectory() as folder:
            log, point = Path(folder, "log"), Path(folder, "controllo")
            log.write_text("Fase salute\n")
            with patch.object(guest, "CHECK", point), patch.object(guest, "LOG", log), \
                 patch.object(guest.Path, "is_relative_to", return_value=True):
                with patch.object(guest, "run", side_effect=["running", "active", "", "inactive"]):
                    self.assertEqual(guest.check(False, True, None, "-"), 21)
                self.assertRegex(point.read_text(), r"^Posizione macchina_guest[.]py [0-9]+ ValueError$")
                output = io.StringIO()
                with patch.object(guest, "service_diagnosis", return_value={}), redirect_stdout(output):
                    guest.diagnose(Path(folder))
            self.assertEqual(json.loads(output.getvalue())["log"], ["fase:salute", point.read_text()])

    def test_ssh_does_not_infer_crash_from_eof(self):
        vm = motors.Qemu(Path("."), dict(id="1"*32, port=2222, mode="minima", root="-", reboots=0))
        cut = Mock()
        with patch.object(motors.sp, "Popen") as start:
            p = start.return_value.__enter__.return_value
            p.stdout.readline.return_value = b""
            p.wait.return_value = 255
            self.assertEqual(vm.ssh("scrivi", cut=cut)[0], 255)
        cut.assert_not_called()


if __name__ == "__main__":
    unittest.main()
