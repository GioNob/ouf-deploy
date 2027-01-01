"""D-238, consegna sintetica offline. Nessun motore, rete o modifica alla fiducia dell'host."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parents[1])]
import custode_macchina
import macchina_guest as guest
import macchina_motori as motors
import prova_macchina as bench
import test_a5_consegna as delivery
import test_prova_macchina as fixture
from scripts.a5 import caddy, consegna


class Production(unittest.TestCase):
    live = True
    setUp = delivery.LiveDelivery.setUp

    @patch.object(delivery.d213, "check_delivery")
    def test_delivery_and_manual_wait(self, check):
        def model(*args):
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(io.StringIO()):
                self.assertEqual(bench.main(["modello", *args]), 0)
            return consegna.normalized(json.loads(output.getvalue()))

        lab = model()
        self.assertEqual(lab, model("--variante", "laboratorio"))
        self.assertEqual(consegna.tls.options(lab)["profilo"], "interno")
        self.assertEqual((lab["ambiente"], lab["custode"], lab["runner"]), ("laboratorio", "laboratorio", False))
        p = model("--variante", "produzione-locale")
        self.assertEqual(p["liveCatalog"], lab["liveCatalog"])
        self.assertEqual((p["ambiente"], p["runner"], p["tls"]["profilo"]), ("produzione", False, "catena-fornita"))
        self.param.write_bytes(consegna.encode(p))
        self.data["images"]["caddy"] = self.data["caddyDigest"] = consegna.tls.CADDY
        (self.folder/"immagini/caddy.tar").write_bytes(b"fixture")
        with redirect_stdout(io.StringIO()):
            delivery.LiveDelivery.build_catalog(self, p["liveCatalog"],
                consegna.read(consegna.REPO/"ops/catalog-egress.example.json"), "sha256:"+"1"*64)
        machine = guest.read(self.folder/"macchina.json")
        services = guest.read(self.folder/"servizi.json")
        site = guest.read(self.folder/"ingressi/sito.json")
        self.assertEqual(site["iamPort"], 443)
        self.assertIn("caddy", site["recovery"])
        self.assertEqual(guest.read(self.folder/"ingressi/firewall.json"), consegna.tls.firewall(p["address"]))
        self.assertEqual(consegna.services.parameters(services), [])
        self.assertEqual(machine["custodian"], "mario_rossi")
        guest.production_site(machine, p, services)
        self.check_refusals(machine, p, services)
        self.check_creation()
        self.check_manual_wait(machine, p, services)

    def check_refusals(self, machine, p, services):
        ident = uuid.uuid4()
        with self.assertRaises(ValueError):
            custode_macchina.guard(ident.hex, str(ident), ident.hex, machine["dnsName"], machine, services)
        for change in (dict(domain="api.example.org"), dict(iamHost="iam.example.org"),
                       dict(custodian="laboratorio"), dict(address="192.0.2.1/24"), dict(iamKind="existing-iam")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guest.production_site(machine | change, p, services)
        for change in (dict(runner=True), dict(ambiente="laboratorio"), dict(custode="altro"),
                       dict(tls=dict(p["tls"], profilo="interno"))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guest.production_site(machine, p | change, services)
        for change in (dict(mode="github"), dict(custode="altro"), dict(ambiente="laboratorio")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guest.production_site(machine, p, dict(services, runner=services["runner"] | change))

    def check_creation(self):
        args = ["crea", "--variante", "produzione-locale", "--consegna", str(self.folder)]
        vm = fixture.Fake()
        banco = bench.Bench(self.tmp, "qemu", {"qemu": vm.engine})
        banco.execute(bench.parser().parse_args(["immagine"]))
        for refused in (args+["--custode-sintetico"], args[:3]+["--minima"], ["crea", *args[3:]],
                        ["crea", *args[3:], "--custode-sintetico"]):
            with self.assertRaises(ValueError):
                banco.execute(bench.parser().parse_args(refused))
        banco.s["motor"] = "hyperv"
        with self.assertRaises(ValueError):
            banco.execute(bench.parser().parse_args(args))
        banco.s["motor"] = "qemu"
        self.assertEqual(vm.events, ["image"])
        banco.execute(bench.parser().parse_args(args))
        self.assertFalse(banco.s["synthetic"])
        self.assertEqual(banco.s["variant"], "produzione-locale")
        vm.status = 75
        self.assertEqual(banco.execute(bench.parser().parse_args(["installa"])), 75)
        self.assertNotIn("votes", banco.s)
        self.assertEqual(banco.s["state"], "installazione")
        with patch.object(motors, "run") as run:
            motors.Qemu(self.tmp, banco.s).start()
        self.assertIn("restrict=on", run.call_args.args[-1])
        self.assertIn("guestfwd=", run.call_args.args[-1])

    def check_manual_wait(self, machine, p, services):
        ident = uuid.uuid4()
        (self.tmp/"journal").mkdir()
        (self.tmp/"journal/servizi.json").touch()
        (self.tmp/"macchina.pronta").touch()
        cfg = dict(machine, paths=dict(root=str(self.tmp), bundle=str(self.tmp/"pacchetti")))
        with patch.object(guest, "mount"), patch.object(guest, "LAB", self.tmp), \
                patch.object(guest, "LOG", self.tmp/"log"), patch.object(guest.os, "umask"), \
                patch.object(guest, "machine_session", return_value=(cfg, p)), \
                patch.object(guest, "read", side_effect=lambda path: services if path.name=="servizi.json" else cfg), \
                patch.object(guest, "prepare_chain") as chain, patch.object(guest, "custody", return_value=self.tmp), \
                patch.object(guest.sp, "run"), patch.object(guest.sp, "Popen") as start, \
                patch.object(guest.shutil, "disk_usage", return_value=SimpleNamespace(free=30 << 30)), \
                patch.object(guest.os, "sysconf", return_value=1 << 20, create=True), \
                patch.object(custode_macchina, "review") as vote:
            start.return_value.__enter__.return_value.wait.return_value = 75
            self.assertEqual(guest.install(False, "-", identity=ident.hex, variant="produzione-locale"), 75)
            self.assertEqual(start.call_args.args[0], ["bash", "./installa.sh"])
            chain.assert_called_once()
            vote.assert_not_called()
            with self.assertRaises(ValueError):
                guest.lab_session(ident.hex, "a"*64)


class Certificates(unittest.TestCase):
    def test_pair_and_both_names(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()/"tls"
        anchor = folder.parent/"banco.crt"
        with patch.object(guest, "LAB", folder.parent), patch.object(guest, "ANCHOR", anchor), \
                patch.object(guest, "run") as run:
            guest.prepare_chain()
            before = (folder/"chiave.pem").read_bytes()
            guest.prepare_chain()
            run.assert_called_once_with("update-ca-certificates")
            self.assertEqual(before, (folder/"chiave.pem").read_bytes())
            anchor.write_bytes(b"altra CA")
            with self.assertRaises(ValueError):
                guest.prepare_chain()
        self.assertEqual({p.name for p in folder.iterdir()}, {"ca.crt", "catena.pem", "chiave.pem", "pronta"})
        settings = dict(api="api.ouf.test", iam="iam.ouf.test", catena=str(folder/"catena.pem"),
                        chiave=str(folder/"chiave.pem"))
        self.enterContext(patch.dict(os.environ, SSL_CERT_FILE=str(folder/"ca.crt")))
        if os.name == "posix" and os.geteuid():
            # Solo il proprietario è simulato sul runner senza privilegi, come in test_tls_pubblico.
            lstat = Path.lstat
            def owned(path):
                info = lstat(path)
                return os.stat_result((*info[:4], 0, *info[5:])) if path.parent == folder else info
            self.enterContext(patch.object(Path, "lstat", owned))
        self.assertTrue(caddy.supplied(settings))
        with self.assertRaises(subprocess.CalledProcessError):
            caddy.supplied(dict(settings, iam="other.ouf.test"))
