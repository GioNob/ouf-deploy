"""Banco ricerca-esterna, solo file temporanei e servizi simulati."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import prova_macchina as bench
import macchina_motori as motors
import macchina_ricerca as vm
import prova_catalogo as cat
import prova_generale as lab
import test_a5_consegna as delivery
import test_prova_macchina as fixture
from scripts.a5 import consegna


def model(*args):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        if bench.main(["modello", *args]):
            raise ValueError(out.getvalue())
    return json.loads(out.getvalue())


class Delivery(unittest.TestCase):
    live = True
    setUp = delivery.LiveDelivery.setUp

    @patch.object(delivery.d213, "check_delivery")
    def test_delivery(self, check):
        params = model("--variante", "ricerca-esterna")
        normal = model()
        port = params["liveCatalog"]
        self.assertEqual(params, dict(normal, liveCatalog=port))
        self.assertEqual(port, dict(lab.catalog_parameters(), bridge=normal["liveCatalog"]["bridge"]))
        self.param.write_bytes(consegna.encode(params))
        with redirect_stdout(io.StringIO()):
            delivery.LiveDelivery.build_catalog(self, port, consegna.read(consegna.REPO/"ops/catalog-egress.example.json"),
                                                "sha256:"+"1"*64)
        site = consegna.read(self.folder/"ingressi/sito.json")
        cfg = vm.configuration(site, params)
        fence = cfg["fence"]
        self.assertEqual((fence["control"], fence["resolver"], fence["uplink"]), ("local", cat.DNS, cat.UPLINK))
        entry, = fence["catalogs"]
        self.assertEqual(entry["ca"], "/ca/rehearsal.pem")
        self.assertTrue(entry["baseUrl"].endswith(".example"))
        self.assertEqual(cfg["semantic"][entry["id"]]["probe-term"], lab.load(lab.REPO/"tests/fixtures/catalog-lab.json")["probe"])
        self.assertEqual(fence["catalogs"], consegna.read(self.folder/"ingressi/policy.json")["liveCatalogues"])
        for bad in (dict(site, domain=""), dict(site, liveCatalog="{}"), dict(site, root="/srv/altro")):
            with self.assertRaises((ValueError, KeyError)):
                vm.configuration(bad, params)

        motor = fixture.Fake()
        banco = bench.Bench(self.tmp, "qemu", {"qemu":motor.engine})
        banco.execute(bench.parser().parse_args(["immagine"]))
        args = ["crea", "--consegna", str(self.folder)]
        for refused in (args, args+["--custode-sintetico"], ["crea","--minima","--variante","ricerca-esterna"]):
            with self.assertRaises(ValueError):
                banco.create(bench.parser().parse_args(refused))
        banco.execute(bench.parser().parse_args(args+["--variante", "ricerca-esterna", "--custode-sintetico"]))
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(bench.main(["--lavoro", str(self.tmp), "stato"], {"qemu":motor.engine}), 0)
        self.assertEqual(json.loads(out.getvalue())["variante"], "ricerca-esterna")
        self.assertTrue(banco.s["catalogs"])
        with patch.object(motor, "ssh", side_effect=[(0,"a"*64+" 2 attesa"),(0,"a"*64+" 4 ammesse")]), patch("time.sleep"):
            self.assertEqual(banco.verify(10), 0)
        self.assertEqual(banco.s["destinations"], "ammesse")


class OpenPage(unittest.TestCase):
    def test_page_follows_a_new_sign_in(self):
        """The same page stays open for more than ten minutes, while the journey signs in again."""
        class Person:
            renew, asked = 600, 0
            due = False
            def login(self):
                if self.due: self.renew, self.due = 1200, False
            def form_token(self, ref):
                self.asked += 1
                return dict(csrfHeader="X-CSRF-TOKEN",csrfToken="nuova")
        who, headers = Person(), {"x-csrf-token":"vecchia","accept":"application/json"}
        cat.renew_form(who,"scheda",headers,600)
        self.assertEqual((headers["x-csrf-token"],who.asked),("vecchia",0))
        who.due = True
        cat.renew_form(who,"scheda",headers,600)
        self.assertEqual(headers,{"x-csrf-token":"nuova","accept":"application/json"})
        self.assertEqual(who.asked,1)


class Bench(unittest.TestCase):
    def test_existing_models(self):
        normal = model()
        self.assertEqual(normal, model("--variante", "laboratorio"))
        expected = dict(bridge="10.76.3.0/29", uplink="ens3", resolver="192.0.2.2", exclude_cidrs=["10.0.2.0/24"])
        self.assertEqual(normal["liveCatalog"], expected)
        self.assertEqual((normal["ambiente"], normal["custode"], normal["runner"]), ("laboratorio", "laboratorio", False))
        production = model("--variante", "produzione-locale")
        self.assertEqual(production["liveCatalog"], expected)
        self.assertEqual((production["ambiente"], production["runner"], production["tls"]["profilo"]),
                         ("produzione", False, "catena-fornita"))

    def test_guard(self):
        root = Path("/var/lib/ouf-lab-test")
        def prepare(folder=root, name="test", labels=("ouf.rehearsal=test",), uid=0, owner="a"*32,
                    mode=0o700, user=0, resolved=root):
            with patch.object(Path, "resolve", return_value=resolved), patch.object(os, "geteuid", create=True, return_value=user), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=uid, st_mode=mode)), \
                    patch.object(cat, "load", return_value=owner) as read:
                cat.prepare(folder, name, labels, {})
                read.assert_called_once_with(root/"owner")
        with patch.object(cat, "start") as start:
            prepare()
            start.assert_called_once_with(root, {})
            start.reset_mock()
            for bad in (dict(folder=vm.ROOT), dict(name="test!"), dict(labels=[]), dict(uid=1),
                        dict(mode=0o750), dict(user=1), dict(owner="G"*32), dict(resolved=vm.ROOT)):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    prepare(**bad)
            start.assert_not_called()

    def test_seed(self):
        cloud = dict(write_files=[], runcmd=[])
        motors.research_catalog(cloud)
        by_name = {Path(row["path"]).name:row["content"] for row in cloud["write_files"]}
        self.assertIn("PathExists="+vm.SITE.as_posix(), by_name["banco-ricerca.path"])
        self.assertIn("Before="+vm.live.UNIT+".service", by_name["banco-ricerca.service"])
        self.assertIn("macchina_ricerca.py catalogo", by_name["banco-ricerca.service"])
        self.assertIn("banco-ricerca.path", cloud["runcmd"][0])
        self.assertIn("banco-ricerca.service", cloud["runcmd"][0])

    def test_reboot_only_replaces_the_process_and_network(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))/"private"/"ouf-lab"
        site = root.parent.parent/"site.json"
        site.write_text(json.dumps(dict(access=dict(codeRoot=vm.CODE.as_posix()))))
        params = lab.catalog_parameters()
        cfg = dict(control="local", **{k:params[k] for k in ("resolver","uplink","catalogs")})
        def launch(command, **kwargs):
            self.assertEqual(command[-3:], [str(site), vm.OWNER, str(root)])
            self.assertFalse((root/"catalog-ready").exists())
            self.assertIn(str(vm.CODE/"tests/integration"), kwargs["env"]["PYTHONPATH"])
            vm.save(root/"catalog-ready", [123, 456])
            return Mock(**{"poll.return_value":None})
        with patch.object(vm, "SITE", site), patch.object(vm.machine, "private_directory"), \
                patch.object(vm, "certificate"), patch.object(cat, "run", return_value="") as run, \
                patch.object(cat, "check") as check, patch.object(cat.shutil, "which", return_value="ip"), \
                patch.object(cat.subprocess, "Popen", side_effect=launch) as popen:
            vm.catalog(root, "a"*32, "boot1", cfg)
            self.assertFalse((root/"owner").exists())
            keep = ("catalog-requests", "catalog-terms.json", "percorso-discovery.json", "catalog.key")
            for name in keep:
                (root/name).write_text("prova")
            vm.catalog(root, "a"*32, "boot1", cfg)
            self.assertEqual(popen.call_count, 1)
            vm.catalog(root, "a"*32, "boot2", cfg)
            self.assertEqual(popen.call_count, 2)
            self.assertEqual(check.call_count, 3)
            for name in keep:
                self.assertEqual((root/name).read_text(), "prova")
            with self.assertRaises(ValueError):
                vm.catalog(root, "b"*32, "boot2", cfg)
            check.side_effect = ValueError("Recinto cambiato")
            with self.assertRaises(ValueError):
                vm.catalog(root, "a"*32, "boot2", cfg)
            self.assertEqual(popen.call_count, 2)
            check.side_effect = [FileNotFoundError(), None]
            vm.save(root/"catalog-ready", [99999999, 456])
            run.reset_mock()
            run.side_effect = lambda *args: '[{"type":"blackhole","metric":32000}]' if "-j" in args else ""
            vm.catalog(root, "a"*32, "boot2", cfg)
            self.assertEqual(popen.call_count, 3)
            self.assertFalse(any("blackhole" in c.args or "-f" in c.args for c in run.call_args_list))

    def test_certificate_reuse_and_refusal(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = root/cat.fence.UNIT/"ca"/"rehearsal.pem"
        def issue(folder, path, host):
            path.write_bytes(b"pubblico")
            (folder/"catalog.key").write_bytes(b"privato")
        def checked(path, mode):
            self.assertEqual(mode, 0o444 if path == ca else 0o600)
            return path.read_text()
        with patch.object(vm.machine, "private_directory") as private, patch.object(cat, "run"), \
                patch.object(vm.machine, "checked_file", side_effect=checked), patch.object(cat, "issue", side_effect=issue) as make:
            vm.certificate(root, ca, "one.example")
            vm.certificate(root, ca, "one.example")
            self.assertEqual([c.args[0] for c in private.call_args_list], [ca.parent.parent, ca.parent]*2)
            ca.write_bytes(b"altro")
            with self.assertRaises(ValueError):
                vm.certificate(root, ca, "one.example")
            make.assert_called_once()

    def test_ack_after_publication_is_bound_to_the_installed_batch(self):
        batch = dict(ontopia=dict(epoch=1, catalogHash="prima", publicationSetId="iniziale"))
        with patch.object(Path, "exists", return_value=False):
            bench.guest.catalog_ack(batch, "ACKED|prima|1|iniziale", True)
            with self.assertRaises(ValueError):
                bench.guest.catalog_ack(batch, "ACKED|dopo|2|nuova", True)
        receipt = dict(binding=lab.ontopia.hash_json(batch), pin=dict(publicationSetId="nuova", catalogHash="dopo"))
        with patch.object(Path, "exists", return_value=True), patch.object(bench.guest, "read", return_value=receipt):
            bench.guest.catalog_ack(batch, "ACKED|dopo|2|nuova", True)
            bench.guest.catalog_ack(batch, "ACKED|prima|1", False)
            for row in ("ACKED|prima|1|iniziale", "ACKED|dopo|2|altra", "ACKED|dopo|1|nuova",
                        "ACKED|altro|2|nuova", "PENDING|dopo|2|nuova"):
                with self.assertRaises(ValueError):
                    bench.guest.catalog_ack(batch, row, True)
            with self.assertRaises(ValueError):
                bench.guest.catalog_ack(dict(batch, extra=True), "ACKED|dopo|2|nuova", True)

    def test_only_external_review(self):
        import prova_percorso as path
        from tools.collaudo import readers
        services = dict(sources=dict(gateway="gateway"))
        installed = SimpleNamespace(out=vm.GEN/"servizi/live", batch=dict(ontopia=dict(liveFiles=True)))
        def review(root, site, refresh, module, deadline, catalog):
            self.assertIs(module, lab)
            self.assertIs(catalog, installed.batch["ontopia"])
            self.assertIsNone(refresh(root/"live"))
            self.assertEqual(path.Lab(root, site).root, root)
            return {"esterna", "adozione", "offerta_verificata"}
        output = io.StringIO()
        targets = {"live":installed.out, "lock.json":vm.MEDIA/"servizi.json"}
        with patch.object(readers, "Installed", return_value=installed), patch.object(os, "chdir"), \
                patch.object(vm, "load", side_effect=[services, dict(done=dict(salute=True))]), \
                patch.object(os.path, "lexists", return_value=True), patch.object(Path, "is_symlink", return_value=True), \
                patch.object(Path, "readlink", lambda link: targets[link.name]), patch.object(path, "Lab"), \
                patch.object(lab, "refresh"), patch.object(lab, "catalog_owner", create=True), \
                patch.object(vm.guest, "probe_user") as session, patch.object(cat, "run"), \
                patch.object(lab, "catalog_ready") as ready, patch.object(path, "run") as others, \
                patch.object(path, "external_review", side_effect=review) as external, redirect_stdout(output):
            vm.journey(vm.ROOT, {}, {})
            session.assert_called_once_with(vm.GEN, {}, services, installed)
            ready.assert_called_once_with(vm.ROOT, {})
            external.assert_called_once()
            others.assert_not_called()
        self.assertEqual(output.getvalue().strip(), "RIUSCITO ricerca")
