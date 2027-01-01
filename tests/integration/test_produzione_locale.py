"""D-238, consegna sintetica offline. Nessun motore, rete o modifica alla fiducia dell'host."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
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
    def test_delivery_and_custody(self, check):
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
        for check, args in ((self.check_refusals, (machine, p, services)), (self.check_review, (machine, services, site)),
                            (self.check_creation, ()), (self.check_cycle, ()), (self.check_wait, (machine, p, services)),
                            (self.check_people, (site, services))):
            with self.subTest(check=check.__name__):
                check(*args)

    def check_refusals(self, machine, p, services):
        ident = uuid.uuid4()
        def guard(c=machine, params=p, cfg=services, variant="produzione-locale"):
            custode_macchina.guard(ident.hex, str(ident), ident.hex, machine["dnsName"], c, cfg,
                                   variant=variant, params=params)
        guard()
        for variant in ("laboratorio", "produzione", ""):
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                guard(variant=variant)
        for change in (dict(dnsName="banco.example.org"), dict(domain="api.example.org"), dict(iamHost="iam.example.org"),
                       dict(custodian="laboratorio"), dict(address="192.0.2.1/24"), dict(iamKind="existing-iam")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard(c=machine | change)
        for change in (dict(runner=True), dict(ambiente="laboratorio"), dict(custode="altro"),
                       dict(generation="altro"), dict(runnerAccount="altro"), dict(windowHours=0),
                       dict(dnsName="altro.test"), dict(address="10.0.2.16/24"), dict(zone="altro.test"),
                       dict(iamKind="existing-iam"), dict(admin="altro"), dict(callback="https://altro.test")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard(params=p | change)
        for key in ("profilo", "catena", "chiave", "directory", "contatto"):
            with self.subTest(tls=key), self.assertRaises(ValueError):
                guard(params=dict(p, tls=p["tls"] | {key:"altro"}),
                      cfg=dict(services, tls=services["tls"] | {key:"altro"}))
        for key in ("api", "iam", "ambiente", "catena", "chiave", "profilo"):
            with self.subTest(servizi=key), self.assertRaises(ValueError):
                guard(cfg=dict(services, tls=services["tls"] | {key:"altro"}))
        for key in ("public", "iam", "caddy"):
            with self.subTest(address=key), self.assertRaises(ValueError):
                guard(cfg=dict(services, addresses=services["addresses"] | {key:"192.0.2.1"}))
        for change in (dict(mode="github"), dict(custode="altro"), dict(ambiente="laboratorio")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard(cfg=dict(services, runner=services["runner"] | change))

    def check_review(self, machine, services, site):
        ident = uuid.uuid4()
        pin = hashlib.sha256((self.folder/"SHA256SUMS").read_bytes()).hexdigest()
        source = dict(sys_vendor="QEMU", product_uuid=str(ident), **{"instance-id":ident.hex})
        observed = {"systemd-detect-virt":"kvm", "ip":json.dumps([dict(addr_info=[dict(local="10.0.2.15", prefixlen=24)])])}
        host = SimpleNamespace(errors=[], local=True, c=machine, state=dict(plan="p"), plan="p",
                               site=dict(site, access=dict(site["access"], codeRoot=str(custode_macchina.REPO))))
        def review(value=pin):
            return custode_macchina.review(ident.hex, self.folder, "log", variant="produzione-locale", pin=value)
        with patch.object(custode_macchina, "sys", flags=SimpleNamespace(isolated=True)), \
                patch.object(os, "geteuid", create=True, return_value=0), patch.object(os, "umask"), \
                patch.object(os, "uname", create=True, return_value=SimpleNamespace(nodename=machine["dnsName"])) as uname, \
                patch.object(Path, "read_text", lambda path: source[path.name]), \
                patch.object(guest, "run", side_effect=lambda command, *args: observed[command]), \
                patch.object(consegna.services, "private", return_value=services) as private, \
                patch.object(consegna.services, "Host", return_value=host), \
                patch.object(custode_macchina, "decide") as decide:
            review()
            decide.assert_called_once_with(host, "log")
            decide.reset_mock()
            for key, wrong in (("systemd-detect-virt","none"), ("ip","[]")):
                with self.subTest(key=key), patch.dict(observed, {key:wrong}), self.assertRaises(ValueError):
                    review()
            for key, wrong in (("sys_vendor","real"), ("product_uuid",str(uuid.uuid4())), ("instance-id",uuid.uuid4().hex)):
                with self.subTest(key=key), patch.dict(source, {key:wrong}), self.assertRaises(ValueError):
                    review()
            with self.assertRaises(ValueError):
                review("0"*64)
            with patch.object(uname.return_value, "nodename", "another.test"), self.assertRaises(ValueError):
                review()
            for key, value in (("iamPort",8443), ("gatewayPort",9443), ("domain","other.test"), ("recovery",{})):
                with self.subTest(key=key), patch.dict(host.site, {key:value}), self.assertRaises(ValueError):
                    review()
            with patch.object(host, "c", dict(machine, custodian="altro")), self.assertRaises(ValueError):
                review()
            with patch.object(private, "return_value", dict(services, site="altro")), self.assertRaises(ValueError):
                review()
            for filename in ("macchina.json", "servizi.json", consegna.PARAM):
                path = self.folder/filename
                raw = path.read_bytes()
                try:
                    path.write_bytes(raw+b" ")
                    with self.subTest(filename=filename), self.assertRaises(ValueError):
                        review()
                finally:
                    path.write_bytes(raw)
            decide.assert_not_called()

    def check_creation(self):
        args = ["crea", "--variante", "produzione-locale", "--consegna", str(self.folder)]
        vm = fixture.Fake()
        banco = bench.Bench(self.tmp, "qemu", {"qemu": vm.engine})
        banco.execute(bench.parser().parse_args(["immagine"]))
        for refused in (args[:3]+["--minima", "--custode-sintetico"], args[:3]+["--minima"], ["crea", *args[3:]],
                        ["crea", *args[3:], "--custode-sintetico"]):
            with self.assertRaises(ValueError):
                banco.execute(bench.parser().parse_args(refused))
        banco.s["motor"] = "hyperv"
        with self.assertRaises(ValueError):
            banco.execute(bench.parser().parse_args(args))
        with self.assertRaises(ValueError):
            banco.execute(bench.parser().parse_args(args+["--custode-sintetico"]))
        banco.s["motor"] = "qemu"
        self.assertEqual(vm.events, ["image"])
        banco.execute(bench.parser().parse_args(args))
        self.assertFalse(banco.s["synthetic"])
        self.check_transport(banco.s, "manuale")
        self.assertEqual(banco.s["variant"], "produzione-locale")
        vm.status = 75
        self.assertEqual(banco.execute(bench.parser().parse_args(["installa"])), 75)
        self.assertNotIn("votes", banco.s)
        self.assertEqual(banco.s["state"], "installazione")
        with patch.object(motors, "run") as run:
            motors.Qemu(self.tmp, banco.s).start()
        self.assertIn("restrict=on", run.call_args.args[-1])
        self.assertIn("guestfwd=", run.call_args.args[-1])

    def check_transport(self, state, mode):
        with patch.object(motors.sp, "Popen") as start:
            start.return_value.__enter__.return_value.stdout.readline.return_value = b""
            motors.Qemu(self.tmp, state).ssh("installa")
            self.assertEqual(shlex.split(start.call_args.args[0][-1])[-4:],
                             [state["id"], state["mediaPin"], "produzione-locale", mode])
            with self.assertRaises(ValueError):
                motors.HyperV(self.tmp, state).ssh("installa")

    def check_cycle(self):
        vm = fixture.Fake()
        folder = self.tmp/"cycle"
        folder.mkdir()
        banco = bench.Bench(folder, "qemu", {"qemu": vm.engine})
        def go(*args):
            banco.save(command=args[0])
            return banco.execute(bench.parser().parse_args(args))
        go("immagine")
        go("crea", "--variante", "produzione-locale", "--consegna", str(self.folder), "--custode-sintetico")
        self.check_transport(banco.s, "sintetico")
        with self.assertRaises(ValueError):
            go("installa")
        for key in custode_macchina.VOTES:
            with patch.object(vm, "ssh", return_value=(75, "APPROVATO "+key+" "+"a"*64)):
                self.assertEqual(go("installa"), 75)
        self.assertEqual(go("installa"), 0)
        for event in (None, "riavvia", "riavvia", "stacca"):
            if event:
                self.assertEqual(go(event), 0)
            with patch.object(vm, "ssh", return_value=(0, vm.digest+" 8.5 attesa")):
                self.assertEqual(go("verifica"), 0)
            if not event:
                for cmd in ("aggiorna", "ritorno", "copia"):
                    with self.assertRaises(ValueError):
                        go(cmd)
                    self.assertNotIn("nonce", banco.s)
        self.assertTrue(banco.s["recovered"])
        doc = dict(conteggi=[[1,0,0]]*9, righe=[], attese=0, incomplete=0)
        for mode in ("leggi", "prova"):
            with patch.object(vm, "ssh", return_value=(0, json.dumps(doc))):
                self.assertEqual(go("collaudo", mode), 0)

    def check_people(self, site, services):
        from prova_iam import Lab
        import site_access
        from requests import Request
        from tools.collaudo.wire import Endpoint

        work = self.tmp/"servizi"
        work.mkdir()
        (self.tmp/"clients").mkdir()
        (self.tmp/"clients/gateway").write_text("fixture")
        host = SimpleNamespace(work=work, created=work, root=self.tmp, site=site, cfg=services)
        plan = dict(roles=dict(amministratore="admin"), tenant="test", clients={}, audience="gateway",
                    scopes=dict(human=["mcp.connect"]), iamAfterAccess=dict(additions=[]))
        endpoint = dict(kind="routes", id="public-mcp-endpoint",
                        body=dict(uri="/mcp", plugins={"openid-connect":dict(scope="mcp.connect")}))
        for key, doc in (("authorization", plan), ("gateway", dict(resources=[endpoint])), ("iam-additions", dict(additions=[]))):
            (work/(key+".json")).write_bytes(consegna.encode(doc))
        uid = str(uuid.uuid4())
        account = {}
        role = dict(id="1", name="admin")

        def admin(path, method="GET", **kwargs):
            if path == "users":
                self.assertEqual(method, "POST")
                account.update(kwargs["json"], id=uid)
            elif path == "users?exact=true&username=amministratore":
                return Mock(**{"json.return_value":[account] if account else []})
            else:
                data = {"users/"+uid:account, "roles/admin":role, "users/"+uid+"/role-mappings/realm":[role]}
                return Mock(**{"json.return_value":data[path]})

        with patch.object(Lab, "admin", side_effect=admin), patch.object(os, "fchown", create=True), \
                patch.object(custode_macchina.ingresso, "reconcile_callbacks"):
            lab = custode_macchina.people(host, plan, True)
        self.addCleanup(lab.http.close)
        self.assertEqual(guest.read(work/"identita.json"), dict(id=uid, roles=["amministratore"]))
        self.assertEqual(account["username"], "amministratore")
        self.assertEqual(lab.issuer, "https://iam.ouf.test/realms/"+site["realm"])
        self.assertEqual(lab.public, "https://api.ouf.test")
        peers = {role:Endpoint("10.0.2.15", 443, name, None)
                 for role, name in (("iam", site["iamHost"]), ("public", site["domain"]))}
        installed = SimpleNamespace(ingress=peers.__getitem__)
        user = guest.probe_user(self.tmp, site, services, installed)
        self.addCleanup(user.http.close)
        self.assertEqual(user.password("amministratore"), account["credentials"][0]["value"])
        self.assertEqual((user.issuer, user.public), (lab.issuer, lab.public))
        for url, name in ((user.issuer+"/protocol/openid-connect/auth", site["iamHost"]),
                          (user.public+"/oauth2/authorization/ouf-ths", site["domain"])):
            adapter = user.http.get_adapter(url)
            request = Request("GET", url).prepare()
            with patch.object(adapter, "cert_verify") as verify, patch("urllib3.HTTPSConnectionPool.urlopen",
                    autospec=True, side_effect=RuntimeError) as send, self.assertRaises(RuntimeError):
                adapter.send(request)
            pool = send.call_args.args[0]
            self.assertEqual((pool.host, pool.port, pool.assert_hostname), ("10.0.2.15", 443, name))
            self.assertEqual(pool.conn_kw["server_hostname"], name)
            self.assertEqual(request.headers["Host"], name)
            self.assertEqual(verify.call_args.args[2], str(guest.ANCHOR))
        for url in (user.iam+"/admin/", user.iam+"/realms/master/", user.internal+"/"):
            self.assertIs(user.http.get_adapter(url), user.http.adapters["https://"])
        with patch.dict(peers, iam=peers["iam"]._replace(address=services["addresses"]["iam"])), self.assertRaises(ValueError):
            guest.probe_user(self.tmp, site, services, installed)
        base = user.issuer+"/protocol/openid-connect/"
        discovery = dict(issuer=user.issuer, token_endpoint=base+"token", jwks_uri=base+"certs")
        (self.tmp/"ca.pem").write_bytes(b"fixture")
        site = dict(site, files={"ca.pem":delivery.d213.sha(b"fixture")})
        site["access"]["humanScopes"] = ["mcp.connect"]
        metadata = consegna.access.oauth(user.issuer, user.public, ["mcp.connect"])[consegna.access.META]
        replies = [Mock(status_code=status, content=body) for status, body in
                   ((200,json.dumps(discovery)), (200,"{}"), (200,metadata), (401,""), (200,""))]
        with patch.object(user, "send", side_effect=replies) as send, redirect_stdout(io.StringIO()):
            site_access.live(site, self.tmp, edge=user)
        self.assertEqual(send.call_args_list[1].args[0], base+"certs")

    def check_wait(self, machine, p, services):
        ident = uuid.uuid4()
        (self.tmp/"journal").mkdir()
        (self.tmp/"journal/servizi.json").touch()
        (self.tmp/"macchina.pronta").touch()
        cfg = dict(machine, paths=dict(root=str(self.tmp), bundle=str(self.tmp/"pacchetti")))
        with patch.object(guest, "mount"), patch.object(guest, "LAB", self.tmp), \
                patch.object(guest, "LOG", self.tmp/"log"), patch.object(guest.os, "umask"), \
                patch.object(guest, "machine_session", return_value=(cfg, p)), \
                patch.object(guest, "read", side_effect=lambda path: {"servizi.json":services,
                    "sito.json":dict(access=dict(codeRoot=str(HERE.parents[1])))}.get(path.name, cfg)), \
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
            vote.return_value = "iam", "a"*64
            with patch.object(guest, "require_qemu"), redirect_stdout(io.StringIO()) as out, patch.object(sys, "path", sys.path.copy()):
                self.assertEqual(guest.install(False, "-", identity=ident.hex, pin="b"*64,
                    variant="produzione-locale", custody_mode="sintetico"), 75)
            vote.assert_called_once_with(ident.hex, guest.MEDIA, "", variant="produzione-locale", pin="b"*64)
            self.assertEqual(out.getvalue().strip(), "APPROVATO iam "+"a"*64)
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
