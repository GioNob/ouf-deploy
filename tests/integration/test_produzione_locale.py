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


class Actions(unittest.TestCase):
    flags = ["--variante", "prova-actions", "--repository", "Esempio/distribuzione-prova",
             "--repository-id", "123", "--environment-id", "456", "--reviewer-id", "77", "--reviewer-id", "88"]

    def test_parameters(self):
        from scripts.a5 import parametri
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(bench.main(["modello", *self.flags]), 0)
        p = json.loads(out.getvalue())
        self.assertEqual(parametri.errors(p, consegna.model()), [])
        self.assertEqual(consegna.normalized(p), p)
        self.assertIs(p["runner"], True)
        self.assertEqual(p["ambiente"], "produzione")
        self.assertEqual(p["liveCatalog"]["resolver"], "1.1.1.1")
        self.assertEqual(p["deploy"], dict(repository=self.flags[3], branch="main",
                                           repositoryId=123, environmentId=456, reviewerIds=[77, 88]))
        for flags in (self.flags[:2], self.flags[:-4], self.flags[:-1]+["77"],
                      self.flags[:5]+["1"]+self.flags[6:], self.flags[2:]):
            with self.subTest(flags=flags), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(bench.main(["modello", *flags]), 2)

    def test_network(self):
        import rete_actions as net
        policy = net.rules(987, ["8.8.8.0/24"])
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                      "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "8.8.8.0/24"):
            self.assertLess(policy.index("ip daddr "+block+" drop"), policy.index("tcp dport 443 accept"))
        self.assertIn("meta nfproto ipv6 drop", policy)
        self.assertIn("ip daddr 1.1.1.1 udp dport 53 accept", policy)
        self.assertIn("ip daddr 1.1.1.1 tcp dport 53 accept", policy)
        self.assertNotIn("dport 80 ", policy)
        self.assertIn("meta skgid 987 jump macchina", policy)
        self.assertLess(policy.index("fib daddr type local drop"), policy.index("tcp dport 443 accept"))
        self.assertEqual([line for line in policy.splitlines() if line.endswith(" accept")], [
            "ip saddr 127.0.0.1 ip daddr 127.0.0.1 meta l4proto tcp ct direction reply accept",
            "ip daddr 1.1.1.1 udp dport 53 accept", "ip daddr 1.1.1.1 tcp dport 53 accept",
            "tcp dport 443 accept"])
        self.assertEqual(policy.strip().splitlines()[-3].strip(), "counter drop")

    def test_observe_systemd(self):
        root = Path("/srv/ouf-lab")
        out = io.StringIO()
        with patch.object(guest.sp, "Popen", side_effect=AssertionError), redirect_stdout(out), \
                patch.object(guest, "effect", side_effect=[False, True]) as effect, \
                patch.object(guest.time, "sleep", side_effect=[None, InterruptedError]), self.assertRaises(InterruptedError):
            guest.observe_iam(root)
        self.assertEqual(out.getvalue(), "ARMATO\nTAGLIO\n")
        self.assertEqual(effect.call_count, 2)
        effect.assert_called_with(root, "iam")

    def test_network_required_on_every_start(self):
        s = dict(id="1"*32, variant="prova-actions", mode="completa", synthetic=False,
                 port=2222, ram=16384)
        vm = motors.Qemu(HERE, s)
        with patch.object(motors, "run") as run, patch.object(motors, "filtered_qemu") as guard:
            guard.side_effect = lambda *args: ("guard", *args)
            vm.start()
            self.assertEqual(run.call_args.args[0], "guard")
            nic = run.call_args.args[-1]
            self.assertNotIn("restrict=on", nic)
            self.assertIn("ipv6=off", nic)
            self.assertIn("hostfwd=tcp:127.0.0.1:2222-:22", nic)
            self.assertIn("guestfwd=tcp:10.0.2.100:9123-", nic)
            guard.side_effect = ValueError
            with self.assertRaises(ValueError):
                vm.start()
            run.assert_called_once()
            for name in ("laboratorio", "produzione-locale", "ricerca-esterna"):
                s["variant"] = name
                vm.start()
                self.assertIn("restrict=on", run.call_args.args[-1])
            self.assertEqual(guard.call_count, 2)

    def test_delivery_and_operator(self):
        from scripts.a5 import github
        self.live = True
        delivery.LiveDelivery.setUp(self)
        with redirect_stderr(io.StringIO()):
            p = bench.model("prova-actions", bench.selection(bench.parser().parse_args(["modello", *self.flags])))
        self.param.write_bytes(consegna.encode(p))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(consegna.main(["parametri", str(self.param)]), 0)
        self.data["images"]["caddy"] = self.data["caddyDigest"] = consegna.tls.CADDY
        self.data["images"]["catalog-egress"] = "sha256:"+"1"*64
        (self.folder/"sorgenti/catalog-egress.json").write_bytes(
            (consegna.REPO/"ops/catalog-egress.example.json").read_bytes())
        # Rendering reale. La fixture non contiene l'archivio binario del runner.
        self.data["runner"] = True
        for name, raw in consegna.render(p, self.folder, self.data).items():
            consegna.save(self.folder/name, raw)
        sums = self.folder/"SHA256SUMS"
        sums.write_bytes(consegna.manifest(consegna.hashes(self.folder)))
        machine = guest.read(self.folder/"macchina.json")
        a2 = guest.read(self.folder/"ingressi/a2Base.json")
        guest.actions_site(machine, p, self.folder)
        for name, key in (("ingressi/a2Base.json", "repositoryId"), ("ingressi/routes.json", "repository"),
                          ("servizi.json", "runner")):
            path = self.folder/name
            original = path.read_bytes()
            try:
                path.write_bytes(consegna.encode(guest.read(path) | {key: None}))
                with self.subTest(name=name), self.assertRaises(ValueError):
                    guest.actions_site(machine, p, self.folder)
            finally:
                path.write_bytes(original)

        f = self.tmp/"alias con spazi"
        f.mkdir()
        (f/"registra.pub").write_text("ssh-ed25519 fixture")
        cloud = dict(users=[], write_files=[], runcmd=[])
        with patch.object(motors, "run"):
            motors.actions_cloud(f, cloud, 3333, self.folder)
        config = (f/"ssh_config").read_text()
        for value in ("Host ouf-registra", "Host ouf-prova", "StrictHostKeyChecking yes", "HostKeyAlias banco",
                      "IdentityAgent none", "ForwardAgent no", "Port 3333", "127.0.0.1", "/known", "/registra"):
            self.assertIn(value, config)
        self.assertIn("/usr/bin/ssh -F", (f/"bin/ssh").read_text())
        self.assertIn("macchina.pronta", cloud["write_files"][0]["content"])
        self.assertIn("Before=ouf-salvataggio-ripresa.service", cloud["write_files"][1]["content"])
        with patch.object(github, "waiting", return_value={"status":"queued"}), \
                patch.object(github, "pages", return_value=[]), patch.object(github, "api", return_value={"token":"fixture"}), \
                patch.object(github.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=b"Runner attivo")) as ssh, \
                redirect_stdout(io.StringIO()):
            github.register(a2, "label-ouf-lab", 123, "ouf-registra")
        cmd = ssh.call_args.args[0]
        self.assertIn("ouf-registra", cmd)
        self.assertEqual(cloud["users"][0]["sudo"], "ALL=(root) NOPASSWD:NOSETENV: "+" ".join(cmd[cmd.index("--")+1:]))
        self.assertNotIn("fixture", cmd)

        vm = fixture.Fake()
        banco = bench.Bench(self.tmp, "qemu", {"qemu": vm.engine})
        def go(*args):
            banco.save(command=args[0])
            return banco.execute(bench.parser().parse_args(args))
        args = ["crea", *self.flags, "--consegna", str(self.folder)]
        go("immagine")
        for bad in (args+["--custode-sintetico"], ["crea", *self.flags, "--minima"],
                    [*args[:4], "Altro/repo", *args[5:]]):
            with self.assertRaises(ValueError):
                go(*bad)
        with patch.object(consegna, "build", side_effect=ValueError), self.assertRaises(ValueError):
            go(*args)
        self.assertEqual(vm.events, ["image"])
        with patch.object(consegna, "build") as build:
            go(*args)
            build.assert_called_once_with(self.folder.resolve())
        with self.assertRaises(ValueError):
            go("installa")
        go("prepara-azioni")
        with self.assertRaises(ValueError):
            go("installa", "--stacca-durante", "iam")
        vm.status = 75
        self.assertEqual(go("installa"), 75)
        with self.assertRaises(ValueError):
            go("installa", "--stacca-durante", "materiali")
        vm.status = 0
        with patch.object(banco, "action", return_value="e"*64) as witness:
            go("installa", "--stacca-durante", "iam")
            self.assertEqual(witness.call_count, 2)
        self.assertEqual(vm.events[-3:], [("installa", "iam"), "cut", "start"])
        self.assertEqual(banco.s["cuts"], ["iam"])
        self.assertEqual(banco.s["boot"], "2")
        with self.assertRaises(ValueError):
            go("installa", "--stacca-durante", "iam")
        go("installa")
        with patch.object(vm, "ssh", return_value=(0, vm.digest+" 2 attesa")), \
                patch.object(bench.time, "monotonic", side_effect=[0, 10]):
            self.assertEqual(go("verifica", "--timeout", "1"), 2)
        for i in range(3):
            if i:
                go("riavvia")
            with patch.object(vm, "ssh", return_value=(0, vm.digest+" 2 ammesse")):
                self.assertEqual(go("verifica"), 0)
        self.assertEqual(banco.s["reboots"], 2)
        self.assertNotIn("votes", banco.s)

    def test_ssh_observer_protocol(self):
        state = dict(variant="prova-actions", id="a"*32, mode="completa", root="/srv/ouf-lab",
                     reboots=0, mediaPin="b"*64, port=2222)
        vm = motors.Qemu(HERE, state)
        for lines, closed, expected in (([b"ARMATO\n", b"TAGLIO\n"], None, 1),
                                       ([b"TAGLIO\n"], None, 0), ([b"ARMATO\n", b""], None, 0),
                                       ([b"ARMATO\n", b"TAGLIO"], None, 0), ([b"ARMATO\n", b"TAGLIO\n"], 255, 0)):
            with patch.object(motors.sp, "Popen") as start, redirect_stderr(io.StringIO()):
                proc = start.return_value.__enter__.return_value
                proc.stdout.readline.side_effect = lines
                proc.poll.return_value = closed
                cut = Mock()
                vm.ssh("installa", "iam", cut)
                self.assertEqual(cut.call_count, expected)
                self.assertEqual(shlex.split(start.call_args.args[0][-1])[-4:],
                                 [state["id"], state["mediaPin"], "prova-actions", "manuale"])

    def test_progress_and_real_effect(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        resume = root/"resume"
        ready = root/"macchina.pronta"
        self.enterContext(patch.multiple(guest, RESUME=resume, READY=ready, MEDIA=root, LOG=root/"log"))
        (root/"macchina.json").write_text("{}")
        (root/"raccolta.json").write_text('{"commit":"revision"}')
        pin = "f"*64
        def progress(phase="-"):
            return guest.actions_progress(root, root, pin, phase)
        with patch.object(guest, "lab_dns"), patch.object(guest.sp, "run") as child:
            child.return_value.returncode = 75
            self.assertEqual(progress(), 75)
            self.assertEqual(child.call_args.args[0], ["sh", "installa.sh"])
            self.assertEqual(child.call_args.kwargs["cwd"], root)
        row = dict(phase="INSTALL", folder=str(root), pin=pin, machine=hashlib.sha256(b"id").hexdigest(),
                   revision="revision")
        ready.write_text(pin)
        resume.write_bytes(consegna.encode(row))
        journal = root/"journal/servizi.json"
        journal.parent.mkdir()
        journal.write_text('{"pending":"iam","done":{"banche":"ok"}}')
        (root/"servizi/draft").mkdir(parents=True)
        (root/"servizi/draft/d213.json").write_text('{"recovery":{"services":{"iam":{"name":"prova"}}}}')
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: b"id" if p.name == "machine-id" else read_bytes(p)), \
                patch.object(guest.sp, "run", side_effect=AssertionError), patch.object(guest, "run") as run:
            run.side_effect = ["enabled", "activating", "enabled"]
            self.assertEqual(progress(), 75)
            with patch.object(guest, "observe_iam", return_value=75) as observe:
                self.assertEqual(progress("iam"), 75)
                observe.assert_called_once_with(root)
            self.assertFalse(guest.effect(root, "iam"))
            (root/"servizi/keycloak.conf").touch()
            run.side_effect = ["", "c"*64]
            self.assertFalse(guest.effect(root, "iam"))
            self.assertTrue(guest.effect(root, "iam"))
            self.assertEqual(run.call_args.args[-1], "name=^/prova$")
            resume.write_bytes(consegna.encode(dict(row, pin="0"*64)))
            with self.assertRaises(ValueError):
                progress()
            resume.unlink()
            with self.assertRaises(ValueError):
                progress()
            journal.write_text('{"pending":null,"done":{"salute":"ok"}}')
            self.assertEqual(progress(), 0)
            self.assertFalse(guest.effect(root, "iam"))

    def test_receipt_binding(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state = root/"a2/state"
        parent = state/"123"
        parent.mkdir(parents=True)
        created = root/"servizi/created"
        created.mkdir(parents=True)
        peer = dict(postgresCid="a"*64, system="11")
        rows = {k:dict(status="CREATED") for k in ("onboarding", "ingestion", "semantic", "udp", "mcp")}
        machine = root/"machine-id"
        files = {machine:"id", state/"d213-active":dict(run="123"), parent/"approvals":["apply"],
                 parent/"plan":{}, parent/"apply.result":dict(instanceReceipt=peer),
                 parent/"bootstrap.result":dict(instanceReceipt=peer, bootstrapReceipts=rows),
                 created/"d213.json":dict(instanceReceipt=peer, receipts=rows, status="CREATED"),
                 created/"a2.json":{}, state.parent/"profile.json":{}}
        for path, obj in files.items():
            path.write_bytes(consegna.encode(obj))
        def witness():
            return guest.iam_witness(root, state, machine)
        pin = witness()
        for path in files:
            with self.subTest(path=path):
                path.write_bytes(path.read_bytes()+b" ")
                if path != state.parent/"profile.json":
                    self.assertNotEqual(witness(), pin)
                path.write_bytes(consegna.encode(files[path]))
        for path, obj in ((parent/"approvals", []), (state.parent/"profile.json", {"changed":True}),
                          (state/"d213-active", {"run":"../123"}), (parent/"apply.result", {"instanceReceipt":{}})):
            path.write_bytes(consegna.encode(obj))
            with self.subTest(path=path), self.assertRaises(ValueError):
                witness()
            path.write_bytes(consegna.encode(files[path]))

    def test_filter_refuses_missing_or_changed_rules(self):
        import rete_actions as net
        self.assertEqual(net.DNS, guest.PUBLIC_DNS)
        for local in ([], ["0.0.0.0/0"], ["1.1.1.1"], ["bad"], ["2.0.0.0/8; accept"]):
            with self.subTest(local=local), self.assertRaises(ValueError):
                net.rules(987, local)
        with patch.object(net, "group_id", return_value=987), \
                patch.object(net, "local_networks", return_value=["8.8.8.8"]), \
                patch.object(net.os, "getuid", create=True, return_value=0), \
                patch.object(net.os, "getegid", create=True, return_value=123), \
                patch.object(net.os, "getgroups", create=True, return_value=[987]), \
                patch.object(net.sys, "argv", [net.PROGRAM]), patch.object(net.subprocess, "run") as nft, \
                patch.object(net.subprocess, "check_output") as result:
            policy = net.rules(987, ["8.8.8.8"])
            result.return_value = policy.replace("ip daddr 8.8.8.8 drop", "")
            with self.assertRaises(ValueError):
                net.install()
            self.assertEqual(nft.call_args.kwargs["input"], "destroy table inet ouf_actions\n"+policy)
            result.return_value = policy
            out = io.StringIO()
            with redirect_stdout(out):
                net.install()
            for wrong in ("", "ok", net.signature(888)):
                result.return_value = wrong
                with self.assertRaises(ValueError):
                    net.filtered_qemu()
            result.return_value = out.getvalue()
            command = net.filtered_qemu("-nic", "con spazi", "-pidfile", "/a'b")
            self.assertEqual(command[:3], ("/usr/bin/sg", net.GROUP, "-c"))
            parts = shlex.split(command[-1])
            self.assertIn("os.getegid()", parts[parts.index("-c")+1])
            self.assertEqual(parts[-6:], ["987", "/usr/bin/qemu-system-x86_64", "-nic", "con spazi",
                                         "-pidfile", "/a'b"])

    def test_guest_preparation_only(self):
        identity = uuid.uuid4().hex
        media = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = {"paths":{"root":str(Path("/srv/ouf-lab"))}}
        args = ("prepara-azioni", "-", Path("/srv/ouf-lab"), identity, hashlib.sha256(b"manifest").hexdigest())
        address = dict(local="10.0.2.15", prefixlen=24)
        with patch.multiple(guest, MEDIA=media, LAB=media, RESUME=media/"resume", READY=media/"ready"), \
                patch.object(guest, "require_qemu"), patch.object(guest, "mount"), patch.object(os, "umask"), \
                patch.object(guest, "machine_session", return_value=(cfg, {})) as session, \
                patch.object(guest, "actions_site"), patch.object(guest, "prepare_chain") as chain, \
                patch.object(guest.shutil, "disk_usage", return_value=SimpleNamespace(free=32<<30)), \
                patch.object(os, "sysconf", create=True, return_value=1<<20), \
                patch.object(guest, "run", return_value=json.dumps([dict(addr_info=[address])])), \
                patch.object(guest, "public_dns") as dns, patch.object(guest, "custody", return_value=Path("/root/consegna.xyz")), \
                patch.object(Path, "read_bytes", return_value=b"manifest"), \
                patch.object(guest.sp, "run") as invoke:
            self.assertEqual(guest.actions_guest(*args), 0)
            session.assert_called_once_with(identity, args[-1], actions=True)
            chain.assert_called_once()
            dns.assert_called_once()
            self.assertEqual([c.args[0][0] for c in invoke.call_args_list], ["sha256sum", "sha256sum"])

    def test_guest_identity(self):
        media = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ident = uuid.uuid4()
        (media/"ingressi").mkdir()
        (media/"ingressi/parametri.json").write_text('{"runner":true}')
        (media/"macchina.json").write_text('{"dnsName":"banco.vm.test"}')
        (media/"SHA256SUMS").write_bytes(b"manifest")
        pin = hashlib.sha256(b"manifest").hexdigest()
        fields = {"product_uuid":str(ident), "instance-id":ident.hex}
        with patch.object(guest, "MEDIA", media), patch.object(Path, "read_text", lambda p: fields[p.name]), \
                patch.object(os, "uname", create=True, return_value=SimpleNamespace(nodename="banco.vm.test")):
            guest.machine_session(ident.hex, pin, actions=True)
            with self.assertRaises(ValueError):
                guest.machine_session(ident.hex, pin)
            with self.assertRaises(ValueError):
                guest.machine_session(ident.hex, "0"*64, actions=True)
            for name in fields.copy():
                with patch.dict(fields, {name:uuid.uuid4().hex}), self.assertRaises(ValueError):
                    guest.machine_session(ident.hex, pin, actions=True)

    def test_private_login(self):
        from prova_iam import Lab
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(guest, "LAB", folder), patch.object(Lab, "__init__", return_value=None):
            user = guest.probe_user(folder, {}, {"iam":{"callback":"", "admin":"admin"}}, None, actions=True)
            with self.assertRaises(FileNotFoundError):
                user.password("amministratore")
            with self.assertRaises(ValueError):
                user.password("altro")
            for mode, uid, count in ((0o644, 0, 1), (0o600, 1, 1), (0o600, 0, 2), (0o600, 0, 1)):
                info = SimpleNamespace(st_mode=0o100000 | mode, st_uid=uid, st_nlink=count)
                with patch.object(Path, "lstat", return_value=info), patch.object(Path, "is_file", return_value=True), \
                        patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "read_text") as read:
                    if (mode, uid, count) == (0o600, 0, 1):
                        self.assertIs(user.password("amministratore"), read.return_value)
                    else:
                        with self.assertRaises(ValueError):
                            user.password("amministratore")
                        read.assert_not_called()
