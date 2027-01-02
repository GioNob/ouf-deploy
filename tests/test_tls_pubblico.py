"""Solo fixture locali, nessuna richiesta DNS, nessun demone."""
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path, PurePosixPath
import ssl
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from scripts.a5 import caddy, consegna, services, tls_pubblico as tls
from tools.collaudo.wire import Endpoint
from tools.site_profile import expiry, foundation
from tools.platform_restart import profile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
from capture import acme
from capture.contract import Held


def settings(**overrides):
    p = consegna.model()
    p["tls"].update(profilo="acme", directory="https://ca.ouf.test/dir")
    p["tls"].update(overrides)
    return tls.options(p)


class Public(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.t = settings()
        self.ips = dict(public="192.0.2.12", iam="192.0.2.13", gateway="192.0.2.11")

    def test_profiles(self):
        p = consegna.model()
        self.assertEqual(tls.options(p)["profilo"], "interno")
        p.update(ambiente="produzione", zone="ente.example")
        self.assertEqual(tls.options(p)["profilo"], "acme")
        p["tls"]["profilo"] = "interno"
        with self.assertRaises(caddy.Stop):
            tls.options(p)
        t = settings(profilo="catena-fornita", directory="", catena="/etc/ente/catena", chiave="/etc/ente/chiave")
        self.assertIn(b"attivo.pem", tls.caddyfile(t, self.ips, "prova"))
        self.assertNotIn(b"issuer acme", tls.caddyfile(t, self.ips, "prova"))
        for bad in (dict(directory="http://ca.ouf.test/dir"), dict(directory=""),
                    dict(directory="https://acme.example.org/dir"), dict(contatto="x\n}"),
                    dict(api="api.ouf.test\nadmin"), dict(iam="api.ouf.test"), dict(chiave="/chiave")):
            with self.subTest(bad=bad), self.assertRaises(caddy.Stop):
                settings(**bad)

    def test_caddy_and_ports(self):
        text = tls.caddyfile(settings(contatto="utente@ouf.test"), self.ips, "prova").decode()
        for value in ("issuer acme", "email utente@ouf.test", "dir https://ca.ouf.test/dir",
                      "request_header -X-Forwarded-*", "tls_trust_pool file", "header Strict-Transport-Security",
                      "tls_server_name", " 308"):
            self.assertEqual(text.count(value), 2)
        self.assertEqual(text.count("log ouf_api_latency"), 1)
        api, iam = text.split("https://"+self.t["iam"]+" {")
        self.assertIn("log ouf_api_latency { output stdout format filter { wrap json fields { request delete resp_headers delete user_id delete } } }", " ".join(api.split()))
        self.assertNotIn("log ouf_api_latency", iam)
        self.assertNotIn(self.ips["gateway"], text)
        self.assertNotIn("insecure", text)
        args = tls.arguments("edge", self.base, self.base, "image", "192.0.2.10/24")
        self.assertIn("max-file=5", args)
        self.assertIn("max-size=10m", args)
        self.assertEqual(args.count("--publish"), 2)
        self.assertIn("192.0.2.10:443:443/tcp", args)
        self.assertIn("192.0.2.10:80:80/tcp", args)
        self.assertIn("--read-only", args)
        self.assertIn("NET_BIND_SERVICE", args)
        self.assertEqual(profile.ORDER[-1], ("caddy",))
        self.assertEqual(services.steps(Mock(c={}, cfg={"tls": self.t}))[-3:], ("caddy", "avvio", "salute"))

    def test_ready_after_dns_not_before(self):
        config = self.base/"servizi/caddy"
        config.mkdir(parents=True)
        (self.base/"journal").mkdir()
        for path in (self.base, config):
            (path/"ca.pem").write_bytes(b"fixture")
        (config/"Caddyfile").write_bytes(tls.caddyfile(self.t, self.ips, "prova", active=False))
        (config/"pronto").write_bytes(tls.caddyfile(self.t, self.ips, "prova"))
        state, docker = {}, Mock(return_value="true")
        cfg = dict(tls=self.t, address="192.0.2.10", cid="id")
        with patch.object(caddy, "dns_ready", side_effect=[False, False, True]) as dns, \
             patch.object(caddy, "check_peer", return_value=2000000000):
            for now, delay in ((0, 60), (25, 60), (60, 120)):
                self.assertIn("DNS", caddy.update(self.base, cfg, state, now, docker))
                self.assertEqual(state["delay"], delay)
                self.assertNotIn(b"issuer acme", (config/"Caddyfile").read_bytes())
            for now in (180, 240):
                self.assertFalse(caddy.update(self.base, cfg, state, now, docker))
            self.assertEqual(dns.call_count, 3)
            self.assertEqual(sum(call.args[0] == "exec" for call in docker.call_args_list), 1)
            self.assertEqual(set(state["until"]), {"api", "iam"})
        self.assertIn("limite", caddy.reason("problem:rateLimited"))
        self.assertIn("rifiutata", caddy.reason("acme:error:unauthorized"))

    def test_local_names(self):
        raw = b"127.0.0.1 localhost\n"
        mapping = {"api.ouf.test":self.ips["public"], "iam.ouf.test":self.ips["iam"]}
        result = tls.local_entries(raw, mapping)
        self.assertTrue(result.startswith(raw))
        self.assertEqual(tls.local_entries(result, mapping), result)
        with self.assertRaises(caddy.Stop):
            tls.local_entries(result, {"api.ouf.test":self.ips["gateway"]})

    def test_filter(self):
        site = dict(domain=self.t["api"], access=dict(privateHost="private.ouf.test", privatePort=8443))
        rows = [dict(kind="routes", id=key, body=dict(uri="/"+key, methods=["GET"],
                labels={"ouf-exposure": key})) for key in ("public", "internal")]
        self.assertEqual([r["id"] for r in foundation.ingress_rows(site, rows)], ["public"])
        for suffix in ("key", "pem"):
            (self.base/("public."+suffix)).write_bytes(b"fixture")
        config, _ = foundation.apisix(site | dict(gatewayPort=443), "public", self.base,
                    [site["domain"]], [], [], "private.ouf.test", "192.0.2.14")
        self.assertEqual(config["nginx_config"]["http"]["real_ip_from"], ["192.0.2.14/32"])
        build = Mock()
        Endpoint("192.0.2.10", 443, site["domain"], None).context(build)
        build.assert_called_once_with()

    def test_bootstrap_and_resume(self):
        net, edge, cid = "lab-net", "lab-edge", "1"*64
        image = "sha256:"+"2"*64
        ips = self.ips | dict(caddy="192.0.2.14")
        address = "192.0.2.10/24"
        work = self.base/"servizi"
        if os.name == "posix" and os.geteuid():
            self.enterContext(patch.object(os, "fchown"))
        work.mkdir()
        (self.base/"ca.pem").write_bytes(b"fixture")
        data = work/"caddy-data"
        data.mkdir()
        running = False
        peers = {edge:dict(NetworkID="edge-id")}
        actions = []

        def docker(verb, *args):
            nonlocal running
            actions.append((verb, *args))
            if verb == "network":
                if args[0] == "ls":
                    return edge
                if args[0] == "inspect":
                    return json.dumps([dict(Driver="bridge", Internal=False, Id="edge-id",
                        Containers={}, Labels={"ouf.a5.edge":"plan"})])
                self.assertEqual(args, ("connect", "--ip", ips["caddy"], net, cid))
                peers[net] = dict(IPAMConfig=dict(IPv4Address=ips["caddy"]), IPAddress=ips["caddy"], NetworkID="net-id")
            elif verb == "ps":
                return cid if running else ""
            elif verb == "create":
                self.assertIn("--pull=never", args)
                self.assertIn("--restart=no", args)
                return cid
            elif verb == "inspect":
                return json.dumps([image, tls.firewall(address), tls.MEMORY<<20, "no", True, peers, running])
            elif verb == "start":
                running = True
            else:
                self.fail(verb)
        host = SimpleNamespace(docker=docker, c=dict(address=address), plan="plan",
                               cfg=dict(tls=self.t), machine_done=dict(reti={net:"net-id"}))
        svc = SimpleNamespace(h=host, root=self.base, work=work, gen="lab", net=net,
                              ips=ips, s=dict(realm="prova", dockerSocket="/local"),
                              images=dict(caddy=image), data=Mock(return_value=data))
        with patch.object(services, "install_units") as units, patch.object(services, "enabled"), \
             patch.object(caddy, "private_directory"):
            self.assertEqual(caddy.start(svc, None), cid)
            self.assertEqual(caddy.start(svc, cid), cid)
            self.assertEqual(sum(r[0] == "create" for r in actions), 1)
            self.assertEqual(sum(r[0] == "start" for r in actions), 1)
            self.assertEqual(len(units.call_args.args[0]), 2)
            installed = units.call_args.args[0]
            self.assertIn(b"After=docker.service ouf-platform-start.service",
                          installed[services.UNITS/"ouf-tls-pubblico.service"])
            self.assertNotIn(b"ouf-platform-start", installed[services.UNITS/"ouf-tls-pubblico.timer"])
            self.assertNotIn(b"issuer acme", (work/"caddy/Caddyfile").read_bytes())

    def test_expiry(self):
        now = datetime.now(timezone.utc)
        path = self.base/"journal/tls-pubblico.json"
        path.parent.mkdir()
        (self.base/"servizi").mkdir()
        (self.base/"servizi/caddy.json").write_text("{}")
        path.write_text(json.dumps(dict(completedAt=now.isoformat(), phase="attivo", automatic=False,
                    until=dict(api=now.timestamp()+3*86400, iam=now.timestamp()-1))))
        cfg = dict(inventory=dict(root=str(self.base), storageRoot=str(self.base), caSha256="fixture"), certificates={})
        rows = expiry.observe(cfg, now.timestamp(), {})
        self.assertEqual(rows["internet-api"]["level"], 7)
        self.assertFalse(rows["internet-api"]["automatic"])
        self.assertEqual(rows["internet-iam"]["level"], 0)

    def test_restart_and_missing_originals(self):
        config = self.base/"servizi/caddy"
        config.mkdir(parents=True)
        (self.base/"journal").mkdir()
        for folder in (config, self.base):
            (folder/"ca.pem").write_bytes(b"fixture")
        for name in ("attivo.pem", "pronto", "Caddyfile"):
            (config/name).write_bytes(b"fixture")
        settings = dict(self.t, profilo="catena-fornita", catena=str(self.base/"chain"),
                        chiave=str(self.base/"private"))
        cfg = dict(tls=settings, address="192.0.2.10", cid="id")
        (config.parent/"caddy.json").write_text(json.dumps(cfg))
        state = {}
        self.assertEqual(caddy.update(self.base, cfg, state, 0, Mock(return_value="false")), "Caddy spento")
        now = expiry.instant("2026-01-02T00:00:00Z")
        items = {k:dict(level=None, until="2026-05-01T00:00:00Z") for k in expiry.required(())}
        for role in ("api", "iam"):
            items["internet-"+role] = dict(level=expiry.UNKNOWN, phase="in attesa")
        snapshot = self.base/"scadenze.json"
        snapshot.write_text(json.dumps(dict(checkedAt="2026-01-01T23:59:00Z", items=items)))
        with patch.object(caddy, "active_leaf", return_value=b"leaf"), patch.object(
                caddy, "check_peer", return_value=now+100*86400) as peer:
            self.assertFalse(caddy.update(self.base, cfg, state, 60, Mock(return_value="true")))
            self.assertEqual(peer.call_count, 2)
            Path(settings["catena"]).touch()
            self.assertTrue(caddy.renewal_warning(settings))
            Path(settings["chiave"]).touch()
            with patch.object(caddy, "RESTORE", config/"attivo.pem"), \
                    patch.object(caddy.seed, "private_record", return_value=dict(finished=False)), \
                    patch.object(caddy, "supplied") as replace:
                self.assertFalse(caddy.update(self.base, cfg, {}, 120, Mock(return_value="true")))
                replace.assert_not_called()
        state.update(phase="attivo", automatic=False, completedAt="2026-01-02T00:00:00Z")
        status = self.base/"journal"/caddy.STATUS
        status.write_text(json.dumps(state))
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(expiry.summary(snapshot, now, site=self.base), 0)
            self.assertNotIn("in attesa", out.getvalue())
            shown = json.loads(out.getvalue())
            self.assertIn(settings["catena"], shown["renewalWarning"])
            self.assertNotIn(settings["chiave"], shown["renewalWarning"])
            self.assertEqual(shown["checkedAt"], "2026-01-01T23:59:00Z")
            self.assertEqual(shown["items"]["internet-iam"]["phase"], "attivo")
            status.write_text(json.dumps(dict(state, phase="in attesa")))
            self.assertEqual(expiry.summary(snapshot, now, site=self.base), 75)
            status.write_text(json.dumps(dict(state, completedAt="2026-01-01T22:00:00Z")))
            self.assertEqual(expiry.summary(snapshot, now, site=self.base), 75)
            self.assertIn("in attesa", snapshot.read_text())

    @unittest.skipUnless(shutil.which("openssl"), "Richiede OpenSSL locale")
    def test_active_pair(self):
        chain, key, pair = (self.base/name for name in ("chain", "key", "attivo.pem"))
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "2",
                        "-subj", "/CN=api.ouf.test", "-addext", "subjectAltName=DNS:api.ouf.test,DNS:iam.ouf.test",
                        "-keyout", key, "-out", chain], check=True, capture_output=True, timeout=10)
        pair.write_bytes(chain.read_bytes()+key.read_bytes())
        self.assertEqual(caddy.active_leaf(pair), ssl.PEM_cert_to_DER_cert(chain.read_text()))
        pair.write_bytes(chain.read_bytes())
        with self.assertRaises(ssl.SSLError):
            caddy.active_leaf(pair)

    def test_restore_supplied(self):
        from scripts.a5 import sito_freddo as host, ripristina
        machine = dict(address="192.0.2.10/24", iamKind="keycloak-ouf")
        t = dict(self.t, profilo="catena-fornita", catena=str(self.base/"chain"), chiave=str(self.base/"private"))
        with patch.object(caddy, "active_leaf", return_value=b"leaf") as leaf, \
                patch.object(caddy, "check_peer") as peer, patch("sys.stderr", new_callable=io.StringIO) as out:
            for services in ({}, dict(tls=dict(profilo="interno")), dict(tls=self.t)):
                host.verify_public(self.base, machine, services)
            leaf.assert_not_called()
            peer.assert_not_called()
            host.verify_public(self.base, machine, dict(tls=t))
            self.assertEqual([c.args for c in peer.call_args_list], [("192.0.2.10", t[k]) for k in ("api","iam")])
            self.assertTrue(all(c.kwargs == dict(expected=b"leaf") for c in peer.call_args_list))
            self.assertIn(t["catena"], out.getvalue())
            self.assertNotIn(t["chiave"], out.getvalue())
            for code, reason in ((10,"EXPIRED"), (62,"NAME"), (20,"CHAIN")):
                error = ssl.SSLCertVerificationError()
                error.verify_code = code
                peer.side_effect = [None, error]
                with self.assertRaisesRegex(Held, "RESTORE_TLS_"+reason) as caught:
                    host.verify_public(self.base, machine, dict(tls=t))
                self.assertFalse(ripristina.waiting(caught.exception))
            peer.side_effect = ConnectionRefusedError()
            with self.assertRaises(ConnectionRefusedError) as caught:
                host.verify_public(self.base, machine, dict(tls=t))
            self.assertTrue(ripristina.waiting(caught.exception))

    def test_restore_different_leaf(self):
        from scripts.a5 import sito_freddo as host
        t = dict(self.t, profilo="catena-fornita")
        with patch.object(caddy, "active_leaf", return_value=b"copy"), \
                patch.object(caddy.socket, "create_connection") as connect, \
                patch.object(ssl, "create_default_context") as context:
            wrap = context.return_value.wrap_socket
            wrap.return_value.__enter__.return_value.getpeercert.return_value = b"different"
            with self.assertRaisesRegex(Held, "RESTORE_TLS_DIFFERENT"):
                host.verify_public(self.base, dict(address="192.0.2.10/24", iamKind="keycloak-ouf"), dict(tls=t))
            connect.assert_called_once_with(("192.0.2.10", 443), 5)
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], t["api"])

    def test_chain(self):
        if not shutil.which("openssl") or not subprocess.check_output(
                ["openssl", "version"]).startswith(b"OpenSSL 3.0."):
            self.skipTest("Prova nativa con OpenSSL 3.0 di Ubuntu 24.04")
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.base, capture_output=True, check=True, timeout=12)
        for name in ("ca", "foreign"):
            openssl("req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-days", "3", "-keyout", name+".key", "-out", name+".pem", "-subj", "/CN="+name)
        openssl("req", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-keyout", "leaf.key", "-out", "csr", "-subj", "/CN=api.ouf.test")
        (self.base/"leaf.key").chmod(0o600)
        (self.base/"san").write_text("subjectAltName=DNS:api.ouf.test,DNS:iam.ouf.test\n")
        t = dict(self.t, catena=str(self.base/"leaf.pem"), chiave=str(self.base/"leaf.key"))
        if os.name == "posix" and os.geteuid():
            # Only ownership is synthetic on an unprivileged Linux worker.
            lstat = Path.lstat
            def owned(path):
                info = lstat(path)
                return os.stat_result((*info[:4], 0, *info[5:])) if path.parent == self.base else info
            self.enterContext(patch.object(Path, "lstat", owned))
        self.enterContext(patch.dict(os.environ, SSL_CERT_FILE=str(self.base/"ca.pem")))
        for ca, days in (("ca", "2"), ("foreign", "2"), ("ca", "-1")):
            if days == "-1":
                (self.base/"index").touch()
                (self.base/"serial").write_text("01\n")
                (self.base/"ca.cnf").write_text("[ca]\ndefault_ca=test\n[test]\ndatabase=index\nserial=serial\n"
                    "new_certs_dir=.\ncertificate=ca.pem\nprivate_key=ca.key\ndefault_md=sha256\n"
                    "policy=subject\n[subject]\ncommonName=supplied\n")
                openssl("ca", "-batch", "-config", "ca.cnf", "-startdate", "200101000000Z",
                        "-enddate", "200102000000Z", "-in", "csr", "-out", "leaf.pem", "-notext", "-extfile", "san")
            else:
                openssl("x509", "-req", "-in", "csr", "-CA", ca+".pem", "-CAkey", ca+".key",
                        "-CAcreateserial", "-out", "leaf.pem", "-extfile", "san", "-days", days)
            if ca == "ca" and days == "2":
                live = caddy.supplied(t)
                caddy.atom(self.base/"active", live)
                with self.assertRaises(subprocess.CalledProcessError):
                    caddy.supplied(t | dict(iam="altro.ouf.test"))
                with self.assertRaises(ssl.SSLError):
                    caddy.supplied(t | dict(chiave=str(self.base/"ca.key")))
            else:
                with self.assertRaises(subprocess.CalledProcessError):
                    caddy.atom(self.base/"active", caddy.supplied(t))
                self.assertEqual((self.base/"active").read_bytes(), live)

    def test_restore_only_verified_store(self):
        work = "/srv/lab/servizi"
        container = dict(name="lab-caddy", mounts=[["bind",work+"/caddy-data","/data",True],
                                                   ["bind",work+"/caddy","/etc/ouf",False]])
        source = acme.store(container)
        self.assertEqual(source, PurePosixPath(work+"/caddy-data"))
        self.assertIsNone(acme.store(dict(container, name="other-caddy")))
        archive, index = self.base/"host-files", {}
        target = self.base/"caddy-data"
        with tarfile.open(archive, "w") as tar:
            for name in ("caddy/acme/ca/users/default/default.key", "caddy/certificates/ca/api/api.key",
                         "caddy/certificates/ca/api/api.crt", "caddy/acme/ca/users/default/default.json"):
                self.assertEqual(acme.key(PurePosixPath(name)), name.endswith(".key"))
                member = tarfile.TarInfo(str(source/name).lstrip("/"))
                member.size = 7
                index["/"+member.name] = dict(family=acme.FAMILY)
                tar.addfile(member, io.BytesIO(b"fixture"))
        self.assertFalse(acme.key(PurePosixPath("caddy/other/ca.key")))
        partial = {k:v for k,v in index.items() if not k.endswith(".crt")}
        with self.assertRaises(Held):
            acme.restore(archive, partial, source, target)
        self.assertFalse(target.exists())
        acme.restore(archive, index, source, target)
        self.assertEqual((target/"caddy/certificates/ca/api/api.key").read_bytes(), b"fixture")
        with self.assertRaises(Held):
            acme.restore(archive, index, source, target)


if __name__ == "__main__":
    unittest.main()
