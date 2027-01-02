"""Generazione sintetica A5, raccolta e consegna senza rete né motore."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.site_health import checks, cli, monitor, owners, site
from tools.site_profile import expiry, renewal_state
from test_site_health import NOW, DAY, date


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def module_profile(name, network="interna"):
    target = "192.0.2.10"
    ready = dict(port=8081 if name == "mcp" else 8080, attempts=3, functionsPath=None, path="/health/ready", acceptStatus=[204])
    if name != "mcp":
        ready.update(path="/actuator/health/readiness", acceptStatus=[200], jsonStatus="UP",
                     tls=dict(address=target, serverName=name, caFile="/lab/ca.pem"))
        if name == "onboarding":
            ready["functionsPath"] = "/actuator/health/functions"
    return dict(module=name, container=name, readiness=ready, networks={network:dict(ipv4=target)})


class Sources(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(site, "clock_health", return_value=checks.Result(0, "misurato")))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name).resolve()
        live = root/"servizi/live"
        tls = put(live/"tls.json", dict(inventory=dict(generation="test"), rows={}))
        cert = dict(level=None, until=date(NOW+DAY*100), automatic=True)
        put(root/"ouf-test-tls/scadenze.json", dict(checkedAt=date(NOW),
                                                   items=dict.fromkeys(expiry.required({}), cert)))
        self.services = {name:dict(name=name) for name in (*owners.MODULES, "caddy")}
        (root/"boot").write_text("a")
        put(root/"journal/tls-pubblico.json", dict(phase="attivo", completedAt=date(NOW), automatic=True,
                                                 until=dict(api=NOW+DAY*80, iam=NOW+DAY*80)))
        profile = dict(credential=str(root/"clients/semantic"), files=["a"], directory="d", generation="g")
        token = put(live/"tokens-semantic.json", profile)
        self.token = renewal_state.record(profile, "a")
        put(self.token, dict(state="CURRENT", reason="OK", since=NOW-30, boot="a", delay=60, mono=10,
                             exp=NOW+100))
        modules = {name:module_profile(name) for name in owners.MODULES}
        files = {"tls.json":tls, "tokens-semantic.json":token}
        delivery = dict(policy={"manifestSha256": "0"*64})
        manifest = b"{}"
        stamp = hashlib.sha256(manifest).hexdigest()
        put(root/"ontopia-updates"/stamp/"manifest.json", {})
        put(root/"ontopia-updates/release.json",
            dict(active=dict(commit="1"*40, manifestSha256=stamp, installed=NOW-100),
                 binding=hashlib.sha256(json.dumps(delivery, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                 reason="OK", state="CURRENT", candidate=None, at=NOW, next=NOW+DAY))
        receipts = {name:dict(module=name, status="CREATED", database="db", databaseOid=1,
                              roleOid=2, planSha256="a"*64) for name in owners.MODULES}
        put(live/"d213.json", dict(status="CREATED", instance=dict(network="interna"), receipts=receipts,
                                  transport=dict(inbox=str(root/"inbox")), modules=modules,
                                  recovery=dict(reserveMiB=2048, services=self.services),
                                  access=dict(files=files), ontopia=delivery))
        self.cfg = cli.template(root)
        binding = dict(root=root.as_posix(), batchSha256=site.digest(site.load(live/"d213.json")))
        cfg = dict(receipts=str(root), generation=dict(active=self.services), recovery=dict(ontopia=binding))
        self.pin = put(root/"profile.json", cfg)
        put(root/"installation.json", dict(profileSha256=self.pin))
        self.state = dict(boot="a", profile=self.pin, enabled=True, at=NOW,
                          services={k:dict(status="in esecuzione", recent=[]) for k in self.services})
        put(root/"guardian.json", self.state)
        self.cfg["backup"] = dict(path=str(root/"copia.json"), date="completedAt", field="status",
                                  success="OK", hours=36)
        put(root/"copia.json", dict(status="OK", completedAt=date(NOW-1800)))
        self.spec = dict(table="modulo.episodi", since="aperto", closed="chiuso")
        for spec in self.cfg["modules"].values():
            spec.update(queue=self.spec, incidents=self.spec)

    def collect(self):
        with patch.multiple(site, PLATFORM=self.root, STATE=self.root, BOOT=self.root/"boot"), \
                patch.object(site, "maintenance", return_value=checks.Result(0, "attivo")), \
                patch.object(site, "gateway", return_value=checks.Result(0, "osservato")), \
                patch.object(site, "releases", return_value=checks.Result(0, "verificato")), \
                patch.object(renewal_state, "clock", return_value=(NOW, 30, "a")), \
                patch.object(site.controller, "http_ready", return_value=True) as ready, \
                patch.object(owners.subprocess, "run", side_effect=lambda cmd, **kw: Mock(
                    stdout=b"{}" if "ouf_health_attention" in cmd[-1] else b"[0,null]")) as sql:
            rows = site.Site(self.cfg, {}, NOW).collect()
            self.assertEqual(sql.call_count, 15)
            self.assertEqual(ready.call_count, 6)
            self.assertEqual(ready.call_args.args[0]["address"], "192.0.2.10")
            self.assertIn("BEGIN READ ONLY", sql.call_args.args[0][-1])
            self.assertIn("ROLLBACK", sql.call_args.args[0][-1])
            return rows

    def test_complete(self):
        rows = self.collect()
        for key in ["Orologio M8", "Salvataggi", "OntoPiA", "Token semantic", "TLS pubblico", "TLS interno",
                    "Certificato storage", "Guardiano", "Generazione", "Servizi", "Latenza mcp"]:
            self.assertEqual(rows[key].level, 0, key)
        for name in owners.MODULES:
            for field in ("Servizio", "Disponibilità", "Incidenti", "Lavori fermi"):
                self.assertEqual(rows[field+" "+name].level, 0)

    def test_internal_profile_does_not_require_public_certificate(self):
        live = self.root/"servizi/live/d213.json"
        batch = site.load(live)
        del batch["recovery"]["services"]["caddy"]
        self.cfg["batchSha256"] = put(live, batch)
        profile = site.load(self.root/"profile.json")
        del profile["generation"]["active"]["caddy"]
        profile["recovery"]["ontopia"]["batchSha256"] = site.digest(batch)
        self.state["profile"] = put(self.root/"profile.json", profile)
        put(self.root/"installation.json", dict(profileSha256=self.state["profile"]))
        put(self.root/"guardian.json", self.state)
        self.assertNotIn("TLS pubblico", self.collect())

    def test_isolation(self):
        self.state["at"] -= 61
        put(self.root/"guardian.json", self.state)
        self.token.write_bytes(b"invalid")
        put(self.root/"copia.json", dict(status="OK", completedAt=date(NOW-2*DAY)))
        (self.root/"ouf-test-tls/scadenze.json").unlink()
        rows = self.collect()
        for key in ("Guardiano", "Token semantic", "Salvataggi", "TLS interno"):
            self.assertEqual(rows[key].level, 1, key)
        self.assertEqual(rows["OntoPiA"].level, 0)
        self.assertEqual(rows["TLS pubblico"].level, 0)

    def test_configured_stop_and_wrong_boot(self):
        self.state.update(enabled=False)
        put(self.root/"guardian.json", self.state)
        self.assertEqual(self.collect()["Guardiano"].level, 2)
        (self.root/"boot").write_text("b")
        self.assertEqual(self.collect()["Guardiano"].level, 1)

    def test_identity_change(self):
        (self.root/"servizi/live/d213.json").write_bytes(b"{}")
        with patch.object(site.controller, "http_ready") as ready, patch.object(site, "releases"), \
                patch.object(owners.subprocess, "run", side_effect=OSError):
            rows = site.Site(self.cfg, {}, NOW).collect()
            self.assertEqual(rows["Generazione"].level, 1)
            ready.assert_not_called()

    def test_foreign_generation(self):
        cfg = site.load(self.root/"profile.json")
        cfg["recovery"]["ontopia"]["batchSha256"] = "1"*64
        put(self.root/"installation.json", dict(profileSha256=put(self.root/"profile.json", cfg)))
        with patch.object(site, "PLATFORM", self.root), patch.object(site, "maintenance"), \
                patch.object(site, "releases"), patch.object(owners.subprocess, "run") as sql:
            rows = site.Site(self.cfg, {}, NOW).collect()
            self.assertEqual(rows["Generazione"].level, 1)
            sql.assert_not_called()

    def test_maintenance_stale(self):
        # Copied from systemd 257 on the installed machine.
        results = [Mock(stdout="ActiveState=active\n"),
                   Mock(stdout="ExecMainStartTimestampMonotonic=1000000\nExecMainStatus=0\nResult=success\n")]
        with patch.object(site.time, "monotonic", side_effect=[20, 200]), \
                patch.object(site.subprocess, "run", side_effect=results*2):
            self.assertEqual(site.maintenance().level, 0)
            self.assertEqual(site.maintenance().level, 1)

    def test_pressure_and_latency(self):
        self.assertEqual(checks.memory("MemAvailable: 100 kB\nMemTotal: 5000 kB", 2).level, 1)
        points = []
        for i in range(10):
            notice = site.latency(points, NOW+i, 1200, 1000)
        self.assertEqual(notice.level, 1)
        self.assertEqual(site.latency(points, NOW+DAY, 1500, 1000).level, 0)

    def test_unconfirmed_delivery_and_partial_read(self):
        path = self.root/"stato"
        mail = Mock(side_effect=monitor.Uncertain)
        bad = checks.Result(2, "fermo")
        for i in range(3):
            monitor.update(path, {"a":bad, "b":bad}, {}, NOW+i, mail)
        mail.assert_called_once()
        self.assertIn("non confermata", monitor.read(path, NOW+4)[1])
        mail.side_effect = None
        monitor.update(path, {"a":bad}, {}, NOW+5, mail)
        mail.assert_called_once()

    def test_functions_must_be_up_on_the_same_tls_endpoint(self):
        controller = site.controller
        for code, body in ((503, b'{"status":"UP"}'), (200, b'{"status":"DOWN"}'), (200, b'invalid')):
            with self.subTest(code=code, body=body), patch.object(controller.ssl, "SSLContext") as tls, \
                    patch.object(controller.socket, "create_connection"), \
                    patch.object(controller.http.client, "HTTPSConnection") as https:
                first, second = Mock(status=200), Mock(status=code)
                first.read.return_value = b'{"status":"UP"}'
                second.read.return_value = body
                conn = https.return_value
                conn.getresponse.side_effect = [first, second]
                row = site.probe(module_profile("onboarding"), "interna")
                self.assertEqual(getattr(row, "level", None), 2)
                self.assertEqual([c.args[1] for c in conn.request.call_args_list],
                                 ["/actuator/health/readiness", "/actuator/health/functions"])
                self.assertEqual(tls.return_value.load_verify_locations.call_count, 2)

    def test_module_admission(self):
        for name in owners.MODULES:
            module = module_profile(name)
            ready = module["readiness"]
            if name != "mcp":
                ready["functionsPath"] = "/actuator/health/functions"
                with self.subTest(name=name), patch.object(site.controller, "http_ready",
                                                           side_effect=[True, False]) as check:
                    self.assertEqual(getattr(site.probe(module, "interna"), "level", None), 2)
                    self.assertEqual(check.call_count, 2)
                    self.assertEqual(check.call_args.args[0]["tls"], ready["tls"])
                del ready["jsonStatus"]
            else:
                ready["acceptStatus"] = [200]
            with self.subTest(invalid=name), patch.object(site.controller, "http_ready", return_value=True):
                with self.assertRaises(ValueError):
                    site.probe(module, "interna")
        module = module_profile("onboarding")
        module["readiness"]["functionsPath"] = None
        with patch.object(site.controller, "http_ready", return_value=True), self.assertRaises(ValueError):
            site.probe(module, "interna")

    def test_uncertain_smtp_preserves_envelope(self):
        from functools import partial
        cfg = {"From":"a@example.invalid", "To":"b@example.invalid", "host":"relay.invalid"}
        with patch.object(monitor.smtplib, "SMTP_SSL") as smtp, patch.object(monitor.ssl, "create_default_context"):
            send = smtp.return_value.send_message
            send.side_effect = [monitor.smtplib.SMTPServerDisconnected(), {}, {}]
            for i, level in ((0, 2), (60, 0), (901, 0), (902, 0), (903, 0)):
                monitor.update(self.root/"stato", {"a":checks.Result(level, "prova")}, {}, NOW+i,
                               partial(monitor.deliver, cfg))
            first, retry, close = [c.args[0] for c in send.call_args_list]
            self.assertTrue(first["Message-ID"])
            self.assertEqual(first["Message-ID"], retry["Message-ID"])
            self.assertEqual(first.get_content(), retry.get_content())
            self.assertNotEqual(first["Message-ID"], close["Message-ID"])
            self.assertIn("chiusura", close.get_content())

    def test_https_probe_failure(self):
        module = dict(readiness={"path":"/health/ready"}, networks=dict(net=dict(ipv4="locale")))
        with patch.object(site.controller, "http_ready", return_value=False):
            self.assertEqual(site.probe(module, "net").level, 2)

    def test_mail_uses_verified_tls(self):
        with patch.object(monitor.smtplib, "SMTP_SSL") as smtp, patch.object(monitor.ssl, "create_default_context") as ctx:
            smtp.return_value.send_message.return_value = {}
            monitor.deliver({"From":"a@example.invalid", "To":"b@example.invalid", "host":"relay.invalid"}, "prova",
                            message_id="<test@ouf.invalid>")
            smtp.assert_called_once_with("relay.invalid", 465, timeout=8, context=ctx.return_value)
            smtp.return_value.send_message.assert_called_once()
