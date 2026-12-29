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


class Sources(unittest.TestCase):
    def setUp(self):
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
        module = dict(readiness=dict(port=8080, path="/health/ready", acceptStatus=[204]),
                      networks=dict(interna=dict(ipv4="indirizzo-sintetico")))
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
                                  transport=dict(inbox=str(root/"inbox")), modules=dict.fromkeys(owners.MODULES, module),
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
                patch.object(owners.subprocess, "run", return_value=Mock(stdout=b"[0,null]")) as sql:
            rows = site.Site(self.cfg, {}, NOW).collect()
            self.assertEqual(sql.call_count, 10)
            self.assertEqual(ready.call_count, 5)
            self.assertEqual(ready.call_args.args[0]["address"], "indirizzo-sintetico")
            self.assertIn("BEGIN READ ONLY", sql.call_args.args[0][-1])
            self.assertIn("ROLLBACK", sql.call_args.args[0][-1])
            return rows

    def test_complete(self):
        rows = self.collect()
        for key in ["Salvataggi", "OntoPiA", "Token semantic", "TLS pubblico", "TLS interno",
                    "Certificato storage", "Guardiano", "Generazione", "Servizi", "Latenza mcp"]:
            self.assertEqual(rows[key].level, 0, key)
        for name in owners.MODULES:
            for field in ("Servizio", "Disponibilità", "Incidenti", "Lavori fermi"):
                self.assertEqual(rows[field+" "+name].level, 0)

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
        results = [Mock(stdout="ActiveState=active\nLastTriggerUSecMonotonic=1000000"),
                   Mock(stdout="Result=success\nExecMainStatus=0")]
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

    def test_https_probe_failure(self):
        module = dict(readiness={"path":"/health/ready"}, networks=dict(net=dict(ipv4="locale")))
        with patch.object(site.controller, "http_ready", return_value=False):
            self.assertEqual(site.probe(module, "net").level, 2)

    def test_mail_uses_verified_tls(self):
        with patch.object(monitor.smtplib, "SMTP_SSL") as smtp, patch.object(monitor.ssl, "create_default_context") as ctx:
            monitor.deliver({"From":"a@example.invalid", "To":"b@example.invalid", "host":"relay.invalid"}, "prova")
            smtp.assert_called_once_with("relay.invalid", 465, timeout=8, context=ctx.return_value)
            smtp.return_value.send_message.assert_called_once()
