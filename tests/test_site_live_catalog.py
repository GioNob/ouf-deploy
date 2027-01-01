import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.ontopia_egress import fence, gateway, live, private_bridge as net, projection
from tools.site_profile import catalogues, minima, ontopia_check, postgres, recovery
from scripts.a5 import consegna


ROOT = Path(__file__).resolve().parents[1]


class Catalogs(unittest.TestCase):
    def setUp(self):
        self.config = live.read(ROOT/"ops/live-catalog.example.json")
        self.g = self.config["gateway"]
        self.entries = self.config["fence"]["catalogs"]
        self.enterContext(patch.object(gateway, "secret", return_value=b"synthetic-secret"))

    def test_spring(self):
        files = gateway.project(self.config)
        p = json.loads(files["live.json"])["ouf"]["semantic"]["providers"]
        self.assertEqual(p["source-policy"], "MIRROR_THEN_LIVE")
        self.assertTrue(p["ontopia-mirror"]["enabled"])
        self.assertFalse(p["schema-gov"]["enabled"])
        self.assertEqual(p["live"]["gateway-auth"]["client-id"], self.g["workload"])
        row, = p["catalogs"]
        self.assertEqual(row["gateway-base-url"], "https://gateway.example:9443")
        self.assertEqual(row["h-lazy"]["graph"], self.entries[0]["graph"])
        self.assertIn(b"ouf.semantic.providers.catalogs[0].search-path=/catalogs/one/search\n",
                      files["live.properties"])
        for key in ("live.json", "live.properties"):
            self.assertNotIn(b"synthetic-secret", files[key])
            self.assertNotIn(self.entries[0]["baseUrl"].encode(), files[key])

    def test_capacity(self):
        for edge, minimum in ((False, 15744), (True, 15936)):
            self.assertEqual(minima.minimum_mib(caddy=edge, live=True), minimum)
            self.assertLess(minimum, 15996)  # The visible memory of a 16 GiB server.
            self.assertEqual(minima.minimum_mib(caddy=edge, live=False), minimum-1152)

    def test_registered(self):
        receipt = dict(policy="MIRROR_THEN_LIVE", registered=["one"], state="READY")
        ontopia_check.registered(projection.providers(self.config), receipt)
        for state in ("EMPTY", "DISABLED", "INVALID_CONFIGURATION"):
            with self.assertRaises(ValueError):
                ontopia_check.registered(projection.providers(self.config), dict(receipt, state=state, registered=[]))
        with self.assertRaises(TimeoutError):
            ontopia_check.registered(projection.providers(self.config), dict(receipt, state="TEMPORARILY_UNAVAILABLE"))

        for change in (dict(registered=[]), dict(registered=["other"]), dict(version=0), dict(policy="MIRROR_ONLY")):
            with self.assertRaises(ValueError):
                ontopia_check.registered(projection.providers(self.config), dict(receipt, **change))

    def test_only_approved_external_attempts_outside_selfcheck(self):
        site = dict(tenant="lab", bootstrapReceipts={"semantic":dict(status="CREATED")})
        policy = dict(terms=[], schemes=[], liveCatalogues=self.entries)
        with patch.object(ontopia_check, "query", return_value={}) as query, \
                patch.object(ontopia_check, "reconcile", return_value={}):
            ontopia_check.publication(site, "reader", dict(policy=policy))
            self.assertEqual(query.call_args.args[2], ontopia_check.HEAD)
            ontopia_check.publication(site, "reader", dict(policy=policy, liveFiles={}))
            self.assertIn("scope_subject='ouf-discovery-selfcheck'", query.call_args.args[2])
            self.assertEqual(json.loads(query.call_args.kwargs["catalogs"]), ["one"])

    def test_denials(self):
        for values in (dict(id="Bad"), dict(authority=2), dict(name=None), dict(profile="sparql-v0"),
                       dict(secret="never"), dict(order=0), dict(order=65536), dict(order=True), dict(order=1.0),
                       dict(concurrency=17), dict(quotaPerMinute=601), dict(maxResponseBytes=8388609),
                       dict(graph="relative"), dict(metadataPrefixes=["http://a.invalid/?q=x/"]),
                       dict(namespaces=["https://a.invalid/x"])):
            with self.subTest(field=next(iter(values))), patch.dict(self.entries[0], values):
                with self.assertRaisesRegex(ValueError, "^LIVE_CATALOG_CONFIGURATION_INVALID$"):
                    projection.files(self.config)
        options = self.config["semantic"]["one"]
        for key in list(options):
            with patch.dict(options), self.assertRaises(ValueError):
                del options[key]
                projection.files(self.config)
        for key, value in (("probe-term", "a\u0300"), ("probe-resource", "https://other.invalid/n"),
                           ("max-search-words", 4), ("connect-timeout", "0s"), ("connect-timeout", "31s"),
                           ("min-matched-words", None), ("max-candidates", 0), ("extra", True)):
            with patch.dict(options, {key:value}), self.assertRaises(ValueError):
                projection.files(self.config)
        for key, value in (("profile-ttl", "8d"), ("accept-threshold", 0), ("max-queries", 7),
                           ("local-threshold", 4.4), ("local-threshold", 101), ("max-queries", "1")):
            with patch.dict(options["h-lazy"], {key:value}), self.assertRaises(ValueError):
                projection.files(self.config)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"input"
            path.write_bytes(b'{"gateway": {}, "gateway": null}')
            with self.assertRaises(ValueError):
                live.read(path)

    def test_two_providers(self):
        self.entries.insert(0, dict(self.entries[0], id="two", order=2, authority="HIGH", name="Città"))
        self.config["semantic"]["two"] = self.config["semantic"]["one"]
        rows = projection.providers(self.config)["catalogs"]
        self.assertEqual([r["id"] for r in rows], ["one", "two"])
        self.assertIn(b"catalogs[1].name=Citt\\u00e0", projection.files(self.config)["live.properties"])
        for change in (dict(id="one"), dict(order=1)):
            with patch.dict(self.entries[0], change), self.assertRaises(ValueError):
                projection.files(self.config)
        for row in self.entries:
            row["concurrency"] = 13
        with self.assertRaises(ValueError):
            projection.files(self.config)

    def test_site(self):
        a = dict(installationId="lab", privateHost="private.invalid", privatePort=8443,
                 exchangeHost="exchange.invalid", m8Host="batch.invalid", m8Port=9443,
                 clients={"semantic": "semantic"}, certificates={"gateway": {"uid":636}})
        site = dict(root="/srv/lab", access=a, postgres=dict(network="private", subnet="198.51.100.0/24"),
                    recovery={}, iamHost="issuer.invalid", iamPort=8443, realm="lab",
                    domain="api.invalid", gatewayPort=443, audience="southbound", tenant="lab")
        params = dict(bridge=self.config["bridge"], semantic=self.config["semantic"],
                      quota=self.g["quota"], scope=self.g["scope"],
                      **{k:self.config["fence"][k] for k in ("uplink", "resolver", "exclude_cidrs")})
        images = {"apisix":self.g["image"], "catalog-egress":self.config["fence"]["image"]}
        national = live.read(ROOT/"ops/catalog-egress.example.json")["catalogs"]
        first, = national
        options = dict(params["semantic"]["one"])
        options["probe-resource"] = first["namespaces"][0]+"term"
        params["semantic"] = {first["id"]:options}
        raw, entries = consegna.catalog(site, params, images, national, {"private":site["postgres"]["subnet"]})
        site["liveCatalog"] = raw
        policy = dict(liveCatalogues=entries)
        catalogues.validate(policy, site)
        cfg = catalogues.configuration(site)
        self.assertEqual(cfg["fence"]["catalogs"], national)
        self.assertEqual(cfg["gateway"]["issuerAddress"], "198.51.100.13")
        for change in (dict(tenant="other"), dict(liveCatalog=raw+" "),
                       dict(audience="other"), dict(access=dict(a, clients={"semantic":"other"}))):
            with self.assertRaises(ValueError):
                catalogues.validate(policy, dict(site, **change))

    def test_ram_on_target(self):
        sizes = {k: v[0] for k,v in minima.LIMITS.items()}
        modules = {k:dict(memoryMiB=sizes[k]) for k in ("semantic", "mcp", "ingestion", "onboarding", "udp")}
        readers = {k:dict(memoryMiB=v) for k,v in sizes.items() if k.endswith("-reader")}
        cfg = dict(recovery.DEFAULTS, etcd=dict(memoryMiB=sizes["etcd"]))
        site = dict(access=dict(storage=dict(memoryBytes=sizes["storage"] << 20)), recovery=cfg,
                    modules=modules, liveCatalog="configured")
        for edge in (False, True):
            if edge:
                cfg["caddy"] = dict(memoryMiB=sizes["caddy"])
            floor = minima.minimum_mib(caddy=edge, live=True)
            with patch("tools.site_profile.evidence.profiles", return_value=readers), \
                    patch.object(postgres, "resources", side_effect=[(floor, 4), (floor-1, 4), (floor-minima.SLACK, 4)]):
                plan = postgres.target(site, {})
                self.assertEqual(plan["values"]["memoryMiB"], 1024)
                self.assertEqual(plan["reservedMiB"], floor-1024)
                with self.assertRaises(ValueError):
                    postgres.target(site, {})
                # The chosen quota still fits a host that lost some memory to a kernel update.
                self.assertEqual(postgres.target(site, {"memoryMiB":1024})["values"]["memoryMiB"], 1024)

    def test_offline_site_verification_and_local_alert(self):
        from tools.collaudo import checks
        from tools.collaudo.report import Report
        from tools.site_health import site as health
        from types import SimpleNamespace
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = dict(liveCatalog=json.dumps(self.config, sort_keys=True),
                    access=dict(installationId=self.g["installation"]))
        for key, path in dict(ROOT=root, REQUEST=root/"a5.json", CURRENT=root/"current.json",
                              PENDING=root/"pending.json").items():
            self.enterContext(patch.object(live, key, path))
        for path in (live.REQUEST,live.CURRENT):
            path.write_text(site["liveCatalog"])
        (root/"dns-alert").touch()
        result = SimpleNamespace(stdout=json.dumps(dict(verified=True, destinations={"one":False})))
        command = self.enterContext(patch.object(live.subprocess, "run", return_value=result))
        self.assertEqual(live.verify_site(site), {"one":False})
        self.assertEqual(command.call_args.args[0][-2:], ["tools.ontopia_egress.live", "verify"])
        self.assertTrue(command.call_args.kwargs["check"])
        self.assertEqual((health.catalogs().level,health.catalogs().status), (0,75))
        def audit():
            report = Report("leggi")
            with patch.object(minima,"installed",return_value=1):
                checks.containers(SimpleNamespace(site=site,bench=False),report)
            return report.result()
        self.assertEqual(audit()["codice"],0)
        self.assertEqual(audit()["copertura"]["destinazioniInAttesa"],1)
        (root/"alert").touch()
        self.assertEqual(health.catalogs().level,1)
        self.assertEqual(audit()["codice"],2)
        with self.assertRaises(ValueError):
            live.verify_site(site)
        (root/"alert").unlink()
        for row in ({"enabled":False}, {"verified":False,"destinations":{"one":True}},
                    {"verified":True,"destinations":{}}, {"verified":True,"destinations":{"one":0}}):
            result.stdout = json.dumps(row)
            with self.assertRaises(ValueError):
                live.verify_site(site)

    def test_managed_retry(self):
        with tempfile.TemporaryDirectory() as folder:
            request = Path(folder)/"a5.json"
            request.touch()
            with patch.object(live, "REQUEST", request), patch.object(live, "CURRENT", request.parent/"missing"), \
                    patch.object(live, "desired", return_value=self.config), \
                    patch.object(live, "apply", side_effect=[TimeoutError, {"verified":True}]) as apply:
                with self.assertRaises(TimeoutError):
                    live.run("refresh")
                self.assertEqual(live.run("refresh"), {"verified":True})
                self.assertEqual(apply.call_count, 2)

    def test_interrupted_gateway_attach(self):
        # A power loss after create and before network connect leaves a stopped private endpoint.
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        plane = dict(running=False, networks={self.g["network"]: {}})
        with patch.object(net, "owned", return_value=plane), patch.object(gateway, "SEMANTIC", folder), \
                patch.object(gateway.adapters, "atomic"), patch.object(fence, "run") as run:
            gateway.install(self.config, {})
            run.assert_called_once_with("docker", "network", "connect", "--ip", net.peers(self.config)[0],
                                        fence.NETWORK, net.GW)
            plane["networks"][fence.NETWORK] = {}
            gateway.install(self.config, {})
            self.assertEqual(run.call_count, 1)

    def test_reboot_rechecks_listener(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(live, "ROOT", folder), patch.object(net, "prepare", side_effect=[{"one":"unavailable"}, {"one":"ok"}]), \
                patch.object(live, "REQUEST", folder/"not-managed"), patch.object(gateway, "render", return_value={}), \
                patch.object(live.certificates, "renew"), patch.object(net, "activate", side_effect=[True, False]), \
                patch.object(gateway, "probe") as probe:
            self.assertTrue(live.ensure(self.config))
            self.assertTrue((folder/"dns-alert").is_file())
            self.assertFalse((folder/"alert").exists())
            self.assertFalse(live.ensure(self.config))
            self.assertFalse((folder/"dns-alert").exists())
            probe.assert_called_once_with(self.config)

    def test_timer_and_retirement(self):
        with patch.object(live, "Path") as path:
            path.return_value.resolve.return_value.parents = [None, None, "/release"]
            service, timer = live.units("/bundle").values()
        self.assertIn(b"live refresh", service)
        self.assertIn(b"OnUnitInactiveSec=", timer)
        self.assertIn(b"WantedBy=timers.target", timer)
        for dependency in (b"Requires=", b"After=", b"PartOf="):
            self.assertNotIn(dependency, service + timer)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        request = root/"a5.json"
        request.touch()
        quota = root/"quota"
        quota.write_bytes(b"persist")
        unit = root/live.TIMER
        unit.write_bytes(b"foreign")
        for module, name, value in ((live, "REQUEST", request), (live, "ROOT", root/"owned"),
                                    (fence, "UNITS", root)):
            self.enterContext(patch.object(module, name, value))
        live.ROOT.mkdir()
        for module, name, value in ((live, "owner", self.config), (live, "desired", self.config),
                                    (live, "units", {unit:b"expected"}), (net, "owned", True),
                                    (net, "network", True), (fence, "owned_table", True)):
            self.enterContext(patch.object(module, name, return_value=value))
        run = self.enterContext(patch.object(fence, "run"))
        with self.assertRaises(ValueError):
            live.remove()
        run.assert_not_called()
        unit.write_bytes(b"expected")
        self.assertTrue(live.remove()["quotasPreserved"])
        self.assertFalse(request.exists() or unit.exists() or live.ROOT.exists())
        self.assertEqual(quota.read_bytes(), b"persist")
        self.assertEqual([c.args[-1] for c in run.call_args_list if c.args[:2] == ("docker","rm")],
                         [net.GW, fence.APP])

    def test_managed_pending_is_not_disabled(self):
        with patch.object(live, "owner", return_value=None), patch.object(live, "REQUEST") as request:
            request.exists.return_value = True
            with self.assertRaises(ValueError):
                live.run("verify")

    def test_engine_identity_and_limits(self):
        g = self.g
        info = dict(memory=fence.GATEWAY_MIB << 20, swap=fence.GATEWAY_MIB << 20, running=True, restart="no", ports={}, privileged=False,
                    dns=[fence.resolver(self.config["fence"])], caps=["NET_RAW"], added=None, image=g["image"],
                    mounts=[dict(Type="bind", Source=str(net.QUOTA), Destination="/quota", RW=True)],
                    networks={g["network"]:dict(IPAddress=g["address"], aliases=[g["hostname"]]),
                              fence.NETWORK:dict(IPAddress=net.peers(self.config)[0])})
        with patch.object(net, "owned", return_value=info):
            self.assertTrue(net.inspect(self.config, net.GW))
            for change in (dict(memory=0), dict(swap=-1), dict(dns=[]), dict(mounts=[]), dict(ports={"9443/tcp": [{}]})):
                with patch.dict(info, change), self.assertRaises(ValueError):
                    net.inspect(self.config, net.GW)
            info["networks"][g["network"]]["aliases"] = []
            with self.assertRaises(ValueError):
                net.inspect(self.config, net.GW)
