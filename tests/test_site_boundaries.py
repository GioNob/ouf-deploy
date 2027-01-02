"""Offline D-213 boundaries. No engine, sockets, credentials or external catalogue."""
from contextlib import nullcontext
import sys
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.capture import survey
from tools.collaudo import prove_network, readers
from tools.collaudo.report import BAD, OK, UNKNOWN, Report
from tools.module_release import instance
from tools.module_release.contract import Held
from tools.site_profile import foundation

SITE = dict(domain="api.invalid", access=dict(privateHost="private.invalid", privatePort=8443,
                                             exchangeHost="exchange.invalid"))


def route(key, path, exposure="public", **extra):
    return dict(kind="routes", id=key, body=dict(uri=path, methods=["GET"],
                labels={"ouf-exposure": exposure}, **extra))


class Boundaries(unittest.TestCase):
    def test_selectors(self):
        login = route("oauth", "/login")
        login["body"].pop("uri")
        login["body"]["uris"] = ["/login", "/callback"]
        page = route("ths", "/trusted-human/*", plugins={"openid-connect": {}})
        page["body"]["methods"].append("POST")
        page["body"]["vars"] = [["uri", "~~", "^/trusted-human/"]]
        data = route("data", "/opendata/*", host=SITE["domain"])
        data["body"]["methods"].append("HEAD")
        mcp = route("mcp", "/mcp")
        mcp["body"]["methods"] = ["POST"]
        rows = [page, data, mcp, login, route("service", "/service", "internal"),
                route("private", "/login", "internal", host=SITE["access"]["privateHost"]),
                route("off", "/off", status=0), dict(kind="services")]
        result = foundation.ingress_rows(SITE, rows)
        self.assertEqual([r["id"] for r in result], ["data", "mcp", "oauth", "ths"])
        for row in result:
            original = next(r["body"] for r in rows if r.get("id") == row["id"])
            self.assertEqual(row["host"], SITE["domain"])
            self.assertEqual(row["upstream"]["scheme"], "https")
            self.assertEqual(row["upstream"]["nodes"][0]["host"], SITE["access"]["privateHost"])
            self.assertNotIn("plugins", row)
            for key in ("uri", "uris", "methods", "vars"):
                self.assertEqual(row.get(key), original.get(key))
        rows.append(route("future", "/future"))
        self.assertIn("future", {r["id"] for r in foundation.ingress_rows(SITE, rows)})

    def test_open_data_requires_explicit_public_host_and_stage(self):
        item = route("public-open-data", "/opendata/*", host=SITE["domain"])
        item["body"]["methods"].append("HEAD")
        for stage, status in (("AVVIO", 0), ("APERTO", 1)):
            item["body"]["status"] = status
            rows = foundation.ingress_rows(SITE, [item], stage=stage)
            self.assertEqual(len(rows), status)
            item["body"]["status"] = 1-status
            with self.assertRaises(ValueError):
                foundation.ingress_rows(SITE, [item], stage=stage)
        item["body"]["status"] = 1
        for bad in (dict(host=SITE["access"]["privateHost"]), dict(methods=["GET","POST"]), dict(uri="/api/*")):
            with self.assertRaises(ValueError):
                foundation.ingress_rows(SITE, [dict(item,body=item["body"] | bad)], stage="APERTO")
        del item["body"]["host"]
        with self.assertRaises(ValueError):
            foundation.ingress_rows(SITE, [item], stage="APERTO")

    def test_service_clients_use_a_separate_private_listener(self):
        site = dict(SITE, gatewayPort=443, modules=dict(udp=dict(ip="192.0.2.3")),
                    access=dict(SITE["access"], control=dict(ip="192.0.2.4")))
        with patch.object(Path, "read_text", return_value="fixture"):
            configs = {role: foundation.apisix(site, role, Path("fixture"), [], [], [])[0]
                       for role in ("public", "gateway")}
        for config in configs.values():
            self.assertEqual(config["apisix"]["node_listen"], [])
        relay = configs["gateway"]["nginx_config"]["http_configuration_snippet"]
        self.assertIn("deny all;", relay)
        self.assertIn("allow 192.0.2.3;", relay)
        self.assertIn("allow 192.0.2.4;", relay)
        self.assertIn("proxy_ssl_verify on;", relay)
        self.assertNotIn("proxy_pass", configs["public"]["nginx_config"]["http_configuration_snippet"])

    def test_bench_compares_proxy_and_gateway_separately(self):
        src = readers.Installed.__new__(readers.Installed)
        src.base, src.site, src.bench = Path("fixture"), dict(SITE, dockerSocket="/fixture"), True
        rows = [route("page", "/page"), route("service", "/service", "internal")]
        public = foundation.ingress_rows(SITE, rows)
        admin = Mock()
        admin.list_routes.return_value = {r["id"]: dict(r["body"], id=r["id"]) for r in rows}
        profile = dict(dockerSocket="/fixture", values={})
        src.out, src.files = Path("fixture/live"), {"gateway.json": "a"*64}
        current = dict(gateway=profile, d213Gateway=dict(sha256="a"*64))
        with patch.object(readers.runtime, "apisix_document", return_value=(None, dict(routes=public, ssls=[]), None)), \
                patch.object(readers, "read", side_effect=lambda path: json.dumps(current).encode()), \
                patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]/"tools/privileged_executor"), *sys.path]), \
                patch("gateway_policy.valid_profile", return_value=True), \
                patch("gateway_operation.chatbot_routes"), \
                patch("gateway_admin.connect", return_value=nullcontext((admin, {}))):
            self.assertEqual(dict(src.routes(dict(resources=rows))), {r["id"]: r["body"] for r in rows})
            admin.list_routes.assert_called_once()
            public[0]["uri"] = "/*"
            with self.assertRaises(readers.Drift):
                src.routes(dict(resources=rows))
            current["d213Gateway"]["sha256"] = "b"*64
            with self.assertRaisesRegex(readers.Drift, "profilo Gateway"):
                src.routes(dict(resources=rows))

    def test_closed(self):
        missing = route("missing", "/missing", status=0)
        del missing["body"]["labels"]
        for bad in (missing, route("bad", "/path", "unknown"), route("all", "/*"),
                    route("conflict", "/page/internal", "internal"),
                    route("bad", "/path", host=SITE["access"]["exchangeHost"])):
            with self.assertRaises(ValueError):
                foundation.ingress_rows(SITE, [route("page", "/page/*"), bad])

    def test_database_pairs(self):
        pairs = dict(udp=["first", "owner_a"], onboarding=["second", "owner_b"])
        profile = dict(subnet="192.0.2.0/24", databaseRoles=pairs)
        hba = instance.hba_rules(profile)
        self.assertTrue(hba.endswith("host all all all reject"))
        self.assertNotIn("hostssl all", hba)
        self.assertIn('hostssl "first" "owner_a"', hba)
        self.assertIn('hostssl "second" "owner_b"', hba)
        script = instance.initialization(profile)
        self.assertLess(script.index("REVOKE ALL ON DATABASE postgres, template1"), script.index("mv -T"))
        pairs["udp"][1] = "owner_b"
        with self.assertRaises(Held):
            instance.hba_rules(profile)

    def test_census(self):
        values = {k: ["sample"] for k in ("OUF_ADMIN", "OIDC_SECRET", "SPRING_APPLICATION_JSON",
                                          "MCP_DATABASE_URL", "KC_BOOTSTRAP_ADMIN_PASSWORD", "READ_OWNER_KEY")}
        scrubbed = survey.scrub({"Config": {"Env": values}}, "container", lambda _: None)
        self.assertNotIn("sample", json.dumps(scrubbed))

    def test_only_exact_environment_assignments_are_expected(self):
        src = readers.Installed.__new__(readers.Installed)
        src.variable_inputs = lambda role: ["ENTRY=sample"] if role == "gateway" else []
        src.service = lambda *a: json.dumps([["ENTRY=sample", "OTHER=sample"], ["ENTRY=sample"], {}, []])
        residual, matched = src.variables("gateway")
        self.assertEqual(matched, 1)
        self.assertEqual(json.loads(residual)[:2], [["OTHER=sample"], ["ENTRY=sample"]])
        self.assertEqual(src.variables("public")[1], 0)

    def test_etcd_members(self):
        src = readers.Installed.__new__(readers.Installed)
        src.site = dict(dockerSocket="fixture", recovery=dict(etcd=dict(network="pair")))
        src.batch = dict(recovery=dict(services=dict(etcd=dict(network="pair", name="store"),
                                                     gateway=dict(network="app", name="proxy"))))
        peers = {"one": dict(Name="store"), "two": dict(Name="proxy")}
        network = ["a"*64, "pair", "bridge", True, peers]
        nets = {"pair": dict(NetworkID=network[0])}
        views = dict(etcd=["one", True, nets, {}, False], gateway=["two", True, dict(nets, app={}), {}, False])
        src.service = lambda role, *args: json.dumps(views[role])
        with patch.object(readers.runtime, "docker", side_effect=lambda *a: json.dumps(network)):
            self.assertTrue(src.isolated_etcd())
            peers["extra"] = dict(Name="extra")
            self.assertFalse(src.isolated_etcd())
            del peers["extra"]
            views["etcd"][3] = {"extra": []}
            self.assertFalse(src.isolated_etcd())
            views["etcd"][3] = {}
            views["etcd"][2]["extra"] = {}
            self.assertFalse(src.isolated_etcd())

    def test_application_twin(self):
        row = route("read", "/read", "internal", plugins={"openid-connect": dict(required_scopes=["read"])},
                    upstream=dict(nodes=[dict(host="module", port=1)]))
        row["body"]["labels"]["ouf-caller"] = "caller"
        src = Mock(site=dict(SITE, modules=dict(udp=dict(container="module", port=1))))
        src.document.return_value = dict(resources=[row])
        access = Mock(plan=dict(scopes=dict(caller=["read"])))
        access.people.workload.return_value = "sample"
        for statuses, result in (((200, 403, 200), OK), ((200, 200, 200), BAD), ((403,), UNKNOWN),
                                 ((200, 404, 200), UNKNOWN), ((200, 401, 403), UNKNOWN)):
            report = Report("prova")
            own = Mock()
            own.call.side_effect = [SimpleNamespace(status=s) for s in statuses[::2]]
            if len(statuses) == 3:
                own._replace.return_value.call.return_value.status = statuses[1]
            prove_network.application_certificate(src, report, lambda f, *a: f(*a), access, "udp", own)
            self.assertEqual(report.rows[0]["esito"], result)
            if len(statuses) == 3:
                own._replace.assert_called_once_with(pair=())
                self.assertEqual(own.call.call_args, own._replace.return_value.call.call_args)
