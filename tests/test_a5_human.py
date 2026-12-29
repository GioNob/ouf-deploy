"""First-site delivery contracts. Synthetic artifacts, no running services."""
import copy
import json
import unittest

import test_a5_consegna as delivery
from tools.site_profile import access, authorization, recovery
from tools.site_profile.permission import UNTIL_REVOKED


class FirstSite(unittest.TestCase):
    setUp = delivery.Delivery.setUp
    published = delivery.Delivery.published

    def render(self, **overrides):
        kit = delivery.kit
        p = dict(self.p, **overrides)
        if p["ambiente"] == "produzione":
            p.update(custode="custode", runner=True, zone="ente.example", dnsName="host.ente.example",
                     callback="https://chat.ente.example/callback",
                     deploy=dict(p["deploy"], repositoryId=2, environmentId=3, reviewerIds=[4]))
        kit.validate(p)
        data = dict(self.data, runner=p["runner"], images=dict(self.data["images"], caddy="sha256:"+"c"*64))
        return json.loads(kit.render(p, self.folder, data)["ingressi/sito.json"])

    def test_explicit_native_mode(self):
        registry = {"sha256:"+"a"*64:dict(host="source.example", port=8443)}
        for env in ("produzione", "laboratorio"):
            for mode, sources in (("disabled", {}), ("configured", registry)):
                with self.subTest(env=env, mode=mode):
                    site = self.render(ambiente=env, nativeMode=mode, nativeSources=sources)
                    routes = access.transport(site, self.published(site))["resources"]
                    self.assertEqual({r["id"] for r in routes if not r["body"].get("status", 1)},
                                     set() if sources else set(access.NATIVE))
                    with self.assertRaises(ValueError):
                        self.render(ambiente=env, nativeMode=mode, nativeSources={} if sources else registry)

    def test_first_site_certificates(self):
        s = self.render()
        self.assertTrue(s["access"]["certificateSettings"]["enabled"])
        self.assertIn("client-certificates", s["secrets"])
        self.assertIn("--certificate-settings", delivery.kit.read(delivery.kit.LOCK)["gatewayOptions"])
        self.assertIn("catalogue/certificate-settings-capabilities.json", delivery.kit.SOURCES["onboarding"])
        bundle = self.published(s)
        page = next(r["body"] for r in bundle["resources"] if r["id"] == "trusted-human-onboarding-review")
        page.pop("vars", None)
        with self.assertRaisesRegex(ValueError, "certificate-settings"):
            access.transport(s, bundle)

    def test_human_recovery(self):
        s = self.render()
        a = s["access"]
        a["eligibleFrom"] = "2030-01-01T00:00:00Z"
        plan = dict(tenant=s["tenant"], roles=s["authorization"]["roles"], issuer=access.origins(s)["issuer"],
                    clients=a["clients"], registrations=[])
        authorization.compile_policy(s, plan)
        rows = plan["proposals"][0]["members"]
        for cap, role in (("ouf.semantic.reject", "csv"), ("ouf.onboarding.quarantine.release", "csv"),
                          ("ouf.onboarding.ths-links.ingestion-run-recovery", "csv"),
                          ("ingestion.run.resume", a["operatorRole"]), ("ingestion.run.abort", a["operatorRole"]),
                          ("ingestion.quarantine.read", a["operatorRole"]),
                          ("ouf.ingestion.quarantine.retry", a["operatorRole"]),
                          ("udp.materialization.retry", a["operatorRole"]),
                          ("resolution.issue.read", a["operatorRole"]), ("resolution.match.approve", a["operatorRole"]),
                          (access.MANAGE, self.p["adminRole"])):
            with self.subTest(cap=cap):
                self.assertEqual([(g["constraints"]["externalRoleRef"], g["validUntil"]) for g in rows
                                  if g["capabilityId"] == cap], [(role, UNTIL_REVOKED)])

    def page_plan(self):
        from tools.site_profile import human
        s = self.render()
        a = s["access"]
        a["eligibleFrom"] = "2030-01-01T00:00:00Z"
        plan = dict(tenant=s["tenant"], roles=s["authorization"]["roles"], issuer=access.origins(s)["issuer"],
                    clients=a["clients"], registrations=[])
        authorization.compile_policy(s, plan)
        card, = plan["proposals"]
        caps = {g["capabilityId"] for g in card["members"]+plan["bundle"]["grants"]}
        plan["scopes"] = dict(ths=list(caps | {human.ADMIN}), human=list(caps-human.THS_ONLY-{access.MANAGE}))
        plan["bundle"]["capabilities"] = [dict(capabilityId=c, requiredScope=c, allowedActors=["HUMAN"])
                                         for c in caps | {human.ADMIN}]
        plan["bootstrap"] = {"ouf.authorization.bootstrap.superadmin-role":plan["roles"]["amministratore"]}
        return plan

    def test_page_without_decider(self):
        from tools.site_profile import human
        plan = self.page_plan()
        for name, page in human.MATRIX.items():
            with self.subTest(page=name):
                human.rights(name, plan)
                broken = copy.deepcopy(plan)
                for source in (broken["proposals"][0]["members"], broken["bundle"]["grants"]):
                    source[:] = [g for g in source if g["capabilityId"] != page.decide[-1]]
                if name == "authorization":
                    broken["bootstrap"] = {}
                with self.assertRaisesRegex(ValueError, name):
                    human.rights(name, broken)

    def test_selector_and_controller(self):
        from tools.site_profile import surfaces, human
        name = "semantic"
        routes = {human.PAGES[name].routes[0]:dict(uri="/trusted-human/semantic/*", methods=["GET", "POST"])}
        base = "/trusted-human/{flow:onboarding|semantic}"
        handlers = {("onboarding", "GET", base+p) for p in ("", "/review.js", "/review.css", "/api/{id}")}
        with self.assertRaisesRegex(ValueError, "semantic"):
            surfaces.page_routes(name, routes, handlers)
        handlers.add(("onboarding", "POST", base+"/api/{id}/{action}"))
        surfaces.page_routes(name, routes, handlers)
        routes[human.PAGES[name].routes[0]]["vars"] = [["uri", "~~", "^/trusted-human/semantic/$"]]
        with self.assertRaisesRegex(ValueError, "semantic"):
            surfaces.page_routes(name, routes, handlers)

    def test_closed_inventory(self):
        from tools.site_profile import surfaces
        result = {k:{} for k in surfaces.TOOLS}
        result["ouf.wait"] = dict(boundRead=["source.onboarding.read"])
        surfaces.tool_pages(result)
        self.assertEqual(len(result), 39)
        self.assertIn("ingestion-run-recovery", result["ouf.wait"]["pages"])
        del result["source.file.upload.status"]
        with self.assertRaisesRegex(ValueError, "upload.status"):
            surfaces.tool_pages(result)

    def test_composed_pages_and_active_policy(self):
        import test_a5_evidence as fixtures
        from tools.collaudo import pages
        from tools.collaudo.report import Report, BAD
        from tools.site_profile import human, surfaces, continuity
        from unittest.mock import Mock
        plan = self.page_plan()
        fixture = fixtures.Readers()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        site, stage = fixture.site, fixture.stage
        from tools.cert_autorenew.table import compile_rows
        fixture.ctx["tlsRows"] = compile_rows(site, fixture.ctx, access.inventory(site),
                                               dict(certFile=site["root"]+"/postgres-tls/server.crt"))
        plan["scopes"]["ths"].append("ouf.analysis.mandate.revoke")
        fixture.ctx["scopes"]["ths"] = set(plan["scopes"]["ths"])
        fixture.demo()
        with (stage/"semantic.properties").open("a", encoding="ascii") as f:
            for feature in ["review-batch.enabled","row-model.enabled","row-model.v2-enabled","row-model.remote-enabled"]:
                print("ouf.semantic."+feature+"=true", file=f)
        plan["scopes"]["certificates"] = fixture.plan["scopes"]["certificates"]
        continuity.token(site, stage, plan, "certificates", "settings", access.READ, site["root"]+"/certificate-tokens")
        routes = {r["id"]:r["body"] for r in json.loads((stage/"gateway.json").read_bytes())["resources"]}
        routes[human.REVIEW]["vars"] = [["uri","~~","^/trusted-human/onboarding/(?!source-api/(?!row-model/)).*$"]]
        handlers = {("onboarding","POST","/api/internal/v1/authorization/analysis-mandates/{action:issue|admit|revoke}")}
        for name, page in human.MATRIX.items():
            if name in human.PAGES:
                for verb, actions in zip(("GET","POST"),surfaces.ACTIONS[name]):
                    for action in ([""] if verb == "GET" else [])+actions.split():
                        handlers.add(("onboarding",verb,("/trusted-human/"+name+"/"+action).rstrip("/")))
            for rid in page.owners:
                route = routes[rid]
                spec = (surfaces.ROUTES | surfaces.DISCOVERY_ROUTES)[rid]
                if name in human.INTERNAL:
                    route["labels"]["ouf-exposure"] = "internal"
                route["plugins"]["openid-connect"] = dict(required_scopes=surfaces.SCOPES[rid])
                handlers.add((access.SERVICES[spec.service],spec.methods,route["uri"].replace("*","{id:.+}")))
        result = {k:dict(permission=human.UPLOAD, roles=[plan["roles"]["titolare"]]) for k in surfaces.TOOLS}
        result["ouf.wait"] = dict(boundRead=["source.analysis.read"])
        def verify():
            surfaces.check(site, stage, plan, routes, handlers, lambda service:site["modules"][service], result)
        verify()
        doc = json.loads((stage/"pagine.json").read_bytes())
        src = Mock(site=site)
        src.document.side_effect = {"pagine.json":doc,"strumenti.json":result}.__getitem__
        active = dict(plan["bundle"],version=2,grants=plan["bundle"]["grants"]+plan["proposals"][0]["members"])
        report = Report("leggi")
        pages.inspect(src,report,plan,active)
        self.assertEqual(report.result()["codice"],0,report.rows)
        for policy in [plan["bundle"],dict(active,grants=[g for g in active["grants"] if g["capabilityId"]!=human.REJECT])]:
            report = Report("leggi")
            pages.inspect(src,report,plan,policy)
            self.assertIn("semantic",[r["punto"] for r in report.rows if r["esito"] == BAD])
        rid = "trusted-human-ingestion-run-resume"
        routes[rid]["status"] = 0
        with self.assertRaisesRegex(ValueError,"ingestion-run-recovery"):
            verify()
        routes[rid]["status"] = 1
        props = stage/"onboarding.properties"
        props.write_bytes(props.read_bytes().replace(b"certificate-settings.enabled=true", b"certificate-settings.enabled=false"))
        with self.assertRaisesRegex(ValueError,"certificate-settings"):
            verify()

    def test_maintenance(self):
        units = recovery.maintenance_units("a"*64)
        self.assertIn("OnUnitInactiveSec=30s", units["ouf-mcp-maintenance.timer"])
        service = units["ouf-mcp-maintenance.service"]
        for term in ("10005:10005", "a"*64, "maintenance-worker --once", "TimeoutStartSec=", "MemoryMax="):
            self.assertIn(term, service)
        with self.assertRaises(ValueError):
            recovery.maintenance_units("mcp")
