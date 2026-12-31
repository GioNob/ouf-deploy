"""First-site delivery contracts. Synthetic artifacts, no running services."""
import copy
import json
import unittest

import test_a5_consegna as delivery
from tools.site_profile import access, authorization, first_features, human, recovery
from tools.site_profile.permission import UNTIL_REVOKED


class FeatureProfile(unittest.TestCase):
    def test_external_and_references(self):
        from unittest.mock import patch
        from tools.site_profile import csv_config
        f = first_features
        self.assertTrue(f.enabled("references"))
        self.assertTrue(f.enabled("external"))
        for refs in (False, True):
            for external in (False, True):
                with patch.dict(f.FEATURES, references=(refs, *f.FEATURES["references"][1:]),
                                external=(external, *f.FEATURES["external"][1:])):
                    for site in ({}, {"liveCatalog": "configured"}):
                        live = external and bool(site)
                        flags = f.gateway_options(["--references", "--verified-meaning-terms"], live=f.live_catalog(site))
                        self.assertEqual(flags.count("--references"), int(refs))
                        self.assertEqual(flags.count("--verified-meaning-terms"), int(live))
                        env = csv_config.mcp_features(site)
                        self.assertEqual(env.get("OUF_ANALYSIS_REFERENCES_ENABLED"), "true" if refs else None)
                        self.assertEqual(env.get("OUF_ANALYSIS_LIVE_CATALOGS_ENABLED"), "true" if live else None)
                        self.assertEqual(f.csv_decisions(site).get(f.MEANING_METADATA), True if live else None)
                        row, = [line for line in f.lines(site) if " external " in line]
                        self.assertEqual(row.startswith("ON "), live)
                        self.assertEqual(all(f.switches("external", site).values()), live)
                        mirror, = (line for line in f.lines(site) if " mirror " in line)
                        self.assertIn("MIRROR_THEN_LIVE" if live else "MIRROR_ONLY", mirror)
                        if not site:
                            self.assertIn("liveCatalog", row)
                        self.assertNotIn("R3", row)

    def test_missing_live_catalog_value(self):
        for empty in (None, {}, "", "  ", 0, []):
            with self.assertRaisesRegex(ValueError, "liveCatalog"):
                first_features.live_catalog({"liveCatalog":empty})

    def test_private_bindings(self):
        from tools.site_profile import foundation
        from unittest.mock import patch
        site = {"root":"/srv/fixture", "liveCatalog":"configured"}
        self.assertEqual(foundation.meaning_mount({}), [])
        row = dict(Type="bind", Source=site["root"]+"/meaning-tokens", Destination="/tokens", RW=False)
        foundation.verify_meaning_mount(site, "gateway", [row])
        for mounts in ([], [dict(row, RW=True)], [dict(row, Source="/tmp")], [row, row]):
            with self.assertRaisesRegex(ValueError, "token"):
                foundation.verify_meaning_mount(site, "gateway", mounts)
        for profile, role in ((site, "public"), ({"root":site["root"]}, "gateway")):
            with self.assertRaisesRegex(ValueError, "token"):
                foundation.verify_meaning_mount(profile, role, [row])
        file = dict(name=access.MEANING_FILE, type="string")
        port = dict(name=access.MEANING_PORT, type="string")
        key = dict(name=access.REFERENCE_KEY, type="secret")
        for invalid in ([port,key], [file,key], [file,port], [file,port,key,key],
                        [file,dict(port,type="integer"),key], [file,port,dict(key,type="string")]):
            with self.assertRaisesRegex(ValueError, "Gateway"):
                access.check_placeholders(invalid, True)
        with patch.dict(first_features.FEATURES, references=(False, *first_features.FEATURES["references"][1:])):
            access.check_placeholders([], False)
            access.check_placeholders([file, port], True)
            with self.assertRaisesRegex(ValueError, "ricevute"):
                access.check_placeholders([key], False)

    def test_csv_new_then_replace(self):
        from tools.privileged_executor import gateway_policy as policy
        from tools.site_profile import csv_config
        self.assertEqual(csv_config.mcp_features()["OUF_ANALYSIS_CSV_VERSION_ENABLED"], "true")
        self.assertEqual(csv_config.mcp_features()["OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED"], "true")
        self.assertTrue(first_features.enabled("csvVersion"))
        self.assertFalse(first_features.enabled("publication"))
        self.assertEqual(first_features.gateway_options(["--csv-version"]).count("--csv-version"), 1)
        for name in ("create", "destinations", "destination-selection", *("csv-version-"+op for op in
                     ("start", "group", "resume", "finish", "lookup", "differences", "lists"))):
            route = policy.ROUTES["row-model-"+name]
            self.assertEqual((route.host, route.methods), (policy.INTERNAL, "POST"))
        for name in ("destinations", "destination-selection"):
            self.assertEqual(policy.ROUTES["row-model-"+name].minimum, policy.ROUTES["row-model-create"].minimum)

    def test_csv_version_off(self):
        from unittest.mock import patch
        from tools.privileged_executor import gateway_policy as policy
        from tools.site_profile import csv_config
        with patch.dict(first_features.FEATURES, csvVersion=(False, *first_features.FEATURES["csvVersion"][1:])):
            self.assertEqual(csv_config.mcp_features()["OUF_ANALYSIS_CSV_VERSION_ENABLED"], "false")
            self.assertFalse(any(first_features.switches("csvVersion").values()))
            self.assertEqual(first_features.gateway_options(["--csv-version"]), ["--certificate-settings", "--open-data-object-url", "--references"])
            routes, _ = policy.route_inventory(first_features)
            self.assertFalse(routes.keys() & policy.CSV_ROUTES.keys())
            self.assertFalse(access.control_enabled("CSV_VERSION"))
            self.assertFalse(access.control_enabled("CUSTODY"))
            self.assertTrue(access.control_enabled("CHECK"))

    def test_open_data_stage(self):
        from tools.privileged_executor import gateway_policy as policy
        route = policy.ROUTES["public-open-data"]
        self.assertEqual((route.minimum, route.host, route.methods, route.paths),
                         (policy.APERTO, policy.PUBLIC, "GET HEAD", ("/opendata/*",)))

    def test_object_switch(self):
        from unittest.mock import patch
        from tools.site_profile import csv_config
        options = delivery.kit.read(delivery.kit.LOCK)["gatewayOptions"]
        flag = "--open-data-object-url"
        self.assertIn(flag, options)
        self.assertEqual(first_features.gateway_options(options+[flag]).count(flag), 1)
        self.assertNotIn("--verified-meaning-terms", first_features.gateway_options(options))
        with patch.dict(first_features.FEATURES, csvPublicLinks=(False, *first_features.FEATURES["csvPublicLinks"][1:])):
            self.assertNotIn(flag, first_features.gateway_options(options))
            self.assertEqual(csv_config.mcp_features()["OUF_ANALYSIS_CSV_VERSION_ENABLED"], "true")
            self.assertEqual(csv_config.mcp_features()["OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED"], "false")
        with patch.dict(first_features.FEATURES, openData=(False, *first_features.FEATURES["openData"][1:])):
            with self.assertRaises(ValueError):
                first_features.gateway_options(options)

    def test_public_object_routes(self):
        from tools.privileged_executor import gateway_policy as policy
        from test_site_access import public_objects
        host = "p.invalid"
        rows = public_objects(host, "dati")
        self.assertTrue(policy.object_routes_valid(rows, host, True))
        for index, changes in [(0, dict(vars=[["uri","~~",".*"]])), (0, dict(methods=["GET","POST"])),
                               (0, dict(host="q.invalid")), (1, dict(upstream={})), (1, dict(priority=0)),
                               (1, dict(methods=["POST"])), (1, dict(plugins={})), (1, dict(status=0))]:
            bad = copy.deepcopy(rows)
            bad[index]["body"].update(changes)
            self.assertFalse(policy.object_routes_valid(bad, host, True))
        bad = copy.deepcopy(rows)
        bad[0]["body"]["plugins"]["serverless-post-function"]["functions"] = ["return true"]
        self.assertFalse(policy.object_routes_valid(bad, host, True))
        self.assertFalse(policy.object_routes_valid(rows[:1], host, True))
        self.assertFalse(policy.object_routes_valid(rows+rows, host, True))
        self.assertFalse(policy.object_routes_valid(rows, host, False))
        relay = policy.public_routes(rows, host, "gateway.invalid", 443)
        self.assertNotIn("methods", relay[1])
        self.assertNotIn("plugins", relay[1])

    def test_gateway_options(self):
        from scripts.a5 import artifacts
        options = delivery.kit.read(delivery.kit.LOCK)["gatewayOptions"]
        from unittest.mock import patch
        cfg = {"sources":{"gateway":"."}, "gateway":{"values":{}, "ci":{"runId":11}}}
        with patch.object(artifacts, "run", side_effect=StopIteration) as run, self.assertRaises(StopIteration):
            artifacts.bundle(cfg)
        command = run.call_args.args
        self.assertEqual(list(command[command.index("--run-id")+2:]), first_features.gateway_options(options))
        artifacts.media_types(cfg)
        self.assertEqual(cfg["gateway"]["values"]["gateway.managedUploadMediaTypes"],
                         first_features.FILE_MEDIA_TYPES)

    def test_isolated_gateway_inventory(self):
        import runpy
        import shutil
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from tools.privileged_executor import gateway_policy
        root = Path(__file__).resolve().parents[1]
        sources = runpy.run_path(str(root/"scripts/install-ouf-a2.py"))["library_sources"]
        for ordinary in (True, False):
            with tempfile.TemporaryDirectory() as work:
                for name, source in sources(ordinary=ordinary):
                    target = Path(work)/name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(root/source, target)
                raw = subprocess.check_output([sys.executable, "-I", "-B", "-c", """
import json, sys
sys.path.insert(0, sys.argv[1])
from gateway_operation import ROUTES, TABLE_SELECTORS
print(json.dumps([ROUTES, TABLE_SELECTORS]))
""", work])
                self.assertEqual(json.loads(raw), json.loads(json.dumps(
                    [gateway_policy.ROUTES, gateway_policy.TABLE_SELECTORS])))

    def test_disabled_reference_inventory(self):
        import subprocess
        import sys
        from pathlib import Path
        subprocess.run([sys.executable, "-B", "-c", """
from tools.site_profile import first_features as f
f.FEATURES["references"] = (False, *f.FEATURES["references"][1:])
from tools.site_profile import authorization as a, human, access
from tools.privileged_executor import gateway_policy as p
from unittest import TestCase
t = TestCase()
t.assertFalse(p.REFERENCE_ROUTES.keys() & p.ROUTES.keys())
t.assertNotIn("reference-capabilities", a.ONBOARDING_CATALOGUES)
t.assertFalse({"reference.doubt.read", "reference.doubt.decide"} & human.THS_ONLY)
t.assertFalse(any(access.control_enabled(op) for op in access.channels.REFERENCES))
t.assertEqual(len(a.STABLE) + 3, 11)
from tools.site_profile import authorization_step
t.assertEqual(authorization_step.POLICY_COUNT_TEXT, "undici")
t.assertNotIn("--references", f.gateway_options())
"""], cwd=Path(__file__).resolve().parents[1], check=True)

    def test_reference_permissions_and_missing_producer(self):
        # Inventories are compiled on import, so the isolated on-profile cannot leak to other tests.
        import subprocess
        import sys
        from pathlib import Path
        subprocess.run([sys.executable, "-B", "-c", """
from tools.site_profile import first_features as f
f.FEATURES["references"] = (True, *f.FEATURES["references"][1:])
from tools.site_profile import authorization as a, human, access, surfaces, first_site
from tools.privileged_executor import gateway_policy as p
from unittest import TestCase
t = TestCase()
roles = first_site.first_roles(dict(operatorRole="operator", adminRole="admin"))
a.validate_roles(roles, "operator", True)
t.assertIn("reference-capabilities", a.ONBOARDING_CATALOGUES)
t.assertTrue(p.REFERENCE_ROUTES.keys() <= p.ROUTES.keys())
t.assertTrue({"reference.doubt.read", "reference.doubt.decide"} <= human.THS_ONLY)
t.assertFalse({"authority.override","lineage.raw.read"} & a.human_ids(roles))
for cap in ("reference.doubt.read","reference.doubt.decide"):
    t.assertEqual([role for role, spec in a.role_specs(roles).items() if cap in spec[-1].split()], ["riferimenti"])
for name in (p.REFERENCE_READ, p.REFERENCE_ROUTE, p.REFERENCE_ROUTE+"-preview"):
    t.assertEqual([role for _, role, cap in a.EXECUTION if cap == p.REFERENCE_SCOPES[name][0]], ["onboarding"])
from unittest.mock import patch
with patch.object(access.channels, "catalogue", return_value={}), t.assertRaisesRegex(ValueError, "produttore"):
    access.controls(dict(access={}), {})
rules = {p.REFERENCE_ROUTES[key].paths[0]:dict(producer="ONBOARDING", recipient=recipient, operation=op,
         scope=p.REFERENCE_SCOPES[key][0], fields=["lookupUrl"] if op == "REFERENCES" else [])
         for key, op, recipient in [(p.REFERENCE_READ,"REFERENCE_DEFINITION","SEMANTIC"),
                                    (p.REFERENCE_ROUTE,"REFERENCES","UDP"),
                                    (p.REFERENCE_ROUTE+"-preview","REFERENCE_PREVIEW","UDP")]}
with patch.object(access.channels, "catalogue", return_value=rules):
    routes = access.controls(dict(tenant="t",access=dict(clients=dict(onboarding="o"))),
                             dict(private="https://p.invalid"))["routes"]
    t.assertEqual(len(routes), 3)
    t.assertEqual([r["lookupUrl"] for r in routes if "lookupUrl" in r],
                  ["https://p.invalid"+p.REFERENCE_BASE+"/lookup"])
props = dict(onboarding={f.REFERENCE_PRODUCER:"true"}, semantic={f.REFERENCE_DEFINITIONS:"true"},
             udp={f.REFERENCE_INPUT:"true","ouf.udp.references.enabled":"true","ouf.udp.deferred-visibility.enabled":"true"})
for role in ("onboarding","udp"):
    props[role].update({"ouf."+role+".open-data."+key:value for key, value in
                        {"object-url-enabled":"true","enabled":"true","public-base-url":"https://p.invalid/opendata"}.items()})
site = dict(domain="p.invalid")
env = dict(OUF_ANALYSIS_REFERENCES_ENABLED="true", OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED="true",
           MCP_OPEN_DATA_PUBLIC_BASE_URL="https://p.invalid/opendata")
surfaces.check_features(site, props, env)
for part in (*props.values(),env):
    for key in list(part):
        original = part.pop(key)
        with t.assertRaises(ValueError):
            surfaces.check_features(site, props, env)
        part[key] = original
"""], cwd=Path(__file__).resolve().parents[1], check=True)

    def test_table_review_enabled(self):
        # Inventories are compiled on import. Load the alternate profile in a clean interpreter.
        import subprocess
        import sys
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        subprocess.run([sys.executable, "-B", "-c", """
import sys, unittest
sys.path[:0] = ["tests/integration", "tests", "tools"]
from tools.site_profile import first_features
flag = first_features.FEATURES["tableReview"]
first_features.FEATURES["tableReview"] = (True, *flag[1:])
unittest.main(module=None)
""", "test_a5_human.FirstSite.test_composed_pages_and_active_policy",
             "test_a5_human.FirstSite.test_reject_wrong_ths_and_unprotected_recovery",
             "test_a5_human.FirstSite.test_human_recovery",
             "test_a5_evidence.Readers.test_feature_inventory_matches_first_install",
             "test_collaudo_human.Human.test_table_page_requires_session_assets_and_mcp_response",
             "test_collaudo_human.Human.test_denials_for_review_and_recovery",
             "test_gateway_release.PublishedGateway.test_table_review_paths",
             "test_gateway_release.PublishedGateway.test_real_bundle_through_first_install",
             "test_gateway_release.PublishedGateway.test_internal_review_denials"], cwd=root, check=True)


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
        self.assertTrue(first_features.enabled("certificates"))
        self.assertTrue(s["access"]["certificateSettings"]["enabled"])
        self.assertIn("client-certificates", s["secrets"])
        options = first_features.gateway_options(delivery.kit.read(delivery.kit.LOCK)["gatewayOptions"])
        self.assertEqual(options.count("--certificate-settings"), 1)
        self.assertEqual(options.count("--table-review"), int(first_features.enabled("tableReview")))
        self.assertIn("catalogue/certificate-settings-capabilities.json", delivery.kit.SOURCES["onboarding"])
        bundle = self.published(s)
        page = next(r["body"] for r in bundle["resources"] if r["id"] == "trusted-human-onboarding-review")
        paths = page.pop("uris") if "uris" in page else [page.pop("uri")]
        self.assertEqual(paths, first_features.review_paths())
        page["uris"] = paths[:1] if len(paths) == 2 else paths+["/trusted-human/table-review/*"]
        with self.assertRaisesRegex(ValueError, "table-review"):
            access.transport(s, bundle)
        page["uris"] = paths
        page.pop("vars", None)
        with self.assertRaisesRegex(ValueError, "certificate-settings"):
            access.transport(s, bundle)

    def test_reminders(self):
        from tools.site_profile import csv_config
        self.assertEqual(csv_config.reminder_properties(self.render()["access"]), {})
        site = self.render(mandateOwnerPath="/mandati/miei/", quarantineChannel=True)
        self.assertEqual(csv_config.reminder_properties(site["access"]), {
            "ouf.workflow.ths.mandate-owner-path": "/mandati/miei/",
            "ouf.onboarding.quarantine-channel.enabled": True})
        for path in ("//host", "/a/..", "/a?q=x", "https://example.org", "/a\nb"):
            with self.assertRaises(delivery.kit.DeliveryError):
                self.render(mandateOwnerPath=path)
        with self.assertRaises(delivery.kit.DeliveryError):
            self.render(quarantineChannel="true")

    def test_csv_terms(self):
        from tools.site_profile import csv_config
        site = self.render()
        terms = site["access"]["csvTerms"]
        source = self.published(site)
        self.assertEqual(site["access"]["humanScopes"], ["mcp.connect", "ouf.semantic.search"])
        with self.assertRaisesRegex(ValueError, "Scope riservato"):
            access.published(source["resources"])
        projected = access.transport(site, source)
        self.assertEqual(access.published(projected["resources"]), site["access"]["humanScopes"])
        self.assertEqual(terms["namespace"], "https://"+site["domain"]+"/id/terms/")
        self.assertIn(site["domain"], terms["owner-ref"])
        self.assertIn(site["domain"], terms["authority-ref"])
        own = dict(terms, namespace="https://terms.example/id#", **{"owner-ref":"urn:org:owner"})
        self.assertEqual(self.render(csvTerms=own)["access"]["csvTerms"], own)
        for key, value in (("namespace","not-absolute/"), ("namespace","https://terms.example/no-end"),
                           ("namespace","https://user@terms.example/"), ("authority-ref","x\ny"),
                           ("owner-ref",""), ("extra","no")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                csv_config.term_settings(site["domain"], {key:value})

    def test_reject_wrong_ths_and_unprotected_recovery(self):
        site = self.render()
        for rid, target, key, wrong in (
            ("semantic-human-proposal-review", "labels", "ouf-ths-client-id", site["access"]["clients"]["human"]),
            ("ths-table-review-patch", "labels", "ouf-ths-client-id", site["access"]["clients"]["human"]),
            ("ths-table-review-read", "labels", "ouf-exposure", "public"),
            ("ths-table-review-submit", "oidc", "required_scopes", ["ouf.source.analysis.table-review.read"]),
            ("r4a-ingestion-human-quarantine-list", "labels", "ouf-exposure", "public"),
            ("r4a-udp-human-materialization-list", "oidc", "required_scopes", []),
            ("semantic-discovery-operations-resume", "oidc", "ssl_verify", False),
        ):
            if rid.startswith("ths-table-review-") and not human.TABLE_ROUTES:
                continue
            bundle = self.published(site)
            body = next(r["body"] for r in bundle["resources"] if r["id"] == rid)
            field = body["labels"] if target == "labels" else body["plugins"]["openid-connect"]
            field[key] = wrong
            with self.subTest(route=rid), self.assertRaises(ValueError):
                access.transport(site, bundle)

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
                          ("codelist.doubt.read", "esperto"), ("codelist.doubt.decide", "esperto"),
                          *((cap, "csv") for cap in human.TABLE_ROUTES.values()),
                          (access.MANAGE, self.p["adminRole"])):
            with self.subTest(cap=cap):
                self.assertEqual([(g["constraints"]["externalRoleRef"], g["validUntil"]) for g in rows
                                  if g["capabilityId"] == cap], [(role, UNTIL_REVOKED)])
        # Opening a file and following its own reading are two grants of the same person.
        preview = [g["constraints"] for g in rows if g["capabilityId"] == human.PREVIEW]
        self.assertEqual([(c["externalRoleRef"], c.get("resourceType"), c.get("allowedDetailLevels", [])) for c in preview],
                         [("csv", None, []), ("csv", "managed-profile-job", ["TENANT_OPERATIONAL"])])

    def page_plan(self, site=None):
        from tools.site_profile import human
        s = self.render() if site is None else site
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
        if not first_features.discovery_v2(first_features.live_catalog(s)):
            plan["scopes"]["ths"].remove("ouf.semantic.discovery")
        else:
            for descriptor in plan["bundle"]["capabilities"]:
                if descriptor["capabilityId"] == self.adopt:
                    descriptor["requiredScope"] = "ouf.semantic.discovery"
        return plan

    adopt = "ouf.semantic.discovery.adopt"
    limits = dict(effect="ALLOW", resourceType="semantic.proposalcommand",
                  resourceAttributes={"module":"SEMANTIC"})

    def test_adoption_switch(self):
        from unittest.mock import patch
        site = dict(self.render(), liveCatalog="configured")
        features = first_features.FEATURES
        with patch.dict(features, discoveryV2=(False, *features["discoveryV2"][1:])):
            off = self.page_plan(site)
            self.assertNotIn("europei", json.dumps(off["proposals"], ensure_ascii=False))
        self.assertEqual(self.page_plan()["proposals"], off["proposals"])
        # Semantic checks the explicit type also when OntoPiA is the only source.
        for plan in (off, self.page_plan(site)):
            card, = plan["proposals"]
            roles = card["arguments"]["entries"][0]["roleCatalogue"]["roles"]
            self.assertEqual([(r["roleId"], p.get("constraints")) for r in roles for p in r["permissions"]
                              if p["capabilityId"] == self.adopt], [("titolare", self.limits)])
            self.assertEqual([g["constraints"] for g in plan["bundle"]["grants"] + card["members"]
                              if g["capabilityId"] == self.adopt],
                             [dict(self.limits, externalRoleRef=plan["roles"]["titolare"])])
            human.rights("onboarding", plan)

    def test_adoption_card(self):
        plan = self.page_plan(dict(self.render(), liveCatalog="configured"))
        args = plan["proposals"][0]["arguments"]
        for text in (args["reason"], args["entries"][0]["reason"], plan["table"][0]["azione"]):
            for word in ("titolare", "adottare", "cataloghi europei", "proprie analisi", "persona", "conferma"):
                self.assertIn(word, text.lower())

    def test_adoption_active(self):
        plan = self.page_plan(dict(self.render(), liveCatalog="configured"))
        active = dict(plan["bundle"], version=2, grants=copy.deepcopy(
            plan["bundle"]["grants"] + plan["proposals"][0]["members"]))
        grant, = [g for g in active["grants"] if g["capabilityId"] == self.adopt]
        ref = plan["roles"]["titolare"]
        grant["constraints"] = dict(self.limits, externalRoleRef=ref, resourceId=None)
        human.rights("onboarding", plan, active=active)
        for limits in ({}, dict(resourceAttributes={"module":"SEMANTIC"}), dict(self.limits, resourceType="source"),
                       dict(self.limits, resourceId="analysis"), dict(self.limits, resourceAttributes={})):
            grant["constraints"] = dict(limits, effect="ALLOW", externalRoleRef=ref)
            with self.subTest(limits=limits), self.assertRaisesRegex(ValueError, "adozione"):
                human.rights("onboarding", plan, active=active)

    def test_adoption_installed(self):
        from unittest.mock import Mock, patch
        from tools.collaudo import checks, report
        for case in ("legacy", "scope", "grant", "catalogue", "current"):
            site = self.render()
            site["access"]["control"].pop("nativeMode", None)
            site["liveCatalog"] = "configured"
            plan = dict(self.page_plan(site), target=None, released=[], audience=site["audience"])
            card, = plan["proposals"]
            if case == "scope":
                plan["scopes"]["ths"].remove("ouf.semantic.discovery")
            if case == "legacy":
                for row in card["members"]:
                    if row["capabilityId"] == self.adopt:
                        row["constraints"] = dict(effect="ALLOW", externalRoleRef=plan["roles"]["titolare"])
                for row in card["arguments"]["entries"][0]["roleCatalogue"]["roles"]:
                    for item in row["permissions"]:
                        if item["capabilityId"] == self.adopt:
                            item.pop("constraints")
            active = dict(plan["bundle"], version=2, grants=copy.deepcopy(plan["bundle"]["grants"] + card["members"]))
            catalogue = copy.deepcopy(card["arguments"]["entries"][0]["roleCatalogue"])
            if case == "grant":
                grant, = [g for g in active["grants"] if g["capabilityId"] == self.adopt]
                del grant["constraints"]["resourceType"]
            if case == "catalogue":
                permission, = [p for r in catalogue["roles"] for p in r["permissions"] if p["capabilityId"] == self.adopt]
                del permission["constraints"]
            src = Mock(site=site)
            src.document.return_value = plan
            src.policy.return_value = dict(policy=active, registered=[], closed=True,
                bindings=[dict(tenant=plan["tenant"], issuer=plan["issuer"], role=plan["roles"]["amministratore"], revision=0)],
                catalogues=[dict(tenant=plan["tenant"], payload=catalogue)])
            result = report.Report("prova")
            with patch("time.time_ns", return_value=2_000_000_000_000_000_000):
                checks.policy(src, result)
            self.assertEqual(result.result()["codice"], 0 if case == "current" else 2)
            if case != "current":
                self.assertTrue(any("adozione dei significati" in row["motivo"] for row in result.rows))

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
        plan["scopes"]["ths"].extend(("ouf.analysis.mandate.revoke", "authority.override"))
        fixture.ctx["scopes"]["ths"] = set(plan["scopes"]["ths"])
        profiles = fixture.demo()[5]
        env = {r["name"]:r["value"] for r in profiles["mcp"]["install"]["env"]}
        with (stage/"semantic.properties").open("a", encoding="ascii") as f:
            print(first_features.REFERENCE_DEFINITIONS+"=true", file=f)
            for feature in ["review-batch.enabled","row-model.enabled","row-model.v2-enabled","row-model.remote-enabled"]:
                print("ouf.semantic."+feature+"=true", file=f)
        plan["scopes"]["certificates"] = fixture.plan["scopes"]["certificates"]
        continuity.token(site, stage, plan, "certificates", "settings", access.READ, site["root"]+"/certificate-tokens")
        routes = {r["id"]:r["body"] for r in json.loads((stage/"gateway.json").read_bytes())["resources"]}
        routes[human.REVIEW]["vars"] = [["uri","~~","^/trusted-human/(?:onboarding/(?!source-api/(?!row-model/))|table-review/).*$"]]
        handlers = {("onboarding","POST","/api/internal/v1/authorization/analysis-mandates/{action:issue|admit|revoke}")}
        handlers.update(continuity.mcp_handlers('mux.Handle("/api/internal/v1/mcp/table-review/", handler)'))
        for rid in surfaces.REFERENCE_SCOPES:
            spec = surfaces.ROUTES[rid]
            handlers.add((access.SERVICES[spec.service], "POST", spec.paths[0]))
        for name, page in human.MATRIX.items():
            if name in human.PAGES:
                for verb, actions in zip(("GET","POST"),surfaces.ACTIONS[name]):
                    for action in ([""] if verb == "GET" else [])+actions.split():
                        if name == "onboarding" and action.startswith("api/x/references"):
                            action = action.replace("/x/", "/{practiceRef}/")
                        if name == "onboarding/recoveries":
                            action = action.replace("/x", "/{id}")
                        handlers.add(("onboarding",verb,("/trusted-human/"+name+"/"+action).rstrip("/")))
            for rid in page.owners:
                route = routes[rid]
                spec = surfaces.ROUTES[rid]
                if rid in human.TABLE_ROUTES:
                    route["upstream"]["scheme"] = "http"
                    continue
                if name in human.INTERNAL:
                    route["labels"]["ouf-exposure"] = "internal"
                if rid not in surfaces.NEW_SCOPES:
                    route["plugins"]["openid-connect"] = dict(required_scopes=surfaces.SCOPES[rid])
                handlers.add((access.SERVICES[spec.service],spec.methods,route["uri"].replace("*","{id:.+}")))
        result = {k:dict(permission=human.UPLOAD, roles=[plan["roles"]["titolare"]]) for k in surfaces.TOOLS}
        result["ouf.wait"] = dict(boundRead=["source.analysis.read"])
        def verify():
            surfaces.check(site, stage, plan, routes, handlers, lambda service:site["modules"][service], result, env)
        with self.assertRaisesRegex(ValueError, "gestore UDP"):
            verify()
        handlers.add(("udp", "REQUEST", "/api/public/v1/open-data/{slug}/oggetti/{*tail}"))
        scopes = plan["scopes"]["ths"]
        plan["scopes"]["ths"] = [s for s in scopes if s != "authority.override"]
        with self.assertRaisesRegex(ValueError, "scope.*THS"):
            verify()
        plan["scopes"]["ths"] = scopes
        grants = plan["proposals"][0]["members"]
        grants.append(dict(capabilityId="authority.override"))
        with self.assertRaisesRegex(ValueError, "Override generale"):
            verify()
        grants.pop()
        verify()
        doc = json.loads((stage/"pagine.json").read_bytes())
        enabled = first_features.enabled("tableReview")
        for tool in ("source.analysis.read", "ouf.wait"):
            self.assertEqual("table-review" in result[tool]["pages"], enabled)
        self.assertEqual("table-review" in doc["disabled"], not enabled)
        self.assertEqual("table-review" in doc["pages"], enabled)
        if enabled:
            self.assertEqual(set(doc["pages"]["table-review"]["ownerRoutes"]),
                             {"ths-table-review-"+op for op in ("read", "patch", "submit", "confirm")})
            self.assertTrue(set(human.PAGES["table-review"].decide) <= fixture.ctx["scopes"]["ths"])
        src = Mock(site=site)
        src.document.side_effect = {"pagine.json":doc,"strumenti.json":result}.__getitem__
        active = dict(plan["bundle"],version=2,grants=plan["bundle"]["grants"]+plan["proposals"][0]["members"])
        report = Report("leggi")
        pages.inspect(src,report,plan,active)
        self.assertEqual(report.result()["codice"],0,report.rows)
        for cap in ("reference.doubt.read", "reference.doubt.decide"):
            report = Report("leggi")
            pages.inspect(src, report, plan, dict(active, grants=[g for g in active["grants"] if g["capabilityId"] != cap]))
            self.assertIn("reference-doubts", [r["punto"] for r in report.rows if r["esito"] == BAD])
        for cap in human.TABLE_ROUTES.values():
            report = Report("leggi")
            pages.inspect(src, report, plan, dict(active, grants=[g for g in active["grants"] if g["capabilityId"] != cap]))
            self.assertIn("table-review", [r["punto"] for r in report.rows if r["esito"] == BAD])
            wrong = copy.deepcopy(active)
            descriptor = next(d for d in wrong["capabilities"] if d["capabilityId"] == cap)
            descriptor["requiredScope"] = human.REJECT
            with self.assertRaisesRegex(ValueError, "table-review"):
                human.rights("table-review", plan, wrong)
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
        original = props.read_bytes()
        if enabled:
            props.write_bytes(original.replace(b"table-review.mcp-url=", b"table-review.missing="))
        else:
            props.write_bytes(original.rstrip()+b"\nouf.workflow.table-review.mcp-url=unexpected\n")
        with self.assertRaisesRegex(ValueError,"table-review"):
            verify()
        props.write_bytes(original.replace(b"certificate-settings.enabled=true", b"certificate-settings.enabled=false"))
        with self.assertRaisesRegex(ValueError,"certificate-settings"):
            verify()

    def test_maintenance(self):
        units = recovery.maintenance_units("/usr/bin/python3", "b"*64)
        self.assertIn("OnUnitInactiveSec=30s", units["ouf-mcp-maintenance.timer"])
        timer = units["ouf-mcp-maintenance.timer"]
        self.assertIn("WantedBy=timers.target", timer)
        self.assertNotIn("ouf-platform-start.service", timer)
        service = units["ouf-mcp-maintenance.service"]
        self.assertIn("After=docker.service ouf-platform-start.service", service)
        for term in ("mcp_maintenance.py", "b"*64, "TimeoutStartSec=", "MemoryMax="):
            self.assertIn(term, service)
        self.assertNotIn("a"*64, service)
        self.assertIn("\nSuccessExitStatus=75\n", service)

    def test_maintenance_waits_for_another_operation(self):
        from unittest.mock import Mock
        from tools.site_profile import mcp_maintenance as worker
        clock = [0.0]
        def pause(seconds):
            clock[0] += seconds
        busy = (BlockingIOError(), worker.identity.OpenTransaction("executor-lock"))
        cycle = Mock(side_effect=[*busy, None])
        self.assertEqual(worker.patient(cycle, lambda: clock[0], pause), 0)
        self.assertEqual(cycle.call_count, 3)
        self.assertEqual(worker.patient(Mock(side_effect=BlockingIOError), lambda: clock[0], pause), worker.BUSY)
        self.assertLess(clock[0], 45, "The unit would be stopped by its own time limit")
        self.assertEqual(worker.patient(Mock(side_effect=worker.NotYet), lambda: clock[0], pause), worker.BUSY)
        broken = Mock(side_effect=ValueError)
        with self.assertRaises(ValueError):
            worker.patient(broken, lambda: clock[0], pause)
        broken.assert_called_once()

    def test_current_mcp_under_lock(self):
        from contextlib import contextmanager
        from unittest.mock import Mock, patch
        from tools.site_profile import mcp_maintenance as worker
        events = []
        @contextmanager
        def lock(*args):
            events.append("lock")
            yield
            events.append("unlock")
        runtime = Mock()
        runtime.command.side_effect = lambda *a: events.append("inspect") or current
        runtime.inspect.return_value = dict(name="lab-mcp", running=True, restarting=False)
        def verify(module, name, cid, context):
            events.append("verify")
            self.assertEqual((module, name, cid), ("mcp", "lab-mcp", current))
            context["planSha256"] = "d"*64
        cfg = dict(generation=dict(roles=dict(mcp="lab-mcp")),docker=dict(path="/usr/bin/docker"), dockerSocket="/run/mock")
        with patch.object(worker.identity, "release_locks", lock), \
                patch.object(worker.identity, "check_release", side_effect=verify) as check, \
                patch.object(worker.subprocess, "run", side_effect=lambda *a, **k: events.append("worker")) as run:
            for current in ("a"*64, "c"*64):
                events.clear()
                worker.execute(cfg, runtime)
                self.assertEqual(events, ["lock", "inspect", "verify", "worker", "unlock"])
                command = run.call_args.args[0]
                self.assertEqual(command[-4:], [current, "/usr/local/bin/ouf-mcp", "maintenance-worker", "--once"])
                self.assertIn("10005:10005", command)
            for state in (dict(running=False, restarting=False), dict(running=True, restarting=True)):
                with patch.dict(runtime.inspect.return_value, state), self.assertRaises(worker.NotYet):
                    worker.execute(cfg, runtime)
            check.side_effect = ValueError
            with self.assertRaises(ValueError):
                worker.execute(cfg, runtime)
            self.assertEqual(run.call_count, 2)
