"""Profili A5 e chiusura del filo MCP, senza accessi al runtime."""
import copy
from datetime import datetime
import hashlib
import json
from io import BytesIO
from zipfile import ZipFile
import unittest
from unittest.mock import patch

import test_a5_consegna as fixtures
from scripts.a5 import evidence as sql
from scripts.a5.machine import Stop
from tools.module_release.contract import digest
from tools.row_model_profiles import load
from tools.site_profile import access, authorization, continuity, d213, endpoints, evidence, recovery
from tools.site_profile.generate import _write
from tools.platform_restart.profile import ORDER, READERS


class Mappings(unittest.TestCase):
    def test_reference_preview_frozen_hash(self):
        from pathlib import Path
        from tools.row_model_profiles import H
        directory = Path(__file__).parent/"integration/prova-campioni"
        preview = load(directory/"e-preview.json")
        self.assertEqual(preview["binding"],load(directory/"e-binding.json"))
        self.assertEqual(H(preview),"sha256:e1a27f54bd22d438ab83b456df1ea2f9eb093d4b5b7f851676544cd00b67b20b")

    def test_quarantine_channel(self):
        from tools.site_profile.csv_config import CHANNEL
        def u(n):
            return n.to_bytes(2, "big")

        root = "it/comune/trieste/ouf/onboarding/"
        pool = ["RuntimeVisibleAnnotations", "Lorg/springframework/stereotype/Service;",
                "Lorg/springframework/boot/autoconfigure/condition/ConditionalOnProperty;",
                "name", CHANNEL, root+"application/QuarantineChannel", root+"Adapter", "havingValue", "true"]
        annotations = u(2)+u(2)+u(0)+u(3)+u(2)+u(4)+b"["+u(1)+b"s"+u(5)+u(8)+b"s"+u(9)
        raw = (bytes.fromhex("cafebabe00000041")+u(12)
               + b"".join(bytes([1])+u(len(s))+s.encode() for s in pool)
               + b"\x07"+u(6)+b"\x07"+u(7)+u(1)+u(11)+u(0)+u(1)+u(10)+u(0)+u(0)
               + u(1)+u(1)+len(annotations).to_bytes(4,"big")+annotations)

        def inspect(data):
            buf = BytesIO()
            with ZipFile(buf, "w") as jar:
                jar.writestr("BOOT-INF/classes/"+root+"Adapter.class", data)
            from tools.site_profile import first_features
            with patch.dict(first_features.FEATURES, references=(False, *first_features.FEATURES["references"][1:])):
                endpoints.inventory("onboarding", buf.getvalue(), {}, quarantine=True)
        for data in (b"", raw.replace(b"Service;", b"Unknown;"), raw.replace(b"true", b"nope"),
                     raw.replace(b"QuarantineChannel", b"DifferentChannelX")):
            with self.assertRaisesRegex(ValueError, "QuarantineChannel"):
                inspect(data)
        inspect(raw)

    def test_spring_boot_jar(self):
        # Minimal constant pool, one method, runtime annotations at both levels.
        def u(n, width=2):
            return n.to_bytes(width, "big")

        def attr(payload):
            return u(1)+u(1)+u(len(payload), 4)+payload

        def mapping(kind, path):
            return u(kind)+u(1)+u(5)+b"["+u(1)+b"s"+u(path)

        pool = ["RuntimeVisibleAnnotations", endpoints.MVC+"RestController;",
                endpoints.MVC+"RequestMapping;", endpoints.MVC+"PostMapping;",
                "value", "/proof", "/read", "/decoy"]
        raw = (bytes.fromhex("cafebabe00000041")+u(len(pool)+1)
               + b"".join(bytes([1])+u(len(s))+s.encode() for s in pool)
               + bytes(10)+u(1)+bytes(6)+attr(u(1)+mapping(4,7))
               + attr(u(2)+u(2)+u(0)+mapping(3,6)))
        buf = BytesIO()
        with ZipFile(buf, "w") as jar:
            jar.writestr("BOOT-INF/classes/sample/AcquisitionEvidenceApi.class", raw)
        with self.assertRaisesRegex(ValueError, "IngestionAcquisitionReadApplication"):
            endpoints.inventory("ingestion", buf.getvalue(), {})
        with ZipFile(buf, "a") as jar:
            jar.writestr("org/springframework/boot/loader/launch/PropertiesLauncher.class", b"loader")
            jar.writestr("BOOT-INF/classes/sample/IngestionAcquisitionReadApplication.class",
                         b"Lsample/AcquisitionEvidenceApi;")
            jar.writestr("BOOT-INF/classes/sample/AcquisitionLotEvidence.class", raw.replace(b"PostMapping;", b"OtherMethod;"))
        mains = {}
        self.assertEqual(endpoints.inventory("ingestion", buf.getvalue(), mains),
                         {("ingestion-acquisition-reader", "POST", "/proof/read")})
        self.assertEqual(mains, {"ingestion":"sample.IngestionAcquisitionReadApplication"})


class Readers(unittest.TestCase):
    def setUp(self):
        fixtures.Delivery.setUp(self)
        kit = fixtures.kit
        self.site = kit.first_site.issue(json.loads(kit.render(self.p, self.folder, self.data)["ingressi/sito.json"]),
                                         datetime.fromisoformat(self.data["created"]))
        site = self.site
        site["files"]["ca.pem"] = "a"*64
        site["origin"]["networkId"] = "b"*64
        a = site["access"]
        a["catalogHash"] = "sha256:"+digest("tables")
        site["files"]["truststore"] = "d"*64
        self.stage = self.tmp/"staging"
        self.stage.mkdir()
        self.plan = dict(tenant=site["tenant"], roles=site["authorization"]["roles"], issuer=access.origins(site)["issuer"],
                         clients=a["clients"], registrations=[], target=None)
        authorization.compile_policy(site, self.plan)
        self.mains = {p.module: "example."+p.main for p in evidence.PROFILES.values()}
        self.ctx = access.prepare(site, self.folder/"inbox", self.stage, {k:v[0] for k,v in d213.MODULES.items()})
        self.readers = evidence.compile_profiles(site, self.ctx, self.stage, self.mains)

    def test_extension_catalogues_are_not_installation_data(self):
        # PostGIS grants its own tables to everyone: readable outside the schema, never writable, never inside it.
        with patch.object(sql, "binding", return_value=("evidence_udp", "m", "ouf_udp", ("a",))):
            rule = sql.predicate({}, "udp")
        self.assertRegex(rule, r"n\.nspname<>'[^']+' AND EXISTS \(SELECT FROM pg_depend d")
        self.assertIn("d.deptype='e'", rule)

    def test_first_boot(self):
        from tools.site_profile import csv_config
        props = csv_config.properties(self.site, self.ctx, "udp")
        self.assertEqual(props["ouf.udp.references.enabled"], "true")
        self.assertEqual(props["ouf.udp.references.onboarding-enabled"], "true")
        for role in ("udp", "onboarding"):
            scope = "ouf.semantic.reference-definition.read"
            self.assertIn(scope, self.ctx["scopes"][role])
            self.assertIn(scope, self.ctx["producers"][role]["files"].values())
            self.assertTrue(any(g.get("servicePrincipalId") == self.plan["clients"][role]
                                and g["capabilityId"] == scope and g["constraints"]["resourceType"] == "semantic.reference-definition"
                                for g in (self.plan["bundle"]["grants"] if role == "onboarding"
                                          else self.plan["proposals"][0]["members"])))
        self.assertEqual([role for role, scopes in self.ctx["scopes"].items() if "authority.override" in scopes], ["ths"])
        self.assertNotIn("authority.override", {g["capabilityId"] for g in self.plan["proposals"][0]["members"]})
        self.assertEqual(props["ouf.udp.open-data.object-url-enabled"], "true")
        self.assertEqual(props["ouf.udp.deferred-visibility.enabled"], "true")
        self.assertEqual(props["ouf.udp.deferred-visibility.csv-local-key-enabled"], "true")
        self.assertEqual(props["ouf.udp.links-choice"], "true")
        self.assertEqual(props["ouf.udp.csv-version.enabled"], "true")

    def test_feature_mismatch(self):
        from tools.site_profile import first_features, csv_config, surfaces
        props = {k:csv_config.properties(self.site, self.ctx, k) for k in ("udp","onboarding","ingestion")}
        self.assertEqual(props["onboarding"]["ouf.onboarding.open-data.object-url-enabled"], "true")
        self.ctx["data"]["bindings"]["MCP_OPEN_DATA_PUBLIC_BASE_URL"] += "/"
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            csv_config.mcp(self.site, self.ctx)
        props["udp"]["ouf.udp.references.enabled"] = "false"
        with self.assertRaisesRegex(ValueError, "produttore"):
            surfaces.check_features(self.site, props, csv_config.mcp_features())
        with patch.dict(first_features.FEATURES, references=(False, *first_features.FEATURES["references"][1:])):
            with self.assertRaisesRegex(ValueError, "produttore"):
                surfaces.check_features(self.site, props, csv_config.mcp_features())

    def test_target(self):
        from tools.site_profile import postgres
        with patch.object(postgres, "resources", return_value=(16384, 4)):
            plan = postgres.target(self.site, {})
            self.assertEqual(plan["reservedMiB"], 13568)
            self.assertEqual(plan["values"]["memoryMiB"], 2816)
            self.assertEqual(postgres.target(self.site, {"memoryMiB":1024})["values"]["sharedBuffersMiB"], 256)
        with self.assertRaises(ValueError):
            postgres.preview({"memoryMiB": 512})
        with patch.object(postgres, "resources", return_value=(14200, 4)), self.assertRaises(ValueError):
            postgres.target(self.site, {})
        with patch.object(postgres, "resources", return_value=(4096, 2)), self.assertRaises(ValueError):
            postgres.target(self.site, {})

    def test_resume_postgres(self):
        from scripts.a5 import destinazione
        from tools.site_profile import postgres
        path = self.tmp/"issued.json"
        with patch.object(postgres, "resources", return_value=(16384, 4)):
            first = destinazione.postgres_plan(self.site, path, {})["values"]
        self.site["postgres"].update(first)
        _write(path, self.site)
        with patch.object(destinazione.m, "checked_file"), patch.object(postgres, "resources", return_value=(65536, 16)):
            self.assertEqual(destinazione.postgres_plan(self.site, path, {})["values"], first)
            with self.assertRaises(Stop):
                destinazione.postgres_plan(self.site, path, {"memoryMiB":1024})
        with patch.object(destinazione.m, "checked_file"), patch.object(postgres, "resources", return_value=(14464, 4)):
            with self.assertRaises(Stop):
                destinazione.postgres_plan(self.site, path, {})

    def test_page_settings(self):
        from tools.site_profile import csv_config, human
        props = csv_config.properties(self.site, self.ctx, "onboarding")
        for key, value in self.site["access"]["csvTerms"].items():
            self.assertEqual(props["ouf.onboarding.csv-terms."+key], value)
        prefix = "ouf.workflow.table-review."
        self.assertEqual({k:v for k,v in props.items() if k.startswith(prefix)},
                         {prefix+"mcp-url": self.ctx["urls"]["services"]+"/api/internal/v1/mcp/table-review"}
                         if human.TABLE_ROUTES else {})
        reader = evidence.properties(self.site, self.ctx, "ingestion-acquisition-reader")
        self.assertEqual(reader["ouf.ingestion.acquisition-reader"], "true")
        rights = {*human.PROPOSALS.values(), "ouf.semantic.search", "ouf.semantic.reject", "ouf.semantic.approve",
                  "ouf.semantic.review", "ouf.semantic.publish", "codelist.doubt.read", "codelist.doubt.decide",
                  "ouf.analysis.mandate.revoke", "ingestion.quarantine.read", "ouf.ingestion.quarantine.retry",
                  "udp.materialization.retry", human.DISCOVERY+"read", human.DISCOVERY+"resume"}
        self.assertLessEqual(rights, set(props["spring.security.oauth2.client.registration.ouf-ths.scope"].split(",")))
        self.assertFalse((rights-{"ouf.semantic.search"}) & set(self.ctx["scopes"]["human"]))

    def test_first_site_decisions(self):
        from tools.site_profile import first_features
        for name, (enabled, ref, _, _) in first_features.FEATURES.items():
            if enabled:
                with self.subTest(feature=name):
                    self.assertRegex(ref, r"^(?:D-[0-9]{3}|(?:task )?[1-9][0-9]{2,})$")

    def test_excel_uses_csv(self):
        from tools.site_profile import csv_config, first_features, human, surfaces
        props = csv_config.properties(self.site, self.ctx, "onboarding")
        self.assertEqual(set(props.get("ouf.onboarding.files.media-types", "").split(",")),
                         {"text/csv", "application/vnd.ms-excel",
                          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})
        env = csv_config.mcp(self.site, self.ctx)
        self.assertEqual(env["MCP_TABLE_REVIEW_ORIGIN"], self.ctx["urls"]["public"])
        self.assertFalse(first_features.enabled("tableReview"))
        self.assertEqual(env["OUF_MCP_TABLE_REVIEW_ENABLED"], "false")
        self.assertFalse(human.TABLE_ROUTES)
        self.assertNotIn("table-review", surfaces.ACTIONS)
        self.assertFalse(any(k.startswith("ths-table-review-") for k in surfaces.ROUTES))
        self.assertFalse(any(k.startswith("ouf.workflow.table-review.") for k in props))

    def test_features(self):
        from tools.site_profile import csv_config, first_features
        self.assertEqual(self.site["access"]["openData"]["switches"], dict.fromkeys(
            ("semantic", "udp", "gateway", "mcp", "onboarding"), True))
        with self.assertRaises(ValueError):
            first_features.open_data({"unreviewed": True})
        self.assertTrue(all(reason and decision and members for _, decision, reason, members
                            in first_features.FEATURES.values()))
        env = csv_config.mcp(self.site, self.ctx)
        self.assertEqual(env["OUF_ANALYSIS_CSV_LOCAL_LINKS_ENABLED"], "true")
        self.assertEqual(env["OUF_MCP_TABLE_REVIEW_ENABLED"], str(first_features.enabled("tableReview")).lower())
        self.assertEqual(env["OUF_ANALYSIS_RUN_ENABLED"], "false")
        actual = {}
        for role in ("onboarding", "ingestion", "udp"):
            props = csv_config.properties(self.site, self.ctx, role)
            actual.update({k:v == "true" for k,v in props.items()
                           if k.startswith("ouf.") and v in ("true", "false")})
            self.assertEqual([v for k, v in props.items() if "csv-version" in k], ["true"])
            self.assertIn("true", [v for k, v in props.items() if "codelist-v3" in k])
            self.assertEqual({v for k, v in props.items() if "periodic-enabled" in k}, {"false"})

        self.assertEqual(actual, first_features.csv_decisions())

    def test_feature_inventory_matches_first_install(self):
        from tools.site_profile import csv_config, first_features as features, human, ontopia
        ctx = self.ctx
        ctx["exchange"]["PIN_CSV"] = {"from":"S", "to":"O", "method":"GET",
                                       "path":"/api/internal/v2/onboarding/row-model/pin"}
        sem = ontopia.properties(self.site, ctx, self.tmp, dict(namespaces=[], search={}))
        ctx["tlsRows"] = {}
        site, stage, _, _, _, profiles, extra = self.demo()
        env = {r["name"]:r["value"] for r in profiles["mcp"]["install"]["env"]}
        props = dict(line.split("=", 1) for line in (stage/"onboarding.properties").read_text().splitlines())
        a = site["access"]
        decisions = {key: features.enabled(key) for key in features.FEATURES}
        decisions["external"] = features.live_catalog(site)
        decisions["discoveryV2"] = features.discovery_v2(decisions["external"])
        observed = {
            "openData": all(a["openData"]["switches"].values()),
            "territory": all(a["openData"][k] for k in ("stableRowIds", "includeTerritorial")),
            "discoveryV2": env.get(features.DISCOVERY_ENV["mcp"]) == "true",
            "external": sem["ouf.semantic.providers.schema-gov.enabled"] == "true" or "r3" in site,
            "mirror": sem["ouf.semantic.providers.ontopia-mirror.enabled"] == "true"
                      and sem["ouf.semantic.providers.source-policy"] == "MIRROR_ONLY",
            "semantic": all(sem["ouf.semantic."+key] == "true" for key in (
                "row-model.enabled", "row-model.v2-enabled", "row-model.remote-enabled",
                "row-model.live-catalog", "row-model.families-enabled", "column-meaning-enabled",
                "review-batch.enabled", "ontopia-publication.enabled")),
            "picker": env["MCP_MANAGED_UPLOAD_ENABLED"] == "picker",
            "certificates": props.get("ouf.onboarding.certificate-settings.enabled") == "true",
            "tableReview": env["OUF_MCP_TABLE_REVIEW_ENABLED"] == "true",
            "readers": set(extra["readers"]) == set(READERS),
            "publication": any(g["capabilityId"] == "ouf.udp.onboarding.open-data.write"
                               for g in self.plan["bundle"]["grants"]),
            "reprocessing": any(k.startswith("MCP_REPROCESSING_") for k in env),
            "run": env["OUF_ANALYSIS_RUN_ENABLED"] == "true",
            "csvPublicLinks": env["OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED"] == "true",
        }
        self.assertEqual(sem["ouf.semantic.providers.live.gateway-auth.enabled"], "false")
        for flag, value in features.switches("semantic").items():
            self.assertEqual(sem["ouf.semantic."+flag], str(value).lower())
        for group in ("analysis", "mcp"):
            observed[group] = all(env["OUF_"+group.upper()+"_"+key+"_ENABLED"] == "true"
                                  for key in features.switches(group))
        values = {k:v for role in ("onboarding", "udp", "ingestion")
                  for k,v in csv_config.properties(site, ctx, role).items()}
        for group in ("csv", "ingest", "udp", "csvVersion", "periodic", "vocabularies", "references", "sourceApi", "optional"):
            flags = {values[key if key.startswith("ouf.") else "ouf."+key] for key in features.switches(group)}
            self.assertEqual(len(flags), 1, group)
            observed[group] = flags == {"true"}
        self.assertEqual(env["OUF_ANALYSIS_CSV_VERSION_ENABLED"] == "true", observed["csvVersion"])
        self.assertEqual(observed, decisions)
        grants = self.plan["bundle"]["grants"]+self.plan["proposals"][0]["members"]
        caps = {g["capabilityId"] for g in grants}
        for key, option, page, required in [
            ("certificates", "--certificate-settings", "onboarding/certificate-settings", [access.READ, access.MANAGE]),
            ("tableReview", "--table-review", "table-review",
             ["ouf.source.analysis.table-review."+op for op in ("read", "patch", "submit", "confirm")])]:
            self.assertEqual(option in features.gateway_options(), decisions[key])
            self.assertEqual(page in human.PAGES, decisions[key])
            for cap in required:
                self.assertEqual(cap in caps, decisions[key])
                if key == "tableReview":
                    self.assertEqual(cap in ctx["scopes"]["ths"], decisions[key])
                self.assertNotIn(cap, ctx["scopes"]["human"])
        self.assertEqual("certificates" in a["clients"], decisions["certificates"])
        self.assertEqual("client-certificates" in site["secrets"], decisions["certificates"])
        self.assertEqual("ouf.workflow.table-review.mcp-url" in props, decisions["tableReview"])
        for cap in ("codelist.doubt.read", "codelist.doubt.decide"):
            self.assertIn(cap, ctx["scopes"]["ths"])
            self.assertNotIn(cap, ctx["scopes"]["human"])

    def test_isolation(self):
        self.assertEqual(self.readers.keys(), set(READERS))
        self.assertLess(ORDER.index(("gateway",)), ORDER.index(READERS))
        self.assertLess(ORDER.index(READERS), ORDER.index(("mcp",)))
        a = self.site["access"]
        routes = load(self.stage/"gateway.json")["resources"]
        for role, reader in self.readers.items():
            parent = self.site["modules"][reader["module"]]
            self.assertEqual(reader["image"], parent["ci"]["imageId"])
            self.assertNotEqual(reader["container"], parent["container"])
            self.assertIn("-Dloader.main="+self.mains[reader["module"]], reader["args"])
            self.assertTrue(all(arg.endswith(",readonly") for arg in reader["args"] if arg.startswith("type=bind")))
            self.assertNotIn("/storage", reader["mounts"].values())
            actual = [dict(Source=s, Destination=d, RW=False, Type="bind") for s,d in reader["mounts"].items()]
            self.assertTrue(sql.readonly(actual, reader))
            actual[-1]["RW"] = True
            self.assertFalse(sql.readonly(actual, reader))
            self.assertEqual("/stato/giornale" in reader["mounts"].values(), reader["module"] == "ingestion")
            self.assertEqual(self.ctx["producers"][role]["files"], {"policy":access.POLICY})
            self.assertNotEqual(a["clients"][role], a["clients"][reader["module"]])
            self.assertIn("/"+role+".pem", a["certificates"][role]["certificate"])
            props = (self.stage/(role+".properties")).read_text()
            self.assertIn("spring.datasource.username=evidence_"+reader["module"], props)
            self.assertIn("spring.flyway.enabled=false", props)
            self.assertNotIn("execution.enabled=true", props)
            self.assertNotIn("spring.datasource.password", props)
            self.assertIn("file:/config/"+role+".pem", props)
            route, = [r for r in routes if r["kind"] == "routes" and fixtures.ROUTES[r["id"]].service == role]
            self.assertEqual(route["body"]["upstream"]["nodes"][0]["host"], reader["container"])
        with self.assertRaises(ValueError):
            evidence.compile_profiles(self.site, self.ctx, self.stage, {})

    def test_permissions(self):
        a = self.site["access"]
        grants = self.plan["bundle"]["grants"]
        self.assertEqual(self.ctx["producers"]["onboarding"]["files"]["udp-identity"], access.IDENTITY)
        self.assertNotIn("policy", self.ctx["producers"]["onboarding"]["files"])
        self.assertEqual([g["servicePrincipalId"] for g in grants if g["capabilityId"] == access.IDENTITY],
                         [a["clients"]["onboarding"]])
        for owner, caps in authorization.ACQUISITION.items():
            for cap in caps:
                row, = [g["constraints"] for g in grants if g["capabilityId"] == cap]
                self.assertEqual(row["allowedDetailLevels"], ["TENANT_OPERATIONAL"])
                self.assertEqual(row["allowedDataLabels"], ["OPEN"])
                self.assertEqual(row["externalRoleRef"], self.plan["roles"]["amministratore"])
        for role, reader in self.readers.items():
            module = reader["module"]
            peer = dict(postgresCid="a"*64, system="1", planSha256="b"*64)
            receipt = dict(module=module, status="CREATED", postgresCid=peer["postgresCid"], system="1",
                           instanceSha256=peer["planSha256"], planSha256="c"*64, roleOid=12, databaseOid=13,
                           database="new_"+module)
            batch = dict(instanceReceipt=peer, receipts={module:receipt})
            script = sql.grants(batch, module, "a"*64)
            self.assertIn("default_transaction_read_only=on", script)
            self.assertIn("CONNECTION LIMIT 10", script)
            self.assertIn("rolconnlimit=10", script)
            self.assertIn("GRANT SELECT ON ", script)
            self.assertNotIn("ALL TABLES", script)
            self.assertEqual(script.count("GRANT "), 4)  # CONNECT, USAGE, SELECT, check WITH GRANT OPTION
            receipt["system"] = "2"
            with self.assertRaises(Stop):
                sql.grants(batch, module, "a"*64)

    def test_reminder_properties(self):
        self.site["access"].update(mandateOwnerPath="/mandati", quarantineChannel=True)
        for role in ("onboarding", "ingestion"):
            d213.application(self.site, role, self.site["modules"][role], self.stage, [], self.ctx)
            props = (self.stage/(role+".properties")).read_text().splitlines()
            for line in ("ouf.workflow.ths.mandate-owner-path=/mandati",
                         "ouf.onboarding.quarantine-channel.enabled=true"):
                self.assertEqual(line in props, role == "onboarding")

    def test_summary_and_identity(self):
        for role in ("onboarding", "ingestion"):
            d213.application(self.site, role, self.site["modules"][role], self.stage, [], self.ctx)
        props = (self.stage/"ingestion.properties").read_text()
        self.assertIn("ouf.summary.enabled=true", props)
        self.assertIn("ouf.summary.receipt-key-file=/config/summary", props)
        props = (self.stage/"onboarding.properties").read_text()
        self.assertIn("ouf.onboarding.udp-identity.token-file=/tokens/onboarding/udp-identity", props)
        self.assertIn("ouf.onboarding.udp-identity.gateway-url="+self.ctx["urls"]["services"], props)
        self.assertNotIn("registry-token-file", props)

    def test_manifest(self):
        mcp = self.tmp/"manifest-source"
        folder = mcp/"internal/manifest"
        folder.mkdir(parents=True)
        row = dict(toolName="demo", capabilityId="demo", toolEligible=True, mcpClass="MCP_TOOL", publicationState="ACTIVE")
        _write(folder/"capabilities.json", dict(capabilities=[row,dict(row,capabilityId="off",publicationState="INACTIVE")]))
        artifact = dict(capabilitiesSha256=hashlib.sha256((folder/"capabilities.json").read_bytes()).hexdigest())
        self.assertEqual(continuity.active(mcp, artifact, {})[1], [row])
        _write(folder/"codelist_doubts.json", dict(row, capabilityId="extension", toolName="extra"))
        self.assertEqual(len(continuity.active(mcp, artifact, dict(OUF_MCP_CODELIST_DOUBTS_ENABLED="true"))[1]), 2)
        with self.assertRaises(ValueError):
            continuity.active(mcp, dict(capabilitiesSha256="0"*64), {})

    def demo(self):
        site, ctx, stage = self.site, self.ctx, self.stage
        profiles = {}
        for role, module in site["modules"].items():
            mounts = list(ctx["mounts"][role])
            env = d213.application(site, role, module, stage, mounts, ctx)
            profiles[role] = dict(install=dict(env=[dict(name=k,value=v) for k,v in env.items()], binds=mounts),
                                  journal=site["root"]+"/journal", gate=dict(command=["java"]), ci=module["ci"],
                                  readiness=d213.module_readiness(site, role), container=module["container"],
                                  resilience=dict(restart=True, memory=dict(limitBytes=module["memoryMiB"] << 20)))
        access.write_producers(site, ctx, stage)
        access.jobs(site, stage, ctx, None, profiles, dict(certFile=site["root"]+"/postgres-tls/server.crt"))
        extra = dict(readers=self.readers, recovery=recovery.inventory(site, profiles, load(stage/"tls.json")["inventory"]))
        cap = "ouf.ingestion.acquisition.read"
        permission = "ingestion.lineage.read"
        item = dict(capabilityId=cap, requiredAuthorizationCapability=permission, gatewayBindingRef="capability://"+cap,
                    owner="ingestion", operationClass="READ", toolEligible=True, mcpClass="MCP_TOOL",
                    toolName="proof", publicationState="ACTIVE")
        extension = dict(item, capabilityId="off", toolName="off", publicationState="INACTIVE")
        src = self.tmp/"source"
        for path in fixtures.kit.SOURCES["mcp"]:
            file = src/path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("")
        path = src/"internal/manifest/capabilities.json"
        path.write_text(json.dumps(dict(capabilities=[item])))
        path.with_name("codelist_doubts.json").write_text(json.dumps(extension))
        (src/"cmd/ouf-mcp/main.go").write_text('mux.Handle("/mcp", handler)\nmainListenerTLS()\nlistenMain(ctx, srv, probes)\nNewWorkloadTokenSource(')
        (src/"internal/adapter/httpclient/clients.go").write_text(
            'switch in.CapabilityID {\n\tcase "'+cap+'":\n\t\tendpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/" + in.CapabilityID\n\t}\ndoWorkload(req, c.Client, c.TokenSource')
        (src/"internal/adapter/httpclient/workload.go").write_text("source.boundToken(")
        artifact = dict(capabilitiesSha256=hashlib.sha256(path.read_bytes()).hexdigest())
        plan = self.plan
        plan["scopes"] = {k:sorted(v) for k,v in ctx["scopes"].items()}
        plan["scopes"]["human"] = list(authorization.ACQUISITION["ingestion"])
        plan["bundle"]["capabilities"] = [dict(capabilityId=c,allowedActors=["HUMAN"],requiredScope=c)
                                          for c in plan["scopes"]["human"]]
        _write(stage/"authorization.json", plan)
        bundle = load(stage/"gateway.json")
        by_id = {r["id"]:r["body"] for r in bundle["resources"]}
        role = "ingestion-acquisition-reader"
        target = self.readers[role]["endpoint"]
        body = by_id["execute-ouf-ingestion-acquisition-read"]
        body["labels"] = {"ouf-owner-key-env":"INGESTION_OWNER_KEY", "ouf-mcp-workload":site["client"]}
        body["plugins"].update({"request-validation":dict(body_schema=dict(properties={
            "CapabilityID":{"enum":[cap]}, "GatewayBindingRef":{"const":item["gatewayBindingRef"]},
            "Owner":{"const":item["owner"]}})), "proxy-rewrite":dict(uri=target), "openid-connect":{},
            "serverless-post-function":dict(functions=[" ".join(plan["scopes"]["human"])])})
        policy = by_id["mcp-authorization-policy-bundle-read"]
        policy["plugins"]["proxy-rewrite"] = dict(uri="/policy")
        identity = by_id["onboarding-identity-preflight-read"]
        identity["labels"] = {"ouf-source-onboarding-workload":site["access"]["clients"]["onboarding"]}
        identity["plugins"]["openid-connect"] = dict(required_scopes=[access.IDENTITY])
        (stage/"gateway.json").write_text(json.dumps(bundle))
        handlers = {(role,"POST",target), ("udp","GET",identity["uri"]), ("onboarding","GET","/policy")}
        handlers.update({("ingestion","POST","/api/internal/v1/ingestion/operations/quarantines"),
                         ("udp","POST","/api/internal/v1/udp/lot-quarantine/ONBOARDING")})
        return (site,stage,src,artifact,handlers,profiles,extra)

    def test_quarantine_handlers(self):
        args = self.demo()
        for handler in list(args[4]):
            if "quarantine" in handler[2]:
                args[4].remove(handler)
                with self.assertRaisesRegex(ValueError, "Endpoint row-model-"):
                    continuity.check_tools(*args)
                args[4].add(handler)

    def test_composition(self):
        args = self.demo()
        proof, *_ = continuity.check_tools(*args)
        self.assertEqual(list(proof), ["proof"])
        self.assertEqual(proof["proof"]["links"][0]["service"], "ingestion-acquisition-reader")

    def test_broken_chain(self):
        args = self.demo()
        stage, extra = args[1], args[-1]
        role = "ingestion-acquisition-reader"
        for link in ("permission", "route", "service", "endpoint", "renewal", "credential", "service-grant", "mount", "tls"):
            with self.subTest(link=link):
                original = {p:p.read_bytes() for p in stage.iterdir() if p.is_file()}
                current = copy.deepcopy(args)
                if link == "permission":
                    plan = load(stage/"authorization.json")
                    plan["bundle"]["grants"] = [g for g in plan["bundle"]["grants"] if g["capabilityId"]!="ingestion.run.read"]
                    (stage/"authorization.json").write_text(json.dumps(plan))
                elif link == "service-grant":
                    plan = load(stage/"authorization.json")
                    plan["bundle"]["grants"] = [g for g in plan["bundle"]["grants"]
                                                if g.get("servicePrincipalId") != plan["clients"][role]]
                    (stage/"authorization.json").write_text(json.dumps(plan))
                elif link == "tls":
                    next(stage.glob("ouf-certificati.timer")).write_bytes(b"")
                elif link == "mount":
                    current[-1]["readers"][role]["args"].remove("--read-only")
                elif link == "route":
                    gw = load(stage/"gateway.json")
                    gw["resources"] = [r for r in gw["resources"] if r["id"]!="execute-ouf-ingestion-acquisition-read"]
                    (stage/"gateway.json").write_text(json.dumps(gw))
                elif link == "service":
                    del current[-1]["recovery"]["services"][role]
                elif link == "endpoint":
                    current[4].remove((role,"POST",extra["readers"][role]["endpoint"]))
                elif link == "renewal":
                    next(stage.glob("*-tokens-"+role+".timer")).write_bytes(b"")
                else:
                    (stage/("tokens-"+role+".json")).write_bytes(b"{}")
                with self.assertRaisesRegex(ValueError, "proof"):
                    continuity.check(*current)
                for path, data in original.items():
                    if path.read_bytes() != data:
                        path.write_bytes(data)
