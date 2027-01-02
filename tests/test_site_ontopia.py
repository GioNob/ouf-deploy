import copy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from test_site_access import synthetic
from test_site_generation import SQL_INVENTORY
from tools.module_release.contract import digest
from tools.row_model_profiles import load
from tools.site_profile import d213, ontopia, ontopia_check as check


class Delivery(unittest.TestCase):
    def test_base_is_not_live(self):
        manifest = "a" * 64
        base, release = ontopia.base("tenant", manifest)
        # Synthetic catalogues and index pins below: compact sorted JSON,
        # independently hashed with Java MessageDigest (SHA-256, UTF-8).
        self.assertEqual(release["catalogHash"], "sha256:d0a1b530079ee73ba11e81bdb146032c5dacac8d706ed56a9ebbeb3dae639923")
        live = dict(base, publicationSetId="02345678-0000-4000-8000-000000000001")
        self.assertEqual(ontopia.hash_json(live), "sha256:335d961f86d347fbd322298051cca4213f79a15b3c4e052ac8955e1434dc54fd")

    def test_delivery_check_has_the_ontopia_settings(self):
        site = dict(access=dict(iamKind="keycloak-ouf", storage={}), origin={})
        with patch.object(ontopia, "initial", side_effect=lambda s, _: s), \
                patch("tools.site_profile.first_site.issue", side_effect=lambda s, _: s), \
                patch.object(d213, "_compose") as compose:
            d213.check_delivery(site, self.root, self.policy, ["o", "m", "g"])
        self.assertIs(compose.call_args.args[5], self.policy)
        self.assertEqual(compose.call_args.kwargs, dict(delivery=True))

    def test_health_is_not_delivery(self):
        for absent in ("ingestion", "udp"):
            with self.subTest(absent=absent), self.assertRaises(TimeoutError):
                ontopia.received({"a", "b"}, {"a"} if absent == "ingestion" else {"a", "b"},
                                  {"a"} if absent == "udp" else {"a", "b"})

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        m = dict(commit="a"*40, formatVersion=2, topConceptLinksPreserved=True,
                 files={"x.ttl": d213.sha(b"ttl")}, artifactSha256=d213.sha(b"[]"), closureSha256=d213.sha(b"{}"))
        manifest = json.dumps(m).encode()
        pin = d213.sha(manifest)
        self.policy = dict(commit=m["commit"], manifestSha256=pin, licenseSha256=d213.sha(b"license"),
                           labelsSha256=digest(m["files"]), namespaces=[ontopia.ONTO, ontopia.CV],
                           terms=[ontopia.ONTO+"term"], schemes=[ontopia.CITIES], decisionRef="decision",
                           search=dict(kind="PROPERTY", intent="nome", iri=ontopia.ONTO+"term"))
        self.mirror = self.root / "ontopia" / pin
        (self.mirror / "label-sources").mkdir(parents=True)
        for k, v in {"manifest.json": manifest, "resources.json": b"[]", "closure.json": b"{}",
                     "LICENSE": b"license", "label-sources/x.ttl": b"ttl"}.items():
            (self.mirror/k).write_bytes(v)

    def test_content(self):
        self.assertEqual(self.mirror, ontopia.snapshot(self.root, self.policy))
        for name in ("manifest.json", "closure.json", "resources.json", "LICENSE", "label-sources/x.ttl"):
            path = self.mirror/name
            original = path.read_bytes()
            path.write_bytes(b"changed")
            with self.subTest(name=name), self.assertRaises(ValueError):
                ontopia.snapshot(self.root, self.policy)
            path.write_bytes(original)

    def test_local_policy_without_provider_materials(self):
        site = dict(tenant="tenant", audience="services",
                    access=dict(clients={k: k for k in ("onboarding", "semantic", "mcp", "ingestion", "udp")}))
        ctx = dict(urls={k: "https://gateway.example" for k in ("private", "exchange", "issuer")},
                   exchange={"PIN_CSV": {"from": "S", "to": "O", "method": "GET",
                              "path": "/api/internal/v2/onboarding/row-model/pin"}})
        first = dict(id="a", displayName="Primo", baseUrl="https://first.example", queryPath="/query",
                     requestProfile="sparql", namespaces=["https://terms.example/"],
                     caFile="/trust/a.pem", limits=dict(timeoutMs=800, maxBytes=4096, maxResults=12),
                     quota=dict(requests=4, windowSeconds=60), authority=8, order=2)
        second = dict(first, id="b", displayName="Secondo", baseUrl="https://catalogo.example",
                      caFile="/trust/b.pem", credentialFile="/private/b", authority=1, order=1,
                      quota=dict(requests=1, windowSeconds=30))
        local, decisions = None, set()
        for i, sources in enumerate((None, [], [first], [first, second])):
            policy = dict(self.policy)
            if sources is not None:
                policy["liveCatalogues"] = sources
            config = self.root / "policy.json"
            config.write_text(json.dumps(policy), encoding="utf-8")
            policy = load(config)
            prepared = ontopia.initial(dict(site, root=str(self.root)), policy)
            out = self.root / str(i)
            out.mkdir()
            path = out / "semantic.properties"
            path.write_bytes(b"")
            with patch.object(ontopia, "calculate", return_value="1"*64):
                result = ontopia.prepare(prepared, policy, ctx, out, b"jar", None)
            self.assertIn(b"source-policy=MIRROR_ONLY", path.read_bytes())
            # The kit is checked on a computer without the target's mirror or Java:
            # the same switches must be on, or its human pages would be refused.
            kit = self.root / (str(i)+"-kit")
            kit.mkdir()
            (kit/"semantic.properties").write_bytes(b"")
            with patch.object(ontopia, "snapshot", side_effect=AssertionError("mirror")), \
                    patch.object(ontopia, "calculate", side_effect=AssertionError("java")):
                checked = ontopia.prepare(prepared, policy, ctx, kit, b"jar", None, delivery=True)
            self.assertEqual((kit/"semantic.properties").read_bytes(), path.read_bytes())
            self.assertEqual(checked["catalogHash"], result["catalogHash"])
            self.assertNotEqual(checked["frame"], result["frame"])
            self.assertEqual(result["policy"].get("liveCatalogues", []), sources or [])
            decisions.add(digest(result["policy"]))
            if local is None:
                local = result["propertiesSha256"], result["catalogHash"]
            self.assertEqual(local, (result["propertiesSha256"], result["catalogHash"]))
        self.assertEqual(len(decisions), 4)
        self.assertNotIn(b"catalogo.example", path.read_bytes())
        self.assertNotIn(b"/private/b", path.read_bytes())
        for change in (dict(id="a"), dict(order=2), dict(credential="inline"),
                       dict(credentialFile="relative"), dict(credentialFile="/private/../b"),
                       dict(baseUrl="http://catalogo.example"), dict(baseUrl="https://user@catalogo.example"),
                       dict(queryPath="//other.example"), dict(queryPath="/query?x=1"),
                       dict(namespaces=[]), dict(namespaces=["https://user@catalogo.example/"]),
                       dict(namespaces=["https://catalogo.example/?token=x"]), dict(authority=True), dict(limits={}),
                       dict(quota=dict(requests=0, windowSeconds=1))):
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                ontopia.initial(site, dict(self.policy, liveCatalogues=[first, dict(second, **change)]))

    def test_no_site_literal_in_catalogue_code(self):
        from tools.site_profile import catalogues
        source = Path(catalogues.__file__).read_text("utf-8")
        self.assertNotRegex(source, r"(?i)https?://[a-z0-9]|\b[a-z0-9-]+\.(?:it|org|com|net|eu)\b")

    def test_calculator_reads_the_build_identity(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as jar:
            jar.writestr("BOOT-INF/classes/application.yml", "a: b")
            jar.writestr("BOOT-INF/lib/x.jar", b"x")
            jar.writestr("META-INF/build-info.properties", b"build.version=1")

        def run(cmd, cwd, **_):
            self.assertEqual((cwd/"BOOT-INF/classes/META-INF/build-info.properties").read_bytes(), b"build.version=1")
            if cmd[0] == "/java":
                self.assertEqual(cmd[1:1+len(ontopia.JVM)], list(ontopia.JVM))
                self.assertIn("-Dd213.required=true", cmd)
                self.assertEqual(load(cwd/"required.json"), self.policy["terms"])
            return subprocess.CompletedProcess(cmd, 0, b"D213-LOCAL\nD144="+b"1"*64+b"\n", b"")
        with patch.object(ontopia.shutil, "which", side_effect=lambda name: "/"+name), \
                patch.object(ontopia.subprocess, "run", side_effect=run):
            self.assertEqual(ontopia.calculate(data.getvalue(), b"", self.policy["search"],
                                               required=self.policy["terms"]), "1"*64)

    def test_calculator_gets_the_switch_of_the_container(self):
        from tools.ontopia_egress import projection
        from tools.site_profile import first_features
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as jar:
            jar.writestr("META-INF/build-info.properties", b"build.version=1")
        seen = []

        def run(cmd, cwd, env, **_):
            seen.append({k: v for k, v in env.items() if k not in ("PATH", "LANG")})
            return subprocess.CompletedProcess(cmd, 0, b'D213-LOCAL\nD213-BIND={}\nD144='+b"1"*64+b"\n", b"")
        files = {"live.json": b'{"ouf":{"semantic":{"providers":{}}}}', "live.properties": b"a=b\n"}
        with patch.object(ontopia.shutil, "which", side_effect=lambda name: "/"+name), \
                patch.object(ontopia.subprocess, "run", side_effect=run), \
                patch.object(projection, "indexed", return_value=["a=b\n"]), \
                patch("tools.site_profile.ontopia_check.registered"):
            for live in (None, files):
                seen.clear()
                ontopia.calculate(data.getvalue(), projection.IMPORT.encode(), self.policy["search"], live=live)
                expected = first_features.discovery_environment({"liveCatalog": {"a": 1}} if live else {}, "semantic", "")
                self.assertEqual(seen, [expected]*2)
        self.assertEqual(expected, {"OUF_SEM_CSV_EXTERNAL_DISCOVERY_V2_ENABLED": "true"})

    def test_stage_replay(self):
        root = self.root / "next"
        root.mkdir()
        target = ontopia.stage(self.mirror, root, self.policy)
        self.assertEqual(target, ontopia.stage(self.mirror, root, self.policy))
        ontopia.same_output(self.mirror, target)
        (target/"LICENSE").write_text("other")
        with self.assertRaises(ValueError):
            ontopia.stage(self.mirror, root, self.policy)
        with self.assertRaises(ValueError):
            ontopia.same_output(self.mirror, target)

    def test_selfcheck_java_properties(self):
        key = "ouf.semantic.discovery.selfcheck.intent"
        self.assertEqual(d213.properties_bytes({key: "Città"}), key.encode() + b"=Citt\\u00e0\n")

    def test_weekly_generation(self):
        self.policy["weekly"] = dict(repository="group/example", branch="stable")
        self.test_generation()

    def test_live_generation(self):
        # The legacy profile has no control service and carries the V1 bundle.
        from tools.site_profile import first_features as f
        self.enterContext(patch.dict(f.FEATURES, discoveryV2=(False,*f.FEATURES["discoveryV2"][1:])))
        self.policy["weekly"] = dict(repository="group/example", branch="stable")
        self.test_generation(mixed=True)

    def test_generation(self, mixed=False):
        self.enterContext(patch.object(d213.bootstrap, "MCP_INVENTORIES", {42: SQL_INVENTORY}))
        sources = None
        if os.getenv("OUF_AUTHORIZATION_SOURCES"):
            from test_site_authorization import ROLES
            sources = list(map(Path, os.environ["OUF_AUTHORIZATION_SOURCES"].split(os.pathsep)))
            site = synthetic(self.root, load(sources[2]/"contracts/ouf.codelist-exchange.v1/routes.json"), live=mixed)
            site["authorization"] = dict(roles=ROLES)
            # The legacy installation has no control service. Keep the real
            # exchange matrix, but require rejection of an A5-only IAM catalogue.
            # Authorization.test_bootstrap exercises that catalogue on the first site.
            manifest = json.loads((sources[1]/"internal/manifest/capabilities.json").read_bytes())
            if any(r["capabilityId"] == "ouf.system.status" and r["publicationState"] == "ACTIVE"
                   for r in manifest["capabilities"]):
                from tools.site_profile import authorization
                with self.assertRaisesRegex(ValueError, "Manca descrittore HUMAN operations[.]status[.]read"):
                    authorization.prepare(site, *sources)
                del site["authorization"]
                sources = None
        else:
            site = synthetic(self.root, live=mixed)
        with self.assertRaises(ValueError):
            ontopia.initial(site, self.policy)
        del site["access"]["catalogHash"]
        if mixed:
            from tools.site_profile import access
            cfg = json.loads((Path(__file__).parents[1]/"ops/live-catalog.example.json").read_bytes())
            cfg["gateway"].update(issuer=access.origins(site)["issuer"], tenants=[site["tenant"]],
                                  installation=site["access"]["installationId"], audience=site["audience"],
                                  workload=site["access"]["clients"]["semantic"], network=site["postgres"]["network"],
                                  semanticSecret=site["root"]+"/client-semantic")
            site["liveCatalog"] = json.dumps(cfg, sort_keys=True)
            self.policy["liveCatalogues"] = cfg["fence"]["catalogs"]
        from pathlib import PurePosixPath
        self.enterContext(patch.object(ontopia, "snapshot", return_value=PurePosixPath(site["root"], "ontopia", self.mirror.name)))
        calculate = self.enterContext(patch.object(ontopia, "calculate", return_value="1"*64))
        original = d213.application

        def application(site, module, row, staging, binds, ctx=None):
            if ctx:
                ctx["exchange"]["PIN_CSV"] = dict(method="GET", path="/api/internal/v2/onboarding/row-model/pin",
                                                  **{"from":"S", "to":"O"})
            return original(site, module, row, staging, binds, ctx)

        if not os.getenv("OUF_AUTHORIZATION_SOURCES"):
            self.enterContext(patch.object(d213, "application", application))
        live = dict(catalogHash="sha256:"+"2"*64, phase="ACKED")
        self.enterContext(patch.object(check, "publication", return_value=live))
        batches = []
        for i, service in enumerate((None, "pg", "pg")):
            out = self.root / str(i)
            out.mkdir()
            batch = d213.build(site, self.root, out, sources, ontopia_policy=self.policy, semantic_service=service,
                               baseline=batches[0]["ontopia"] if i else None)
            properties = (out / "semantic.properties").read_text()
            from tools.site_profile import first_features as f, continuity
            self.assertEqual(f.MEANING_METADATA+"=true" in (out/"onboarding.properties").read_text(), mixed)
            env = {r["name"]:r["value"] for r in batch["modules"]["mcp"]["install"]["env"]}
            self.assertEqual(env.get(f.MEANING_ENV), "true" if mixed else None)
            self.assertEqual((out/"tokens-meaning.json").exists(), mixed)
            if mixed:
                plan = dict(clients=site["access"]["clients"], scopes={"meaning":[f.MEANING_SCOPE]})
                continuity.token(site, out, plan, "meaning", "verify", f.MEANING_SCOPE, site["root"]+"/meaning-tokens")
            frame_id = "ouf.semantic.discovery-worker.frame-id="+site["access"]["installationId"]+"\n"
            self.assertEqual(properties.count(frame_id), 1)
            self.assertIn("server.ssl.bundle=ingresso\n", properties)
            self.assertIn("ouf.authorization.registry-token-file=/tokens/semantic/policy\n", properties)
            self.assertNotIn("/private/policy", properties)
            for key, value in dict(self.policy["search"], tenant=site["tenant"]).items():
                self.assertIn(f"ouf.semantic.discovery.selfcheck.{key}={value}\n", properties)
            self.assertEqual("1"*64, batch["ontopia"]["frame"])
            self.assertEqual(batch["ontopia"]["destinationSha256"],
                             "b0aec858c9745721ba8e13dc1ab3629b9bb388032b1ce8b38089876caa03e85a")
            semantic = batch["modules"]["semantic"]
            install = semantic["install"]
            mounts = {b["target"]: b for b in install["binds"]}
            self.assertEqual(set(mounts), {*batch["ontopia"]["readOnly"].values(),
                "/home/ouf/.postgresql/root.crt", "/trust/cacerts", "/private/csv-semantic",
                "/private/client-semantic", "/private/semantic-proposal", "/config", "/tokens"})
            self.assertTrue(all(b["mode"] in ("dirRo", "ro") for b in mounts.values()))
            if "weekly" in self.policy:
                target = site["root"]+"/ontopia-updates"
                self.assertEqual(mounts[target], dict(source=target, target=target, mode="dirRo"))
                self.assertIn("spring.config.import=optional:file:"+target+"/current.properties", properties)
                from tools.site_profile.ontopia_refresh import candidate_properties
                new = candidate_properties((out/"semantic.properties").read_bytes(),
                                           batch["ontopia"], PurePosixPath(target, "7"*64))
                self.assertIn(("snapshot-directory="+target+"/"+"7"*64).encode(), new)
                self.assertIn(("manifest-sha256="+"7"*64).encode(), new)
                if mixed:
                    self.assertIn(b"spring.config.import=file:/live-catalog/live.properties\n", new)
                    self.assertNotIn(b"current.properties", new)
                else:
                    self.assertNotIn(b"spring.config.import=", new)
                self.assertIn(frame_id.encode(), new)
            self.assertEqual(install["user"], "10001:10001")
            self.assertTrue(install["readonlyRootfs"])
            self.assertEqual(install["tmpfs"][0]["target"], "/tmp")
            self.assertEqual(semantic["gate"]["command"], ["java", "-jar", "/app/application.jar"])
            self.assertTrue(semantic["resilience"]["restart"])
            self.assertEqual(semantic["migration"]["flyway"]["schema"], "ouf_sem")
            env = d213.generation.project_environment(semantic, "synthetic")
            self.assertEqual(set(env), {"OUF_SEM_DB_URL", "OUF_SEM_DB_USER", "OUF_SEM_DB_PASSWORD",
                                        "SPRING_APPLICATION_JSON"})
            self.assertIn("sslmode=verify-full", env["OUF_SEM_DB_URL"])
            table = load(out/"tls.json")["inventory"]["docker"]["semantic"]
            self.assertEqual(table["journal"], semantic["journal"])
            self.assertEqual(table["command"], semantic["gate"]["command"])
            self.assertEqual(mounts[d213.SPRING]["sha256"], d213.sha((out/"semantic.properties").read_bytes()))
            for target in batch["ontopia"]["readOnly"].values():
                self.assertIn(mounts[target]["mode"], ("ro", "dirRo"))
            for key in ("csv-semantic", "client-semantic", "semantic-proposal"):
                self.assertEqual(mounts["/private/"+key]["mode"], "ro")
            expected = "sha256:bb038d7200f0df81cd5a6fb30190b5dca9e53e131076b3d8dce88a8bf49c0f3b"
            self.assertEqual(ontopia.hash_json(load(out/"catalogo.json")), expected)
            self.assertEqual(load(out/"rilascio.json")["catalogHash"], expected)
            raw = (out/"semantic.properties").read_text()
            if mixed:
                self.assertIn(",file:/live-catalog/live.properties\n", raw)
                self.assertNotIn("MIRROR_ONLY", raw)
                for name in ("live.json", "live.properties"):
                    self.assertEqual(mounts["/live-catalog/"+name]["sha256"], d213.sha((out/name).read_bytes()))
                self.assertIn(b"source-policy=MIRROR_THEN_LIVE", (out/"live.properties").read_bytes())
                self.assertEqual(batch["recovery"]["reserveMiB"], 2048+1152)
                self.assertNotIn("ouf-catalog-gateway", json.dumps(batch["recovery"]["services"]))
            else:
                self.assertIn("source-policy=MIRROR_ONLY", raw)
                self.assertIn("schema-gov.enabled=false", raw)
            for item in ("live-catalog=true",
                         "ontopia-publication.policy-ref=D-180", "codelist-v3-enabled=true"):
                self.assertIn(item, raw)
            batches.append(batch)
        calculate.assert_called_once()
        changed = dict(batches[0]["ontopia"], jarSha256="0"*64)
        (self.root/"changed").mkdir()
        with self.assertRaisesRegex(ValueError, "D-144"):
            d213.build(site, self.root, self.root/"changed", sources, ontopia_policy=self.policy, baseline=changed)
        self.assertEqual(batches[1], batches[2])
        self.assertEqual(batches[0]["modules"]["semantic"], batches[1]["modules"]["semantic"])
        env = {e["name"]: e["value"] for e in batches[1]["modules"]["mcp"]["install"]["env"]}
        self.assertEqual(live["catalogHash"], env["OUF_ANALYSIS_TABLE_CATALOG_HASH"])

    def observation(self):
        pin = self.policy["manifestSha256"]
        catalog = dict(version="1", turtle="", valueMaps=[])
        catalog["publicationSetId"] = "new"
        live = dict(state="ACKED", publication_set_id="new", base_epoch=1,
                    base_hash="sha256:c26b706eb15bc60362db5657116d7e49c6bc4c5602a8a19144e67b46fc35d1cb",
                    catalog_hash="sha256:c7b6ea6fe2df87bbc3f8bcd00b908fe80d4aa18ae077519a1a0cb4633bd22390",
                    manifest=json.dumps(catalog), mirror_hash=pin, generation="gen",
                    epoch=2, event_id="event", destination_hash="callback")
        schemes = []
        for v, page, index in (
            (2, "sha256:d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
                "sha256:0c05a8512ea2af14f9e6b35be549174d7dd9fc064a8a23aa001d5cace33b0de6"),
            (3, "sha256:4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
                "sha256:8fd681fd0f720573a897f89291a63985699975c80d66293c67e0afba855c93db"),
        ):
            m = dict(contract=f"ouf.codelist.manifest.v{v}", schemeIri=ontopia.CITIES, generation="sha256:gen",
                     publicationSetId="new", conceptCount=2, pages=[dict(pageHash=page, conceptCount=2)])
            m["indexHash"] = index
            schemes.append(dict(iri=ontopia.CITIES, version=v, state="READY", reason=None, hash=m["indexHash"],
                                manifest=m, pages=[page], samples=[["old",[{"from":None,"until":"2000-01-01"}]],
                                                                  ["now",[{"from":"2000-01-01","until":None}]]]))
        return dict(frame=["frame",0,"ACTIVE",False], external=False, head="new",
                    release=[pin,self.policy["commit"],0,"D-180","new",[ontopia.ONTO],"D-187/v1"],
                    live=live, terms=self.policy["terms"],
                    run=["run","sha256:gen","DONE",True,True,"new"], schemes=schemes)

    def test_sealed_after_opening(self):
        from scripts.a5 import services
        row = self.observation()
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        delivery.update(check.reconcile(row,"tenant",delivery))
        batch = dict(ontopia=delivery, receipts=dict(semantic=dict(status="CREATED")), instanceReceipt={}, recovery={})
        original = digest(batch)
        host = services.Host.__new__(services.Host)
        host.work, host.live = self.root, self.root/"live"
        host.created, host.draft = self.root/"created", self.root/"draft"
        host.cfg, host.site, host.plan = dict(semanticService="semantic"), dict(tenant="tenant"), "plan"
        host.live.mkdir()
        (host.live/"d213.json").write_text(json.dumps(batch))
        from scripts.a5.consegna import hashes
        (host.work/"live.files").write_text(digest([host.plan,hashes(host.live)]))
        row.update(head="human",preserved=True)
        catalog = dict(json.loads(row["live"]["manifest"]), publicationSetId="human")
        row["live"].update(epoch=4, publication_set_id="human",event_id="human-event",
                           manifest=json.dumps(catalog),catalog_hash=ontopia.hash_json(catalog))
        with patch.object(services.m,"checked_file"), patch.object(services,"load",return_value=batch), \
                patch.object(d213,"database_result",return_value=dict(instanceReceipt={},bootstrapReceipts=batch["receipts"])), \
                patch.object(services.recovery,"limits"), patch.object(services.recovery,"check_memory"), \
                patch.object(check,"query",return_value=row):
            host.state = dict(done={}, pending="catalogo")
            with self.assertRaises(services.Stop):
                host.compile(host.live)
            host.state["done"]["apertura"] = original
            self.assertEqual(digest(host.compile(host.live)),original)
            row["preserved"] = False
            with self.assertRaises(ValueError):
                host.compile(host.live)

    def test_the_build_starts_only_after_onboarding_confirmed_the_catalogue(self):
        from scripts.a5 import services
        row = self.observation()
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback", phase="BASE")
        created = dict(ontopia=delivery, receipts=dict(semantic=dict(status="CREATED")))
        host = services.Host.__new__(services.Host)
        host.root = host.work = self.root
        host.created, host.live = self.root/"created", self.root/"live"
        host.cfg, host.site = dict(semanticService="semantic"), dict(tenant="tenant")
        host.state, host.local = dict(done={}, pending="catalogo"), False
        build = Mock(return_value=dict(ontopia=dict(phase="ACKED")))
        with patch.object(services, "load", return_value=created), patch("scripts.a5.lettura.service"), patch("scripts.a5.endpoints.Services"), \
                patch.object(services, "install_executor", return_value="pin"), \
                patch.object(check, "query", return_value=row), patch.object(host, "compile", build):
            row["live"].update(state="BLOCKED", last_error="HTTP_403")
            with self.assertRaisesRegex(TimeoutError, "ACK Onboarding"):
                host.reconcile("catalogo", None)
            build.assert_not_called()
            row["live"]["state"] = "ACKED"
            self.assertEqual(host.reconcile("catalogo", None), "pin")
            build.assert_called_once_with(host.live)

    def test_weekly_human_head_keeps_release_indices_and_acks_its_own_event(self):
        row = self.observation()
        row["frame"][1] = row["release"][2] = 1
        row.update(head="human", preserved=True)
        catalog = dict(json.loads(row["live"]["manifest"]), publicationSetId="human")
        row["live"].update(epoch=4, publication_set_id="human", event_id="human-event",
                           manifest=json.dumps(catalog), catalog_hash=ontopia.hash_json(catalog))
        previous = dict(frameGeneration=0, generation="old", publicationSetId="old", epoch=2, catalogHash="old")
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"], baseEpoch=1)
        def proof():
            return check.reconcile(row, "tenant", delivery, successor=previous)
        result = proof()
        self.assertEqual((result["publicationSetId"], result["releaseSetId"], result["eventId"]),
                         ("human", "new", "human-event"))
        # Semantic then rebuilds the same indices on the publication of the person.
        row["run"][5] = "human"
        with self.assertRaises(ValueError):
            proof()
        rebuilt = copy.deepcopy(row)
        for scheme in rebuilt["schemes"]:
            m = scheme["manifest"]
            m["publicationSetId"] = "human"
            m["indexHash"] = scheme["hash"] = ontopia.hash_json({k: v for k, v in m.items() if k != "indexHash"})
        self.assertEqual(check.reconcile(rebuilt, "tenant", delivery, successor=previous)["publicationSetId"], "human")
        rebuilt["run"] = None
        with self.assertRaises(TimeoutError):
            check.reconcile(rebuilt, "tenant", delivery, successor=previous)
        row["run"][5] = "new"
        row["preserved"] = False
        with self.assertRaises(ValueError):
            proof()
        row["preserved"] = True
        row["live"]["state"] = "READY"
        with self.assertRaises(TimeoutError):
            proof()
        row["live"]["state"] = "ACKED"
        row["run"][1] = "sha256:other"
        with self.assertRaises(ValueError):
            proof()
        row["run"][1] = "sha256:gen"
        row["frame"][1] = 3
        row["live"].update(epoch=6, base_epoch=3, state="BASELINE")
        delivery.update(returning=True, baseEpoch=3)
        previous = result
        self.assertEqual(proof()["publishedFrame"], 1)
        # A person may also publish after the last weekly receipt, before a refused switch.
        previous = dict(result, publicationSetId="new", catalogHash="earlier")
        with self.assertRaises(TimeoutError):
            proof()
        row["prior_ack"] = True
        self.assertEqual(proof()["publicationSetId"], "human")

    def test_graph_current_release(self):
        row = self.observation()
        active = dict(self.policy,frameGeneration=3,epoch=2,publicationSetId="new",generation="sha256:gen",
                      catalogHash=row["live"]["catalog_hash"],frame="frame",baseEpoch=1)
        row["frame"][1] = row["release"][2] = 3
        initial = dict(policy=self.policy,frame="first",destinationSha256="callback")
        site = dict(tenant="tenant",bootstrapReceipts=dict(semantic=dict(status="CREATED")))
        with patch.object(check,"query",return_value=row):
            delivery = check.graph_delivery(site,"semantic",initial,active)
            self.assertEqual(delivery["generation"],active["generation"])
            self.assertIn(ontopia.CITIES,delivery["indices"])
            self.assertEqual(initial["frame"],"first")
            active["generation"]="other"
            with self.assertRaises(ValueError):
                check.graph_delivery(site,"semantic",initial,active)

    def test_restored_current_release_and_later_human_ack(self):
        row = self.observation()
        row["frame"][1] = row["release"][2] = 4
        active = dict(frameGeneration=4, epoch=2, publicationSetId="new", generation="sha256:gen",
                      catalogHash=row["live"]["catalog_hash"], releaseSetId="new", publishedFrame=4)
        delivery = dict(policy=self.policy,frame="frame",destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"],baseEpoch=1)
        site = dict(tenant="tenant",bootstrapReceipts=dict(semantic=dict(status="CREATED")))
        def read():
            with patch.object(check,"query",return_value=row):
                return check.publication(site,"semantic",delivery,current=active)
        self.assertEqual(read()["publicationSetId"],"new")
        row.update(head="human",preserved=True)
        catalog = dict(json.loads(row["live"]["manifest"]), publicationSetId="human")
        row["live"].update(epoch=4, publication_set_id="human",event_id="human-event",
                           manifest=json.dumps(catalog),catalog_hash=ontopia.hash_json(catalog))
        self.assertEqual(read()["publicationSetId"],"human")
        row["live"]["state"] = "READY"
        with self.assertRaises(TimeoutError):
            read()
        row["live"]["state"] = "ACKED"
        active["epoch"] = 5
        with self.assertRaises(ValueError):
            read()

    def test_weekly_waits_for_stable_index_run(self):
        row = self.observation()
        row["frame"][1] = row["release"][2] = 1
        previous = dict(frameGeneration=0, generation="old", publicationSetId="old", epoch=1, catalogHash="old")
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"])
        site = dict(tenant="tenant", bootstrapReceipts={"semantic": {"status":"CREATED"}})
        changed = dict(row, run=["rebuild", *row["run"][1:]])
        with patch.object(check, "query", side_effect=[row, changed]), self.assertRaises(TimeoutError):
            check.publication(site, "service", delivery, successor=previous)
        with self.assertRaises(check.PendingRelease):
            check.reconcile(dict(row, release=None), "tenant", delivery, successor=previous)

    def test_weekly_ack_requires_the_new_generation(self):
        row = self.observation()
        row["frame"][1] = row["release"][2] = 1
        row["live"]["epoch"] = 3
        previous = dict(frameGeneration=0, generation="old", publicationSetId="old", epoch=2, catalogHash="old")
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"])
        site = dict(tenant="tenant", bootstrapReceipts={"semantic": {"status":"CREATED"}})
        with patch.object(check, "query", side_effect=[row, row]):
            proof = check.publication(site, "service", delivery, successor=previous)
        self.assertEqual(proof["frameGeneration"], 1)
        for key in ("epoch", "generation", "publicationSetId", "catalogHash"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check.reconcile(row, "tenant", delivery, successor=dict(previous, **{key:proof[key]}))
        with self.assertRaises(ValueError):
            check.reconcile(self.observation(), "tenant", delivery, successor=previous)
        with self.assertRaises(ValueError):
            check.reconcile(row, "tenant", delivery)

    def test_return_requires_the_restored_mirror_even_when_d180_refuses_it(self):
        row = self.observation()
        row["frame"][1] = 2
        row["live"].update(base_epoch=3, epoch=5)
        previous = dict(frameGeneration=0, generation="sha256:gen", publicationSetId="new", epoch=2,
                        catalogHash=row["live"]["catalog_hash"])
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"], baseEpoch=3, returning=True,
                        failedManifest="f"*64)
        for state in ("ACKED", "BASELINE"):
            row["live"]["state"] = state
            result = check.reconcile(row, "tenant", delivery, successor=previous)
            self.assertEqual((result["frameGeneration"], result["publishedFrame"]), (2, 0))
        row.update(head="refused")
        row["release"][0], row["release"][2], row["release"][4] = "f"*64, 1, "refused"
        row["live"].update(state="ACKED", publication_set_id="refused")
        with self.assertRaises(TimeoutError):
            check.reconcile(row, "tenant", delivery, successor=previous)

    def test_republication_on_a_new_frame_and_new_generation(self):
        row = self.observation()
        row["frame"][1] = row["release"][2] = 2
        row["live"].update(base_epoch=3, epoch=5)
        previous = dict(frameGeneration=0, generation="old", publicationSetId="old", epoch=2,
                        catalogHash="old")
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback",
                        initialManifest=self.policy["manifestSha256"], baseEpoch=3, returning=True)
        proof = check.reconcile(row, "tenant", delivery, successor=previous)
        self.assertEqual(proof["publishedFrame"], 2)
        row["live"].update(state="BLOCKED", last_error="REJECTED_BY_RECIPIENT")
        with self.assertRaises(TimeoutError):
            check.reconcile(row, "tenant", delivery, successor=previous)
        row["live"]["last_error"] = "HELD_VETO"
        with self.assertRaisesRegex(ValueError, "Outbox"):
            check.reconcile(row, "tenant", delivery, successor=previous)
        row["live"]["state"] = "BASELINE"
        with self.assertRaises(ValueError):
            check.reconcile(row, "tenant", delivery, successor=previous)

    def test_catalogue_keeps_local_maps_and_their_revision(self):
        row = self.observation()
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        definition = dict(targetVocabulary="urn:demo:scheme@02345678-0000-4000-8000-000000000003",
                              entries=[dict(code="01", concept="urn:demo:one")])
        row["maps"] = [["urn:demo:map", "rev", definition]]
        catalog = json.loads(row["live"]["manifest"])
        catalog["valueMaps"].append(dict(valueMapRef="urn:demo:map@new", revisionId="rev",
            targetVocabulary=definition["targetVocabulary"], definition=definition,
            definitionSha256=ontopia.hash_json(definition)[7:]))
        row["live"].update(manifest=json.dumps(catalog), catalog_hash=ontopia.hash_json(catalog))
        self.assertEqual(check.reconcile(row, "tenant", delivery)["phase"], "ACKED")
        row["maps"][0][1] = "changed"
        with self.assertRaises(ValueError):
            check.reconcile(row, "tenant", delivery)

    def test_outbox_and_index_resume(self):
        # Semantic RowModelOutbox.java:201-228,258-263 (9bd3b15a), V39:9.
        # claim() riprende anche EXHAUSTED storico. Solo BLOCKED + HELD_ ferma il claim.
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        row = self.observation()
        for state, reason in (("BLOCKED", "REJECTED_BY_RECIPIENT"), ("BLOCKED", None),
                              ("EXHAUSTED", None), ("CLAIMED", "REJECTED_BY_RECIPIENT")):
            with self.subTest(state=state, reason=reason), self.assertRaises(TimeoutError):
                check.reconcile(dict(row, live=dict(row["live"], state=state, last_error=reason)),
                                "tenant", delivery)
        # CodelistV2Worker.java:70-89. BLOCKED corrente è riacquisibile, PROFILE_CHANGED non è corrente.
        with self.assertRaises(TimeoutError):
            check.reconcile(dict(row, run=["run","sha256:gen","BLOCKED",True,False,"new"]), "tenant", delivery)
        self.assertEqual(check.reconcile(row, "tenant", delivery)["phase"], "ACKED")
        self.assertIn("o.last_error", check.HEAD)
        for state in ("BLOCKED", "UNKNOWN"):
            with self.assertRaisesRegex(ValueError, "Outbox"):
                check.reconcile(dict(row, live=dict(row["live"], state=state, last_error="HELD_VETO")),
                                "tenant", delivery)

    def test_intervals_like_semantic(self):
        # OntopiaValuesV2.java:170-175 conserva il lessico. CodelistV2Contract.java:49-75
        # ignora intervalli vuoti, scarta l'intera voce se anche una sola data è invalida.
        from datetime import date
        old = {"from":None,"until":"2000-01-01"}
        active = {"from":"2000-01-01","until":None}
        rows = [["compact",[dict(old, until="20000101")]],
                ["week",[dict(old, until="1999-W52-6")]],
                ["invalid",[old,dict(old,until="INVALID")]],
                ["multiple",[active,old]],
                ["old",[dict(old, **{"from":old["until"]}),old]], ["active",[active]]]
        proof = check.samples(rows, date(2000,1,1))
        self.assertEqual(proof, dict(historical=dict(iri="old",interval=old),
                                     current=dict(iri="active",interval=active)))

    def test_frame_in_transition(self):
        # DiscoveryFrame.java:138-150, V33__discovery_frame.sql:234-241.
        row = self.observation()
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        for state in ("DRAINING", "DRAINED"):
            with self.assertRaises(TimeoutError):
                check.reconcile(dict(row, frame=["frame",0,state,False]), "tenant", delivery)
        for frame in (["other",0,"DRAINING",False], ["frame",0,"DRAIN_FAILED",False]):
            with self.assertRaisesRegex(ValueError, "Frame"):
                check.reconcile(dict(row, frame=frame), "tenant", delivery)
        self.assertEqual(check.reconcile(row, "tenant", delivery)["phase"], "ACKED")

    def test_live_catalog_java_order(self):
        # LiveCatalog.java:159-174, RowModelJson.java:196-215. PostgreSQL C ordina i byte UTF-8.
        row = self.observation()
        catalog = json.loads(row["live"]["manifest"])
        row["maps"] = []
        for iri in ("urn:demo:\uf900", "urn:demo:\U00010000"):
            definition = dict(targetVocabulary="urn:demo:scheme@02345678-0000-4000-8000-000000000003",
                              entries=[dict(code="01", concept="urn:demo:one")])
            row["maps"].append([iri, "rev", definition])
            catalog["valueMaps"].insert(0, dict(valueMapRef=iri+"@new", revisionId="rev",
                targetVocabulary=definition["targetVocabulary"], definition=definition,
                definitionSha256=ontopia.hash_json(definition)[7:]))
        row["live"].update(manifest=json.dumps(catalog), catalog_hash=ontopia.hash_json(catalog))
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        self.assertEqual(check.reconcile(row, "tenant", delivery)["phase"], "ACKED")
        catalog["valueMaps"].reverse()
        row["live"].update(manifest=json.dumps(catalog), catalog_hash=ontopia.hash_json(catalog))
        with self.assertRaisesRegex(ValueError, "Catalogo"):
            check.reconcile(row, "tenant", delivery)

    def test_resume_and_failures(self):
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        site = dict(tenant="tenant", bootstrapReceipts={"semantic": {"status":"CREATED"}})
        row = self.observation()
        expected = check.reconcile(row, "tenant", delivery)
        for field in ("frame", "release", "live", "run"):
            with self.subTest(field=field), self.assertRaises(TimeoutError):
                check.reconcile(dict(row, **{field:None}), "tenant", delivery)
        for state, error in (("READY", TimeoutError), ("CLAIMED", TimeoutError), ("UNKNOWN", ValueError)):
            with self.subTest(state=state), self.assertRaises(error):
                check.reconcile(dict(row, live=dict(row["live"], state=state)), "tenant", delivery)
        with patch.object(check, "query", side_effect=[row,TimeoutError(),row,row]):
            with self.assertRaises(TimeoutError):
                check.publication(site, "service", delivery)
            self.assertEqual(expected, check.publication(site, "service", delivery))
        for change in (dict(external=True), dict(terms=[]), dict(frame=["wrong"]),
                       dict(live=dict(row["live"], destination_hash="old")),
                       dict(live=dict(row["live"], catalog_hash="sha256:" + "0"*64)), dict(schemes=[])):
            with self.assertRaises(ValueError):
                check.reconcile(dict(row, **change), "tenant", delivery)
        for key, value in (("pages",["wrong"]), ("samples",[]), ("state","DEGRADED")):
            broken = self.observation()
            broken["schemes"][1][key] = value
            with self.assertRaises(ValueError):
                check.reconcile(broken, "tenant", delivery)

    def test_observer(self):
        receipt = dict(database="new", role="new_role", roleOid="1", databaseOid="2", status="CREATED", planSha256="a"*64)
        for status, err, error in ((2,b"",TimeoutError), (3,b"57014",TimeoutError),
                                   (3,b"42501",ValueError), (2,b"certificate verify failed",ValueError)):
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([],status,b"",err)) as call:
                with self.assertRaises(error):
                    check.query("reader", receipt, check.HEAD)
                self.assertIn(b"repeatable read read only", call.call_args.kwargs["input"])
                self.assertIn("sslmode=verify-full", " ".join(call.call_args.args[0]))

    def test_local_codes_are_not_index_publications(self):
        # UDP LotCompatibility.java:169-172,801-803. Ingestion CodelistIndexCache.java:185-194.
        # Una foglia codelist con sentinels e valueMapRef non ha rule.
        self.assertIn("leaf->'codelist' ? 'rule'", check.UDP)

    def test_contract(self):
        # Extracts from Onboarding a55c7f25 contracts/:
        # ouf.row-model.v1/{catalogo.json,esempi/csv.json#catalog} and
        # ouf.codelist.v{2,3}/{index.json,vectors/01-lexical.json}.
        vectors = load(Path(__file__).parent / "fixtures/onboarding-hashes.json")
        catalog = vectors["catalog"]
        self.assertEqual(ontopia.hash_json(catalog["manifest"]), catalog["reference"]["hash"])
        for version in ("2", "3"):
            with self.subTest(version=version):
                vector = vectors[version]
                self.check_contract(version, vector)

    @unittest.skipUnless(os.getenv("OUF_SEMANTIC_CHECKOUT"), "Semantic public v3 vector")
    def test_semantic_checkout(self):
        root = Path(os.environ["OUF_SEMANTIC_CHECKOUT"])/"contracts/ouf.codelist.v3"
        self.check_contract("3", {**load(root/"index.json"), **load(root/"vectors/01-lexical.json")})

    def check_contract(self, version, vector):
        pub, receipt, evidence = (vector[k] for k in ("published", "receipt", "evidence"))
        manifest = vector["manifest"]
        key = manifest.pop("indexHash")
        pages = [p["pageHash"] for p in manifest["pages"]]
        files = {key: manifest, pub["verification"]["receiptHash"]: receipt,
                 receipt["evidenceHash"]: evidence, **dict(zip(pages, vector["pages"], strict=True))}
        for pin, item in files.items():
            (self.root/(pin[7:]+".json")).write_text(json.dumps(item))
        delivery = dict(indices={manifest["schemeIri"]: {version: dict(index=key, pages=pages)}},
                        generation=manifest["generation"], publicationSetId=manifest["publicationSetId"])
        ing = dict(artifacts=[[pin, pin] for pin in files], rules=[pub["ruleHash"]])
        args = delivery, self.root, receipt["tenant"], receipt["sourceId"], [pub], ing
        self.assertEqual(set(check.consumers(*args)), set(files))
        (self.root/(key[7:]+".json")).write_text("{}")
        with self.assertRaises(ValueError):
            check.consumers(*args)
