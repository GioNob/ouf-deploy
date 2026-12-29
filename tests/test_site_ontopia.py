import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_site_access import synthetic, script
from tools.module_release.contract import digest
from tools.row_model_profiles import H, load
from tools.site_profile import d213, ontopia, ontopia_check as check


class Delivery(unittest.TestCase):
    def test_base_is_not_live(self):
        manifest = "a" * 64
        base, release = ontopia.base("tenant", manifest)
        self.assertEqual((base, release), ontopia.base("tenant", manifest))
        live = dict(base, publicationSetId="02345678-0000-4000-8000-000000000001")
        self.assertNotEqual(release["catalogHash"], ontopia.hash_json(live))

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
            return subprocess.CompletedProcess(cmd, 0, b"D213-LOCAL\nD144="+b"1"*64+b"\n", b"")
        with patch.object(ontopia.shutil, "which", side_effect=lambda name: "/"+name), \
                patch.object(ontopia.subprocess, "run", side_effect=run):
            self.assertEqual(ontopia.calculate(data.getvalue(), b"", self.policy["search"]), "1"*64)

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

    def test_generation(self):
        self.enterContext(patch.object(d213.bootstrap, "MCP_INVENTORY", hashlib.sha256(
            b"".join(hashlib.sha256(script(i)).digest() for i in range(1, 39))).hexdigest()))
        sources = None
        if os.getenv("OUF_AUTHORIZATION_SOURCES"):
            from test_site_authorization import ROLES
            sources = list(map(Path, os.environ["OUF_AUTHORIZATION_SOURCES"].split(os.pathsep)))
            site = synthetic(self.root, load(sources[2]/"contracts/ouf.codelist-exchange.v1/routes.json"))
            site["authorization"] = dict(roles=ROLES)
        else:
            site = synthetic(self.root)
        with self.assertRaises(ValueError):
            ontopia.initial(site, self.policy)
        del site["access"]["catalogHash"]
        from pathlib import PurePosixPath
        self.enterContext(patch.object(ontopia, "snapshot", return_value=PurePosixPath(site["root"], "ontopia", self.mirror.name)))
        calculate = self.enterContext(patch.object(ontopia, "calculate", return_value="1"*64))
        original = d213.application

        def application(site, module, row, staging, binds, ctx=None):
            if ctx:
                ctx["exchange"]["PIN_CSV"] = dict(method="GET", path="/api/internal/v2/onboarding/row-model/pin",
                                                  **{"from":"S", "to":"O"})
            return original(site, module, row, staging, binds, ctx)

        if not sources:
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
            self.assertIn("server.ssl.bundle=ingresso\n", properties)
            self.assertIn("ouf.authorization.registry-token-file=/tokens/semantic/policy\n", properties)
            self.assertNotIn("/private/policy", properties)
            for key, value in dict(self.policy["search"], tenant=site["tenant"]).items():
                self.assertIn(f"ouf.semantic.discovery.selfcheck.{key}={value}\n", properties)
            self.assertEqual("1"*64, batch["ontopia"]["frame"])
            semantic = batch["modules"]["semantic"]
            install = semantic["install"]
            mounts = {b["target"]: b for b in install["binds"]}
            self.assertEqual(set(mounts), {*batch["ontopia"]["readOnly"].values(),
                "/home/ouf/.postgresql/root.crt", "/trust/cacerts", "/private/csv-semantic",
                "/private/client-semantic", "/private/semantic-proposal", "/config", "/tokens"})
            self.assertTrue(all(b["mode"] in ("dirRo", "ro") for b in mounts.values()))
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
            self.assertEqual(H(load(out/"catalogo.json")), load(out/"rilascio.json")["catalogHash"])
            raw = (out/"semantic.properties").read_text()
            for item in ("source-policy=MIRROR_ONLY", "schema-gov.enabled=false", "live-catalog=true",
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
        catalog, installed = ontopia.base("tenant", pin)
        catalog["publicationSetId"] = "new"
        live = dict(state="ACKED", publication_set_id="new", base_epoch=1, base_hash=installed["catalogHash"],
                    catalog_hash=H(catalog), manifest=json.dumps(catalog), mirror_hash=pin, generation="gen",
                    epoch=2, event_id="event", destination_hash="callback")
        schemes = []
        for v in (2, 3):
            m = dict(contract=f"ouf.codelist.manifest.v{v}", schemeIri=ontopia.CITIES, generation="sha256:gen",
                     publicationSetId="new", conceptCount=2, pages=[dict(pageHash=H(v), conceptCount=2)])
            m["indexHash"] = H(m)
            schemes.append(dict(iri=ontopia.CITIES, version=v, state="READY", reason=None, hash=m["indexHash"],
                                manifest=m, pages=[H(v)], samples=[["old",[{"from":None,"until":"2000-01-01"}]],
                                                                  ["now",[{"from":"2000-01-01","until":None}]]]))
        return dict(frame=["frame",0,"ACTIVE",False], external=False, rejected=False, head="new",
                    release=[pin,self.policy["commit"],0,"D-180","new",[ontopia.ONTO],"D-187/v1"],
                    live=live, terms=self.policy["terms"],
                    run=["run","sha256:gen","DONE",True,True], schemes=schemes)

    def test_resume_and_failures(self):
        delivery = dict(policy=self.policy, frame="frame", destinationSha256="callback")
        site = dict(tenant="tenant", bootstrapReceipts={"semantic": {"status":"CREATED"}})
        row = self.observation()
        expected = check.reconcile(row, "tenant", delivery)
        for field in ("frame", "release", "live", "run"):
            with self.subTest(field=field), self.assertRaises(TimeoutError):
                check.reconcile(dict(row, **{field:None}), "tenant", delivery)
        for state, error in (("READY", TimeoutError), ("CLAIMED", TimeoutError), ("EXHAUSTED", ValueError),
                             ("BLOCKED", ValueError)):
            with self.subTest(state=state), self.assertRaises(error):
                check.reconcile(dict(row, live=dict(row["live"], state=state)), "tenant", delivery)
        with patch.object(check, "query", side_effect=[row,TimeoutError(),row,row]):
            with self.assertRaises(TimeoutError):
                check.publication(site, "service", delivery)
            self.assertEqual(expected, check.publication(site, "service", delivery))
        for change in (dict(external=True), dict(terms=[]), dict(frame=["wrong"]), dict(rejected=True),
                       dict(live=dict(row["live"], destination_hash="old")),
                       dict(live=dict(row["live"], catalog_hash=H("stale"))), dict(schemes=[])):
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

    @unittest.skipUnless(os.getenv("OUF_SEMANTIC_CHECKOUT"), "Semantic public v3 vector")
    def test_contract(self):
        root = Path(os.environ["OUF_SEMANTIC_CHECKOUT"])/"contracts/ouf.codelist.v3"
        idx, vector = load(root/"index.json"), load(root/"vectors/01-lexical.json")
        pub, receipt, evidence = (vector[k] for k in ("published","receipt","evidence"))
        manifest = idx["manifest"]
        key = manifest.pop("indexHash")
        self.assertEqual(key, H(manifest))
        all_files = [manifest, *idx["pages"], receipt, evidence]
        for item in all_files:
            (self.root/(H(item)[7:]+".json")).write_text(json.dumps(item))
        delivery = dict(indices={manifest["schemeIri"]:{"3": dict(index=key,pages=list(map(H,idx["pages"])))}},
                        generation=manifest["generation"], publicationSetId=manifest["publicationSetId"])
        ing = dict(artifacts=[[H(x),H(x)] for x in all_files], rules=[pub["ruleHash"]])
        args = delivery,self.root,receipt["tenant"],receipt["sourceId"],[pub],ing
        self.assertEqual(set(check.consumers(*args)), set(map(H,all_files)))
        (self.root/(key[7:]+".json")).write_text("{}")
        with self.assertRaises(ValueError):
            check.consumers(*args)
