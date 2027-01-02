"""Synthetic publishers, target paths and mirror. No engine, API, credentials or Git checkout."""
import contextlib
from datetime import datetime, timedelta
import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import consegna as kit, destinazione, local_a2
from tools.module_release.contract import digest
from tools.site_profile import d213, ontopia
from test_site_access import package, synthetic, versioned, public_objects, reference
from tools.privileged_executor.gateway_policy import ROUTES
from tools.site_profile import control, human, surfaces


def publisher(folder, site, *, live=False):
    from urllib.parse import urlsplit
    a = site["access"]
    matrix = kit.read(folder/(a["exchangeSha256"]+".json"))
    for name,row in matrix["routes"].items():
        spec = ROUTES["codelist-"+name.lower().replace("_","-")]
        row["path"], = spec.paths
        if spec.service == "ouf-source-api-adapter":
            action = "read" if name == "SNAPSHOT" else "probe"
            row.update(to="SOURCE", scope="ouf.source.codelist.snapshot."+action)
    a["exchangeSha256"] = digest(matrix)
    kit.save(folder/(digest(matrix)+".json"), kit.encode(matrix))
    controls = {urlsplit(row[key]).path:row for row in kit.access.controls(site, kit.access.origins(site))["routes"]
                for key in ("url","lookupUrl") if key in row}
    types, rows = {}, []
    def ref(name, kind="string"):
        types[name] = kind
        return {"$installation": name}
    from tools.privileged_executor.gateway_policy import route_inventory
    inventory, _ = route_inventory(kit.first_features,live=live)
    for name, spec in sorted(inventory.items()):
        # The Gateway catalogue declares this on every route. The ingress refuses a silent one.
        body = dict(methods=spec.methods.split(), plugins={}, labels={"ouf-exposure":
                    "internal" if spec.host not in (None, "gateway.publicApiHost") or any(p.startswith(("/internal/","/api/internal/")) for p in spec.paths)
                    else "public"})
        if spec.host:
            body["host"] = ref(spec.host)
        if len(spec.paths) == 1:
            body["uri"] = spec.paths[0]
        else:
            body["uris"] = list(spec.paths)
        if spec.service:
            node = dict(host=ref("services.bindings."+spec.service),
                        port=ref("services.ports."+spec.service, "integer"), weight=1)
            body["upstream"] = dict(nodes=[node], scheme="https")
        else:
            body["plugins"]["mocking"] = dict(response_example=ref("gateway.publicMcpMetadataJson"))
        if name in ("trusted-human-managed-file-picker", "trusted-human-managed-file-upload",
                    "mcp-managed-file-upload", "r4a-udp-runtime-lake-write"):
            body["plugins"]["client-control"] = {"max_body_size": 10 << 20}
        if name == "mcp-managed-file-upload":
            body["plugins"]["serverless-post-function"] = dict(functions=[
                "if #length > 8 or tonumber(length) > 10485760 then return end"])
        if name == "public-mcp-endpoint":
            body["plugins"]["openid-connect"] = dict(scope="mcp.connect ouf.semantic.search "+" ".join(human.PROPOSALS.values()))
            body["plugins"]["response-rewrite"] = dict(headers=dict(set={
                "WWW-Authenticate": ref("gateway.publicMcpChallenge")}))
            body["plugins"]["serverless-post-function"] = dict(functions=["ouf-analysis-batch-start-v2. tableMandate"])
        if name.startswith("public-open-data"):
            pair = public_objects(body["host"], kit.access.open_data_settings(a["openData"])["fileStem"])
            if name == "public-open-data":
                body.update(pair[0]["body"])
            else:
                body = pair[1]["body"]
        if spec.host == "gateway.sourceApi.internalHost" and body.get("uri") in controls:
            row = controls[body["uri"]]
            body["labels"] |= {"ouf-caller":row["producer"].lower()}
            body["plugins"]["openid-connect"] = dict(required_scopes=[row["scope"]])
        if live and name in ("row-model-read", "mcp-semantic-discovery-request"):
            owner = ref("gateway.sourceApi.onboardingReceiptKeyEnv", "secret")
            if name == "row-model-read":
                body["labels"]["ouf-owner-key-env"] = owner
                body["plugins"]["serverless-post-function"] = dict(functions=["MEANING_METADATA_V1"])
            else:
                body["desc"] = ref("gateway.rowModel.meaningTokenFile")
                body["labels"].update({"ouf-verify-host":ref("services.bindings.ouf-onboarding"),
                                       "ouf-verify-port":ref("gateway.rowModel.meaningVerifyPort"),
                                       "ouf-verify-key-env":owner})
                body["plugins"]["serverless-post-function"] = dict(functions=[
                    kit.first_features.MEANING_SCOPE+" "+kit.first_features.MEANING_PATH])
        if kit.first_features.discovery_v2(live):
            plugins, labels = body["plugins"], body["labels"]
            if name=="row-model-read":
                plugins["serverless-post-function"]["functions"]=["MEANING_METADATA_V2"]
            if name=="mcp-semantic-discovery-request":
                labels["ouf-discovery-v2"]="CSV_EXTERNAL_DISCOVERY_V2"
                plugins["serverless-pre-function"]=dict(functions=["MeaningEvidenceV2"])
            if name in ("row-model-propose","row-model-reconcile"):
                plugins["serverless-post-function"]=dict(functions=["discoveryUpdate RECORDED UNKNOWN"])
            if name not in ROUTES:
                labels["ouf-exposure"]="internal"
                if name=="semantic-human-proposal-adopt":
                    scope, marker="ouf.semantic.discovery","ouf.semantic.discovery.adopt"
                    labels.update({"ouf-ths-client-id":ref("iam.thsClientId"),"ouf-capability":marker})
                elif name=="row-model-discovery-proof":
                    scope, marker="ouf.semantic.row-model.read","CsvDiscoveryProofV1"
                    labels.update({"ouf-caller":"onboarding","ouf-owner-response-limit":"65536"})
                else:
                    scope, marker="ouf.onboarding.row-model.evidence.read","MeaningAuthorityV1"
                    labels.update({"ouf-caller":"semantic","ouf-owner-response-limit":"1024"})
                plugins["openid-connect"]=dict(required_scopes=[scope])
                plugins["serverless-post-function"]=dict(functions=[marker+" HUMAN assessRef"])
        versioned(name, body)
        if name.startswith(("row-model-udp-onboarding-references", "row-model-reference-", "ths-reference-", "trusted-human-reference-")):
            reference(name, body, ref("iam.thsClientId"),
                      ref("gateway.rowModel.onboardingDelegationKeyEnv", "secret"),
                      ref("gateway.rowModel.referenceReceiptKeyEnv", "secret"))
        if name == "trusted-human-onboarding-review":
            prefix = "onboarding/certificate-settings/"
            paths = [prefix+s for s in ("", "settings.js", "settings.css", "api/settings", "api/preview")]
            if kit.first_features.discovery_v2(live):
                paths.extend("onboarding/api/[0-9a-f-]{36}/discovery"+suffix
                             for suffix in ("","-meaning","-decision"))
            body["vars"] = [["uri", "~~", "^/trusted-human/(?:"+"|".join(paths)+")$"]]
            body["plugins"]["serverless-pre-function"] = dict(functions=[
                p.replace("-", "%-").replace(".", "%.")+"$" for p in paths])
            if kit.first_features.enabled("references"):
                body["plugins"]["client-control"] = {"_meta":{"pre_function":
                    "ReferenceQuestionsV1 ReferencePreparationV1 ReferenceLocalPreviewResultV1"}}
                body["plugins"]["serverless-pre-function"]["functions"].append(
                    "ReferencePrepareV1 ReferenceLocalPreviewV1")
        if name == "semantic-human-decision":
            body["plugins"]["openid-connect"] = dict(required_scopes=["ouf.semantic.approve"])
        if name.startswith("r4a-ingestion-human-quarantine-"):
            body["labels"]["ouf-exposure"] = "internal"
            body["plugins"]["openid-connect"] = dict(bearer_only=True, ssl_verify=True)
            body["plugins"]["serverless-post-function"] = dict(functions=["HUMAN"])
        if name in surfaces.NEW_SCOPES:
            body["labels"]["ouf-exposure"] = "internal"
            if name in human.TABLE_ROUTES:
                body["vars"] = [["uri", "~~", surfaces.TABLE_SELECTORS[name]]]
            if name in human.PROPOSAL_ROUTES or name in human.TABLE_ROUTES:
                body["labels"]["ouf-ths-client-id"] = ref("iam.thsClientId")
            body["plugins"]["openid-connect"] = dict(bearer_only=True, ssl_verify=True,
                                                      required_scopes=[surfaces.NEW_SCOPES[name]])
            body["plugins"]["serverless-post-function"] = dict(functions=["HUMAN"])
        if name in kit.access.NATIVE:
            body["plugins"]["serverless-post-function"] = dict(functions=["OUF_CODELIST_NATIVE_BINDINGS"])
        if name == "mcp-authorization-policy-bundle-read":
            callers = ("mcp", "ingestion", "udp", "semantic")
            body["labels"] |= {"ouf-capability": kit.access.POLICY, **{
                "ouf-"+k+"-workload": ref("iam.workloadClients."+("mcpServer" if k == "mcp" else k))
                for k in callers}}
            body["plugins"]["openid-connect"] = dict(required_scopes=[kit.access.POLICY])
            guard = "local allowed_services={" + ",".join(
                '[ctx.matched_route.value.labels["ouf-'+k+'-workload"]]=true' for k in callers)
            body["plugins"]["serverless-post-function"] = dict(functions=[
                guard+'}; local allowed_actors={["SERVICE"]=true};'])
        if name in kit.access.CONTROL:
            body["plugins"]["serverless-post-function"] = dict(functions=["X-OUF-Operational-Receipt"])
            body["labels"] |= {"ouf-owner-key-env": ref("gateway.gatewayOperationalOwnerKeyEnv")}
        rows.append(dict(kind="routes", id=name, body=body))
    return package(folder, rows, "c", types=types)


def fixture(folder, tmp, *, live=False):
    source = tmp/"fake"
    source.mkdir()
    original = synthetic(source)
    a = original["access"]
    modules = {}
    gateway = publisher(source, original, live=live)
    lock = kit.read(kit.LOCK)
    inbox = folder/"inbox"
    inbox.mkdir(parents=True)
    for name, row in {**original["modules"], "gateway":gateway}.items():
        ci = row["ci"]
        repo, _, _, prefix, *_ = lock["runs"][name]
        ci["repository"] = "GioNob/"+repo
        lock["runs"][name][1:3] = [ci["sourceCommit"], ci["runId"]]
        lock["sha256"][name] = ci["zipSha256"]
        if name != "gateway":
            ci["artifactPrefix"] = prefix
            modules[name] = dict(ci=ci, memoryMiB=kit.first_site.publisher_template()[0][name]["memoryMiB"])
    mcp = original["modules"]["mcp"]
    modules["mcp"]["evidenceSha256"] = lock["sha256"]["evidence"] = mcp["evidenceSha256"]
    for path in source.iterdir():
        if len(path.stem) == 64:
            shutil.copyfile(path,inbox/path.name)
    lock["sha256"]["m8"] = d213.sha(b"m8")
    (inbox/(lock["sha256"]["m8"]+".zip")).write_bytes(b"m8")
    def put(name, raw=b"fixture"):
        kit.save(folder/name,raw)
        return d213.sha(raw)
    commit = "d"*40
    put("codice.bundle", ("# v2 git bundle\n"+commit+" HEAD\n\nPACK").encode())
    put("sorgenti/avvio.tar")
    for role, parts in kit.sources(live).items():
        for part in parts:
            put("sorgenti/"+role+"/"+part)
    put("sorgenti/gateway/contracts/ouf.codelist-exchange.v1/routes.json",
        (inbox/(a["exchangeSha256"]+".json")).read_bytes())
    for name in ("pacchetti/indici/test_InRelease",
                 "pacchetti/indici/test_Packages","ontopia/LICENSE"):
        put(name)
    mirror = dict(formatVersion=2, commit=lock["ontopia"][1], topConceptLinksPreserved=True, files={"abc":"a"*64},
                  artifactSha256=put("ontopia/resources.json"), closureSha256=put("ontopia/closure.json"))
    put("ontopia/manifest.json",kit.encode(mirror))
    term = ontopia.ONTO+"CLV/Address"
    policy = dict(ontopia.inventory(folder/"ontopia"), namespaces=[ontopia.ONTO,ontopia.CITIES],
                  schemes=[ontopia.CITIES], terms=[term], search=dict(kind="CLASS",intent="Address",iri=term))
    def package(name):
        return dict(version="1.2.3",sha256=put("pacchetti/"+name))
    put("sorgenti/csv/mcp/csv_binding.go", b"const maxColumns = 1024")
    put("sorgenti/csv/semantic/RowModelRemoteConfiguration.java", b"int maxColumns = 1024;")
    images = {k:"sha256:"+put("immagini/"+k+".tar",k.encode()) for k in kit.IMAGES}
    images["apisix"] = kit.first_site.foundation.APISIX_IDS[0]
    clients = a["storage"]["renewal"]["clients"]
    jdk = {k:{n:v[n] for n in ("image","java","keytool","cacerts","keytoolSha256","cacertsSha256","trustedEntries")}
           for k,v in clients.items()}
    data = dict(lock=digest(lock), runner=False, commit=commit, modules=modules, gateway=gateway,
                schema=mcp["schemaProofSha256"], exchange=a["exchangeSha256"], jdk=jdk, pgUid=999,
                images=images, created="2026-12-29T00:00:00+00:00", policy=policy, python="3.13.5",
                docker=package("docker.tgz"), containerd=package("containerd.tgz"),
                packages={name:package(name+".deb") for name in kit.m.PACKAGES})
    data["files"] = kit.hashes(folder)
    put(kit.RAW,kit.encode(data))
    kit.save(tmp/"lock",kit.encode(lock))
    return data


class Delivery(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.tmp/"consegna con spazi"
        self.data = fixture(self.folder,self.tmp, live=getattr(self, "live", False))
        self.enterContext(patch.object(kit,"LOCK",self.tmp/"lock"))
        self.enterContext(patch.object(kit.access,"STORE_SOURCE",d213.sha(b"fixture")))
        self.enterContext(patch.object(control,"COLLECTOR",d213.sha(b"fixture")))
        self.p = kit.model()
        self.param = self.tmp/"p.json"
        kit.save(self.param,kit.encode({k:self.p[k] for k in kit.SITE}))
        self.enterContext(patch("subprocess.run", side_effect=AssertionError("offline")))

    @patch.object(d213, "check_delivery")
    def test_postgres_plan_only(self, check):
        from contextlib import redirect_stdout
        from io import StringIO
        from tools.site_profile import postgres
        options = dict(memoryMiB=1024, sharedBuffersMiB=192, maxConnections=104)
        self.param.write_bytes(kit.encode(dict(self.p, postgres=options)))
        kit.build(self.folder, self.param)
        before = kit.hashes(self.folder)
        out = StringIO()
        with patch.object(postgres, "resources", return_value=(65536, 16)), redirect_stdout(out):
            self.assertEqual(destinazione.install(self.folder, plan_only=True), 0)
        self.assertIn("PollIntervalMaxSec=512", out.getvalue())
        self.assertIn("1000 ms", out.getvalue())
        plan = kit.m.parse(out.getvalue().split("Piano PostgreSQL ", 1)[1].encode())
        self.assertEqual(plan["values"], options)
        self.assertEqual(plan["settings"]["max_wal_size"], "1536MB")
        self.assertEqual(before, kit.hashes(self.folder))

    def test_incomplete_tools_prevent_sealing(self):
        with patch.object(d213, "check_delivery", side_effect=ValueError("ACTIVE incompleti")) as check:
            with self.assertRaisesRegex(kit.Stop, "ACTIVE incompleti"):
                kit.build(self.folder, self.param)
            check.assert_called_once()
            self.assertFalse((self.folder/kit.SUMS).exists())
            check.side_effect = ValueError("Strumenti ACTIVE incompleti\nriservato")
            with self.assertRaises(kit.DeliveryError) as error:
                kit.build(self.folder, self.param)
            self.assertEqual(error.exception.code, "A5_TOOLS")
            self.assertNotIn("riservato", str(error.exception))

    @patch.object(d213, "check_delivery")
    def test_isolated_lab_delivery(self, check):
        from tools.release_kit.safety import check_file
        params = dict(kit.read(self.param), address="10.0.2.15/24", dnsName="banco.vm.test")
        self.param.write_bytes(kit.encode(params))
        kit.build(self.folder, self.param)
        kit.build(self.folder)
        for filename in set(kit.hashes(self.folder)) - self.data["files"].keys():
            check_file(self.folder/filename, filename)
        hosts = (self.folder/"ingressi/hosts").read_text().splitlines()
        self.assertIn("10.0.2.15 banco.vm.test", hosts)
        self.assertTrue(all(line.endswith(".test") for line in hosts))
        site = kit.read(self.folder/"ingressi/sito.json")
        self.assertIn("image", site["access"]["control"])
        routes = kit.access.transport(site, self.published(site))["resources"]
        self.assertEqual({r["id"] for r in routes if r["body"].get("status", 1) == 0}, set(kit.access.NATIVE))
        for r in routes:
            if r["id"] in kit.access.CONTROL:
                self.assertEqual(r["body"]["upstream"]["scheme"], "https")
        weekly = kit.read(self.folder/"ingressi/policy.json")["weekly"]
        self.assertEqual(weekly, dict(repository=kit.read(kit.LOCK)["ontopia"][0], branch="HEAD"))
        self.assertEqual(kit.read(self.folder/"servizi.json")["runner"]["mode"], "locale")

    def published(self, site):
        return kit.access.verified(self.folder/"inbox", site["access"]["gateway"],
            kit.access.gateway_values(site, kit.access.origins(site),
            kit.access._open_data_projection(kit.access.open_data_settings(site["access"]["openData"]))))

    def tls_inventory(self, site, stage):
        from tools.cert_autorenew.table import generate
        from tools.site_profile import access
        mounts, _ = access.spaces(site, {k: v[0] for k,v in d213.MODULES.items()})
        profiles = {k:dict(install={}, journal="/srv/new/journal", gate=dict(command=["java"]),
                           ci=row["ci"], readiness=d213.module_readiness(site, k), container=row["container"],
                           resilience=dict(restart=True, memory=dict(limitBytes=row["memoryMiB"] << 20)))
                    for k,row in site["modules"].items()}
        stage.mkdir()
        generate(site, dict(mounts=mounts), access.inventory(site), stage, profiles,
                 dict(certFile=site["root"]+"/postgres-tls/server.crt"))
        tls = kit.read(stage/"tls.json")
        return profiles, tls

    def test_https_profiles_through_host(self):
        from pathlib import PurePosixPath
        from scripts.a5 import services
        from tools.site_profile import minima, recovery

        class Target(PurePosixPath):
            def resolve(self):
                return Target(str(self).replace("/var/run/", "/run/"))

        for mode, extra in (("acme", dict(directory="https://ca.example/dir")),
                            ("catena-fornita", dict(catena="/lab/chain", chiave="/lab/key")),
                            ("interno", {})):
            with self.subTest(mode=mode):
                p = dict(self.p, tls=dict(self.p["tls"], profilo=mode, **extra))
                images = dict(self.data["images"])
                public = mode != "interno"
                if public:
                    images["caddy"] = "sha256:"+"c"*64
                docs = kit.render(p, self.folder, dict(self.data, images=images))
                h = services.Host.__new__(services.Host)
                h.cfg, h.c, h.site, h.a2 = (kit.m.parse(docs[k]) for k in (
                    "servizi.json", "macchina.json", "ingressi/sito.json", "ingressi/a2Base.json"))
                h.root = Target(h.site["root"])
                h.work = h.root/"servizi"
                networks = {k:f"{i:064x}" for i, k in enumerate(h.c["networks"], 1)}
                h.machine_done = dict(reti=networks)
                h.site["origin"]["networkId"] = networks[h.c["network"]]
                storage = h.site["access"]["storage"]
                storage["networkId"] = networks[storage["renewal"]["network"]]
                h.site["files"]["ca.pem"] = "a"*64
                profiles, tls = self.tls_inventory(h.site, self.tmp/mode)
                spec = recovery.inventory(h.site, profiles, tls["inventory"])
                minima.inventory(spec, site=h.site)
                self.assertEqual("caddy" in spec["services"], public)
                with patch.object(services, "Path", Target):
                    h.bindings()
                    h.listeners()
                    self.assertEqual("caddy" in services.steps(h), public)
                    if public:
                        self.assertEqual(services.steps(h)[-3:], ("caddy", "avvio", "salute"))
                        del h.site["recovery"]["caddy"]
                    else:
                        h.site["recovery"]["caddy"] = kit.tls.recovery(h.c["generation"], h.c["network"])
                    for check in (h.bindings, h.listeners):
                        with self.assertRaises(services.Stop):
                            check()

    def test_acme_offline_lock(self):
        p = dict(self.p, tls=dict(self.p["tls"], profilo="acme", directory="https://ca.ouf.test/dir"))
        folder = self.folder
        with self.assertRaises(kit.Stop):
            kit.check_raw(p, folder, self.data, kit.hashes(folder))
        (folder/"immagini/caddy.tar").write_bytes(b"image")
        pin = kit.hashes(folder)["immagini/caddy.tar"]
        data = dict(self.data, images=dict(self.data["images"], caddy="sha256:"+pin),
                    files=self.data["files"] | {"immagini/caddy.tar":pin}, caddyDigest="sha256:"+"a"*64)
        kit.check_raw(p, folder, data, kit.hashes(folder))
        (folder/"immagini/caddy.tar").write_bytes(b"other")
        with self.assertRaises(kit.Stop):
            kit.check_raw(p, folder, data, kit.hashes(folder))

    def test_server(self):
        import json
        p = dict(self.p, ambiente="produzione", custode="custode", runner=True, zone="ente.example",
                 backupRecipient="age1"+"x"*58,
                 smtp=dict(host="relay.test", From="uno@example.test", To=["due@example.test"]),
                 dnsName="host.ente.example", callback="https://chat.ente.example/callback",
                 nativeMode="configured", nativeSources={"sha256:"+"a"*64:dict(host="source.ente.example", port=8443)},
                 deploy=dict(self.p["deploy"], repositoryId=2, environmentId=3, reviewerIds=[4]))
        kit.validate(p)
        production = dict(self.data, runner=True, images=dict(self.data["images"], caddy="sha256:"+"c"*64))
        docs = kit.render(p, self.folder, production)
        public = json.loads(docs["servizi.json"])
        self.assertEqual(public["tls"]["profilo"], "acme")
        self.assertEqual(json.loads(docs["ingressi/sito.json"])["iamPort"], 443)
        self.assertEqual(set(json.loads(docs["ingressi/firewall.json"])), {"80/tcp", "443/tcp"})
        site = json.loads(docs["ingressi/sito.json"])
        services = json.loads(docs["servizi.json"])
        self.assertEqual(services["runner"]["label"], json.loads(docs["ingressi/routes.json"])["hosts"][0]["label"])
        self.assertIn("archive", services["runner"])
        self.assertEqual(services["backupRecipient"],p["backupRecipient"])
        self.assertFalse(services["backupNightly"])
        self.assertEqual(services["smtp"], p["smtp"])
        from scripts.a5 import services as service_config
        self.assertEqual(service_config.parameters(services), [])
        self.assertEqual(services["images"]["control"], site["access"]["control"]["image"])
        bundle = self.published(site)
        routes = kit.access.transport(site, bundle)["resources"]
        self.assertEqual({r["id"] for r in routes if r["body"].get("status",1)}, set(ROUTES))
        for row in bundle["resources"]:
            if "upstream" in row["body"]:
                peer, = row["body"]["upstream"]["nodes"]
                original = peer["host"]
                peer["host"] = "missing.invalid"
                with self.subTest(route=row["id"]), self.assertRaises(ValueError):
                    kit.access.transport(site, bundle)
                peer["host"] = original
        with self.assertRaises(ValueError):
            kit.access.transport(site, dict(bundle, resources=routes[:-1]))
        del site["access"]["control"]
        with self.assertRaises(ValueError):
            kit.access.transport(site, bundle)
        with self.assertRaises(ValueError):
            kit.render(dict(p,nativeSources={}), self.folder, production)

    def test_snapshot_only_ingestion(self):
        import json
        from tools.site_profile import access
        site = json.loads(kit.render(self.p, self.folder, self.data)["ingressi/sito.json"])
        a = site["access"]
        exchange = {key: {"from": "I", "to": "SOURCE", "method": "POST",
                          "path": "/api/internal/v1/sources/codelist/"+path,
                          "scope": "ouf.source.codelist.snapshot."+action}
                    for path, key, action in access.NATIVE.values()}
        index = {(a["exchangeHost"], r["path"]): set() for r in exchange.values()}
        def grants():
            return access.tokens(site, index, {"routes": []}, exchange)[1]
        scopes = grants()
        for row in exchange.values():
            scope = row["scope"]
            self.assertEqual({k for k in scopes if scope in scopes[k]}, {"ingestion"})
            a["humanScopes"].append(scope)
            with self.assertRaises(ValueError):
                grants()
            a["humanScopes"].pop()
            actors = index[a["exchangeHost"], row["path"]]
            actors.add(("mcp", scope))
            with self.assertRaises(ValueError):
                grants()
            actors.clear()

    def test_storage_network(self):
        docs = kit.render(self.p, self.folder, self.data)
        machine = kit.m.parse(docs["macchina.json"])
        site = kit.m.parse(docs["ingressi/sito.json"])
        storage = site["access"]["storage"]
        name = storage["renewal"]["network"]
        self.assertEqual(machine["networks"][name], self.p["storageSubnet"])
        self.assertEqual(set(machine["networks"]), {machine["network"], site["recovery"]["etcd"]["network"], name})
        self.assertEqual(len(machine["networks"]), 3)
        self.assertNotIn("networkId", storage)
        self.assertEqual(storage["bindIp"], "127.0.0.1")
        self.assertEqual(set(storage["renewal"]["clients"]), {"onboarding", "udp"})
        for key in ("subnet", "etcdSubnet"):
            with self.assertRaises(kit.m.Stop):
                kit.render(dict(self.p, storageSubnet=self.p[key]), self.folder, self.data)

    def test_control_lifecycle(self):
        import json
        import sqlite3
        from tools.site_profile import access, authorization, recovery
        from tools.platform_restart.profile import ORDER
        docs = kit.render(self.p, self.folder, self.data)
        site = kit.first_site.issue(json.loads(docs["ingressi/sito.json"]), datetime.fromisoformat(self.data["created"]))
        site["files"]["ca.pem"] = "a"*64
        site["origin"]["networkId"] = "b"*64
        a = site["access"]
        profiles, tls = self.tls_inventory(site, self.tmp/"tls")
        self.assertEqual(tls["rows"]["control"]["verify"], "gateway")
        self.assertEqual(tls["rows"]["control"]["names"], [a["control"]["container"]])
        self.assertEqual(tls["rows"]["control"]["reload"], "ouf-tls@control.service")
        spec = recovery.inventory(site, profiles, tls["inventory"])["services"]["control"]
        self.assertEqual(spec["port"], a["control"]["port"])
        self.assertLess(ORDER.index(("gateway",)), ORDER.index(("control",)))
        self.assertLess(ORDER.index(("control",)), ORDER.index(("mcp",)))
        args = control.args(site)
        self.assertIn("--server.ssl.client-auth=need", args)
        self.assertIn("--ouf.summary.receipt-key-file=/config/receipt", args)
        self.assertIn("--ouf.authorization.registry-token-file=/tokens/control/policy", args)
        self.assertIn("--ouf.incidents.position-directory=/positions", args)
        writable = [m for m in args if m.startswith("type=bind") and not m.endswith(",readonly")]
        self.assertEqual(writable, [f"type=bind,src={site['root']}/control-positions,dst=/positions"])
        self.assertTrue(any("dst=/store,readonly" in x for x in args))
        self.assertNotIn(site["dockerSocket"], " ".join(args))
        units = control.units(site, "a"*64, "b"*64)
        # Un GID senza voce in /etc/group fa uscire systemd con 216/GROUP.
        for name, body in units.items():
            text = body.decode()
            self.assertNotRegex(text, r"(?m)^(Supplementary)?Groups?=\d", name)
            if "ExecStart=" in text:
                uid = site["access"]["control"]["uid"]
                self.assertIn(f"ExecStart=/usr/bin/setpriv --regid={uid} --clear-groups -- /usr/bin/python3 ", text)
        self.assertEqual(len(units), 3)
        plan = dict(tenant=site["tenant"], roles=site["authorization"]["roles"], issuer=access.origins(site)["issuer"],
                    clients=a["clients"], registrations=[])
        authorization.compile_policy(site, plan)
        for cap in authorization.OPERATIONAL:
            grants = [g["constraints"] for g in plan["bundle"]["grants"] if g["capabilityId"] == cap]
            self.assertEqual([g["externalRoleRef"] for g in grants], [self.p["adminRole"]]*2)
            # The aggregate asks MCP for the platform level on Gateway data, the Gateway itself for the tenant one.
            expected = {"TENANT_OPERATIONAL"} | ({"RESTRICTED_OPERATIONAL"} if ".gateway." in cap else set())
            self.assertEqual(set(grants[1]["allowedDetailLevels"]), expected)
        store = self.tmp/"control-store"
        store.mkdir()
        db = sqlite3.connect(store/control.STORE)
        db.execute("CREATE TABLE gateway_operational_collector_state(source,last_observed_at)")
        for source in ("APISIX","ETCD"):
            with self.assertRaises(TimeoutError):
                control.observed(self.tmp, 1)
            db.execute("INSERT INTO gateway_operational_collector_state VALUES (?,?)",
                       (source,"1970-01-01T00:00:00+00:00"))
            db.commit()
        db.close()
        control.observed(self.tmp, 1)
        with self.assertRaises(TimeoutError):
            control.observed(self.tmp, control.FRESH)

    def test_old_kit_and_resume_keep_installation_date(self):
        data = self.data
        start = datetime.fromisoformat(data["created"]) + timedelta(days=120)
        raw = kit.render(self.p, self.folder, data)["ingressi/sito.json"]
        self.assertEqual(raw, kit.render(self.p, self.folder, dict(data, created=start.isoformat()))["ingressi/sito.json"])
        site = kit.m.parse(raw)
        self.assertIsNone(site["access"]["eligibleFrom"])
        self.assertNotIn("policyUntil", site["access"])
        target = self.tmp/"sito.json"
        with patch.object(destinazione.foundation.os, "fchown", create=True):
            destinazione.issue_site(site, target, start)
        installed = kit.read(target)
        a = installed["access"]
        self.assertEqual(datetime.fromisoformat(a["eligibleFrom"]), start)
        self.assertNotIn("policyUntil", a)
        with patch.object(kit.m, "checked_file"):
            destinazione.issue_site(site, target, start + timedelta(days=91))
            self.assertEqual(kit.read(target), installed)
            with self.assertRaises(ValueError):
                destinazione.issue_site(dict(site, tenant="other"), target, start)
        with self.assertRaises(kit.Stop):
            destinazione.issue_site(installed, target, start)

    @patch.object(d213, "check_delivery")
    def test_round_trip(self, check):
        folder = self.folder
        kit.check_raw(self.p,folder,self.data,kit.hashes(folder))
        kit.render(self.p,folder,self.data)
        self.assertEqual(kit.main(["componi",str(self.param),str(folder)]),0)
        self.assertEqual(kit.main(["controlla",str(folder)]),0)
        sums = (folder/kit.SUMS).read_bytes()
        kit.build(folder,self.param)
        self.assertEqual(check.call_count, 3)
        self.assertEqual(sums,(folder/kit.SUMS).read_bytes())
        c = kit.read(folder/"macchina.json")
        s = kit.read(folder/"servizi.json")
        kit.m.validate(c)
        self.assertEqual(kit.services.parameters(s),[])
        self.assertNotIn("tokenFile",s["runner"])
        site = kit.read(folder/"ingressi/sito.json")
        self.assertNotIn("networkId",site["origin"])
        self.assertEqual(site["files"],{})
        inbox = self.tmp/"arrivo"
        shutil.copytree(folder/"inbox",inbox)
        public = {}
        for name in ("ca.pem","truststore"):
            (inbox/name).write_bytes(name.encode())
            public[name] = d213.sha(name.encode())
        receipt = dict(c, files=public, root=c["paths"]["root"], networkId="b"*64,
                       secrets=site["secrets"], subnet=self.p["subnet"])
        complete = destinazione.complete(site,c,receipt)
        d213.inputs(ontopia.initial(complete,kit.read(folder/"ingressi/policy.json")),inbox)
        self.assertEqual(complete["origin"]["networkId"],"b"*64)
        self.assertFalse({"r3","semanticR3"} & complete.keys())

    @patch.object(d213, "check_delivery")
    def test_aggregate(self, check):
        kit.build(self.folder,self.param)
        names = ["macchina.json","ingressi/policy.json","ontopia/LICENSE","immagini/etcd.tar",
                 "pacchetti/git.deb","codice.bundle","sorgenti/avvio.tar","installa.sh","LEGGIMI.md"]
        for i,name in enumerate(names):
            path = self.folder/name
            if i%2:
                path.unlink()
            else:
                path.write_bytes(b"changed")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(kit.main(["controlla",str(self.folder)]),2)
        for name in names:
            self.assertIn(name,err.getvalue())
        with self.assertRaisesRegex(kit.Stop,"git.deb"):
            kit.build(self.folder,self.param)

    def test_decisions(self):
        for runner in (True,False):
            with self.assertRaisesRegex(kit.Stop,"laboratorio"):
                kit.validate(dict(self.p,ambiente="produzione",runner=runner))
        with self.assertRaises(TimeoutError):
            local_a2.vote(self.tmp,"mcp","a"*64,"plan")
        self.assertFalse((self.tmp/"rilascio-mcp.sha256").exists())
        s = kit.services.model()
        s["runner"] = dict(mode="locale",custode="laboratorio",ambiente="produzione",label="l",unit="u",windowHours=1)
        self.assertIn("laboratorio"," ".join(kit.services.parameters(s)))

    def test_production_without_runner(self):
        import json
        p = dict(self.p, ambiente="produzione", custode="custode", runner=False, zone="ente.example",
                 dnsName="host.ente.example", callback="https://chat.ente.example/callback",
                 nativeMode="configured", nativeSources={"sha256:"+"a"*64:dict(host="source.ente.example", port=8443)},
                 deploy=dict(self.p["deploy"], repositoryId=2, environmentId=3, reviewerIds=[4]))
        kit.validate(p)
        for change in (dict(custode="laboratorio"), dict(ambiente="laboratorio"), dict(runner="no"),
                       dict(deploy=self.p["deploy"])):
            with self.assertRaises(kit.Stop):
                kit.validate(p | change)
        data = dict(self.data, images=dict(self.data["images"], caddy="sha256:"+"c"*64))
        docs = kit.render(p, self.folder, data)
        cfg, machine = json.loads(docs["servizi.json"]), json.loads(docs["macchina.json"])
        self.assertEqual(kit.services.parameters(cfg), [])
        self.assertEqual(cfg["tls"]["profilo"], "acme")  # The public authority, as with the runner.
        self.assertEqual(machine["custodian"], "custode")
        self.assertEqual((cfg["runner"]["mode"], cfg["runner"]["custode"]), ("locale", "custode"))
        for change in (dict(custode="laboratorio"), dict(ambiente="laboratorio"), dict(custode="")):
            self.assertTrue(kit.services.parameters(dict(cfg, runner=cfg["runner"] | change)))


class LiveDelivery(unittest.TestCase):
    live = True
    setUp = Delivery.setUp
    published = Delivery.published

    def build_catalog(self, options, port, image):
        self.param.write_bytes(kit.encode(dict(kit.read(self.param), liveCatalog=options)))
        self.data["images"]["catalog-egress"] = image
        for name in kit.CATALOG_SOURCES:
            dest = self.folder/"sorgenti/gateway"/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"fixture")
        (self.folder/"immagini/catalog-egress.tar").write_bytes(b"archive")
        (self.folder/"sorgenti/catalog-egress.json").write_bytes(kit.encode(port))
        self.data["files"] = {k:v for k,v in kit.hashes(self.folder).items() if k != kit.RAW}
        (self.folder/kit.RAW).write_bytes(kit.encode(self.data))
        kit.build(self.folder, self.param)
        kit.build(self.folder)

    def test_catalog_template_and_errors(self):
        for args in ([], ["--cataloghi"], ["produzione", "--cataloghi"]):
            out, help_text = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(help_text):
                self.assertEqual(kit.main(["modello", *args]), 0)
            template = kit.m.parse(out.getvalue())
            self.assertEqual("liveCatalog" in template, bool(args))
            self.assertEqual("liveCatalog.bridge" in help_text.getvalue(), bool(args))
            if args:
                if "produzione" not in args:
                    self.assertEqual(kit.normalized(template), template)
                self.assertEqual(set(template["liveCatalog"]), {"bridge","uplink","resolver","exclude_cidrs"})
        valid = dict(bridge="10.99.0.0/29", resolver="192.0.2.53", uplink="wan1", exclude_cidrs=[])
        for field, value in (("uplink","lo"), ("uplink","riservato;"), ("bridge","10.99.0.1/29"),
                             ("bridge","10.76.1.0/29"), ("bridge","10.76.3.0/28"), ("resolver",123),
                             ("exclude_cidrs",["10.99.0.1/24"]), ("quota", {}), ("scope",""), ("semantic",{})):
            with self.subTest(field=field), self.assertRaisesRegex(kit.DeliveryError, "liveCatalog."+field) as exc:
                kit.normalized(dict(self.p,liveCatalog=valid | {field:value}))
            self.assertNotIn("riservato;", str(exc.exception))

    @patch.object(d213, "check_delivery")
    def test_default_catalog_delivery(self, check):
        from tools.ontopia_egress import projection
        from tools.site_profile import catalogues
        options = dict(bridge="10.99.0.0/29", resolver="192.0.2.53", uplink="wan1", exclude_cidrs=[])
        self.build_catalog(options, kit.read(kit.REPO/"ops/catalog-egress.example.json"), "sha256:"+"1"*64)
        from tools.release_kit.safety import check_file
        for filename in set(kit.hashes(self.folder)) - self.data["files"].keys():
            check_file(self.folder/filename, filename)
        site = kit.read(self.folder/"ingressi/sito.json")
        policy = kit.read(self.folder/"ingressi/policy.json")
        catalogues.validate(policy, site)
        cfg = catalogues.configuration(site)
        self.assertTrue(kit.read(self.folder/"macchina.json")["meaningVerification"])
        self.assertEqual(kit.read(self.folder/kit.PARAM)["liveCatalog"],options)
        self.assertEqual(cfg["fence"]["catalogs"], policy["liveCatalogues"])
        providers = projection.providers(cfg)
        self.assertEqual(providers["source-policy"], "MIRROR_THEN_LIVE")
        self.assertEqual([row["id"] for row in providers["catalogs"]], ["public"])
        self.assertEqual(cfg["gateway"]["scope"], providers["live"]["gateway-auth"]["scope"])
        self.assertEqual(cfg["gateway"]["quota"],kit.read(kit.REPO/"ops/live-catalog.example.json")["gateway"]["quota"])

    @patch.object(d213, "check_delivery")
    def test_catalog_delivery(self, check):
        from tools.site_profile import catalogues
        from tools.row_model_profiles import load
        self.assertIn("contracts/row-control-routes.schema.json", kit.SOURCES["gateway"])
        example = kit.read(kit.REPO/"ops/live-catalog.example.json")
        port = example["fence"]
        options = dict(bridge=example["bridge"], semantic=example["semantic"],
                       scope=example["gateway"]["scope"], quota=example["gateway"]["quota"],
                       **{k:port[k] for k in ("uplink", "resolver", "exclude_cidrs")})
        self.build_catalog(options, port, port["image"])
        site = load(self.folder/"ingressi/sito.json")
        policy = load(self.folder/"ingressi/policy.json")
        catalogues.validate(policy, site)
        config = catalogues.configuration(site)
        self.assertEqual(config["gateway"]["network"], site["postgres"]["network"])
        self.assertEqual(config["gateway"]["workload"], site["access"]["clients"]["semantic"])
        self.assertEqual(config["fence"]["catalogs"], port["catalogs"])
        self.assertEqual(config["semantic"], options["semantic"])
        from tools.site_profile import access, csv_config, foundation, first_features as f
        from datetime import timezone
        site = kit.first_site.issue(site, datetime.now(timezone.utc))
        site["files"]["ca.pem"] = "a"*64
        site["files"]["truststore"] = "d"*64
        site["origin"]["networkId"] = "b"*64
        a = site["access"]
        a["catalogHash"] = "sha256:"+digest("tables")
        values = access.executor_values(site)
        self.assertEqual(values["gateway.rowModel.meaningVerifyPort"], str(site["modules"]["onboarding"]["port"]))
        self.assertEqual(values["gateway.rowModel.meaningTokenFile"], "/tokens/meaning/verify")
        for invalid in (None, True, 0, 65536, "8080", 8.5):
            with patch.dict(site["modules"]["onboarding"], port=invalid), self.assertRaisesRegex(ValueError, "liveCatalog"):
                access.executor_values(site)
        self.assertEqual(values["gateway.rowModel.referenceReceiptKeyEnv"], "UDP_OWNER_KEY")
        self.assertEqual(values["gateway.rowModel.onboardingDelegationKeyEnv"], "ONBOARDING_OWNER_KEY")
        self.assertEqual(kit.read(self.folder/"macchina.json")["meaningVerification"], True)
        materials = kit.m.materials("keycloak-ouf", meaning=True)
        self.assertEqual(materials["clients/meaning"][1], 0)
        self.assertNotEqual(materials["clients/meaning"][0], materials["clients/gateway"][0])
        stage = self.tmp/"staging"
        stage.mkdir()
        ctx = access.prepare(site, self.folder/"inbox", stage, {k:v[0] for k,v in d213.MODULES.items()})
        self.assertEqual([role for role, scopes in ctx["scopes"].items() if f.MEANING_SCOPE in scopes], ["meaning"])
        self.assertEqual(ctx["scopes"]["meaning"], {f.MEANING_SCOPE})
        self.assertEqual(csv_config.mcp(site, ctx)[f.MEANING_ENV], "true")
        for role in ("onboarding", "udp", "ingestion"):
            props = csv_config.properties(site, ctx, role)
            (stage/(role+".properties")).write_bytes(d213.properties_bytes(props))
        self.assertIn(f.MEANING_METADATA+"=true", (stage/"onboarding.properties").read_text())
        (stage/"semantic.properties").write_bytes(b"")
        access.write_producers(site, ctx, stage)
        row = load(stage/"tokens-meaning.json")
        self.assertEqual(row["gid"], a["certificates"]["gateway"]["uid"])
        self.assertEqual(row["files"], {"verify":f.MEANING_SCOPE})
        self.assertEqual(row["credential"], site["root"]+"/clients/meaning")
        self.assertEqual(row["directory"], site["root"]+"/meaning-tokens/meaning")
        self.assertEqual(foundation.meaning_mount(site), foundation.mount(site["root"]+"/meaning-tokens", "/tokens"))
        for key in ("ouf-verify-host", "ouf-verify-port", "ouf-verify-key-env"):
            bundle = self.published(site)
            route = next(r["body"] for r in bundle["resources"] if r["id"] == "mcp-semantic-discovery-request")
            del route["labels"][key]
            with self.assertRaisesRegex(ValueError, "liveCatalog"):
                access.transport(site, bundle)
        self.assertNotIn(config["gateway"]["hostname"], (self.folder/"ingressi/hosts").read_text())
        self.assertEqual(check.call_count, 2)


class LocalExecutor(unittest.TestCase):
    def test_database_votes_and_first_module_retry(self):
        self.first_module()

    def test_resume_after_first_gateway_compensation(self):
        self.first_module(resume=True)

    def test_local_gateway_from_empty(self):
        self.first_module(resume=True, release=True)

    def first_module(self, resume=False, release=False):
        import copy
        import sys
        from types import SimpleNamespace
        import test_site_generation as fixtures
        with patch.object(sys, "path", [str(kit.REPO/"tools/privileged_executor"), str(kit.REPO/"tools"), *sys.path]):
            import d213 as executor
            import store
            from module_release import install_operation as install
            import module_operation
            import gateway_operation
            import gateway_bundle
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.site["origin"] = {k:f.site["origin"][k] for k in ("image","networkId")}
        draft, final = f.build(), f.complete()
        state = f.root/"state"
        state.mkdir()
        source = f.root/"draft"
        source.write_bytes(kit.encode(draft))
        cfg = dict(commit="a"*40, repositoryId=1, runnerName="lab", modules={},
                   d213=dict(path=str(source), sha256=ontopia.file_hash(source)))
        host = SimpleNamespace(work=f.root, plan=digest(cfg), r=dict(windowHours=24), c=dict(custodian="laboratorio"))
        if release:
            from test_gateway_release import first_install, MemoryAdmin, gateway_admin
            from tools.site_profile import access
            fixture, site, original = first_install(self)
            host.site, host.root = site, fixture.folder
            a = site["access"]
            ci = a["gateway"]["ci"]
            access.gateway(site, host.root/"inbox", f.root, access.origins(site),
                           access._open_data_projection(access.open_data_settings(a["openData"])))
            files = {path.name:ontopia.file_hash(path) for path in f.root.glob("gateway*.json")}
            draft["access"] = final["access"] = dict(files=files, gatewayCI=ci)
            source.write_bytes(kit.encode(draft))
            cfg["d213"]["sha256"] = ontopia.file_hash(source)
            values = access.executor_values(site)
            cfg["gateway"] = dict(source={k:ci[k] for k in ("repository", "workflow")}, values=values)
            admin = MemoryAdmin()
            admin.data.clear()
            self.enterContext(patch.object(gateway_operation, "connect",
                side_effect=lambda _: contextlib.nullcontext((admin, dict(cid="gw")))))
            owners = {site["modules"]["onboarding"]["container"], a["control"]["container"]}
            engine = self.enterContext(patch.object(gateway_admin, "Docker")).return_value
            engine.inspect.side_effect = lambda name, **_: dict(Name="/"+name, Id=name) if name in owners else None
            self.enterContext(patch.object(gateway_admin, "shared_endpoints", return_value={n:{n:{}} for n in owners}))
            ingress = self.enterContext(patch.object(gateway_operation, "publish_ingress"))
        def planned(body):
            return dict(status="PLANNED", planSha256=digest(body), plan=body)
        self.enterContext(patch.object(store,"trusted",side_effect=lambda p,**kw: Path(p)))
        self.enterContext(patch.object(store,"sync_dir"))
        self.enterContext(patch.object(kit.m,"checked_file"))
        self.enterContext(patch.object(local_a2.foundation,"put",side_effect=lambda p,b:p.write_bytes(b)))
        self.enterContext(patch.object(executor.instance,"plan",return_value=planned(draft["instancePlan"])))
        create = self.enterContext(patch.object(executor.instance,"apply",return_value=final["instanceReceipt"]))
        self.enterContext(patch.object(executor.instance,"approved",return_value=final["instanceReceipt"]))
        self.enterContext(patch.object(executor.bootstrap,"plan",side_effect=lambda db:
            planned(executor.bootstrap.proposal(db,final["instanceReceipt"]))))
        bootstrap = self.enterContext(patch.object(executor.bootstrap,"apply",side_effect=lambda db,pin:
            final["receipts"][db["module"]]))
        flow = dict(next=dict(workflow="d213-databases.yml"))
        db = state/local_a2.number(host.plan,"banche")
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,draft,flow,state)
        create.assert_not_called()
        (f.root/"rilascio-banche.sha256").write_text(digest(store.read(db/"plan")))
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,draft,flow,state)
        bootstrap.assert_not_called()
        (f.root/"rilascio-bootstrap.sha256").write_text(digest(store.read(db/"apply.result")))
        local_a2.execute(host,cfg,draft,flow,state)
        create.assert_called_once()
        self.assertEqual(bootstrap.call_count,5)
        self.assertEqual(d213.database_result(state,draft)["bootstrapReceipts"],final["receipts"])
        del cfg["d213"]
        if release:
            cfg["d213Gateway"] = dict(sourceSha256=digest(original), path=str(f.root/"gateway.json"),
                sha256=files["gateway.json"], zipSha256=ci["zipSha256"],
                ingress=dict(path=site["root"]+"/public/apisix.yaml", port=a["privatePort"]))
        cfg["modules"] = copy.deepcopy(final["modules"])
        for profile in cfg["modules"].values():
            if "fingerprintKeyFile" in profile:
                cfg["fingerprintKeyFile"] = profile.pop("fingerprintKeyFile")
        body = fixtures.install_plan(final["modules"]["onboarding"],final,f.root)
        self.enterContext(patch.object(install,"engine"))
        self.enterContext(patch.object(install.public_output,"fingerprint",return_value="1"*64))
        plan = self.enterContext(patch.object(install,"plan",return_value=planned(body)))
        apply = self.enterContext(patch.object(install,"apply",return_value=dict(status="RETRY",reason="WAIT")))
        flow = dict(next=dict(workflow="module-install.yml",step="onboarding"))
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,final,flow,state)
        apply.assert_not_called()
        vote = f.root/"rilascio-onboarding.sha256"
        vote.write_text("0"*64)
        with self.assertRaises(kit.Stop):
            local_a2.execute(host,cfg,final,flow,state)
        apply.assert_not_called()
        vote.write_text(digest(body))
        for _ in range(2):
            with self.assertRaises(TimeoutError):
                local_a2.execute(host,cfg,final,flow,state)
        plan.assert_called_once()
        self.assertEqual(apply.call_count,2)
        self.assertEqual(apply.call_args.args[1],digest(body))
        if resume:
            from test_gateway_release import Phases
            from test_platform_restart import Engine
            from tools.platform_restart import identity, profile as restart
            from tools.site_profile import recovery
            p = final["modules"]["onboarding"]
            name = p["container"]
            engine = Engine(dict(levels=[dict(containers=[dict(containerName=name)])], governedElsewhere=[]))
            row = engine.rows[name]
            row.update(running=True, status="running", memory=64<<20)
            final["recovery"] = dict(reserveMiB=1, services=dict(onboarding=dict(name=name, memoryBytes=row["memory"])))
            install.engine.return_value.inspect.return_value = dict(Id=row["cid"], State=dict(Running=True))
            apply.return_value = dict(operation="module-install", status="READY", cid=row["cid"],
                                      imageId=p["ci"]["imageId"], frameSha256="b"*64,
                                      planSha256=digest(body), readyHttp=p["readiness"]["acceptStatus"][0])
            with patch.object(install, "snapshot", return_value="b"*64):
                local_a2.execute(host,cfg,final,flow,state)
                if release:
                    from tools.site_profile.window import window
                    receipt = state/local_a2.number(host.plan,"onboarding")/"apply.result"
                    journal = Path(p["journal"])/digest(body)/"receipt.json"
                    store.trusted.side_effect = lambda path, **kw: receipt if path == journal else Path(path)
                    flow = window(final, state)
                    self.assertEqual(flow["next"]["step"], "Gateway AVVIO")
                    self.assertFalse((state/"gateway-head").exists())
                    with self.assertRaises(TimeoutError):
                        local_a2.execute(host,cfg,final,flow,state)
                    plan = store.read(state/local_a2.number(host.plan,"gateway")/"gateway.plan")
                    self.assertEqual(plan["stage"], "AVVIO")
                    (f.root/"rilascio-gateway.sha256").write_text(digest(plan))
                    local_a2.execute(host,cfg,final,window(final,state),state)
                    self.assertEqual(store.read(state/"gateway-head")["status"], "APPLIED")
                    self.assertTrue(admin.writes)
                    ingress.assert_called()
                    return
            store.save(f.root/"profile.json", cfg)
            gateway = Phases()
            self.addCleanup(gateway.doCleanups)
            gateway.setUp()
            gateway.root = state
            request = gateway.plan()
            # Inspect the real pending head during the first write, then lose the response.
            def resume_modules():
                recovery.resume_modules(final, state, roles={"onboarding"})
            def fail_once(*args):
                gateway.admin.on_write = lambda *_: None
                with self.subTest(head="pending"), self.assertRaises(TimeoutError):
                    resume_modules()
                raise RuntimeError("lost reply")
            gateway.admin.on_write = fail_once
            def docker(cfg):
                engine.cfg = cfg
                return engine
            with (patch.object(recovery, "STATE", f.root/"platform"),
                  patch.object(recovery, "Docker", docker), patch.object(recovery.install, "filehash", return_value="a"*64),
                  patch.object(restart, "custody"), patch.object(restart, "private_dir"),
                  patch.object(identity, "custody"), patch.object(identity, "maintenance_lock"),
                  patch("os.sysconf", create=True, return_value=1<<20)):
                with self.assertRaisesRegex(gateway_operation.Held, "GATEWAY_WRITE_FAILED_RESTORED"):
                    gateway.phase(request)
                self.assertIsNone(store.read(state/"gateway-head"))
                with self.assertRaises(TimeoutError):
                    resume_modules()
                self.assertEqual(engine.changes, [])
                with patch.dict(row, cid="b"*64), self.assertRaisesRegex(restart.Held, "GENERATION_CID_DRIFT"):
                    resume_modules()
                # A missing file and a damaged head are not the restored JSON null.
                head = state/"gateway-head"
                head.unlink()
                with self.assertRaisesRegex(restart.Held, "^RELEASE_JOURNAL_UNVERIFIED$") as absent:
                    resume_modules()
                self.assertEqual(absent.exception.missing, "gateway-head")
                self.assertRegex(absent.exception.refused, r"^FileNotFoundError identity.py:[0-9]+$")
                head.write_text("NOT_PUBLIC")
                with self.assertRaisesRegex(restart.Held, "^RELEASE_JOURNAL_UNVERIFIED$") as damaged:
                    resume_modules()
                self.assertRegex(damaged.exception.refused, r"^JSONDecodeError identity.py:[0-9]+$")
                self.assertNotIn("NOT_PUBLIC", str(vars(damaged.exception)))
            return
        # The first refusal can be lost with the connection. Every later attempt reads it back.
        apply.return_value = dict(status="HELD",reason="READINESS_NOT_UP")
        with self.assertRaisesRegex(Exception,"READINESS_NOT_UP"):
            local_a2.execute(host,cfg,final,flow,state)
        for _ in range(2):
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(kit.Stop) as stopped:
                local_a2.execute(host,cfg,final,flow,state)
            self.assertEqual(output.getvalue(),"Codice READINESS_NOT_UP\n")
            self.assertEqual(kit.diagnostics.reason(stopped.exception),"READINESS_NOT_UP")
        self.assertEqual(apply.call_count,3)
        where = "stage=write-get resource=routes/execute-ouf.system.status fields=plugins.limit-count"
        for context, shown in ((where, "Contesto "+where+"\n"), (where+" value=secret", ""), (None, "")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                local_a2.refused("state", "GATEWAY_WRITE_FAILED_RESTORED", context)
            self.assertEqual(output.getvalue(), "Codice GATEWAY_WRITE_FAILED_RESTORED\n"+shown)
