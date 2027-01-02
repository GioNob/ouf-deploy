"""Synthetic D-213 inputs, no live reads."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_site_generation import SQL_INVENTORY, example
from tools.site_profile import access, d213
from tools.module_release.contract import digest
from tools.iam_profile import plan
from tools.row_model_profiles import load, ROOT

sys.path.insert(0, str(ROOT / "tests/integration"))
from seaweed_generation import fixture, inventory
sys.path.pop(0)


def package(folder, routes, revision, pins=(), types=None):
    ci = dict(repository="GioNob/ouf-api-gateway", sourceCommit=revision*40, runId=1, workflow="ci.yml",
              pullRequest=1, artifactId=1, runAttempt=1)
    source = dict(sourceRepository=ci["repository"], sourceCommit=ci["sourceCommit"],
                  placeholders=[], resourcesSha256=digest(routes), retiredSha256=digest([]))
    bundle = dict(source, schema="ouf.gateway-release-bundle.v3", resources=routes, retired=[])
    source["placeholders"] = sorted("gateway.rowModel.clientCertSha256." + role for role in pins)
    if types:
        source["placeholders"] = sorted(types)
    bundle["placeholders"] = [dict(name=name, type=types[name] if types else "string") for name in source["placeholders"]]
    manifest = dict(source, schema="ouf.gateway-release-manifest.v3", workflowPath=".github/workflows/ci.yml",
                    runId="1", bundleSha256=digest(bundle))
    path = folder / (revision + ".zip")
    with zipfile.ZipFile(path, "w") as archive:
        for name, obj in (("bundle", bundle), ("manifest", manifest)):
            archive.writestr(name + ".json", json.dumps(obj, sort_keys=True, separators=(",", ":")))
        archive.writestr("SHA256SUMS", f"{digest(bundle)}  bundle.json\n{digest(manifest)}  manifest.json\n")
    ci["zipSha256"] = d213.sha(path.read_bytes())
    path.rename(folder / (ci["zipSha256"] + ".zip"))
    return dict(ci=ci, values={})


def public_objects(host, stem):
    from tools.privileged_executor import gateway_policy as policy
    common = dict(host=host, uri="/opendata/*", labels={"ouf-exposure":"public"})
    data = dict(common, methods=["GET", "HEAD"], vars=[["uri","~~",policy.public_path(stem)]],
                plugins={"serverless-post-function":dict(phase="access", functions=[
                             "/oggetti/ path='/api/public/v1/open-data' .. suffix"]),
                         "serverless-pre-function":dict(phase="rewrite", functions=["client"]),
                         "limit-count":dict(rejected_code=429), "client-control":dict(max_body_size=1)})
    data["labels"] = data["labels"] | {"ouf-file-stem":stem}
    script = "^/opendata/"+policy.OBJECT+"$ 405 or 404 return ngx.exit("
    refusal = dict(common, priority=-1, vars=[["uri","~~",policy.REFUSAL_PATH]],
                   plugins={"serverless-pre-function":dict(phase="rewrite", functions=[script])})
    return [dict(kind="routes", id=policy.OPEN, body=data), dict(kind="routes", id=policy.REFUSAL, body=refusal)]


def versioned(name, body):
    from tools.privileged_executor.gateway_policy import CSV_GRANTS
    from tools.site_profile import first_features
    if not first_features.enabled("csvVersion") or name not in CSV_GRANTS:
        return
    body["labels"].update({"ouf-csv-version": "ouf.csv-version.v1",
        "ouf-csv-version-sha256": "d232845b217e5afad83bc7afc5de598354497610cb449bf9d7f940660c9e23ca"})
    caller, scope = CSV_GRANTS[name]
    oidc = body["plugins"].setdefault("openid-connect", {})
    oidc.update(ssl_verify=True, bearer_only=True, required_scopes=[scope])
    body["plugins"]["serverless-post-function"] = dict(functions=["guard"])
    if caller:
        body["labels"]["ouf-caller"] = caller
    else:
        body["labels"]["ouf-protocol"] = "MCP"


def reference(name, body, ths, owner="ONBOARDING_OWNER_KEY", receipt="UDP_OWNER_KEY"):
    from tools.privileged_executor import gateway_policy as p
    if name not in p.REFERENCE_ROUTES:
        return
    plugins, labels = body["plugins"], body["labels"]
    plugins["serverless-pre-function"] = dict(functions=["guard"])
    if name not in p.REFERENCE_SCOPES:
        labels["ouf-capability"] = "reference.doubt." + ("decide" if name.endswith("-decide") else "read")
        return
    if name in (p.REFERENCE_READ,p.REFERENCE_ROUTE+"-preview"):
        kind = "Candidates" if name == p.REFERENCE_READ else "Keys"
        base = Path(__file__).parent/"fixtures/reference-discovery"
        request = "Reference"+kind+"V1"
        doc = json.loads((base/(request+".json")).read_bytes())
        properties = dict.fromkeys(doc,{})
        properties["contract"] = {"const":request}
        if "binding" in doc:
            keys = doc["binding"]
            properties["binding"] = dict(properties=dict.fromkeys(keys,{}),required=list(keys),additionalProperties=False)
        variant = dict(properties=properties,required=list(doc),additionalProperties=False)
        old = dict(properties={"samples":{"maxItems":0}} if kind == "Keys" else {})
        plugins["request-validation"] = dict(max_req_body_size=1<<20,body_schema=dict(oneOf=[old,variant]))
        plugins["serverless-pre-function"]["functions"].append(request)
    scopes = p.REFERENCE_SCOPES[name]
    labels["ouf-capability"] = scopes[int(name == "ths-reference-doubts-decide")]
    labels["ouf-caller"] = "onboarding-or-udp" if name == p.REFERENCE_READ else "onboarding"
    if name.startswith("ths-"):
        labels.update({"ouf-caller":"human", "ouf-ths-client-id":ths})
    if name in (p.REFERENCE_ROUTE, p.REFERENCE_ROUTE+"-preview"):
        labels.update({"ouf-delegation-key-env":owner, "ouf-owner-key-env":receipt})
    plugins["openid-connect"] = dict(ssl_verify=True, bearer_only=True, required_scopes=scopes)
    plugins["serverless-post-function"] = dict(functions=["guard"])
    if name in (p.REFERENCE_READ,p.REFERENCE_ROUTE+"-preview"):
        plugins["serverless-post-function"]["functions"].append("Reference"+kind+"PageV1")
    plugins["proxy-rewrite"] = dict(uri=body["uri"])


def synthetic(folder, matrix=None, directories=None, *, certificates=False, live=False):
    site = example(folder, directories, certificates=certificates)
    site["secrets"] = list(d213.ACCESS_SECRETS)
    del site["files"]["postgres.crt"]
    base = PurePosixPath(site["root"])
    old = fixture(base, "old", "192.0.2.61", "image", {}, {})
    cfg = fixture(base, "new", "192.0.2.62", "image", {}, inventory(old))
    cfg["modules"] = {k: v[0] for k, v in d213.MODULES.items()}
    cfg["renewal"]["network"] = site["postgres"]["network"]
    for k, client in cfg["renewal"]["clients"].items():
        client.update(uid=cfg["modules"][k], image=site["modules"][k]["ci"]["imageId"], java="/jdk/java",
                      keytool="/jdk/keytool", cacerts="/jdk/cacerts", trustedEntries=10,
                      keytoolSha256=digest("keytool"), cacertsSha256=digest("cacerts"))
    clients = {k: "app-"+k for k in (*access.CSV, "semantic", "ths", "human", "identity")}
    if live:
        clients["meaning"] = "app-meaning"
    clients["mcp"] = site["client"]
    pins = {k: hashlib.sha256(("spiffe://site-next/ouf/"+k).encode()).hexdigest() for k in (*access.CSV, "semantic", "gateway", "m8", "mcp")}
    data = load(ROOT / "profiles/row-model/open-data-settings.example.json")["openData"]
    data.update(tenant=site["tenant"], publicOrigin="https://"+site["domain"], stableRowIds=True)
    data["switches"] = dict.fromkeys(data["switches"], True)
    a = site["access"] = dict(storage=cfg, clients=clients, pins=pins, privateHost="private.example",
        exchangeHost="exchange.example", privatePort=8443, m8Ip="10.0.1.4", m8Port=9443, m8Host="batch.example",
        statePort=8444, timeoutSeconds=3, installationId="site-next", catalogHash="sha256:"+digest("tables"),
        eligibleFrom="2026-01-01T00:00:00Z", schemaVersion="s1", policyVersion="p1",
        control=dict(container="control", port=8081), openData=data, reviewOffice="data", operatorRole="operator",
        owner="office", renewSeconds=45, iamKind="existing-iam", humanScopes=["mcp.connect"])
    a.update(m8Uid=11234, storeSourceSha256=access.STORE_SOURCE)
    a["codeRoot"] = "/srv/deploy"
    a["certificates"] = {k: dict(certificate="/cert/"+k+".pem", chain="/cert/chain.pem") for k in ("iam", "public")}
    for k in (*pins, "postgres"):
        a["certificates"][k] = dict(chain=site["root"]+"/ca.pem")
    a["certificates"]["gateway"].update(certificate=site["root"]+"/tls/gateway.pem", uid=636)
    a["certificates"]["postgres"]["uid"] = 999
    cfg["renewal"].update(leafDays=30, leafThresholdDays=10)
    urls = access.origins(site)
    a["observation"] = dict(issuer=urls["issuer"], facts={"client/app-human/flow": "authorization_code"})
    rows = []

    def route(host, uri, labels=None, scopes=None):
        role = ("mcp" if uri == "/mcp" else "udp" if "/udp/" in uri or uri.startswith("/opendata/") else
                "ingestion" if "/ingestion/" in uri else "semantic" if "/semantic/" in uri else "onboarding")
        dest = site["modules"][role]
        upstream = dict(scheme="http", nodes=[dict(host=dest["container"], port=dest["port"], weight=1)])
        rows.append(dict(kind="routes", id=f"test-{len(rows):03}", body=dict(host=host, uri=uri, methods=["GET"],
                         labels={"ouf-exposure": "public" if host == site["domain"] else "internal", **(labels or {})},
                         upstream=upstream,
                         plugins={"openid-connect": {"required_scopes": scopes or []}})))

    route(site["domain"], "/mcp")
    rows[0]["id"] = "public-mcp-endpoint"
    rows[0]["body"]["plugins"]["openid-connect"]["scope"] = "mcp.connect"
    rows[0]["body"]["plugins"]["response-rewrite"] = dict(headers=dict(set={
        "WWW-Authenticate": access.oauth(urls["issuer"], urls["public"], a["humanScopes"])[access.CHALLENGE]}))
    rows[0]["body"]["plugins"]["serverless-post-function"] = {"functions": ["ouf-analysis-batch-start-v2. tableMandate"]}
    route(site["domain"], "/trusted-human/managed-files/")
    if certificates:
        route(site["domain"], "/trusted-human/onboarding/*")
        rows[-1]["body"].update(methods=["GET", "POST"], plugins={"serverless-pre-function": {"functions": ["ths"]}})
    route(site["domain"], data["path"]+"/*", {"ouf-file-stem": access.open_data_settings(data)["fileStem"]})
    opened, refusal = public_objects(site["domain"], access.open_data_settings(data)["fileStem"])
    opened["body"]["upstream"] = rows.pop()["body"]["upstream"]
    rows.extend([opened, refusal])
    from tools.privileged_executor.gateway_policy import CSV_GRANTS, ROUTES
    from tools.site_profile import first_features
    version_ids = {ROUTES[k].paths[0]: k for k in CSV_GRANTS} if first_features.enabled("csvVersion") else {}
    if first_features.enabled("references"):
        from tools.privileged_executor.gateway_policy import REFERENCE_ROUTES
        for name, spec in REFERENCE_ROUTES.items():
            route(a["privateHost"] if spec.host else site["domain"], spec.paths[0])
            rows[-1]["id"] = name
            body = rows[-1]["body"]
            if not spec.host:
                del body["host"]
            if len(spec.paths) > 1:
                del body["uri"]
                body["uris"] = list(spec.paths)
            body["methods"] = [spec.methods]
            reference(name, body, clients["ths"])
    if live:
        route(a["privateHost"], ROUTES["row-model-read"].paths[0], {"ouf-owner-key-env":"ONBOARDING_OWNER_KEY"})
        rows[-1]["id"] = "row-model-read"
        rows[-1]["body"]["plugins"]["serverless-post-function"] = dict(functions=["MEANING_METADATA_V1"])
        onb = site["modules"]["onboarding"]
        rid = "mcp-semantic-discovery-request"
        route(a["privateHost"], ROUTES[rid].paths[0], {"ouf-verify-host":onb["container"],
              "ouf-verify-port":str(onb["port"]), "ouf-verify-key-env":"ONBOARDING_OWNER_KEY"})
        rows[-1]["id"] = rid
        body = rows[-1]["body"]
        body["desc"] = first_features.MEANING_TOKEN
        body["plugins"]["serverless-post-function"] = dict(functions=[
            first_features.MEANING_SCOPE+" "+first_features.MEANING_PATH])
    for entry in access.controls(site, urls)["routes"]:
        if entry["operation"].startswith("REFERENCE"):
            continue
        if entry["operation"] == "CSV_VERSION":
            continue
        for key in ("url", "lookupUrl"):
            if key in entry:
                route(a["privateHost"], entry[key].removeprefix(urls["private"]),
                      {"ouf-caller": entry["producer"].lower()}, [entry["scope"]])
                rows[-1]["body"]["methods"] = ["POST"]
                name = version_ids.pop(rows[-1]["body"]["uri"], None)
                if name:
                    rows[-1]["id"] = name
                    versioned(name, rows[-1]["body"])
    for path, name in sorted(version_ids.items()):
        route(a["privateHost"], path)
        rows[-1]["id"] = name
        rows[-1]["body"]["methods"] = ["POST"]
        versioned(name, rows[-1]["body"])
    if not matrix:
        names = "CATALOG VERIFY FIRST_LOT MANDATE READ SNAPSHOT PROBE_MANDATE PROBE_READ PROBE_SNAPSHOT MANIFEST_I ARTIFACT_I_receipt RECHECK"
        matrix = dict(routes={k: dict(method="POST", path="/api/"+k, scope="scope."+k,
                       **{"from": "O" if i < 3 else "U" if k == "RECHECK" else "I"})
                       for i, k in enumerate(names.split())})
    for r in matrix["routes"].values():
        route(a["exchangeHost"], r["path"])
    a["exchangeSha256"] = digest(matrix)
    (folder / (digest(matrix)+".json")).write_text(json.dumps(matrix))
    a["gateway"] = package(folder, sorted(rows, key=lambda r:r["id"]), "a")
    a["previousGateway"] = package(folder, rows[:1], "b")
    return site


class Access(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(d213.bootstrap, "MCP_INVENTORIES", {42: SQL_INVENTORY}))
        self.site = synthetic(self.root)
        self.a = self.site["access"]
        self.stage = self.root / "stage"
        self.stage.mkdir()

    def build(self):
        return d213.build(self.site, self.root, self.stage)

    def test_certificate_install(self):
        from tools.site_profile import authorization
        folder = self.root/"v122"
        folder.mkdir()
        site = synthetic(folder, certificates=True)
        a = site["access"]
        a["certificateSettings"] = dict(enabled=True, client="app-cert", gid=19001)
        a["certificates"]["altro"] = dict(certificate=site["root"]+"/altro/altro.pem",
            chain=site["root"]+"/ca.pem", names=["altro.example"], uid=2304)
        site["authorization"] = dict(roles={"amministratore": "custode"})
        site["secrets"].append("client-certificates")
        def prepare(current, *args):
            return current, dict(bootstrap={}, target=None)
        with patch.object(authorization, "prepare", prepare), patch.object(authorization, "finish"):
            batch = d213.build(site, folder, self.stage, (None, None, None))
        table = load(self.stage/"tls.json")
        props = dict(line.split("=", 1) for line in (self.stage/"onboarding.properties").read_text().splitlines())
        prefix = "ouf.onboarding.certificate-settings."
        rows = json.loads(props[prefix+"rows"])
        self.assertEqual(rows.keys(), table["rows"].keys())
        self.assertEqual(rows["altro"], "managed")
        self.assertEqual(rows["ca"], "managed")
        self.assertEqual(rows["storage"], dict(days=30, advance=10))
        self.assertEqual(rows["storage-ca"]["advance"], a["storage"]["renewal"]["caThresholdDays"])
        self.assertEqual(rows["semantic"], "managed")
        self.assertFalse(any(k.startswith("r3-") for k in rows))
        self.assertFalse(list(self.stage.glob("*r3*.service")))
        self.assertEqual(props[prefix+"enabled"], "true")
        inv = table["inventory"]["certificateSettings"]
        binds = batch["modules"]["onboarding"]["install"]["binds"]
        self.assertIn(dict(mode="dirRo", source=inv["report"],
                           target=str(PurePosixPath(props[prefix+"report"]).parent)), binds)
        token = load(self.stage/"tokens-certificates.json")
        self.assertEqual(token["files"], {"settings": access.READ})
        self.assertEqual(token["directory"]+"/settings", inv["token"])
        self.assertTrue(list(self.stage.glob("*-tokens-certificates.timer")))
        conf, = self.stage.glob("*-certificates.conf")
        self.assertEqual(conf.read_text().splitlines(), [
            f"d {inv['report']} 0750 root 10003 -",
            f"d {PurePosixPath(token['directory']).parent} 0750 root 19001 -"])
        paths = {r["path"] for r in load(self.stage/"iam-additions.json")["additions"]}
        self.assertEqual({p for p in paths if p.startswith("client/") and "certificate-settings" in p},
                         {"client/app-cert/optional/"+access.READ, "client/app-ths/optional/"+access.MANAGE})

    def test_certificate_switch_off(self):
        folder = self.root/"off"
        folder.mkdir()
        site = synthetic(folder, certificates=True)
        site["access"]["certificateSettings"] = dict(enabled=False, client="app-cert", gid=19001)
        site["secrets"].append("client-certificates")
        d213.build(site, folder, self.stage)
        self.assertNotIn("certificateSettings", load(self.stage/"tls.json")["inventory"])
        self.assertNotIn("certificate-settings", (self.stage/"onboarding.properties").read_text())
        self.assertNotIn("app-cert", (self.stage/"iam-additions.json").read_text())

    def test_certificate_settings_legacy(self):
        self.a["certificateSettings"] = dict(enabled=True, client="app-cert", gid=19001)
        self.build()
        self.assertNotIn("certificate-settings", (self.stage/"onboarding.properties").read_text())
        self.assertFalse((self.stage/"tokens-certificates.json").exists())

    def test_certificate_http_wait_during_renewal(self):
        from tools.cert_autorenew import manager, settings
        source = dict(host="onboarding:8443", address="192.0.2.1", token="unused", report=str(self.root))
        table = dict(inventory=dict(root=str(self.root), certificateSettings=source),
                     rows={"onboarding": dict(adapter="internal", files=[])})
        adapter = self.enterContext(patch.dict(manager.ADAPTERS, internal=unittest.mock.Mock()))["internal"]
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        self.enterContext(patch.object(settings.ssl, "create_default_context"))
        conn = self.enterContext(patch.object(settings.http.client, "HTTPSConnection")).return_value
        response = conn.getresponse.return_value
        response.read.return_value = b"{}"
        read = manager.expiry.read
        def synthetic(path):
            return b"fixture" if str(path) == "unused" else read(path)
        with patch.object(manager.expiry, "read", synthetic):
            for i, status in enumerate((503, 401, 403)):
                response.status = status
                manager.cycle(table, self.stage, "onboarding", initial=i == 0, now=1000+i)
                self.assertEqual(load(self.stage/"giornale.json")["download"], "in attesa")
        self.assertEqual(conn.request.call_count, 3)
        self.assertTrue(adapter.return_value.issue.called)
        self.assertTrue(adapter.return_value.verify.called)

    def test_certificate_download(self):
        from tools.cert_autorenew import manager, settings
        self.enterContext(patch.object(os, "fchown", create=True))
        public = self.root/"public"
        public.mkdir()
        inv = dict(root=str(self.root), certificateSettings=dict(host="example", address="192.0.2.1", token="unused",
                   report=str(public), gid=os.getgid() if hasattr(os, "getgid") else 1))
        table = dict(inventory=inv, rows={"ca": dict(adapter="watch", days=None, advance=None)})
        obj = dict(schema="ouf.certificate-settings.v1", author="OUF", date="2026-01-01T00:00:00Z",
                   defaults={}, rows={})
        report = public/"scadenze.json"
        with patch.object(manager.expiry, "observe", return_value={}), patch.object(
                settings, "download", side_effect=[obj, TimeoutError(), dict(obj, defaults={"hourUTC":25}),
                                                    PermissionError(), OSError(), obj]) as fetch:
            for i in range(6):
                result = manager.cycle(table, self.stage, now=1000+i)
                self.assertEqual(result, 0 if i in (0,5) else 75)
                self.assertEqual(fetch.call_count, i+1)
                self.assertEqual(load(self.stage/"certificate-settings.json"), obj)
                self.assertEqual(load(report)["settings"], "ok" if i in (0,5) else "in attesa")
                self.assertEqual(list(public.iterdir()), [report])
                if i == 0:
                    first = report.stat()
                if i == 1:
                    self.assertFalse(os.path.samestat(first, report.stat()))
                if os.name == "posix":
                    self.assertEqual(report.stat().st_mode & 0o777, 0o440)

        newer = dict(obj, date="2026-02-01T00:00:00Z", defaults={"hourUTC": 1})
        with patch.object(manager.expiry, "observe", return_value={}), patch.object(
                settings, "download", return_value=newer):
            with patch.object(manager, "save") as save:
                # Fail only the cache replacement. The journal must remain writable.
                from tools.cert_autorenew import adapters
                def write(path, value):
                    if path.name == "certificate-settings.json":
                        raise OSError("disk")
                    adapters.save(path, value)
                save.side_effect = write
                self.assertEqual(manager.cycle(table, self.stage, now=1010), 75)
                self.assertEqual(load(self.stage/"certificate-settings.json"), obj)
            self.assertEqual(manager.cycle(table, self.stage, now=1011), 0)
            self.assertEqual(load(self.stage/"certificate-settings.json"), newer)

    def test_gateway_local_metadata_and_unavailable_adapter(self):
        self.site["domain"] = "api.lab.test"
        urls = access.origins(self.site)
        body = dict(uri="/.well-known/oauth-protected-resource", methods=["GET"], labels={"ouf-exposure": "public"}, plugins={"mocking": {
            "response_example": access.oauth(urls["issuer"], urls["public"], self.a["humanScopes"])["gateway.publicMcpMetadataJson"]}})
        metadata = dict(kind="routes", id="public-mcp-oauth-protected-resource", body=body)
        adapter = dict(kind="routes", id="codelist-snapshot", body=dict(
            uri="/api/internal/v1/sources/codelist/snapshot", host=self.a["exchangeHost"],
            upstream=dict(nodes=[dict(host="non-configurato.invalid", port=8443)])))
        endpoint = access.verified(self.root, self.a["previousGateway"], {})["resources"][0]
        endpoint["body"]["host"] = self.site["domain"]
        endpoint["body"]["plugins"]["response-rewrite"]["headers"]["set"]["WWW-Authenticate"] = (
            access.oauth(urls["issuer"], urls["public"], self.a["humanScopes"])[access.CHALLENGE])
        bundle = dict(resources=[endpoint, metadata, adapter])
        with self.assertRaises(ValueError):
            access.transport(self.site, bundle)
        bundle["resources"].pop()
        projected = access.transport(self.site, bundle)
        access.check_upstream(projected["resources"][0]["body"]["upstream"])
        self.assertEqual(projected["resources"][1], metadata)
        self.assertEqual(endpoint["body"]["upstream"]["scheme"], "http")
        metadata["id"] = "elsewhere"
        with self.assertRaises(ValueError):
            access.transport(self.site, bundle)

    def test_ordinary_tls_inventory(self):
        from tools.cert_autorenew.table import generate
        site = self.site
        mounts, _ = access.spaces(site, {k: v[0] for k, v in d213.MODULES.items()})
        profiles = {k: dict(install={}, journal="/srv/new/journal", gate=dict(command=["java"]),
                            ci=row["ci"], readiness=d213.module_readiness(site, k)) for k, row in site["modules"].items()}
        generate(site, dict(mounts=mounts), access.inventory(site), self.stage, profiles,
                 dict(certFile=site["root"]+"/postgres-tls/server.crt"))
        table = load(self.stage/"tls.json")
        self.assertFalse(any(key.startswith("r3-") for key in table["rows"]))
        self.assertFalse(list(self.stage.glob("*r3*.service")))
        self.assertEqual(table["rows"]["semantic"]["adapter"], "internal")
        self.assertEqual(table["inventory"]["docker"]["semantic"]["journal"], profiles["semantic"]["journal"])

    def test_autorita_ouf(self):
        self.build()
        rows = load(self.stage/"tls.json")["rows"]
        for role in ("ca", "storage-ca"):
            with self.subTest(role=role):
                row = rows[role]
                self.assertNotEqual(row["adapter"], "watch")
                longest = max(r["days"] for r in rows.values() if role in r["depends"])
                self.assertLess(longest, row["overlapDays"])
                self.assertLess(row["overlapDays"], row["advance"])
                self.assertLess(row["advance"], row["days"])
        self.assertEqual(rows["iam"]["adapter"], "watch")

    def test_mcp_transport(self):
        batch = self.build()
        profile = batch["modules"]["mcp"]
        env = {r["name"]: r["value"] for r in profile["install"]["env"] if r["name"].startswith("MCP_SERVER_")}
        self.assertEqual(env, dict(MCP_SERVER_CA_FILE="/config/ca.pem", MCP_SERVER_CERT_FILE="/config/mcp.pem",
                                   MCP_SERVER_KEY_FILE="/config/mcp.key", MCP_SERVER_CLIENT_NAME=self.a["privateHost"]))
        self.assertEqual(profile["readiness"]["port"], 8081)
        self.assertNotIn("tls", profile["readiness"])
        table = load(self.stage/"tls.json")
        self.assertEqual(table["inventory"]["docker"]["mcp"]["gatewayPort"], 8080)
        self.assertEqual(table["inventory"]["docker"]["mcp"]["readiness"], profile["readiness"])
        config, = [b for b in profile["install"]["binds"] if b["target"] == "/config"]
        self.assertEqual(config["mode"], "dirRo")
        self.assertEqual(config["source"]+"/mcp.pem", table["rows"]["mcp"]["certificate"])
        from tools.site_profile import window
        member = window.module_member(self.root, "mcp", profile, dict(timeoutSeconds=2, budgetSeconds=120))
        self.assertEqual((member["readiness"]["address"], member["readiness"]["port"]), ("127.0.0.1", 8081))
        install = profile["install"]
        entries = install["env"]
        for entry in [r for r in entries if r["name"] in env]:
            for changes in ([], [entry, entry], [dict(entry, value=None)], [dict(entry, value="wrong.test")],
                            [dict(entry, name="MCP_SERVER_UNKNOWN")]):
                revised = [r for r in entries if r != entry] + changes
                with self.subTest(field=entry["name"]), patch.dict(install, env=revised), self.assertRaises(ValueError):
                    access.check_mcp_server(self.site, profile)
        with patch.dict(config, mode="rw"), self.assertRaises(ValueError):
            access.check_mcp_server(self.site, profile)
        for port in (0, 8080, 8081.0, "8081", 65536):
            with patch.dict(profile["readiness"], port=port), self.assertRaises(ValueError):
                access.check_mcp_server(self.site, profile)
        route = load(self.stage/"gateway.json")["resources"][0]["body"]
        self.assertEqual(route["upstream"]["scheme"], "https")
        self.assertEqual(route["upstream"]["upstream_host"], self.site["modules"]["mcp"]["container"])
        self.assertEqual(route["upstream"]["pass_host"], "rewrite")
        for field in ("scheme", "upstream_host", "pass_host"):
            bad = dict(route["upstream"])
            bad[field] = "http"
            with self.assertRaises(ValueError):
                access.check_upstream(bad)

    def test_mcp_local_port_reserved(self):
        self.a["statePort"] = 8081
        with self.assertRaisesRegex(ValueError, "Listener port"):
            self.build()

    def test_certificati(self):
        batch = self.build()
        table = load(self.stage/"tls.json")
        self.assertEqual(table["rows"]["mcp"]["verify"], "m8")
        self.assertEqual(table["inventory"]["docker"]["mcp"]["port"], self.a["statePort"])
        for module in ("onboarding", "udp", "ingestion", "mcp"):
            service = table["inventory"]["docker"][module]
            self.assertEqual(service["journal"], batch["modules"][module]["journal"])
            self.assertEqual(service["command"], batch["modules"][module]["gate"]["command"])
        for role in ("onboarding", "gateway", "m8", "postgres"):
            self.assertEqual(table["rows"][role]["reload"], f"ouf-tls@{role}.service")
        for client in ("mcp", "m8", "onboarding", "gateway"):
            self.assertTrue((self.stage/("prova-tls-"+client)).is_file())
        props = (self.stage/"onboarding.properties").read_text()
        for bundle in ("ingresso", "authorization"):
            self.assertIn(f"spring.ssl.bundle.pem.{bundle}.reload-on-update=true", props)
        self.assertEqual(table["schema"], "ouf.certificates.v1")
        self.assertIn("ouf-certificati.timer", batch["access"]["files"])
        self.assertEqual(table["rows"]["mcp"]["uri"], "spiffe://site-next/ouf/mcp")

    def test_processo_senza_riga(self):
        (self.stage/"finto.properties").write_text("spring.ssl.bundle.pem.x.keystore.certificate=file:/config/finto.pem")
        with self.assertRaisesRegex(ValueError, "finto.*riga.*finto"):
            self.build()

    def test_stable_profiles(self):
        from tools.cert_autorenew.identity import verified_identity, fingerprint
        vectors = Path(__file__).parent/"tls-identity"
        self.a["installationId"] = "banco.test"
        del self.a["pins"]
        for spec in self.a["certificates"].values():
            spec.pop("sha256", None)
        source = json.dumps(self.site, sort_keys=True)
        snapshots = []
        for label in ("primo", "rinnovato"):
            leaf = vectors/(label+".pem")
            self.stage = self.root/label
            self.stage.mkdir()
            batch = self.build()
            self.assertEqual(source, json.dumps(self.site, sort_keys=True))
            self.assertIn(verified_identity(leaf), (self.stage/"ingestion.properties").read_text())
            snapshots.append((json.dumps(batch, sort_keys=True).encode(),
                              {p.name: p.read_bytes() for p in self.stage.iterdir() if p.is_file()}))
        self.assertNotEqual(fingerprint(vectors/"primo.pem"), fingerprint(vectors/"rinnovato.pem"))
        self.assertEqual(*snapshots)

    def private_storage(self):
        storage = self.a["storage"]
        storage.update(previous={"absent": True}, subnet="192.0.3.0/24", ip="192.0.3.61", networkId="d"*64)
        storage["renewal"]["network"] = "new-s3"

    def test_from_empty_without_gateway_history(self):
        self.site["origin"] = {k:self.site["origin"][k] for k in ("image", "networkId")}
        del self.a["previousGateway"]
        self.private_storage()
        batch = self.build()
        for role, row in batch["modules"].items():
            expected = {"apps", "new-s3"} if role in ("onboarding", "udp") else {"apps"}
            self.assertEqual(row["networks"].keys(), expected)
        self.assertEqual(batch["recovery"]["services"]["storage"]["networkId"], "d"*64)
        self.assertEqual(load(self.stage/"storage.json")["previous"], {"absent": True})
        self.assertEqual(load(self.stage/"gateway-return.json"), {"resources":[]})
        self.assertTrue(all(row["restore"] is None for row in load(self.stage/"gateway-inverse.json")))
        self.assertNotIn("semanticR3", batch)
        self.assertIn("install", batch["modules"]["semantic"])

        self.assertEqual(batch["instance"]["databaseRoles"],
                         {name: [m["database"], m["role"]] for name, m in self.site["modules"].items()})
        self.assertNotIn("iamPostgres", load(self.stage/"tls.json")["inventory"])

    def test_storage_return(self):
        from test_site_generation import Generation, return_proof
        from tools.row_model_profiles import release
        self.site["origin"] = {k:self.site["origin"][k] for k in ("image", "networkId")}
        del self.a["previousGateway"]
        self.private_storage()
        with patch.object(self, "build", lambda: Generation.build(self)):
            batch = Generation.complete(self)
        observations = return_proof(batch, self.root)
        def verify():
            approved = dict(batchSha256=digest(batch), observations={k:digest(v) for k,v in observations.items()})
            release.separate_return(batch, approved, observations)
        verify()
        for role in ("onboarding", "udp"):
            ids = observations[role]["plan"]["preconditions"]["networks"]
            self.assertEqual(ids["new-s3"]["NetworkID"], "d"*64)
            with patch.dict(ids, {"new-s3":ids["apps"]}), self.assertRaisesRegex(ValueError, "piano"):
                verify()

    def test_managed_iam_from_empty(self):
        from tools.module_release import instance
        from tools.site_profile import keycloak
        self.site["origin"] = {k:self.site["origin"][k] for k in ("image", "networkId")}
        del self.a["previousGateway"]
        self.private_storage()
        self.a["iamKind"] = "keycloak-ouf"
        self.a["certificates"]["iam"] = dict(chain=self.site["root"]+"/ca.pem",
            certificate=self.site["root"]+"/iam/iam.pem", uid=1000)
        batch = self.build()
        plan = batch["instancePlan"]
        self.assertEqual(len(batch["databases"]), 5)
        self.assertEqual(plan["databaseRoles"]["iam"], [keycloak.DATABASE, keycloak.ROLE])
        init = instance.initialization(plan)
        self.assertNotIn("hostssl all all", init)
        self.assertIn('hostssl "ouf_iam" "ouf_keycloak" 192.0.2.13/32 scram-sha-256', init)
        self.assertEqual(init.count("/^ouf_read_"), 2)
        self.assertIn("host all all all reject", init)
        self.assertIn("local all postgres peer map=ouf_local", init)
        self.assertIn("ouf_local root postgres", init)
        self.assertIn("host all postgres all reject", init)
        self.assertIn("REVOKE ALL ON DATABASE postgres, template1, template0 FROM PUBLIC", init)
        self.assertTrue(load(self.stage/"tls.json")["inventory"]["iamPostgres"])
        self.assertEqual(set(plan["databaseRoles"]), set(batch["modules"]) | {"iam"})
        for pair in ([keycloak.DATABASE, "other"], ["other", keycloak.ROLE]):
            with self.assertRaisesRegex(d213.contract.Held, "INVALID_DATABASE_ROLES"):
                instance.hba_rules(dict(plan, databaseRoles=dict(plan["databaseRoles"], mcp=pair)))

    def test_storage_absence_incompatible_with_predecessors(self):
        self.a["storage"]["previous"] = {"absent": True}
        with self.assertRaisesRegex(ValueError, "predecessor"):
            self.build()

    def test_batch(self):
        batch = self.build()
        routes = load(self.stage/"rotte.json")["routes"]
        self.assertEqual(len(routes), 22)
        self.assertEqual({(r["producer"], r["recipient"], r["scope"]) for r in routes
                          if r["operation"] == "QUARANTINE"}, {
            ("ONBOARDING", "UDP", "ouf.udp.lot.onboarding.quarantine.read"),
            ("ONBOARDING", "INGESTION_RUNTIME", "ouf.ingestion.onboarding.quarantines.read")})
        m8 = load(self.stage/"m8.json")
        self.assertNotIn("rights", m8)
        self.assertEqual(m8["contract"], "ouf.analysis.batch.installation.v3")
        self.assertEqual(m8["timeoutSeconds"], 3)
        self.assertIn("gateway-return.json", batch["access"]["files"])
        self.assertEqual(load(self.stage/"gateway.json")["resources"][1]["body"]["upstream"]["scheme"], "https")
        for role in ("onboarding", "udp", "ingestion", "semantic"):
            ready = batch["modules"][role]["readiness"]
            self.assertEqual(ready["tls"]["serverName"], self.site["modules"][role]["container"])
        udp = batch["modules"]["udp"]["install"]
        self.assertEqual(udp["tmpfs"], [])
        self.assertIn(("/storage", "dirRo"), {(m["target"], m["mode"]) for m in udp["binds"]})
        self.assertFalse(any("client-secret=" in p.read_text() for p in self.stage.glob("*.properties")))

    def test_retry(self):
        self.a["observation"] = {"status": "RETRY"}
        with self.assertRaises(TimeoutError):
            self.build()

    def test_pin(self):
        self.a["pins"]["gateway"] = self.a["pins"]["m8"]
        with self.assertRaisesRegex(ValueError, "pin"):
            self.build()

    def test_bad_uid(self):
        self.a["storage"]["modules"]["ingestion"] = 1
        with self.assertRaisesRegex(ValueError, "UID"):
            self.build()

    def test_iam(self):
        args = ("keycloak-ouf", "issuer", {"issuer": "issuer", "facts": {}}, {"udp": "reader"},
                {"udp": {"read"}}, "aud", "tenant", "redirect")
        changes = plan.csv_additions(*args)["additions"]
        args[2]["facts"].update({r["path"]: r["value"] for r in changes})
        self.assertFalse(plan.csv_additions(*args)["additions"])
        args[2]["facts"]["client/reader/flow"] = "authorization_code"
        with self.assertRaises(plan.Invalid):
            plan.csv_additions(*args)


    def test_deadline(self):
        self.a["timeoutSeconds"] = 4
        with self.assertRaisesRegex(ValueError, "MCP deadline"):
            self.build()

    def test_missing_renewal(self):
        del self.a["certificates"]["m8"]
        with self.assertRaisesRegex(ValueError, "TLS coverage"):
            self.build()

    def test_cross_module_drift(self):
        with patch.object(access, "check", wraps=access.check) as checked:
            self.build()
        site, ctx, profiles, stage = checked.call_args.args
        for filename, field in (("rotte.json", "routes"), ("m8.json", "timeoutSeconds"),
                                ("tokens-ingestion.json", "files")):
            path = stage / filename
            raw = path.read_bytes()
            row = json.loads(raw)
            del row[field]
            path.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError, "drift"):
                access.check(site, ctx, profiles, stage)
            path.write_bytes(raw)
        props = stage / "udp.properties"
        props.write_bytes(props.read_bytes().replace(b"ouf.udp.execution.enabled=true\n", b""))
        for mount in profiles["udp"]["install"]["binds"]:
            if mount["target"] == d213.SPRING:
                mount["sha256"] = d213.sha(props.read_bytes())
        with self.assertRaisesRegex(ValueError, "properties drift"):
            access.check(site, ctx, profiles, stage)

    def test_quarantine_reserved(self):
        original = access.gateway
        def mixed(*args):
            resources = original(*args)
            for r in resources:
                if r["body"].get("uri", "").endswith("/operations/quarantines"):
                    r["body"]["labels"]["ouf-caller"] = "onboarding-or-udp"
            return resources
        with patch.object(access, "gateway", mixed), self.assertRaisesRegex(ValueError, "Quarant"):
            self.build()

    def test_missing_gateway_route(self):
        original = access.gateway
        def incomplete(*args):
            return [r for r in original(*args) if "lot-preflights" not in r["body"].get("uri", "")]
        with patch.object(access, "gateway", incomplete), self.assertRaisesRegex(ValueError, "control route"):
            self.build()

    def test_generation_isolated(self):
        self.a["storage"]["generation"] = "old"
        with self.assertRaisesRegex(ValueError, "SHARED"):
            self.build()

    def test_dir_ro(self):
        from tools.site_profile import consumers
        from tools.module_release import frame_spec
        mod = dict(uid=1, gid=1, module="gateway", binds=[dict(source="/srv/client", target="/storage", mode="dirRo")])
        spec = dict(generation={"mode": "new"}, install=dict(user="1:1", binds=mod["binds"],
                    env=[dict(name="AWS_SHARED_CREDENTIALS_FILE", value="/storage/credentials")]))
        with patch.object(frame_spec, "check_file_env", wraps=frame_spec.check_file_env) as checked:
            consumers._frame({}, mod, spec)
        mount, = checked.call_args.args[1]
        self.assertTrue(mount["ReadOnly"] and mount["BindOptions"]["NonRecursive"])
        mod["binds"][0]["mode"] = "ro"
        with self.assertRaises(consumers.Invalid):
            consumers._frame({}, mod, spec)


    def test_listener_mismatch(self):
        original = access.verified

        def changed(folder, params, computed):
            bundle = original(folder, params, computed)
            if computed:
                bundle["resources"][0]["body"]["upstream"]["nodes"][0]["port"] = 1
            return bundle

        with patch.object(access, "verified", changed), self.assertRaisesRegex(ValueError, "destination"):
            self.build()

    def test_private_grants(self):
        self.build()
        diff = load(self.stage / "iam-additions.json")["additions"]
        self.assertEqual(len(diff), len({r["path"] for r in diff}))
        self.assertTrue(all(r["action"] == "create" and r["reason"] for r in diff))
        identity = "client/" + self.a["clients"]["identity"] + "/"
        self.assertEqual({r["path"] for r in diff if r["path"].endswith("/view-users")}, {
            identity + "role/realm-management/view-users",
            identity + "scope-mapping/realm-management/view-users"})
        facts = {r["path"]:r["value"] for r in diff}
        self.assertIs(facts[identity + "fullScopeAllowed"], False)
        self.assertEqual(facts[identity + "claim/resource_access.realm-management.roles"],
                         "client-roles:realm-management")
        for role in access.CSV:
            job = load(self.stage / ("tokens-" + role + ".json"))
            for k, scope in job["files"].items():
                if k.startswith("csv/"):
                    if k.endswith(".csv-version"):
                        self.assertEqual((role, scope, k), ("onboarding", "ouf.udp.mapping.check",
                                                         "csv/ouf.udp.mapping.check.csv-version"))
                    else:
                        self.assertEqual(k, "csv/" + scope)
                    self.assertNotIn(" ", scope)

    def test_shared_scope_has_independent_renewals(self):
        from tools.site_profile import renew, renewal, renewal_state
        self.build()
        profile = load(self.stage/"tokens-onboarding.json")
        scope = "ouf.udp.mapping.check"
        pair = {k:v for k,v in profile["files"].items() if v == scope}
        paths = {r["tokenFile"] for r in load(self.stage/"rotte.json")["routes"] if r["scope"] == scope}
        self.assertEqual(paths, {"/tokens/onboarding/"+k for k in pair})
        self.assertEqual(len({renewal_state.record(profile, k) for k in pair}), 2)
        self.assertEqual(renew.token_directories(pair, []), ["csv"])
        for bad in ({renew.VERSION_FILE: scope}, {**pair, renew.VERSION_FILE:"other"},
                    {**pair, "csv/unexpected":scope}):
            with self.assertRaises(ValueError):
                renew.token_directories(bad, [])
        # One transient grant failure leaves both members eligible for the next cycle.
        profile["files"] = pair
        profile["credential"] = str(self.root/"clients/onboarding")
        with patch.object(renewal, "attempt", side_effect=[False, True, True, True]) as attempt:
            self.assertEqual(renewal.run_members(profile, None, None, None), 75)
            self.assertEqual(renewal.run_members(profile, None, None, None), 0)
            for member in pair:
                self.assertEqual(sum(call.args[1:3] == (member,scope) for call in attempt.call_args_list), 2)

    def test_token_directories_follow_properties_before_grants(self):
        from tools.site_profile import csv_config, renew
        original = csv_config.properties
        def extra(site, ctx, role):
            props = original(site, ctx, role)
            if role == "udp":
                props["ouf.udp.extra-token-directory"] = "/tokens/udp/extra"
            return props
        with patch.object(csv_config, "properties", side_effect=extra), \
                patch.object(access, "check", wraps=access.check) as checked:
            self.build()
        site, ctx, profiles, stage = checked.call_args.args
        for role, expected in (("ingestion", ["api", "csv"]), ("udp", ["csv", "extra"]),
                               ("onboarding", ["assessments", "csv"])):
            job = load(stage / f"tokens-{role}.json")
            self.assertEqual(job["directories"], expected)
            base = self.root / role
            def create(path, gid):
                self.assertEqual(gid, job["gid"])
                path.mkdir(exist_ok=True)
            with patch.object(renew, "directory", side_effect=create), \
                    patch.object(renew.ssl, "create_default_context", side_effect=StopIteration), \
                    patch("tools.site_profile.renewal.cycle", side_effect=lambda p, c, guard, prepare: prepare()):
                for _ in range(2):
                    with self.assertRaises(StopIteration):
                        renew.refresh(dict(job, directory=str(base)))
            self.assertEqual(sorted(p.name for p in base.iterdir()), expected)
        self.assertFalse((self.root/"ingestion/api").samefile(self.root/"ingestion/csv"))
        producer = ctx["producers"]["ingestion"]
        producer["directories"].remove("api")
        (stage/"tokens-ingestion.json").write_text(json.dumps(producer))
        with patch.object(csv_config, "properties", side_effect=extra), self.assertRaisesRegex(ValueError, "Token directory"):
            access.check(site, ctx, profiles, stage)

    def test_invalid_token_directory_rejected_before_io(self):
        from tools.site_profile import renew
        for bad in ("..", ".", "", "/absolute", "a/b", r"a\b", "policy"):
            with self.subTest(bad=bad), patch.object(renew, "directory") as create:
                with self.assertRaises(ValueError):
                    renew.refresh(dict(directory="/new/tokens/test", gid=42,
                                       directories=[bad], files={"policy":"read"}))
                create.assert_not_called()
        for member in ("csv/..", "csv/.", "csv/", "../other", "csv/nested/file", "/other"):
            with self.subTest(member=member), self.assertRaises(ValueError):
                renew.token_directories({member:member.removeprefix("csv/")}, [])

    def test_s3_jvm(self):
        batch = self.build()
        cfg = load(self.stage / "storage.json")
        for role in ("udp", "onboarding"):
            p = batch["modules"][role]
            client = cfg["renewal"]["clients"][role]
            self.assertEqual(client["siteCa"]["sha256"], self.site["files"]["ca.pem"])
            env = {r["name"]: r["value"] for r in p["install"]["env"]}
            opts = env["_JAVA_OPTIONS" if role == "udp" else "JDK_JAVA_OPTIONS"]
            self.assertEqual(opts, access.java_truststore("/storage/" + client["truststore"]))
            self.assertEqual(p["gate"]["command"][1], "-jar")

    def test_supervised_launcher_after_reexec(self):
        from tools.module_release import docker, frame, resilience, supervised_gate as gate
        image = dict(Env=["JAVA_HOME=/opt/java/openjdk", "JDK_JAVA_OPTIONS=" + resilience.EXIT])
        package = d213.contract.package

        def temurin(p, archive=None, **kw):
            facts = package(p, archive, **kw)
            if "image_defaults" in kw and p["ci"]["imageName"] in ("ouf-udp", "ouf-ingestion", "ouf-semantic"):
                kw["image_defaults"].update(image)
            return facts

        with patch.object(d213.contract, "package", temurin):
            modules = self.build()["modules"]
        parent, child = self.root/"42", self.root/"57"
        (parent/"task/42").mkdir(parents=True)
        (parent/"task/42/children").write_text("57")
        (parent/"status").write_text(f"SigCgt: {gate.TERM:x}\n")
        child.mkdir()
        doc = dict(State=dict(Pid=42, Running=True), Config=dict(Entrypoint=gate.ENTRY))

        def proc(*args):
            return parent if args == ("/proc", "42") else Path(*args)

        self.enterContext(patch.object(docker, "Path", side_effect=proc))
        for role in ("udp", "ingestion", "semantic", "onboarding", "mcp"):
            with self.subTest(role=role):
                p = modules[role]
                cmd = p["gate"]["command"]
                alpine = role in ("udp", "ingestion", "semantic")
                cfg = dict(Cmd=cmd, Env=[r["name"]+"="+r["value"] for r in p["install"]["env"]])
                resilience.launch(p, cfg, {})
                frame.merge_image(cfg, image if alpine else {})
                env = dict(s.split("=", 1) for s in cfg["Env"])
                # Model musl re-exec after JLI expanded the launcher options, before HotSpot.
                prefix = env["JDK_JAVA_OPTIONS"].split() if alpine else []
                if alpine:
                    self.assertEqual(cmd, ["/opt/java/openjdk/bin/java", "-jar", "/app/" + d213.MODULES[role][3]])
                    self.assertEqual(load(self.stage/"tls.json")["inventory"]["docker"][role]["command"], cmd)
                    self.assertIn(resilience.EXIT, env["JAVA_TOOL_OPTIONS"])
                if role == "mcp":
                    self.assertEqual(cmd, ["/usr/local/bin/ouf-mcp", "server"])
                    self.assertNotIn("JAVA_TOOL_OPTIONS", env)
                (parent/"cmdline").write_bytes(gate.command_line(gate.ENTRY + cmd))
                (child/"cmdline").write_bytes(gate.command_line([cmd[0], *prefix, *cmd[1:]]))
                rt = docker.Docker(p)
                with patch.object(os, "readlink", return_value=cmd[0]):
                    self.assertTrue(rt.process(doc, gated=False))
                    (child/"cmdline").write_bytes(gate.command_line([cmd[0], "-Dextra", *cmd[1:]]))
                    self.assertFalse(rt.process(doc, gated=False))

    def test_renewal_claims(self):
        import base64
        from tools.site_profile import renew
        profile = dict(client="worker", tenant="site", issuer="https://issuer.example", audience="gateway", interval=45)
        claims = dict(azp="worker", aud="gateway", sub="subject", tenant_id="site", ouf_actor_type="SERVICE",
                      iss=profile["issuer"], exp=200, scope="read")
        def verify(**changes):
            data = base64.urlsafe_b64encode(json.dumps(claims | changes).encode()).decode()
            renew.check_claims("test."+data+".synthetic", profile, "read", 100)
        verify()
        for bad in (dict(cnf={"x5t#S256": "bound"}), dict(azp="other"), dict(scope="read write"), dict(tenant_id="other"), dict(source_id="source"),
                    dict(exp=101), dict(aud="other"), dict(iss="http://issuer.example")):
            with self.assertRaises(ValueError):
                verify(**bad)

    def test_units_and_identity(self):
        batch = self.build()
        rows = load(self.stage/"tls.json")["rows"]
        self.assertEqual(rows["gateway"]["names"], ["private.example", "exchange.example"])
        self.assertEqual(rows["postgres"]["usage"], ["server"])
        self.assertEqual(rows["public"]["adapter"], "watch")
        self.assertTrue(all(rows[k]["days"] == 90 for k in self.a["pins"]))
        self.assertIn("ssl_cert_file=/run/postgres-tls/server.crt", batch["instancePlan"]["settings"])
        unit = (self.stage/"ouf-certificati@.service").read_text()
        self.assertIn("DynamicUser=yes", unit)
        self.assertIn("PrivateNetwork=yes", unit)
        self.assertNotIn("ReadWritePaths=/run/docker.sock", unit)
        self.assertNotIn("ouf-storage-new.timer", batch["access"]["files"])
        self.assertIn("InaccessiblePaths=", (self.stage/"ouf-certificati.service").read_text())
        manager = (self.stage/"ouf-certificati.service").read_text().split("InaccessiblePaths=")[1].splitlines()[0]
        self.assertNotIn("-/etc/ouf/r3-cert-renewal", manager.split())
        self.assertIn("-/etc/ouf/r3-cert-renewal/issuer.key", manager.split())
        for name in ("ouf-certificati", "ouf-certificati@", "ouf-autorita", "ouf-fiducia",
                     "ouf-tls@", "ouf-prova-tls@", "ouf-certificati-storage"):
            unit = (self.stage/(name+".service")).read_text()
            if name != "ouf-certificati-storage":
                self.assertIn("-"+self.a["storage"]["root"]+"/work", unit)
            self.assertIn("-/var/lib/ouf-r3-cert-renewal/private", unit)
        self.assertIn(self.a["pins"]["gateway"], (self.stage/"rotte.json").read_text())

    def test_coverage(self):
        from tools.cert_autorenew.table import coverage
        self.build()
        rows = load(self.stage/"tls.json")["rows"]
        for process, value in (("apisix", {"ssl": {"cert": "/other/one"}}),
                               ("pg", {"ssl_key_file": "/other/two"}),
                               ("iam", {"TLS_CA_FILE": "/other/three"}),
                               ("storage", {"truststore": "undeclared.p12"}),
                               ("java", {"JDK_JAVA_OPTIONS": "-Djavax.net.ssl.trustStore=/other/four"})):
            with self.subTest(process=process), self.assertRaisesRegex(ValueError, process+".*riga"):
                coverage(rows, self.site, {process: value})

    def test_external_iam_rejects_managed_binding(self):
        self.a["certificates"]["iam"] = dict(chain=self.site["root"]+"/ca.pem",
            certificate=self.site["root"]+"/iam/iam.pem", uid=1234)
        with self.assertRaisesRegex(ValueError, "IAM esterno con binding locale"):
            self.build()

    def test_managed_iam(self):
        self.a["iamKind"] = "keycloak-ouf"
        self.a["certificates"]["iam"] = dict(chain=self.site["root"]+"/ca.pem",
            certificate=self.site["root"]+"/iam/iam.pem", uid=1234)
        self.build()
        self.assertEqual(load(self.stage/"tls.json")["rows"]["iam"]["adapter"], "internal")

    def test_extra_row(self):
        self.a["certificates"]["altro"] = dict(certificate=self.site["root"]+"/altro/altro.pem",
            chain=self.site["root"]+"/ca.pem", names=["altro.example"], uid=2304)
        self.build()
        self.assertEqual(load(self.stage/"tls.json")["rows"]["altro"]["adapter"], "internal")

    def test_cli_retry(self):
        self.a["observation"] = {"status": "RETRY"}
        source = self.root / "site.json"
        source.write_text(json.dumps(self.site))
        self.assertEqual(d213.main([str(source), str(self.root/"out")]), 75)
        self.assertFalse((self.root/"out").exists())


@unittest.skipUnless("OUF_SQL_DIRECTORIES" in os.environ and "OUF_GATEWAY_CHECKOUT" in os.environ,
                     "requires the five SQL inventories and Gateway contract")
class SiteInventories(unittest.TestCase):
    def test_inventories(self):
        checkout = Path(os.environ["OUF_GATEWAY_CHECKOUT"])
        matrix = load(checkout / "contracts/ouf.codelist-exchange.v1/routes.json")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            site = synthetic(folder, matrix, json.loads(os.environ["OUF_SQL_DIRECTORIES"]))
            source = folder / "site.json"
            source.write_text(json.dumps(site))
            dest = folder / "result"
            self.assertEqual(d213.main(["--require-access", str(source), str(dest)]), 0)
            batch = load(dest / "d213.json")
            for name, (_, _, count, last) in d213.JAVA.items():
                history = batch["inventories"][name]["history"]
                self.assertEqual((len(history),history[-1]["version"]),(count,last),name)
            self.assertIn(len(batch["inventories"]["mcp"]["history"]),d213.bootstrap.MCP_INVENTORIES)
            self.assertEqual(len(load(dest/"rotte.json")["routes"]), 22)
