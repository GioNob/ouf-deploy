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

from test_site_generation import example, script
from tools.site_profile import access, d213
from tools.module_release.contract import digest
from tools.iam_profile import plan
from tools.row_model_profiles import load, ROOT

sys.path.insert(0, str(ROOT / "tests/integration"))
from seaweed_generation import fixture, inventory
sys.path.pop(0)


def package(folder, routes, revision, pins=()):
    ci = dict(repository="GioNob/ouf-api-gateway", sourceCommit=revision*40, runId=1, workflow="ci.yml",
              pullRequest=1, artifactId=1, runAttempt=1)
    source = dict(sourceRepository=ci["repository"], sourceCommit=ci["sourceCommit"],
                  placeholders=[], resourcesSha256=digest(routes), retiredSha256=digest([]))
    bundle = dict(source, schema="ouf.gateway-release-bundle.v3", resources=routes, retired=[])
    source["placeholders"] = sorted("gateway.rowModel.clientCertSha256." + role for role in pins)
    bundle["placeholders"] = [dict(name=name, type="string") for name in source["placeholders"]]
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


def synthetic(folder, matrix=None, directories=None):
    site = example(folder, directories)
    site["secrets"] = list(d213.ACCESS_SECRETS)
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
    clients["mcp"] = site["client"]
    pins = {k: digest(k) for k in (*access.CSV, "semantic", "gateway", "m8", "mcp")}
    data = load(ROOT / "profiles/row-model/open-data-settings.example.json")["openData"]
    data.update(tenant=site["tenant"], publicOrigin="https://"+site["domain"], stableRowIds=True)
    data["switches"] = dict.fromkeys(data["switches"], True)
    a = site["access"] = dict(storage=cfg, clients=clients, pins=pins, privateHost="private.example",
        exchangeHost="exchange.example", privatePort=8443, m8Ip="10.0.1.4", m8Port=9443, m8Host="batch.example",
        statePort=8444, timeoutSeconds=3, installationId="site-next", catalogHash="sha256:"+digest("tables"),
        eligibleFrom="2026-01-01T00:00:00Z", policyUntil="2099-01-01T00:00:00Z", schemaVersion="s1", policyVersion="p1",
        control=dict(container="control", port=8081), openData=data, reviewOffice="data", operatorRole="operator",
        owner="office", renewSeconds=45, warningDays=30, iamKind="existing-iam", humanScopes=["mcp.connect"])
    a.update(m8Uid=11234, storeSourceSha256=access.STORE_SOURCE)
    a["codeRoot"] = "/srv/deploy"
    a["certificates"] = {k: dict(certificate="/cert/"+k+".pem", chain="/cert/chain.pem", sha256=digest(k),
                                  renewalUnit="renew-"+k+".service") for k in (*pins, "iam", "public", "postgres", "storage")}
    urls = access.origins(site)
    a["observation"] = dict(issuer=urls["issuer"], facts={"client/app-human/flow": "authorization_code"})
    rows = []

    def route(host, uri, labels=None, scopes=None):
        role = ("mcp" if uri == "/mcp" else "udp" if "/udp/" in uri or uri.startswith("/opendata/") else
                "ingestion" if "/ingestion/" in uri else "semantic" if "/semantic/" in uri else "onboarding")
        dest = site["modules"][role]
        upstream = dict(scheme="http", nodes=[dict(host=dest["container"], port=dest["port"], weight=1)])
        rows.append(dict(kind="routes", id=f"test-{len(rows):03}", body=dict(host=host, uri=uri, labels=labels or {}, upstream=upstream,
                         plugins={"openid-connect": {"required_scopes": scopes or []}})))

    route(site["domain"], "/mcp")
    rows[0]["body"]["plugins"]["serverless-post-function"] = {"functions": ["ouf-analysis-batch-start-v2. tableMandate"]}
    route(site["domain"], "/trusted-human/managed-files/")
    route(site["domain"], data["path"]+"/*", {"ouf-file-stem": access.open_data_settings(data)["fileStem"]})
    for entry in access.controls(site, urls)["routes"]:
        for key in ("url", "lookupUrl"):
            if key in entry:
                route(a["privateHost"], entry[key].removeprefix(urls["private"]),
                      {"ouf-caller": entry["producer"].lower()}, [entry["scope"]])
    if not matrix:
        names = "CATALOG VERIFY FIRST_LOT MANDATE READ SNAPSHOT PROBE_MANDATE PROBE_READ PROBE_SNAPSHOT MANIFEST_I ARTIFACT_I_receipt RECHECK"
        matrix = dict(routes={k: dict(method="POST", path="/api/"+k, scope="scope."+k,
                       **{"from": "O" if i < 3 else "U" if k == "RECHECK" else "I"})
                       for i, k in enumerate(names.split())})
    for r in matrix["routes"].values():
        route(a["exchangeHost"], r["path"])
    a["exchangeSha256"] = digest(matrix)
    (folder / (digest(matrix)+".json")).write_text(json.dumps(matrix))
    a["gateway"] = package(folder, rows, "a")
    a["previousGateway"] = package(folder, rows[:1], "b")
    return site


class Access(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(d213.bootstrap, "MCP_INVENTORY", hashlib.sha256(
            b"".join(hashlib.sha256(script(i)).digest() for i in range(1, 39))).hexdigest()))
        self.site = synthetic(self.root)
        self.a = self.site["access"]
        self.stage = self.root / "stage"
        self.stage.mkdir()

    def build(self):
        return d213.build(self.site, self.root, self.stage)

    def test_gateway_local_metadata_and_unavailable_adapter(self):
        self.site["domain"] = "api.lab.test"
        urls = access.origins(self.site)
        body = dict(uri="/.well-known/oauth-protected-resource", plugins={"mocking": {
            "response_example": access.oauth(urls["issuer"], urls["public"])["gateway.publicMcpMetadataJson"]}})
        metadata = dict(kind="routes", id="public-mcp-oauth-protected-resource", body=body)
        adapter = dict(kind="routes", id="codelist-snapshot", body=dict(
            uri="/api/internal/v1/sources/codelist/snapshot", host=self.a["exchangeHost"],
            upstream=dict(nodes=[dict(host="non-configurato.invalid", port=8443)])))
        bundle = dict(resources=[metadata, adapter])
        self.assertEqual(access.transport(self.site, bundle)["resources"][1]["body"]["status"], 0)
        metadata["id"] = "elsewhere"
        with self.assertRaises(ValueError):
            access.transport(self.site, bundle)

    def test_batch(self):
        batch = self.build()
        self.assertEqual(len(load(self.stage/"rotte.json")["routes"]), 16)
        m8 = load(self.stage/"m8.json")
        self.assertNotIn("rights", m8)
        self.assertEqual(m8["contract"], "ouf.analysis.batch.installation.v3")
        self.assertEqual(m8["timeoutSeconds"], 3)
        self.assertIn("gateway-return.json", batch["access"]["files"])
        self.assertEqual(load(self.stage/"gateway.json")["resources"][1]["body"]["upstream"]["scheme"], "https")
        for role in ("onboarding", "udp", "ingestion"):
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

    def test_missing_gateway_route(self):
        original = access.gateway
        def incomplete(*args):
            return [r for r in original(*args) if "lot-preflights" not in r["body"]["uri"]]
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
        self.assertEqual(sum(r["path"].endswith("/view-users") for r in diff), 1)
        for role in access.CSV:
            job = load(self.stage / ("tokens-" + role + ".json"))
            for k, scope in job["files"].items():
                if k.startswith("csv/"):
                    self.assertEqual(k, "csv/" + scope)
                    self.assertNotIn(" ", scope)

    def test_s3_jvm(self):
        batch = self.build()
        cfg = load(self.stage / "storage.json")
        for role in ("udp", "onboarding"):
            p = batch["modules"][role]
            client = cfg["renewal"]["clients"][role]
            self.assertEqual(client["siteCa"]["sha256"], self.site["files"]["ca.pem"])
            opts = next(r["value"] for r in p["install"]["env"] if r["name"] == "JDK_JAVA_OPTIONS")
            self.assertIn("trustStore=/storage/" + client["truststore"], opts)
            self.assertEqual(p["gate"]["command"][1], "-jar")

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
        for bad in (dict(azp="other"), dict(scope="read write"), dict(tenant_id="other"), dict(source_id="source"),
                    dict(exp=101), dict(aud="other"), dict(iss="http://issuer.example")):
            with self.assertRaises(ValueError):
                verify(**bad)

    def test_storage_renewal_unit(self):
        cfg = self.a["storage"]
        batch = self.build()
        unit = "ouf-storage-" + cfg["generation"]
        for suffix in (".service", ".timer"):
            self.assertIn(unit + suffix, batch["access"]["files"])
        service = (self.stage / (unit + ".service")).read_text()
        self.assertIn("/tools/storage/generation.py renew " + cfg["root"] + "\n", service)
        self.assertNotIn("storage", load(self.stage / "tls.json")["certificates"])

    def test_initial_lifetime(self):
        self.a["initialCertificateDays"] = 150
        self.build()
        tls = load(self.stage / "tls.json")
        self.assertEqual(set(tls["initial"]), set(self.a["pins"]))
        self.assertEqual(tls["initial"]["gateway"][:2], ["--initial-days", "150"])
        self.assertEqual(tls["inventory"]["policyUntil"], self.a["policyUntil"])
        self.assertIn("StateDirectory=ouf-new-tls", (self.stage / "ouf-new-tls.service").read_text())

    def test_internal_issuer(self):
        for role in (*self.a["pins"], "postgres"):
            self.a["certificates"][role]["renewalUnit"] = "ouf-new-issue-" + role + ".service"
        self.build()
        for role in (*self.a["pins"], "postgres"):
            unit = (self.stage / ("ouf-new-issue-" + role + ".service")).read_text()
            self.assertIn("DynamicUser=yes", unit)
            self.assertIn("PrivateNetwork=yes", unit)
            self.assertIn(self.site["files"]["ca.pem"], unit)
            self.assertIn(self.a["certificates"][role]["sha256"], unit)
            self.assertNotIn("docker.sock", unit)
        gateway = (self.stage / "ouf-new-issue-gateway.service").read_text()
        self.assertIn("private.example exchange.example", gateway)

    def test_gateway_requires_client_and_both_server_names(self):
        from tools.site_profile import renew
        from unittest.mock import Mock
        leaf = self.root / "public.pem"
        leaf.write_bytes(b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n")
        with patch.object(renew.subprocess, "run", return_value=Mock(returncode=0)) as run:
            self.assertEqual(renew.candidate_pin(self.site, self.root, "gateway", leaf), d213.sha(b"a"))
            self.assertEqual([cmd.args[0][-1] for cmd in run.call_args_list[1:]],
                             ["sslclient", "private.example", "exchange.example"])
        with patch.object(renew.subprocess, "run", side_effect=[Mock(returncode=0), Mock(returncode=1)]):
            with self.assertRaisesRegex(ValueError, "rejected"):
                renew.candidate_pin(self.site, self.root, "gateway", leaf)

    def test_next_tls(self):
        from tools.site_profile import renew
        with zipfile.ZipFile(self.root / (self.a["gateway"]["ci"]["zipSha256"] + ".zip")) as archive:
            routes = json.loads(archive.read("bundle.json"))["resources"]
        roles = ("mcp", "authorization", "ingestion")
        for role in roles:
            routes[-1]["body"]["labels"]["ouf-" + role + "-cert"] = {
                "$installation": "gateway.rowModel.clientCertSha256." + role}
        self.a["gateway"] = package(self.root, routes, "c", roles)
        source = self.root / "site.json"
        source.write_text(json.dumps(self.site))
        dest = self.root / "rotation"
        args = [str(source), str(dest)]
        for role in ("gateway", "m8", "mcp", "authorization", "ingestion"):
            args.extend(["--next-tls", role, str(self.root / role), digest("new-" + role)])
        with patch.object(renew, "candidate_pin", side_effect=lambda site, folder, role, path: digest("new-" + role)):
            self.assertEqual(d213.main(args[:-1] + ["0"*64]), 2)
            self.assertFalse(dest.exists())
            self.assertEqual(d213.main(args), 0)
        self.assertEqual(load(source)["access"]["pins"], self.a["pins"])
        inverse, = load(dest/"gateway-inverse.json")
        for role in roles:
            self.assertEqual(inverse["restore"]["labels"]["ouf-" + role + "-cert"], digest(role))
            self.assertEqual(inverse["expected"]["labels"]["ouf-" + role + "-cert"], digest("new-" + role))
        self.assertIn(digest("new-gateway"), (dest/"rotte.json").read_text())
        self.assertIn(digest("new-m8"), (dest/"onboarding.properties").read_text())
        self.assertIn(digest("new-m8"), (dest/"mcp.json").read_text())
        self.assertIn(digest("new-ingestion"), (dest/"ingestion.properties").read_text())
        for role, key in (("mcp", "mcpCertSha256"), ("authorization", "humanRelayCertSha256")):
            self.assertEqual(load(dest/"m8.json")["listen"][key], digest("new-" + role))
            self.assertEqual(load(dest/"tls.json")["certificates"][role]["sha256"], digest("new-" + role))

    def test_tls_readback(self):
        from tools.site_profile import renew
        from unittest.mock import Mock
        profile = dict(warningDays=10, certificates={"m8": self.a["certificates"]["m8"]})
        for leaves, expected in (([b'other'], 2), ([b'"m8"', b'other'], 2), ([b'"m8"', b'"m8"'], 75)):
            with self.subTest(leaves=leaves), patch.object(Path, "read_text", return_value="synthetic"), \
                    patch.object(renew.ssl, "PEM_cert_to_DER_cert", side_effect=leaves), \
                    patch.object(renew.subprocess, "run", side_effect=lambda cmd, **kw:
                                 Mock(returncode=int("-checkend" in cmd))) as run:
                self.assertEqual(renew.certificates(profile), expected)
                self.assertEqual(sum(call.args[0][0] == "systemctl" for call in run.call_args_list), len(leaves)-1)

    def test_tls_warning(self):
        from tools.site_profile import renew
        profile = dict(warningDays=10, certificates={"m8": self.a["certificates"]["m8"]})
        from unittest.mock import Mock
        with patch.object(Path, "read_text", return_value="synthetic"), \
                patch.object(renew.ssl, "PEM_cert_to_DER_cert", return_value=b'"m8"'), \
                patch.object(renew.subprocess, "run", side_effect=[Mock(returncode=1), Mock(returncode=1),
                                                                 Mock(returncode=0)]) as run:
            self.assertEqual(renew.certificates(profile), 75)
        self.assertEqual(run.call_args_list[1].args[0], ("systemctl", "start", "renew-m8.service"))

    def test_tls_issuer_outcome(self):
        from tools.site_profile import renew
        from unittest.mock import Mock
        profile = dict(warningDays=10, certificates={"m8": dict(self.a["certificates"]["m8"],
                       renewalUnit="ouf-new-issue-m8.service")}, issuers=["m8"])
        for code, result in ((2, 2), (75, 75), (0, 2)):
            with self.subTest(code=code), patch.object(Path, "read_text", return_value="synthetic"), \
                    patch.object(renew.ssl, "PEM_cert_to_DER_cert", return_value=b'"m8"'), \
                    patch.object(renew.subprocess, "run", side_effect=[Mock(returncode=1),
                        Mock(returncode=int(code != 0)), Mock(returncode=0, stdout=str(code).encode())]):
                self.assertEqual(renew.certificates(profile), result)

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
            self.assertEqual(sum(len(x["history"]) for x in batch["inventories"].values()), 337)
            self.assertEqual(len(load(dest/"rotte.json")["routes"]), 16)
