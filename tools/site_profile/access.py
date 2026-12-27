"""D-213 offline access projection. Inputs are public contracts and references only."""
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import copy
import hashlib
import json
import re
import sys
from urllib.parse import urlsplit

from tools.analysis_mandate_deploy import profile as mandate
from tools.analysis_mandate_deploy.fresh import STORE_SOURCE
from tools.iam_profile import plan
from tools.module_release import contract, frame_spec
from tools.row_model_profiles import channels, load, require, fields
from .generate import _publisher, _write
from .schema import open_data_settings
from .projections import _open_data_projection

SERVICES = {"ouf-mcp-server": "mcp", "mcp-operational-aggregate": "mcp", "ouf-onboarding": "onboarding",
            "ouf-semantic-registry": "semantic", "ouf-ingestion-runtime": "ingestion",
            "ingestion-acquisition-reader": "ingestion", "ouf-udp-object-resolution": "udp",
            "udp-acquisition-reader": "udp", "ouf-gateway-control-plane": "control"}
CSV = ("onboarding", "authorization", "ingestion", "udp")
CALLERS = dict(M="mcp", S="semantic", O="onboarding", I="ingestion", U="udp")
BASE = "ouf.onboarding.configuration.read ouf.semantic.read"
POLICY = "authorization.bundle.read"


def origins(site):
    a = site["access"]
    issuer = "https://" + site["iamHost"] + ("" if site["iamPort"] == 443 else ":" + str(site["iamPort"]))
    public = "https://" + site["domain"] + ("" if site["gatewayPort"] == 443 else ":" + str(site["gatewayPort"]))
    return dict(issuer=issuer + "/realms/" + site["realm"], public=public,
                private=f"https://{a['privateHost']}:{a['privatePort']}",
                exchange=f"https://{a['exchangeHost']}:{a['privatePort']}",
                m8=f"https://{a['m8Host']}:{a['m8Port']}")


def gateway_values(site, urls, data):
    a = site["access"]
    c = a["clients"]
    values = {"installationId": a["installationId"], "gateway.issuerUrl": urls["issuer"],
              "gateway.requiredAudience": site["audience"], "gateway.publicApiHost": site["domain"],
              "gateway.sourceApi.internalHost": a["privateHost"], "gateway.rowModel.exchangeHost": a["exchangeHost"],
              "gateway.oidcClientSecretRef": "$ENV://OIDC_SECRET", "iam.thsClientId": c["ths"],
              "caddy.oidcDiscoveryUrl": urls["issuer"] + "/.well-known/openid-configuration"}
    for role in (*CSV, "semantic", "mcp"):
        values["gateway.rowModel.clientCertSha256." + role] = a["pins"][role]
        values["iam.workloadClients." + ("mcpServer" if role == "mcp" else role)] = c[role]
    values["iam.workloadClients.sourceOnboarding"] = c["onboarding"]
    for service, role in SERVICES.items():
        row = a["control"] if role == "control" else site["modules"][role]
        values["services.bindings." + service] = row["container"]
        values["services.ports." + service] = row["port"]
    for key, value in data["bindings"]["gateway.rateLimits.openData"].items():
        values["gateway.rateLimits.openData." + key] = value
    values["gateway.rowModel.semanticOriginUrl"] = peer(site, "semantic")
    return values | oauth(urls["issuer"], urls["public"])


def oauth(issuer, public):
    # RFC 9728, checked against release_family_public_mcp.oauth_profile_values in the integration test.
    metadata = dict(authorization_servers=[issuer], bearer_methods_supported=["header"],
                    resource=public+"/mcp", resource_name="OUF MCP Server", scopes_supported=["mcp.connect"])
    return {"gateway.publicMcpMetadataJson": json.dumps(metadata, sort_keys=True, separators=(",", ":")),
            "gateway.publicMcpChallenge": 'Bearer resource_metadata="' + public +
            '/.well-known/oauth-protected-resource", scope="mcp.connect"'}


def peer(site, module):
    row = site["modules"][module]
    return f"https://{row['container']}:{row['port']}"


def verified(folder, candidate, computed):
    # The executor also runs as a standalone Linux script with these two import roots.
    tools = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(tools / "privileged_executor"), str(tools)]
    try:
        import gateway_bundle
    finally:
        del sys.path[:2]
    fields(candidate, "ci values")
    ci, values = candidate["ci"], candidate["values"]
    if not computed and "gateway.publicMcpMetadataJson" in values:
        metadata = json.loads(values["gateway.publicMcpMetadataJson"])
        computed = oauth(values["gateway.issuerUrl"], metadata["resource"].removesuffix("/mcp"))
        require(computed.pop("gateway.publicMcpMetadataJson") == values["gateway.publicMcpMetadataJson"],
                "Previous MCP metadata")
    _publisher(ci, "$.access.gateway.ci")
    require(ci["repository"] == "GioNob/ouf-api-gateway" and not values.keys() & computed.keys(),
            "Gateway source or binding override")
    for key, value in values.items():
        require(isinstance(value, (str, int)) and not re.search(r"[\r\n]", str(value)), "Gateway value")
        if key == "gateway.oidcClientSecretRef":
            require(re.fullmatch(r"\$ENV://[A-Z][A-Z_0-9]+", str(value)), "OIDC reference")
        if "secret" in key.lower() or key.endswith("KeyEnv"):
            require(re.fullmatch(r"(?:\$ENV://)?[A-Z][A-Z_0-9]+", str(value)), "Gateway reference")
    path = folder / (ci["zipSha256"] + ".zip")
    require(not path.is_symlink() and path.stat().st_size <= gateway_bundle.LIMIT, "Gateway ZIP")
    try:
        return gateway_bundle.verify(path.read_bytes(), ci, values | computed)
    except gateway_bundle.Held:
        raise ValueError("Gateway bundle rejected") from None


def transport(site, bundle):
    """Project the listener transport separately from the verified publisher bytes."""
    projected = copy.deepcopy(bundle)
    destinations = {(row["container"], row["port"]): name for name, row in site["modules"].items()}
    ctrl = site["access"]["control"]
    require((ctrl["container"], ctrl["port"]) not in destinations, "Control and module listener collision")
    destinations[ctrl["container"], ctrl["port"]] = "control"
    for r in projected["resources"]:
        if r["kind"] != "routes":
            continue
        body = r["body"]
        if "upstream" not in body:
            urls = origins(site)
            require(r["id"] == "public-mcp-oauth-protected-resource"
                    and body.get("uri") == "/.well-known/oauth-protected-resource"
                    and body.get("host", site["domain"]) == site["domain"]
                    and body.get("plugins", {}).get("mocking", {}).get("response_example")
                    == oauth(urls["issuer"], urls["public"])["gateway.publicMcpMetadataJson"],
                    "Gateway local response")
            continue
        upstream = body["upstream"]
        node, = upstream["nodes"]
        if (node["host"], node["port"]) == ("non-configurato.invalid", 8443):
            # The CSV lab has no Source API. Keep these two explicit reservations disabled.
            paths = {"codelist-probe-snapshot": "probe", "codelist-snapshot": "snapshot"}
            require(site["domain"].endswith(".test") and r["id"] in paths
                    and body.get("host") == site["access"]["exchangeHost"]
                    and body.get("uri") == "/api/internal/v1/sources/codelist/" + paths[r["id"]],
                    "Gateway disabled adapter")
            body["status"] = 0
            continue
        owner = destinations.get((node["host"], node["port"]))
        require(owner and upstream.get("scheme", "http") in ("http", "https"), "Gateway destination")
        path = body.get("uri", "")
        require(path != "/mcp" or owner == "mcp", "MCP destination")
        for prefix, target in (("/api/internal/v1/udp/", "udp"),
                               ("/api/internal/v1/ingestion/", "ingestion"),
                               ("/api/internal/v1/semantic/", "semantic")):
            require(not path.startswith(prefix) or owner == target, "Gateway route owner")
        if owner in ("onboarding", "udp", "ingestion", "semantic"):
            # Spring has a single TLS listener. Do not send legacy cleartext to its port.
            upstream.update(scheme="https", pass_host="rewrite", upstream_host=node["host"])
    return projected


def gateway(site, folder, staging, urls, data, previous=None):
    a = site["access"]
    if previous is None:
        before = verified(folder, a["previousGateway"], {})
    else:
        before = previous["gateway"]
    materialized = verified(folder, a["gateway"], gateway_values(site, urls, data))
    _write(staging / "gateway-materialized.json", materialized)
    after = transport(site, materialized)
    if previous is None:
        require(before != after, "Gateway generation unchanged")
    else:
        for role in (*CSV, "semantic", "mcp"):
            pin = a["pins"][role]
            if previous["pins"][role] != pin:
                label = "ouf-" + role + "-cert"
                for bundle, expected in ((before, previous["pins"][role]), (after, pin)):
                    require({r["body"]["labels"][label] for r in bundle["resources"]
                             if label in r["body"].get("labels", {})} == {expected}, "Gateway TLS binding")

    def keyed(bundle):
        return {(r["kind"], r["id"]): r["body"] for r in bundle["resources"]}

    old, new = keyed(before), keyed(after)
    inverse = [dict(kind=k[0], id=k[1], expected=new.get(k), restore=old.get(k))
               for k in sorted(old.keys() | new.keys(), reverse=True) if old.get(k) != new.get(k)]
    require(inverse or previous is not None, "Gateway unchanged")
    _write(staging / "gateway-inverse.json", inverse)
    # Keep retired resources and the entire previous projection for the inverse operation.
    _write(staging / "gateway-return.json", before)
    _write(staging / "gateway.json", after)
    return after["resources"]


def route_index(resources, site, data):
    a = site["access"]
    by_path = defaultdict(set)
    public = set()
    proof = False
    for r in resources:
        if r["kind"] != "routes":
            continue
        body = r["body"]
        labels = body.get("labels", {})
        path = body.get("uri", "")
        require("ouf-csv-version" not in labels and "/csv-version/" not in path, "CSV version enabled")
        if path == "/mcp":
            functions = body["plugins"].get("serverless-post-function", {}).get("functions", [])
            proof = any("ouf-analysis-batch-start-v2." in f and "tableMandate" in f for f in functions)
        if path == data["path"] + "/*":
            require(labels.get("ouf-file-stem") == data["fileStem"] and body["host"] == site["domain"],
                    "Open data route")
        if body.get("host", site["domain"]) == site["domain"]:
            public.add(path)
        if body.get("host") not in (a["privateHost"], a["exchangeHost"]):
            continue
        by_path[body["host"], path]  # A HEAD route can require just the certificate.
        scopes = body["plugins"].get("openid-connect", {}).get("required_scopes", [])
        for role in labels.get("ouf-caller", "").split("-or-"):
            for scope in scopes:
                by_path[body["host"], path].add((role, scope))
    require(proof, "M8 v3 start missing")
    require(data["path"] + "/*" in public and any(p.startswith("/trusted-human/") for p in public)
            and any(p.startswith("/mcp") for p in public), "Gateway public routes")
    return by_path


def controls(site, urls):
    a = site["access"]
    rows = channels.catalogue("$CSV")
    visibility = next(v for v in rows.values() if v["operation"] == "VISIBILITY")
    path = "/api/internal/v1/udp/row-model/onboarding/open-data"
    rows[path] = dict(visibility, operation="OPEN_DATA", scope="ouf.udp.onboarding.open-data.write", path=path)
    routes = []
    for path, rule in rows.items():
        if rule["operation"] == "CUSTODY":
            continue
        role = rule["producer"].lower()
        row = {k: rule[k] for k in ("producer", "recipient", "operation", "scope")}
        row.update(tenant=site["tenant"], sourceId="$CSV", url=urls["private"] + path,
                   clientId=a["clients"][role], sslBundle="ingresso" if role == "onboarding" else role,
                   tokenFile="/tokens/" + role + "/csv/" + rule["scope"])
        if "lookupUrl" in rule["fields"]:
            row["lookupUrl"] = row["url"] + "/lookup"
        if rule["operation"] in ("PREFLIGHT", "CHECK"):
            row["exchangeUrl"] = urls["exchange"] + path
        if rule["operation"] == "PREFLIGHT":
            row.update(policyUntil=a["policyUntil"], fetchScope="ouf.object-storage.content.read",
                       gatewayCertificateSha256="sha256:" + a["pins"]["gateway"])
        routes.append(row)
    return dict(routes=routes)


def tokens(site, index, routes, exchange):
    a = site["access"]
    scopes = defaultdict(set)
    for (host, path), pairs in index.items():
        for role, scope in pairs:
            if role in CSV or role in ("semantic", "mcp"):
                scopes[role].add(scope)
    for row in routes["routes"]:
        pair = (row["producer"].lower(), row["scope"])
        for key in ("url", "lookupUrl"):
            if key in row:
                require(pair in index[a["privateHost"], urlsplit(row[key]).path], "CSV control route")
    for r in exchange.values():
        role = CALLERS[r["from"]]
        require((a["exchangeHost"], r["path"]) in index, "Exchange route missing")
        if role in (*CSV, "mcp") and r["method"] != "HEAD":
            scopes[role].add(r["scope"])
    scopes["ingestion"].add("ouf.internal.object-storage.read")
    files = {"udp": {"base": BASE, "policy": POLICY}, "ingestion": {"base": BASE, "policy": POLICY},
             "semantic": {"policy": POLICY}, "onboarding": {"objects": "ouf.internal.object-storage.read",
             "semantic": "ouf.semantic.read", "assess": "ouf.semantic.row-model.assess",
             "catalog": "ouf.semantic.row-model.read"}, "authorization": {}}
    for role in CSV:
        files[role].update({"csv/" + s: s for s in sorted(scopes[role])})
    for role, mapping in files.items():
        for value in mapping.values():
            scopes[role].update(value.split())
    scopes["mcp"].update((POLICY, "mcp.attempt.recover"))
    require(isinstance(a["humanScopes"], list) and "mcp.connect" in a["humanScopes"], "MCP human scope")
    scopes["human"].update(a["humanScopes"])
    scopes["ths"].update(set(a["humanScopes"]) - {"mcp.connect", "authorization.bootstrap"})
    scopes["ths"].update(("profile", "ouf.analysis.mandate.revoke", "codelist.doubt.read", "codelist.doubt.decide"))
    require(not scopes["human"] & {"codelist.doubt.read", "codelist.doubt.decide"}, "THS only")
    return files, scopes


def m8(site, urls):
    a = site["access"]
    pins = a["pins"]
    tls = "/config/"
    values = dict(installationId=a["installationId"], issuer=urls["issuer"], audience=site["audience"],
                  workload=site["client"], gatewayUrl=urls["m8"], mcpCertSha256=pins["mcp"],
                  humanRelayCertSha256=pins["authorization"], mcpStateGatewayCertSha256=pins["m8"],
                  mcpStateListen=f"0.0.0.0:{a['statePort']}")
    for key in mandate.SIGNING_KEYS:
        values[key + "File"] = tls + key
    for channel, url in (("authorization", peer(site, "onboarding")), ("semantic", peer(site, "semantic")),
                         ("mcpState", f"https://{site['modules']['mcp']['container']}:{a['statePort']}" + mandate.STATE_PATH)):
        values[channel + "Url"] = url
        for key, name in (("CaFile", "ca.pem"), ("CertFile", "m8.pem"), ("KeyFile", "m8.key")):
            values[channel + key] = tls + name
    for key in (*mandate.LISTEN, "mcpGatewayCaFile", "mcpCertFile", "mcpKeyFile",
                "mcpStateClientCaFile", "mcpStateServerCertFile", "mcpStateServerKeyFile"):
        identity = "mcp" if key.startswith("mcp") else "m8"
        values[key] = tls + ("ca.pem" if key.endswith("CaFile") else
                             identity + (".pem" if key.endswith("CertFile") else ".key"))
    link = mandate.Link(mandate.private_address(a["m8Ip"]), (), "", a["m8Port"])
    return (mandate.gateway_v3(values, link, "/state/operations.db", a["timeoutSeconds"]),
            mandate.mcp(values, True))


def spaces(site, uids):
    from tools.storage import generation as storage
    cfg = site["access"]["storage"]
    root = storage.validate(cfg, frame_spec.path)
    require(cfg["renewal"]["clients"].keys() == set(storage.ROLES)
            and cfg["renewal"]["clients"]["onboarding"]["credentialFiles"][0]["env"] ==
            "OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE", "Storage credentials order")
    require(root.parent == frame_spec.path(site["root"]) and cfg["modules"] == uids
            and cfg["renewal"]["network"] == site["postgres"]["network"]
            and frame_spec.disjoint(root, [frame_spec.path(p) for p in cfg["previous"]["paths"]]),
            "Storage root, network or UID")
    mounts = storage.bindings(cfg, root, frame_spec.path)
    env = defaultdict(dict)
    require(len({b["source"] for bindings in mounts.values() for b in bindings}) ==
            sum(map(len, mounts.values())), "Shared storage directory")
    for role, binds in mounts.items():
        targets = {b["target"] for b in binds}
        require({"/tokens", "/config"} <= targets and
                all(cfg["spaces"][role + "." + k]["target"] == "/" + k for k in ("config", "tokens")),
                "Storage token/config directories")
        if role in storage.ROLES:
            client = cfg["renewal"]["clients"][role]
            require(client["name"] == site["modules"][role]["container"] and client["destination"] == "/storage",
                    "Storage client")
            require(client["image"] == site["modules"][role]["ci"]["imageId"]
                    and all(contract.matches(contract.SHA, client[k]) for k in ("keytoolSha256", "cacertsSha256"))
                    and all(frame_spec.path(client[k]) for k in ("java", "keytool", "cacerts"))
                    and type(client["trustedEntries"]) is int and 1 <= client["trustedEntries"] <= 1000,
                    "Storage JDK mismatch")
            expected = ({"AWS_SHARED_CREDENTIALS_FILE"} if role == "udp" else
                        {"OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE", "OUF_ONBOARDING_STAGING_SECRET_KEY_FILE"})
            for item in client["credentialFiles"]:
                env[role][item["env"]] = "/storage/" + storage.component(item["file"])
            store = storage.component(client["truststore"])
            require("/storage/" + store not in env[role].values(), "S3 truststore conflict")
            require(len(client["credentialFiles"]) == len(expected) and env[role].keys() == expected and len(set(env[role].values())) == len(expected), "S3 credentials")
            env[role]["JDK_JAVA_OPTIONS"] = ("-Djavax.net.ssl.trustStore=/storage/" + store +
                " -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit")
    for key, target in dict(index="/stato/indice", exports="/tmp", journal="/stato/giornale",
                            authority="/stato/autorita").items():
        require(cfg["spaces"][key]["target"] == target, "Storage target")
    return mounts, env


def prepare(site, folder, staging, uids, previous=None):
    a = site["access"]
    fields({k: v for k, v in a.items() if k != "initialCertificateDays"}, "m8Uid storeSourceSha256 clients pins storage policyUntil privateHost exchangeHost privatePort m8Host m8Ip m8Port "
           "statePort installationId timeoutSeconds catalogHash openData control gateway previousGateway "
           "exchangeSha256 iamKind observation humanScopes reviewOffice eligibleFrom schemaVersion policyVersion "
           "operatorRole owner renewSeconds warningDays certificates codeRoot")
    urls = origins(site)
    for name in ("private", "exchange", "m8"):
        mandate.origin(urls[name], name)
    require(len({a["privateHost"], a["exchangeHost"], a["m8Host"], site["domain"]}) == 4, "Gateway hosts")
    for key in ("privatePort", "m8Port", "statePort"):
        require(type(a[key]) is int and 0 < a[key] <= 65535, "Access port")
    # Two-second IAM call inside M8, four-second MCP HTTP client (batch_mandate.go).
    require(type(a["timeoutSeconds"]) is int and 2 < a["timeoutSeconds"] < 4, "M8 timeout outside MCP deadline")
    require(a["statePort"] != site["modules"]["mcp"]["port"] and
            all(0 < m["port"] <= 65535 for m in site["modules"].values()), "Listener port")
    clients, pins = a["clients"], a["pins"]
    fields(clients, "semantic mcp onboarding authorization udp ingestion identity ths human")
    fields(pins, "semantic mcp onboarding authorization udp ingestion gateway m8")
    fields(a["control"], "container port")
    require(type(a["control"]["port"]) is int and 0 < a["control"]["port"] <= 65535, "Control port")
    require(site["audience"] not in clients.values() and len(set(clients.values())) == len(clients) and clients["mcp"] == site["client"]
            and all(contract.matches(contract.NAME, s) for s in [*clients.values(), a["control"]["container"],
                    a["installationId"], a["operatorRole"], a["owner"], a["schemaVersion"], a["policyVersion"]]),
            "Distinct IAM clients and named references required")
    require(all(contract.matches(contract.SHA, p) for p in [*pins.values(), a["exchangeSha256"]])
            and len(set(pins.values())) == len(pins) and contract.matches("sha256:" + contract.SHA, a["catalogHash"]),
            "Certificate or catalog pin")
    require(type(a["renewSeconds"]) is int and 1 <= a["renewSeconds"] <= 60
            and type(a["warningDays"]) is int and a["warningDays"] > 0, "Renewal interval")
    start, end = [datetime.strptime(a[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                  for k in ("eligibleFrom", "policyUntil")]
    require(start < end and end > datetime.now(timezone.utc), "CSV policy expiry")
    data = _open_data_projection(open_data_settings(a["openData"]))
    require(data["publicOrigin"] == urls["public"] and data["tenant"] == site["tenant"]
            and all(data["switches"].values()) and a["reviewOffice"] in data["offices"], "Open data binding")
    mounts, env = spaces(site, uids)
    exchange_path = folder / (a["exchangeSha256"] + ".json")
    require(not exchange_path.is_symlink(), "Exchange path")
    matrix = load(exchange_path)
    require(contract.digest(matrix) == a["exchangeSha256"], "Exchange contract")
    exchange = matrix["routes"]
    resources = gateway(site, folder, staging, urls, data, previous)
    index = route_index(resources, site, data)
    routes = controls(site, urls)
    files, scopes = tokens(site, index, routes, exchange)
    listener, mcp = m8(site, urls)
    env["mcp"].update(mcp)
    iam = plan.csv_additions(a["iamKind"], urls["issuer"], a["observation"], clients, scopes,
                             site["audience"], site["tenant"], urls["public"] + "/login/oauth2/code/ouf-ths")
    cfg = a["storage"]
    producers = {}
    for role in sorted(files):
        owner = "onboarding" if role == "authorization" else role
        directory = next(b["source"] for b in mounts[owner] if b["target"] == "/tokens")
        producers[role] = dict(tenant=site["tenant"], audience=site["audience"], issuer=urls["issuer"],
                               client=clients[role], gid=uids[owner], directory=directory + "/" + role,
                               files=files[role], interval=a["renewSeconds"], generation=cfg["generation"],
                               endpoint=urls["issuer"] + "/protocol/openid-connect/token",
                               ca=site["root"] + "/ca.pem", credential=site["root"] + "/clients/" + role)
    _write(staging / "iam-additions.json", iam)
    require(type(a["m8Uid"]) is int and 0 < a["m8Uid"] < 2**31 and a["m8Uid"] not in uids.values()
            and a["storeSourceSha256"] == STORE_SOURCE, "M8 owner or store constructor")
    m8root = site["root"] + "/m8-" + cfg["generation"]
    require(frame_spec.disjoint(frame_spec.path(m8root), [frame_spec.path(cfg["root"])]), "M8 storage overlap")
    _write(staging / "m8-init.json", dict(root=m8root, uid=a["m8Uid"], generation=cfg["generation"],
           profileSha256=contract.digest(listener), storeSourceSha256=a["storeSourceSha256"],
           binds=[dict(source=m8root+"/state", target="/state", mode="rw"),
                  dict(source=m8root+"/config", target="/config", mode="dirRo")]))
    _write(staging / "m8.json", listener)
    _write(staging / "rotte.json", routes)
    storage = copy.deepcopy(cfg)
    for client in storage["renewal"]["clients"].values():
        require("siteCa" not in client, "Storage CA override")
        client["siteCa"] = dict(path=site["root"] + "/ca.pem", sha256=site["files"]["ca.pem"])
    _write(staging / "storage.json", storage)
    for role, profile in producers.items():
        _write(staging / ("tokens-" + role + ".json"), profile)
    return dict(mounts=mounts, env=env, urls=urls, scopes=scopes, data=data, exchange=exchange,
                routes=routes, listener=listener, producers=producers)


def check(site, ctx, profiles, staging):
    """Check published bytes, not just the input parameters."""
    from . import csv_config, d213
    require(load(staging / "gateway.json") == transport(site, load(staging / "gateway-materialized.json")),
            "Gateway transport drift")
    require(load(staging / "m8.json") == m8(site, origins(site))[0], "M8 drift")
    require(load(staging / "rotte.json") == controls(site, origins(site)), "CSV routes drift")
    for row in ctx["routes"]["routes"]:
        caller = row["producer"].lower()
        file = "csv/" + row["scope"]
        producer = ctx["producers"][caller]
        require(producer["files"].get(file) == row["scope"] and row["clientId"] == producer["client"]
                and row["tokenFile"] == "/tokens/" + caller + "/" + file, "Control credential drift")
    for role, producer in ctx["producers"].items():
        require(load(staging / ("tokens-" + role + ".json")) == producer, "Token producer drift")
    for role in ("onboarding", "udp", "ingestion", "mcp"):
        section = profiles[role]["install"]
        require(all(m in section["binds"] for m in ctx["mounts"][role]), "Storage drift")
        env = {r["name"]: r["value"] for r in section["env"]}
        expected = dict(ctx["env"][role])
        if role == "mcp":
            expected.update(csv_config.mcp(site, ctx))
            base = ctx["urls"]["public"] + "/internal/capabilities/v1/"
            expected.update(MCP_GATEWAY_ENDPOINT=base+"execute", MCP_GATEWAY_RECOVERY_ENDPOINT=base+"recovery",
                            MCP_AUTHORIZATION_BUNDLE_ENDPOINT=base+"authorization/policy-bundle/active",
                            MCP_OIDC_CLIENT_ID=site["client"],
                            MCP_OIDC_TOKEN_ENDPOINT=ctx["urls"]["issuer"]+"/protocol/openid-connect/token")
            expected.update(m8(site, origins(site))[1])
        else:
            raw = (staging / (role + ".properties")).read_bytes()
            require(any(m.get("sha256") == d213.sha(raw) and m["target"] == d213.SPRING
                        for m in section["binds"]), "Properties digest")
            actual = raw.splitlines()
            required = csv_config.properties(site, ctx, role)
            require(len({line.partition(b"=")[0] for line in actual}) == len(actual)
                    and set(d213.properties_bytes(required).splitlines()) <= set(actual), "CSV properties drift")
            identity = "ouf.iam." if role == "onboarding" else "ouf." + role + ".iam."
            baseline = {identity+"issuer": origins(site)["issuer"], identity+"audience": site["audience"],
                        identity+"enabled": "true", "server.port": site["modules"][role]["port"]}
            if role == "onboarding":
                baseline["ouf.runtime-publications.tenant-id"] = site["tenant"]
            else:
                baseline["ouf.authorization.registry-url"] = (ctx["urls"]["public"] +
                    "/internal/capabilities/v1/authorization/policy-bundle/active")
            if role == "udp":
                baseline["ouf.udp.codelist-index-directory"] = "/stato/indice"
            if role == "ingestion":
                baseline.update({"ouf.ingestion.activation.tenant-id": site["tenant"],
                                 "ouf.ingestion.mapping-bundle.directory": "/stato/giornale",
                                 "ouf.ingestion.mapping-bundle.authority-directory": "/stato/autorita"})
            require(set(d213.properties_bytes(baseline).splitlines()) <= set(actual), "CSV identity drift")
            require(len(actual) == len(baseline) + len(required), "Unexpected Spring override")
            require(profiles[role]["readiness"].get("tls") == dict(address=site["modules"][role]["ip"],
                    serverName=site["modules"][role]["container"], caFile=site["root"]+"/ca.pem"), "TLS probe drift")
            for key, value in required.items():
                if key.endswith("token-file"):
                    _, _, caller, member = value.split("/", 3)
                    require(member in ctx["producers"][caller]["files"], "Token path drift")
        require(expected.items() <= env.items(), "CSV env drift")


def jobs(site, staging, producers, permissions=None):
    from tools.storage.generation import units as storage_units
    from .renew import initial_days, issuer_unit, names, units
    a = site["access"]
    code = str(frame_spec.path(a["codeRoot"]))
    generation = a["storage"]["generation"]
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", generation), "Generation unit name")
    tls = a["certificates"]
    issuers = []
    require(tls.keys() - {"storage"} == a["pins"].keys() | {"iam", "public", "postgres"}, "TLS coverage")
    for role, row in tls.items():
        fields(row, "certificate chain sha256 renewalUnit")
        for key in ("certificate", "chain"):
            frame_spec.path(row[key])
        require(contract.matches(contract.SHA, row["sha256"])
                and a["pins"].get(role, row["sha256"]) == row["sha256"]
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@_.-]+\.service", row["renewalUnit"]),
                "TLS renewal or pin")
        if row["renewalUnit"].startswith("ouf-" + generation + "-issue-"):
            require(role in (*a["pins"], "postgres") and
                    row["renewalUnit"] == f"ouf-{generation}-issue-{role}.service", "TLS issuer role")
            (staging / row["renewalUnit"]).write_bytes(issuer_unit(site, role).encode("ascii"))
            issuers.append(role)
    # Storage creates its own CA and leaf after compilation. Only its generation
    # owner knows the actual mounts, expiry thresholds and pending rotation.
    for name, content in storage_units(a["storage"], a["storage"]["root"],
                                       entry=code + "/tools/storage/generation.py", python="/usr/bin/python3").items():
        (staging / name).write_bytes(content.encode("ascii"))
    days = initial_days(a)
    initial = {role: ["--initial-days", str(days), site["files"]["ca.pem"], "initial", role, *names(site, role)]
               for role in sorted(a["pins"])}
    storage = a["storage"]
    policy = None
    if permissions and permissions["target"]:
        steps = permissions["proposals"]
        policy = dict(target=permissions["target"], bundle=permissions["bundle"]["bundleId"],
                      version=len(steps)+1, assignments=len(steps[0]["arguments"]["roleCatalogue"]["assignments"]),
                      grants=len(permissions["bundle"]["grants"])+sum(len(s["members"]) for s in steps))
    inventory = dict(root=site["root"], storageRoot=storage["root"],
                     storageTls=storage["configDir"]+"/"+storage["renewal"]["server"]["tlsDir"],
                     policyUntil=a["policyUntil"], policy=policy, generation=generation,
                     caSha256=site["files"]["ca.pem"], postgresSha256=site["files"]["postgres.crt"])
    _write(staging / "tls.json", dict(initial=initial, inventory=inventory, certificates={k: v for k, v in tls.items() if k != "storage"},
                                      issuers=sorted(issuers), warningDays=a["warningDays"]))
    for label, interval, writable in [
            ("tls", 3600, None),
            *(("tokens-"+role, row["interval"], str(frame_spec.path(row["directory"]).parent))
              for role, row in producers.items())]:
        filename = label + ".json"
        pin = hashlib.sha256((staging / filename).read_bytes()).hexdigest()
        for name, content in units(site["root"], code, generation+"-"+label, filename, pin, interval, writable).items():
            (staging / name).write_bytes(content.encode("ascii"))
