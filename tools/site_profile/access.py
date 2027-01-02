"""D-213 offline access projection. Inputs are public contracts and references only."""
from collections import defaultdict
from pathlib import Path, PurePosixPath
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
from . import evidence, permission, first_features
from .schema import open_data_settings
from .projections import _open_data_projection

SERVICES = {"ouf-mcp-server": "mcp", "mcp-operational-aggregate": "mcp", "ouf-onboarding": "onboarding",
            "ouf-semantic-registry": "semantic", "ouf-ingestion-runtime": "ingestion",
            "ouf-udp-object-resolution": "udp",
            **{key: key for key in evidence.PROFILES}, "ouf-gateway-control-plane": "control"}
CSV = ("onboarding", "authorization", "ingestion", "udp")
CALLERS = dict(M="mcp", S="semantic", O="onboarding", I="ingestion", U="udp")
BASE = "ouf.onboarding.configuration.read ouf.semantic.read"
POLICY = "authorization.bundle.read"
IDENTITY = "ouf.udp.identity.attestation.read"
MANAGE = "ouf.certificate-settings.manage"
READ = "ouf.certificate-settings.read"
QUARANTINE_ROUTES = {
    "row-model-ingestion-quarantines": "ouf.ingestion.onboarding.quarantines.read",
    "row-model-udp-lot-quarantine-onboarding": "ouf.udp.lot.onboarding.quarantine.read",
}


def origins(site):
    a = site["access"]
    issuer = "https://" + site["iamHost"] + ("" if site["iamPort"] == 443 else ":" + str(site["iamPort"]))
    public = "https://" + site["domain"] + ("" if site["gatewayPort"] == 443 else ":" + str(site["gatewayPort"]))
    return dict(issuer=issuer + "/realms/" + site["realm"], public=public,
                services=f"https://{a['privateHost']}:{site['gatewayPort']}",
                private=f"https://{a['privateHost']}:{a['privatePort']}",
                exchange=f"https://{a['exchangeHost']}:{a['privatePort']}",
                m8=f"https://{a['m8Host']}:{a['m8Port']}")


NATIVE = {"codelist-probe-snapshot": ("probe", "PROBE_SNAPSHOT", "probe"),
          "codelist-snapshot": ("snapshot", "SNAPSHOT", "read")}
CONTROL = {"execute-ouf.gateway.operations."+op for op in ("incidents", "summary")}


def native_sources(sources):
    # Lua selects by H(tenant, sourceId, generation, collection), never by user URL.
    require(isinstance(sources, dict) and len(json.dumps(sources, separators=(",", ":"))) <= 131000, "Native registry")
    for key, node in sources.items():
        fields(node, "host port")
        require(contract.matches("sha256:"+contract.SHA, key) and type(node["port"]) is int and 0 < node["port"] < 65536
                and contract.matches(r"[a-z0-9][a-z0-9.-]{0,252}", node["host"])
                and not node["host"].endswith(".invalid"), "Native source")
    return sources


def native_registry(mode, sources):
    native_sources(sources)
    require(mode == ("configured" if sources else "disabled"),
            "nativeMode richiede configured con sorgenti oppure disabled con registro vuoto")
    return sources


MEANING_FILE = "gateway.rowModel.meaningTokenFile"
MEANING_PORT = "gateway.rowModel.meaningVerifyPort"
REFERENCE_KEY = "gateway.rowModel.referenceReceiptKeyEnv"
MEANING_ERROR = "Gateway e liveCatalog discordanti, verificare file del token, porta e lettura privata"
REFERENCE_ERROR = "Gateway, chiave delle ricevute dei riferimenti assente o discordante"


def check_placeholders(declarations, live):
    expected = {MEANING_FILE: "string", MEANING_PORT: "string"} if live else {}
    names = [row["name"] for row in declarations]
    require(len(names) == len(set(names)), "Gateway, parametro duplicato")
    require({row["name"]:row.get("type") for row in declarations
             if row["name"] in (MEANING_FILE, MEANING_PORT)} == expected, MEANING_ERROR)
    require([row.get("type") for row in declarations if row["name"] == REFERENCE_KEY]
            == (["secret"] if first_features.enabled("references") else []), REFERENCE_ERROR)


def check_private_verification(routes, live, site=None):
    """Check both publisher placeholders and the resolved private listener."""
    def binding(name, value):
        return {"$installation": name} if site is None else value

    def hooks(body):
        return body.get("plugins", {}).get("serverless-post-function", {}).get("functions", [])

    read = routes.get("row-model-read", {})
    discovery = routes.get("mcp-semantic-discovery-request", {})
    labels = discovery.get("labels", {})
    verify = {k:v for k,v in labels.items() if k.startswith("ouf-verify-")}
    path, scope = first_features.MEANING_PATH, first_features.MEANING_SCOPE
    require(not any(path in body.get("uris", [body.get("uri")]) for body in routes.values()), MEANING_ERROR)
    v2 = first_features.discovery_v2(live)
    from .catalogues import check_gateway
    check_gateway(routes, v2, site)
    marker = "MEANING_METADATA_V2" if v2 else "MEANING_METADATA_V1"
    metadata = any(marker in hook for hook in hooks(read))
    if live:
        owner = binding("gateway.sourceApi.onboardingReceiptKeyEnv", "ONBOARDING_OWNER_KEY")
        row = site["modules"]["onboarding"] if site else {}
        require(metadata and read.get("labels", {}).get("ouf-owner-key-env") == owner
                and discovery.get("desc") == binding(MEANING_FILE, first_features.MEANING_TOKEN)
                and verify == {"ouf-verify-key-env":owner,
                               "ouf-verify-host":binding("services.bindings.ouf-onboarding", row.get("container")),
                               "ouf-verify-port":binding(MEANING_PORT, str(row.get("port")))}
                and all(b.get("labels", {}).get("ouf-exposure") == "internal" for b in (read, discovery))
                and any(path in hook and scope in hook for hook in hooks(discovery)), MEANING_ERROR)
    else:
        require(not metadata and not verify and discovery.get("desc") != first_features.MEANING_TOKEN
                and not any(path in hook or scope in hook for hook in hooks(discovery)), MEANING_ERROR)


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
    readers = evidence.profiles(site)
    for service, role in SERVICES.items():
        if role in evidence.PROFILES:
            if role not in readers:
                continue
            values["services.bindings." + service] = readers[role]["container"]
            values["services.ports." + service] = readers[role]["port"]
            continue
        row = a["control"] if role == "control" else site["modules"][role]
        values["services.bindings." + service] = row["container"]
        values["services.ports." + service] = row["port"]
    if "sources" in a["control"]:
        sources = native_registry(a["control"].get("nativeMode"), a["control"]["sources"])
        node = sources[min(sources)] if sources else dict(host="non-configurato.invalid", port=8443)
        values["services.bindings.ouf-source-api-adapter"] = node["host"]
        values["services.ports.ouf-source-api-adapter"] = node["port"]
    for key, value in data["bindings"]["gateway.rateLimits.openData"].items():
        values["gateway.rateLimits.openData." + key] = value
    if first_features.live_catalog(site):
        port = site["modules"]["onboarding"].get("port")
        require(type(port) is int and 1 <= port <= 65535, MEANING_ERROR)
        # APISIX labels are strings. The socket uses the module's TLS listener.
        values.update({MEANING_FILE:first_features.MEANING_TOKEN, MEANING_PORT:str(port)})
    values["gateway.rowModel.semanticOriginUrl"] = peer(site, "semantic")
    return values | {"gateway.publicApiBaseUrl": urls["public"]}


def executor_values(site):
    a = site["access"]
    data = _open_data_projection(open_data_settings(a["openData"]))
    values = a["gateway"]["values"] | gateway_values(site, origins(site), data)
    values.update(oauth(values["gateway.issuerUrl"], values.pop("gateway.publicApiBaseUrl"), a["humanScopes"]))
    if "gateway.analysisStartKeyEnv" in values:
        values["gateway.analysisStartKeyFile"] = site["root"]+"/m8-"+a["installationId"]+"/config/startKey"
    return values


META = "gateway.publicMcpMetadataJson"
CHALLENGE = "gateway.publicMcpChallenge"


def check_scopes(scopes):
    from .human import THS_ONLY
    require(isinstance(scopes, list) and "mcp.connect" in scopes, "Manca scope mcp.connect")
    seen = set()
    for scope in scopes:
        require(isinstance(scope, str) and re.fullmatch(r"[a-z][a-z0-9._-]*", scope), "Scope MCP non valido")
        require(scope not in seen, "Scope MCP duplicato "+scope)
        require(scope not in THS_ONLY | set(QUARANTINE_ROUTES.values()) | {READ, "authorization.bootstrap", "profile"}
                and not scope.startswith("ouf.source.analysis.table-review."), "Scope riservato "+scope)
        seen.add(scope)
    return scopes


def published(resources, *, source=False):
    endpoints = [r["body"] for r in resources if r["kind"] == "routes" and r["id"] == "public-mcp-endpoint"]
    require(len(endpoints) == 1 and endpoints[0].get("uri") == "/mcp", "Gateway public-mcp-endpoint")
    raw = endpoints[0].get("plugins", {}).get("openid-connect", {}).get("scope")
    require(isinstance(raw, str), "Gateway scope MCP")
    scopes = raw.split(" ")
    if source:
        # Keep the publisher bytes intact for the executor. Narrow only the installed endpoint.
        from .human import PROPOSALS
        require(len(scopes) == len(set(scopes)), "Gateway scope MCP duplicato")
        scopes = [s for s in scopes if s not in PROPOSALS.values()]
    return check_scopes(scopes)


def same_scopes(expected, actual, label):
    check_scopes(list(actual))
    diff = set(expected) ^ set(actual)
    require(not diff, label+" - scope discordanti "+", ".join(sorted(diff)))


def oauth(issuer, public, scopes):
    # RFC 9728, checked against release_family_public_mcp.oauth_profile_values in the integration test.
    metadata = dict(authorization_servers=[issuer], bearer_methods_supported=["header"],
                    resource=public+"/mcp", resource_name="OUF MCP Server", scopes_supported=check_scopes(scopes))
    return {META: json.dumps(metadata, sort_keys=True, separators=(",", ":")),
            CHALLENGE: 'Bearer resource_metadata="' + public +
                       '/.well-known/oauth-protected-resource", scope="' + " ".join(scopes) + '"'}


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

    def bindings(resources, supplied):
        if computed:
            require(not {META, CHALLENGE} & values.keys(), "Gateway OAuth override")
            public = supplied["gateway.publicApiBaseUrl"]
        elif META in supplied:
            public = json.loads(supplied[META])["resource"].removesuffix("/mcp")
        else:
            require(CHALLENGE not in supplied, "Previous MCP metadata")
            return supplied
        projected = oauth(supplied["gateway.issuerUrl"], public, published(resources, source=True))
        for key in projected.keys() & supplied.keys():
            require(supplied[key] == projected[key], "Previous MCP metadata or challenge")
        return supplied | projected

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
        return gateway_bundle.verify(path.read_bytes(), ci, values | computed, bindings=bindings)
    except gateway_bundle.Held:
        raise ValueError("Gateway bundle rejected") from None


def policy_callers(body, clients):
    """Expand only the closed list of SERVICE callers on the signed read route."""
    labels, plugins = body["labels"], body["plugins"]
    current = ("mcp", "ingestion", "udp", "semantic")
    extra = ("control", *evidence.PROFILES)
    def allow(roles):
        return "local allowed_services={" + ",".join(
            '[ctx.matched_route.value.labels["ouf-'+k+'-workload"]]=true' for k in roles) + "};"
    functions = plugins["serverless-post-function"]["functions"]
    require(body["methods"] == ["GET"] and labels.get("ouf-capability") == POLICY
            and plugins["openid-connect"]["required_scopes"] == [POLICY]
            and all(labels.get("ouf-"+k+"-workload") == clients[k] for k in current)
            and len(functions) == 1 and functions[0].count(allow(current)) == 1
            and 'local allowed_actors={["SERVICE"]=true};' in functions[0], "Policy workload guard")
    for role in extra:
        labels["ouf-"+role+"-workload"] = clients[role]
    functions[0] = functions[0].replace(allow(current), allow((*current, *extra)))


MCP_LOCAL_PORT = 8081


def mcp_server(site):
    from .renew import names
    return dict(MCP_SERVER_CA_FILE="/config/ca.pem", MCP_SERVER_CERT_FILE="/config/mcp.pem",
                MCP_SERVER_KEY_FILE="/config/mcp.key", MCP_SERVER_CLIENT_NAME=names(site, "gateway")[0])


def module_upstream(upstream):
    node, = upstream["nodes"]
    upstream.update(scheme="https", pass_host="rewrite", upstream_host=node["host"])


def check_upstream(upstream):
    node, = upstream["nodes"]
    require(upstream.get("scheme") == "https" and upstream.get("pass_host") == "rewrite"
            and upstream.get("upstream_host") == node["host"], "Gateway TLS destination")


def transport(site, bundle):
    """Project the listener transport separately from the verified publisher bytes."""
    from .foundation import ingress_rows
    ingress_rows(site, bundle["resources"])
    check_private_verification({r["id"]:r["body"] for r in bundle["resources"] if r["kind"] == "routes"},
                               first_features.live_catalog(site), site)
    scopes = published(bundle["resources"], source=True)
    urls = origins(site)
    expected = oauth(urls["issuer"], urls["public"], scopes)
    projected = copy.deepcopy(bundle)
    destinations = {(row["container"], row["port"]): name for name, row in site["modules"].items()}
    ctrl = site["access"].get("control")
    require(isinstance(ctrl, dict) and {"container", "port"} <= ctrl.keys(), "Gateway control required")
    from tools.privileged_executor.gateway_policy import route_inventory
    ROUTES, _ = route_inventory(first_features, live=first_features.live_catalog(site))
    require("enabled" not in ctrl, "Gateway control required")
    managed = "sources" in ctrl or "control" in site["access"].get("pins", {})
    if managed:
        require({"image", "ip", "uid", "sources"} <= ctrl.keys()
                and "control" in site["access"].get("pins", {}) and "control" in site["access"].get("clients", {}),
                "Gateway control profile")
        sources = native_registry(ctrl.get("nativeMode"), ctrl["sources"])
        require(contract.matches(contract.IMAGE, ctrl["image"]) and ctrl["container"] == site["access"]["installationId"]+"-control"
                and ctrl["ip"] not in [site["access"]["m8Ip"], *(m["ip"] for m in site["modules"].values())],
                "Gateway control identity")
        ids = [r["id"] for r in projected["resources"] if r["kind"] == "routes"]
        require(len(ids) == len(ROUTES) and set(ids) == ROUTES.keys(), "Gateway route inventory")
        from . import csv_limits, surfaces
        surfaces.check_review_routes({r["id"]:r["body"] for r in projected["resources"] if r["kind"] == "routes"},
                                     site["access"]["clients"]["ths"])
        csv_limits.gateway(projected["resources"], project=True)
    require((ctrl["container"], ctrl["port"]) not in destinations, "Control and module listener collision")
    destinations[ctrl["container"], ctrl["port"]] = "control"
    for role, row in evidence.profiles(site).items():
        require((row["container"], row["port"]) not in destinations, "Reader listener collision")
        destinations[row["container"], row["port"]] = role
    for r in projected["resources"]:
        if r["kind"] != "routes":
            continue
        body = r["body"]
        if managed:
            require(body.get("status", 1) == 1, "Gateway route disabled")
        if r["id"] == "public-mcp-endpoint":
            body["plugins"]["openid-connect"]["scope"] = " ".join(scopes)
            challenge = body["plugins"].get("response-rewrite", {}).get("headers", {}).get("set", {})
            require(challenge.get("WWW-Authenticate") == expected[CHALLENGE], "Gateway OAuth challenge")
        if "upstream" not in body:
            from tools.privileged_executor.gateway_policy import REFUSAL, terminal_refusal
            if r["id"] == REFUSAL and first_features.enabled("csvPublicLinks") and terminal_refusal(body):
                continue
            require(r["id"] == "public-mcp-oauth-protected-resource"
                    and body.get("uri") == "/.well-known/oauth-protected-resource"
                    and body.get("host", site["domain"]) == site["domain"]
                    and body.get("plugins", {}).get("mocking", {}).get("response_example")
                    == expected[META],
                    "Gateway local response")
            continue
        upstream = body["upstream"]
        node, = upstream["nodes"]
        rid = r["id"]
        if rid in NATIVE:
            suffix, _, _ = NATIVE[rid]
            require(managed and body.get("host") == site["access"]["exchangeHost"]
                    and body.get("uri") == "/api/internal/v1/sources/codelist/" + suffix
                    and body.get("methods") == ["POST"] and upstream.get("scheme") == "https"
                    and body.get("status", 1) == 1, "Gateway snapshot contract")
            functions = body["plugins"]["serverless-post-function"]["functions"]
            require(len(functions) == 1 and "OUF_CODELIST_NATIVE_BINDINGS" in functions[0], "Native mediation")
            if sources:
                require(dict(host=node["host"], port=node["port"]) == sources[min(sources)], "Native destination")
            else:
                require((node["host"], node["port"]) ==
                        ("non-configurato.invalid", 8443), "Native bindings required")
                body["status"] = 0
            continue
        owner = destinations.get((node["host"], node["port"]))
        require(owner and upstream.get("scheme", "http") in ("http", "https"), "Gateway destination")
        if managed:
            require(rid in ROUTES and SERVICES.get(ROUTES[rid].service) == owner, "Gateway route owner")
        if managed and rid == "mcp-authorization-policy-bundle-read":
            policy_callers(body, site["access"]["clients"])
        if owner == "control" or rid in CONTROL:
            require(managed and body.get("labels", {}).get("ouf-owner-key-env") == "GATEWAY_SUMMARY_KEY"
                    and "X-OUF-Operational-Receipt" in body["plugins"]["serverless-post-function"]["functions"][0],
                    "Gateway operational receipt")
            require(owner == "control" and rid in CONTROL and body.get("status", 1) == 1
                    and body.get("methods") == ["POST"]
                    and body.get("uri") == "/internal/capabilities/v1/execute/"+rid[8:], "Gateway control route")
        path = body.get("uri", "")
        require(path != "/mcp" or owner == "mcp", "MCP destination")
        for prefix, target in (("/api/internal/v1/udp/", "udp"),
                               ("/api/internal/v1/ingestion/", "ingestion"),
                               ("/api/internal/v1/semantic/", "semantic")):
            require(not path.startswith(prefix) or owner == target, "Gateway route owner")
        # Project every module, including both MCP service names, from the signed bundle.
        module_upstream(upstream)
    if managed:
        page, = [r["body"] for r in projected["resources"] if r["id"] == "trusted-human-onboarding-review"]
        require(page.get("uris", [page.get("uri")]) == first_features.review_paths(),
                "Gateway table-review discordante")
        require(("certificateSettings" in site["access"]) == first_features.enabled("certificates"),
                "Gateway certificate-settings discordante")
    if "certificateSettings" in site["access"]:
        if managed:
            selector = page.get("vars", [])
            lua = "\n".join(page["plugins"].get("serverless-pre-function", {}).get("functions", []))
            prefix = "onboarding/certificate-settings/"
            require(len(selector) == 1 and selector[0][:2] == ["uri", "~~"]
                    and all(re.fullmatch(selector[0][2], "/trusted-human/"+prefix+suffix)
                            and (prefix+suffix).replace("-", "%-").replace(".", "%.")+"$" in lua
                            for suffix in ("", "settings.js", "settings.css", "api/settings", "api/preview")),
                    "Gateway senza certificate-settings, rigenerare il bundle")
        require(any(r["kind"] == "routes" and "/trusted-human/onboarding/*" in body.get("uris", [body.get("uri")])
                    and body.get("host", site["domain"]) == site["domain"] and body.get("status", 1) == 1
                    and set(body.get("methods", [])) == {"GET", "POST"}
                    and body["upstream"]["nodes"][0]["host"] == site["modules"]["onboarding"]["container"]
                    and body["plugins"].get("serverless-pre-function") and "openid-connect" not in body["plugins"]
                    for r in projected["resources"] for body in [r["body"]]), "THS Onboarding GET/POST")
    if managed:
        from tools.privileged_executor.gateway_policy import KINDS
        decision, = [r["body"] for r in projected["resources"] if r["id"] == "semantic-human-decision"]
        oidc = decision["plugins"].get("openid-connect", {})
        require(oidc.get("required_scopes") in (["ouf.semantic.approve"], ["ouf.semantic.approve", "ouf.semantic.reject"]),
                "semantic — scope di decisione non riconosciuto")
        # This shared route admits the designated reviewer. Semantic checks the actual choice per item.
        oidc["required_scopes"] = ["ouf.semantic.approve", "ouf.semantic.reject"]
        # The approval summary and the executor read kinds and ids in this order.
        projected["resources"].sort(key=lambda r: (KINDS.index(r["kind"]), r["id"]))
    return projected


def gateway(site, folder, staging, urls, data):
    a = site["access"]
    before = verified(folder, a["previousGateway"], {}) if "modules" in site["origin"] else dict(resources=[])
    materialized = verified(folder, a["gateway"], gateway_values(site, urls, data))
    scopes = published(materialized["resources"], source=True)
    same_scopes(scopes, a["humanScopes"], "Gateway e client chatbot")
    a["humanScopes"] = scopes
    _write(staging / "gateway-materialized.json", materialized)
    after = transport(site, materialized)
    require(before != after, "Gateway generation unchanged")

    def keyed(bundle):
        return {(r["kind"], r["id"]): r["body"] for r in bundle["resources"]}

    old, new = keyed(before), keyed(after)
    inverse = [dict(kind=k[0], id=k[1], expected=new.get(k), restore=old.get(k))
               for k in sorted(old.keys() | new.keys(), reverse=True) if old.get(k) != new.get(k)]
    require(inverse, "Gateway unchanged")
    _write(staging / "gateway-inverse.json", inverse)
    # Keep retired resources and the entire previous projection for the inverse operation.
    _write(staging / "gateway-return.json", before)
    _write(staging / "gateway.json", after)
    return after["resources"]


def quarantine_scopes_reserved(scopes):
    return all({role for role, values in scopes.items() if scope in values} == {"onboarding"}
               for scope in QUARANTINE_ROUTES.values())


def check_quarantines(bodies, private_host):
    expected = {path:rule["scope"] for path, rule in channels.catalogue("$CSV").items()
                if rule["operation"] == "QUARANTINE"}
    require(set(expected.values()) == set(QUARANTINE_ROUTES.values()), "Quarantene: scope discordanti")
    seen = set()
    for body in bodies:
        path = body.get("uri")
        scopes = body.get("plugins", {}).get("openid-connect", {}).get("required_scopes", [])
        if path not in expected and not set(scopes).intersection(expected.values()):
            continue
        labels = body.get("labels", {})
        require(path in expected and path not in seen and body.get("host") == private_host
                and labels.get("ouf-exposure") == "internal" and labels.get("ouf-caller") == "onboarding"
                and body.get("methods") == ["POST"] and body.get("status", 1) == 1
                and scopes == [expected[path]], "Quarantene riservate al servizio Onboarding")
        seen.add(path)
    require(seen == expected.keys(), "Quarantene: rotte mancanti")


def check_version_routes(resources, private):
    from tools.privileged_executor.gateway_policy import version_routes_valid
    require(version_routes_valid(resources, private, first_features.enabled("csvVersion")),
            "Gateway - rotte o protezioni di ouf.csv-version.v1 discordanti")


def route_index(resources, site, data):
    a = site["access"]
    check_version_routes(resources, a["privateHost"])
    from tools.privileged_executor.gateway_policy import object_routes_valid, reference_routes_valid, REFUSAL
    require(object_routes_valid(resources, site["domain"], first_features.enabled("csvPublicLinks")),
            "Gateway - indirizzi pubblici o rifiuti discordanti")
    require(reference_routes_valid(resources, a["privateHost"], a["clients"]["ths"], first_features.enabled("references")),
            "Gateway - operazioni o chiamanti dei riferimenti discordanti")
    check_quarantines((r["body"] for r in resources if r["kind"] == "routes"), a["privateHost"])
    by_path = defaultdict(set)
    public = set()
    proof = False
    for r in resources:
        if r["kind"] != "routes":
            continue
        body = r["body"]
        labels = body.get("labels", {})
        path = body.get("uri", "")
        if path == "/mcp":
            functions = body["plugins"].get("serverless-post-function", {}).get("functions", [])
            proof = any("ouf-analysis-batch-start-v2." in f and "tableMandate" in f for f in functions)
        if path == data["path"] + "/*" and r["id"] != REFUSAL:
            require(labels.get("ouf-file-stem") == data["fileStem"] and body["host"] == site["domain"],
                    "Open data route")
        if labels.get("ouf-exposure") == "public" and body.get("status", 1) == 1:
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


def control_enabled(operation):
    if operation in channels.REFERENCES:
        return first_features.enabled("references")
    return operation != "CUSTODY" and (operation != "CSV_VERSION" or first_features.enabled("csvVersion"))


def control_file(rule):
    from .renew import VERSION_FILE
    return VERSION_FILE if rule["operation"] == "CSV_VERSION" else "csv/" + rule["scope"]


def controls(site, urls):
    a = site["access"]
    rows = channels.catalogue("$CSV")
    if first_features.enabled("references"):
        from tools.privileged_executor.gateway_policy import (
            REFERENCE_BASE, REFERENCE_READ, REFERENCE_ROUTE, REFERENCE_ROUTES, REFERENCE_SCOPES)
        required = {REFERENCE_BASE:"REFERENCES", REFERENCE_BASE+"/preview":"REFERENCE_PREVIEW",
                    REFERENCE_ROUTES[REFERENCE_READ].paths[0]:"REFERENCE_DEFINITION"}
        for path, op in required.items():
            rid = REFERENCE_READ if op == "REFERENCE_DEFINITION" else REFERENCE_ROUTE + (
                "-preview" if op == "REFERENCE_PREVIEW" else "")
            rule = rows.get(path, {})
            require(rule.get("operation") == op and rule.get("producer") == "ONBOARDING"
                    and rule.get("scope") == REFERENCE_SCOPES[rid][0],
                    "Riferimenti: operazioni del produttore assenti dal contratto rotte")
    routes = []
    for path, rule in rows.items():
        if not control_enabled(rule["operation"]):
            continue
        role = rule["producer"].lower()
        row = {k: rule[k] for k in ("producer", "recipient", "operation", "scope")}
        row.update(tenant=site["tenant"], sourceId="$CSV", url=urls["private"] + path,
                   clientId=a["clients"][role], sslBundle="ingresso" if role == "onboarding" else role,
                   tokenFile="/tokens/" + role + "/" + control_file(rule))
        if "lookupUrl" in rule["fields"]:
            row["lookupUrl"] = row["url"] + "/lookup"
        if rule["operation"] in ("PREFLIGHT", "CHECK"):
            row["exchangeUrl"] = urls["exchange"] + path
        if rule["operation"] == "PREFLIGHT":
            row.update(fetchScope="ouf.object-storage.content.read",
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
        if row["operation"] == "CSV_VERSION":
            from tools.privileged_executor.gateway_policy import CSV_BASE, CSV_OPERATIONS
            require(urlsplit(row["url"]).path == CSV_BASE and all(
                pair in index[a["privateHost"], CSV_BASE+"/"+op] for op in CSV_OPERATIONS if op != "lists"),
                "Confronto CSV incompleto")
            continue
        for key in ("url", "lookupUrl"):
            if key in row:
                require(pair in index[a["privateHost"], urlsplit(row[key]).path], "CSV control route")
    for r in exchange.values():
        role = CALLERS[r["from"]]
        require((a["exchangeHost"], r["path"]) in index, "Exchange route missing")
        if role in (*CSV, "mcp") and r["method"] != "HEAD":
            scopes[role].add(r["scope"])
    scopes["ingestion"].add("ouf.internal.object-storage.read")
    if "sources" in a["control"]:
        for path, key, action in NATIVE.values():
            row = exchange[key]
            require((row["from"], row["to"], row["method"], row["path"], row["scope"]) ==
                    ("I", "SOURCE", "POST", "/api/internal/v1/sources/codelist/"+path,
                     "ouf.source.codelist.snapshot."+action), "Snapshot caller")
            require(not any(row["scope"] in scopes[k] for k in scopes if k != "ingestion")
                    and row["scope"] not in a["humanScopes"], "Snapshot reserved for Ingestion")
    files = {"udp": {"base": BASE, "policy": POLICY}, "ingestion": {"base": BASE, "policy": POLICY},
             "semantic": {"policy": POLICY}, "onboarding": {"objects": "ouf.internal.object-storage.read",
             "semantic": "ouf.semantic.read", "assess": "ouf.semantic.row-model.assess",
             "catalog": "ouf.semantic.row-model.read"}, "authorization": {}}
    for role in CSV:
        files[role].update({"csv/" + s: s for s in sorted(scopes[role])})
    for row in routes["routes"]:
        if row["operation"] == "CSV_VERSION":
            files["onboarding"][control_file(row)] = row["scope"]
    for role, mapping in files.items():
        for value in mapping.values():
            scopes[role].update(value.split())
    if "control" in a["clients"]:
        files["onboarding"]["udp-identity"] = IDENTITY
        scopes["onboarding"].add(IDENTITY)
        for role in evidence.profiles(site):
            files[role] = {"policy": POLICY}
            scopes[role].add(POLICY)
        files["control"] = {"policy": POLICY}
        scopes["control"].add(POLICY)
    scopes["mcp"].update((POLICY, "mcp.attempt.recover"))
    from . import human
    scopes["human"].update(check_scopes(a["humanScopes"]))
    # Page permissions and shared reads are independent of MCP publication.
    scopes["ths"].update(("profile", "ouf.analysis.mandate.revoke"))
    for page in human.MATRIX.values():
        scopes["ths"].update((*page.read, *page.decide, *page.transport))
        if page.link:
            scopes["ths"].add(page.link)
    if first_features.enabled("references"):
        # OAuth admits the THS request. Only a scoped policy grant can authorize it at UDP.
        scopes["ths"].add("authority.override")
    if first_features.discovery_v2(first_features.live_catalog(site)):
        scopes["ths"].add("ouf.semantic.discovery")
    scopes["ths"].discard(MANAGE)
    require(not any({READ, MANAGE} & values for values in scopes.values()), "Reserved certificate scopes")
    if "certificateSettings" in a:
        scopes["ths"].add(MANAGE)
        files["certificates"] = {"settings": READ}
        scopes["certificates"].add(READ)
    require(all(first_features.MEANING_SCOPE not in values for values in scopes.values()),
            "Verifica dei termini riservata al Gateway")
    if first_features.live_catalog(site):
        files["meaning"] = {"verify": first_features.MEANING_SCOPE}
        scopes["meaning"].add(first_features.MEANING_SCOPE)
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


def java_truststore(path):
    # The protected PKCS12 needs its import password to load the trusted certificates.
    return (f"-Djavax.net.ssl.trustStore={path} "
            "-Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit")


def truststore_environment(role, path):
    options = java_truststore(path)
    if role in ("udp", "ingestion", "semantic"):
        # On Alpine the launcher can re-exec with JDK_JAVA_OPTIONS in argv.
        # Override the image default (resilience already supplies ExitOnOOM)
        # and let HotSpot alone read the trust settings, after any re-exec.
        return {"JDK_JAVA_OPTIONS": "", "_JAVA_OPTIONS": options}
    return {"JDK_JAVA_OPTIONS": options}


def spaces(site, uids):
    from tools.storage import generation as storage
    cfg = site["access"]["storage"]
    root = storage.validate(cfg, frame_spec.path)
    old = storage.predecessor(cfg)
    require(old is not None or site["origin"].keys() == {"image", "networkId"},
            "Storage dichiarato assente ma sono presenti predecessori")
    require(cfg["renewal"]["clients"].keys() == set(storage.ROLES)
            and cfg["renewal"]["clients"]["onboarding"]["credentialFiles"][0]["env"] ==
            "OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE", "Storage credentials order")
    if old is None or "subnet" in cfg:
        from ipaddress import IPv4Network
        subnet = IPv4Network(cfg["subnet"])
        require(subnet.prefixlen <= 24 and not subnet.overlaps(IPv4Network(site["postgres"]["subnet"]))
                and cfg["ip"] == str(subnet[61]) and cfg["renewal"]["network"] == cfg["generation"]+"-s3"
                and cfg["renewal"]["network"] not in (site["postgres"]["network"],
                    site.get("recovery", {}).get("etcd", {}).get("network")), "Rete privata del deposito")
    else:
        require(cfg["renewal"]["network"] == site["postgres"]["network"], "Rete del predecessore")
    require(root.parent == frame_spec.path(site["root"]) and cfg["modules"] == uids
            and (old is None or frame_spec.disjoint(root, [frame_spec.path(p) for p in old["paths"]])),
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
            env[role]["AWS_EC2_METADATA_DISABLED"] = "true"
            env[role].update(truststore_environment(role, "/storage/" + store))
    for key, target in dict(index="/stato/indice", exports="/tmp", journal="/stato/giornale",
                            authority="/stato/autorita", probes="/var/lib/ouf-mcp").items():
        require(cfg["spaces"][key]["target"] == target, "Storage target")
    return mounts, env


def prepare(site, folder, staging, uids):
    a = site["access"]
    cert = a.get("certificateSettings")
    fields(a, "m8Uid storeSourceSha256 clients pins storage privateHost exchangeHost privatePort m8Host m8Ip m8Port "
           "statePort installationId timeoutSeconds catalogHash openData control gateway "
           "exchangeSha256 iamKind observation humanScopes reviewOffice eligibleFrom schemaVersion policyVersion "
           "operatorRole owner renewSeconds certificates codeRoot"
           + "".join(" "+k for k in ("mandateOwnerPath", "quarantineChannel") if k in a)
           + (" csvTerms" if "nativeMode" in a["control"] else "")
           + (" previousGateway" if "modules" in site["origin"] else "")
           + (" certificateSettings" if cert else ""))
    urls = origins(site)
    for name in ("private", "exchange", "m8"):
        mandate.origin(urls[name], name)
    require(len({a["privateHost"], a["exchangeHost"], a["m8Host"], site["domain"]}) == 4, "Gateway hosts")
    for key in ("privatePort", "m8Port", "statePort"):
        require(type(a[key]) is int and 0 < a[key] <= 65535, "Access port")
    # Two-second IAM call inside M8, four-second MCP HTTP client (batch_mandate.go).
    require(type(a["timeoutSeconds"]) is int and 2 < a["timeoutSeconds"] < 4, "M8 timeout outside MCP deadline")
    require(a["statePort"] not in (MCP_LOCAL_PORT, site["modules"]["mcp"]["port"]) and
            all(0 < m["port"] <= 65535 for m in site["modules"].values()), "Listener port")
    clients, pins = a["clients"], a["pins"]
    control = " control " + " ".join(evidence.PROFILES) if "sources" in a["control"] else ""
    fields(clients, "semantic mcp onboarding authorization udp ingestion identity ths human" + control
           + (" certificates" if cert else "") + (" meaning" if first_features.live_catalog(site) else ""))
    fields(pins, "semantic mcp onboarding authorization udp ingestion gateway m8"+control)
    fields(a["control"], "container port" + (" uid ip image sources nativeMode" if control else ""))
    if control:
        uid = a["control"]["uid"]
        require(type(uid) is int and 0 < uid < 2**31 and uid not in (*uids.values(), a["m8Uid"]), "Control UID")
    require(type(a["control"]["port"]) is int and 0 < a["control"]["port"] <= 65535, "Control port")
    require(site["audience"] not in clients.values() and len(set(clients.values())) == len(clients) and clients["mcp"] == site["client"]
            and all(contract.matches(contract.NAME, s) for s in [*clients.values(), a["control"]["container"],
                    a["installationId"], a["operatorRole"], a["owner"], a["schemaVersion"], a["policyVersion"]]),
            "Distinct IAM clients and named references required")
    require(all(contract.matches(contract.SHA, p) for p in [*pins.values(), a["exchangeSha256"]])
            and len(set(pins.values())) == len(pins) and contract.matches("sha256:" + contract.SHA, a["catalogHash"]),
            "Certificate or catalog pin")
    require(type(a["renewSeconds"]) is int and 1 <= a["renewSeconds"] <= 60, "Renewal interval")
    permission.window(dict(validFrom=a["eligibleFrom"], validUntil=permission.UNTIL_REVOKED))
    data = _open_data_projection(open_data_settings(a["openData"]))
    require(data["publicOrigin"] == urls["public"] and data["tenant"] == site["tenant"]
            and all(data["switches"].values()) and a["reviewOffice"] in data["offices"], "Open data binding")
    mounts, env = spaces(site, uids)
    if cert:
        require(type(cert["gid"]) is int and 0 < cert["gid"] < 2**31
                and cert["gid"] not in (*uids.values(), a["m8Uid"]), "Dedicated certificate group")
        report = site["root"]+"/certificate-report"
        tokens_root = site["root"]+"/certificate-tokens"
        for path in (report, tokens_root):
            require(frame_spec.disjoint(frame_spec.path(path), [frame_spec.path(a["storage"]["root"])]),
                    "Certificate directory overlaps storage")
        mounts["onboarding"].append(dict(source=report,
                                         target="/certificate-report", mode="dirRo"))
    exchange_path = folder / (a["exchangeSha256"] + ".json")
    require(not exchange_path.is_symlink(), "Exchange path")
    matrix = load(exchange_path)
    require(contract.digest(matrix) == a["exchangeSha256"], "Exchange contract")
    exchange = matrix["routes"]
    resources = gateway(site, folder, staging, urls, data)
    index = route_index(resources, site, data)
    routes = controls(site, urls)
    files, scopes = tokens(site, index, routes, exchange)
    if "liveCatalog" in site:
        from .catalogues import configuration
        scope = configuration(site)["gateway"]["scope"]
        require(all(scope not in values for values in scopes.values()), "Scope cataloghi non dedicato")
        scopes["semantic"].add(scope)
    listener, mcp = m8(site, urls)
    env["mcp"].update(mcp)
    env["mcp"].update(mcp_server(site))
    iam = plan.csv_additions(a["iamKind"], urls["issuer"], a["observation"], clients, scopes,
                             site["audience"], site["tenant"], urls["public"] + "/login/oauth2/code/ouf-ths")
    cfg = a["storage"]
    producers = {}
    for role in sorted(files):
        owner = "onboarding" if role == "authorization" else role
        if role in evidence.PROFILES:
            directory, gid = site["root"]+"/"+role+"-tokens", evidence.profiles(site)[role]["uid"]
        elif role == "control":
            directory, gid = site["root"]+"/control-tokens", a["control"]["uid"]
        elif role == "meaning":
            from tools.platform_restart.profile import WAIT_DIRS
            directory, gid = site["root"]+"/meaning-tokens", a["certificates"]["gateway"]["uid"]
            require(gid == WAIT_DIRS["gateway"][1] and frame_spec.disjoint(frame_spec.path(directory), [frame_spec.path(cfg["root"])]),
                    "Directory di verifica dei termini non isolata")
        elif role == "certificates":
            directory, gid = tokens_root, cert["gid"]
        else:
            directory = next(b["source"] for b in mounts[owner] if b["target"] == "/tokens")
            gid = uids[owner]
        producers[role] = dict(tenant=site["tenant"], audience=site["audience"], issuer=urls["issuer"],
                               client=clients[role], gid=gid, directory=directory + "/" + role,
                               files=files[role], interval=a["renewSeconds"], generation=cfg["generation"],
                               endpoint=urls["issuer"] + "/protocol/openid-connect/token",
                               ca=a["certificates"]["iam"]["chain"], credential=site["root"] + "/clients/" + role)
    from .renewal import keeper_profile
    producers["onboarding"]["keeper"] = keeper_profile(cfg)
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
    return dict(mounts=mounts, env=env, urls=urls, scopes=scopes, data=data, exchange=exchange,
                routes=routes, listener=listener, producers=producers)


def write_producers(site, ctx, staging):
    """Include empty directories declared in the final Spring configuration."""
    from . import renew
    for role, profile in ctx["producers"].items():
        declared = []
        if role in site["modules"]:
            for line in (staging / (role + ".properties")).read_text("ascii").splitlines():
                key, _, value = line.partition("=")
                if key.endswith("token-directory"):
                    prefix = f"/tokens/{role}/"
                    require(value.startswith(prefix), "Token directory drift")
                    declared.append(value[len(prefix):])
        profile["directories"] = renew.token_directories(profile["files"], declared)
        _write(staging / ("tokens-" + role + ".json"), profile)


def check_mcp_server(site, profile):
    install = profile["install"]
    entries = [r for r in install["env"] if r["name"].startswith("MCP_SERVER_")]
    expected = mcp_server(site)
    require(len(entries) == len(expected) and {r["name"]: r["value"] for r in entries} == expected,
            "MCP server TLS drift")
    storage = site["access"]["storage"]
    folder = storage["root"]+"/"+storage["spaces"]["mcp.config"]["name"]
    require([(b["source"], b["mode"]) for b in install["binds"]
             if b["target"] == "/config" or b["target"].startswith("/config/")] == [(folder, "dirRo")],
            "MCP server mount drift")
    ready = profile["readiness"]
    require(type(ready["port"]) is int and ready["port"] == MCP_LOCAL_PORT and "tls" not in ready
            and ready["path"] == "/health/ready"
            and ready["acceptStatus"] == [204], "MCP local probe drift")


def check(site, ctx, profiles, staging):
    """Check published bytes, not just the input parameters."""
    from . import csv_config, d213
    require(load(staging / "gateway.json") == transport(site, load(staging / "gateway-materialized.json")),
            "Gateway transport drift")
    require(load(staging / "m8.json") == m8(site, origins(site))[0], "M8 drift")
    require(load(staging / "rotte.json") == controls(site, origins(site)), "CSV routes drift")
    for row in ctx["routes"]["routes"]:
        caller = row["producer"].lower()
        file = control_file(row)
        producer = ctx["producers"][caller]
        require(producer["files"].get(file) == row["scope"] and row["clientId"] == producer["client"]
                and row["tokenFile"] == "/tokens/" + caller + "/" + file, "Control credential drift")
    for role, producer in ctx["producers"].items():
        require(load(staging / ("tokens-" + role + ".json")) == producer, "Token producer drift")
    for role in profiles:
        section = profiles[role]["install"]
        require(all(m in section["binds"] for m in ctx["mounts"][role]), "Storage drift")
        env = {r["name"]: r["value"] for r in section["env"]}
        expected = dict(ctx["env"][role])
        if role == "mcp":
            expected.update(csv_config.mcp(site, ctx))
            check_mcp_server(site, profiles[role])
            base = ctx["urls"]["services"] + "/internal/capabilities/v1/"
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
            if role == "semantic" and "mirror" in ctx:
                from . import ontopia
                mirror = ctx["mirror"]
                required.update(ontopia.properties(site, ctx, PurePosixPath(mirror["snapshot"]), mirror["policy"]))
            require(len({line.partition(b"=")[0] for line in actual}) == len(actual)
                    and set(d213.properties_bytes(required).splitlines()) <= set(actual), "CSV properties drift")
            identity = "ouf.iam." if role in ("onboarding", "semantic") else "ouf." + role + ".iam."
            baseline = {identity+"issuer": origins(site)["issuer"], identity+"audience": site["audience"],
                        identity+"enabled": "true", "server.port": site["modules"][role]["port"]}
            if role == "onboarding":
                baseline["ouf.runtime-publications.tenant-id"] = site["tenant"]
            else:
                baseline["ouf.authorization.registry-url"] = (ctx["urls"]["services"] +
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
                if key.endswith(("token-file", "token-directory")):
                    prefix = f"/tokens/{role}/"
                    producer = ctx["producers"][role]
                    require(value.startswith(prefix), "Token path drift")
                    member = value[len(prefix):]
                    if key.endswith("token-directory"):
                        require(member in producer.get("directories", []), "Token directory drift")
                    else:
                        require(member in producer["files"], "Token path drift")
        require(expected.items() <= env.items(), "CSV env drift")


def inventory(site):
    a = site["access"]
    storage = a["storage"]
    return dict(root=site["root"], storageRoot=storage["root"],
                storageTls=storage["configDir"]+"/"+storage["renewal"]["server"]["tlsDir"],
                generation=storage["generation"], caSha256=site["files"]["ca.pem"])


def installed_policy(permissions):
    # Bootstrap and the installation card establish the first operational version.
    bundle = permissions["bundle"]
    return dict(target=permissions["target"], bundle=bundle["bundleId"], version=bundle["version"] + 1)


def jobs(site, staging, ctx, permissions, profiles, plan):
    from .renew import units
    from tools.cert_autorenew.table import generate
    a = site["access"]
    code = str(frame_spec.path(a["codeRoot"]))
    storage = a["storage"]
    generation = storage["generation"]
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", generation), "Generation unit name")
    producers = ctx["producers"]
    policy = installed_policy(permissions) if permissions and permissions["target"] else None
    inv = dict(inventory(site), policy=policy)
    if "certificateSettings" in a:
        onb = site["modules"]["onboarding"]
        inv["certificateSettings"] = dict(host=f"{onb['container']}:{onb['port']}", address=onb["ip"],
            token=producers["certificates"]["directory"]+"/settings",
            report=site["root"]+"/certificate-report", gid=storage["modules"]["onboarding"])
        cert = inv["certificateSettings"]
        parent = frame_spec.path(producers["certificates"]["directory"]).parent
        (staging / f"ouf-{generation}-certificates.conf").write_bytes(
            (f"d {cert['report']} 0750 root {cert['gid']} -\n"
             f"d {parent} 0750 root {producers['certificates']['gid']} -\n").encode("ascii"))
    generate(site, ctx, inv, staging, profiles, plan)
    for role, row in producers.items():
        label = "tokens-"+role
        interval = row["interval"]
        writable = str(frame_spec.path(row["directory"]).parent)
        filename = label + ".json"
        pin = hashlib.sha256((staging / filename).read_bytes()).hexdigest()
        for name, content in units(site["root"], code, generation+"-"+label, filename, pin, interval, writable,
                                   row.get("keeper")).items():
            (staging / name).write_bytes(content.encode("ascii"))
