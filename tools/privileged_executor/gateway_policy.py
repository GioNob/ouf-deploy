"""Root installation bindings and the two closed Gateway request shapes."""
from enum import IntEnum
from typing import NamedTuple
import ipaddress
from pathlib import PurePosixPath as Path
import re


KINDS = ("upstreams", "services", "plugin_configs", "plugin_metadata", "global_rules", "routes")
ID = r"[A-Za-z0-9._-]{1,64}"
MAX_CHANGE_PATHS = 64
START_ENV = "gateway.analysisStartKeyEnv"
START_FILE = "gateway.analysisStartKeyFile"
DELEGATION_ENV = "gateway.delegationKeyEnv"
ENV_NAME = r"[A-Z][A-Z0-9_]{0,127}"


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def valid_start_key(values):
    env, key, delegation = (values.get(field) for field in (START_ENV, START_FILE, DELEGATION_ENV))
    return (match(ENV_NAME, env) and match(ENV_NAME, delegation) and env != delegation
            and isinstance(key, str) and key.startswith("/") and not key.startswith("//")
            and Path(key) != Path("/") and ".." not in Path(key).parts
            and not any(ord(char) < 32 or ord(char) == 127 for char in key))


def valid_profile(profile):
    if not isinstance(profile, dict) or set(profile) != {
        "source", "values", "container", "dockerSocket", "keyFile", "host", "port", "adminPath"
    }:
        return False
    source = profile["source"]
    values = profile["values"]
    if isinstance(values, dict) and (START_ENV in values or START_FILE in values):
        if not valid_start_key(values) or values[START_FILE] == profile["keyFile"]:
            return False
    if not isinstance(source, dict) or set(source) != {"repository", "workflow"}:
        return False
    paths = (profile["dockerSocket"], profile["keyFile"])
    try:
        loopback = isinstance(profile["host"], str) and ipaddress.ip_address(profile["host"]).is_loopback
    except ValueError:
        return False
    return (loopback and type(profile["port"]) is int and 0 < profile["port"] < 65536
            and match(r"(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+", profile["adminPath"])
            and match(r"[A-Za-z0-9][A-Za-z0-9_.-]*/ouf-api-gateway", source["repository"])
            and match(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml", source["workflow"])
            and match(r"[A-Za-z0-9][A-Za-z0-9_.-]*", profile["container"])
            and all(isinstance(p, str) and Path(p).is_absolute() and ".." not in Path(p).parts for p in paths)
            and isinstance(values, dict)
            and all(match(r"[A-Za-z][A-Za-z0-9_.-]{0,127}", k) and (isinstance(v, str) or type(v) is int)
                    for k, v in values.items()))


def valid_request(req, common):
    number = r"[1-9][0-9]{0,19}"
    if req.get("phase") == "plan" and "releaseRun" in req:
        return (set(req) == common | {"operation", "releaseRun", "receipt"}
                and match(number, req["releaseRun"]) and match(r"[0-9a-f]{64}", req["receipt"]))
    if req.get("phase") == "return":
        return set(req) == common | {"operation", "releaseRun"} and match(number, req["releaseRun"])
    if "windowRun" in req:
        if "opening" in req or not match(number, req["windowRun"]) or req["windowRun"] == req["run"]:
            return False
        common = common | {"windowRun"}
    if "opening" in req:
        if req["opening"] != "chatbot":
            return False
        common = common | {"opening"}
    return (set(req) == common | {"operation", "sourceRun", "artifact", "sourcePr", "sourceCommit"}
            and req["phase"] in ("plan", "apply") and match(r"[0-9a-f]{40}", req["sourceCommit"])
            and all(match(number, req[key]) for key in ("sourceRun", "sourcePr", "artifact")))


class Stage(IntEnum):
    AVVIO = 1
    APERTO = 2


OPEN = "public-open-data"
REFUSAL = OPEN + "-object-refusal"
SLUG = r"(?!(?:catalogo|ente|ufficio)(?:/|$))(?=[a-z0-9-]{1,80}(?:/|$))[a-z0-9]+(?:-[a-z0-9]+)*"
OBJECT = SLUG + r"/oggetti/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
REFUSAL_PATH = "^/opendata/.*/oggetti(?:/|$)"


def public_path(stem):
    return rf"^/opendata/(?:catalogo\.(?:ttl|rdf|jsonld)|{SLUG}(?:/{stem}\.(?:csv|jsonld|ttl))?|{OBJECT})?$"


def terminal_refusal(body):
    plugins = body.get("plugins", {})
    guard = plugins.get("serverless-pre-function", {}) if isinstance(plugins, dict) else None
    if not isinstance(guard, dict):
        return False
    functions = guard.get("functions", [])
    return ("methods" not in body and body.get("priority") == -1
            and not {"upstream", "upstream_id", "service_id", "plugin_config_id"} & body.keys()
            and body.get("vars") == [["uri", "~~", REFUSAL_PATH]]
            and plugins.keys() == {"serverless-pre-function"} and guard.get("phase") == "rewrite"
            and isinstance(functions, list) and len(functions) == 1 and isinstance(functions[0], str)
            and all(s in functions[0] for s in ("^/opendata/"+OBJECT+"$", "405 or 404", "return ngx.exit(")))


def object_stream(plugins):
    if not isinstance(plugins, dict) or plugins.keys() != {
            "serverless-pre-function", "serverless-post-function", "limit-count", "client-control"}:
        return False
    if not all(isinstance(plugin, dict) for plugin in plugins.values()):
        return False
    client, stream = plugins["serverless-pre-function"], plugins["serverless-post-function"]
    for plugin, phase in ((client, "rewrite"), (stream, "access")):
        code = plugin.get("functions")
        if (plugin.get("phase") != phase or not isinstance(code, list) or len(code) != 1
                or not isinstance(code[0], str) or not code[0]):
            return False
    return (plugins["limit-count"].get("rejected_code") == 429
            and plugins["client-control"].get("max_body_size") == 1
            and all(part in stream["functions"][0] for part in (
                "/oggetti/", "path='/api/public/v1/open-data' .. suffix")))


def object_routes_valid(resources, domain, enabled):
    seen = set()
    for row in resources:
        if row["kind"] != "routes":
            continue
        name, body = row["id"], row["body"]
        if not enabled:
            if name == REFUSAL or name == OPEN and "/oggetti/" in str(body.get("vars")):
                return False
            continue
        if name not in (OPEN, REFUSAL):
            if "/opendata/*" in body.get("uris", [body.get("uri")]):
                return False
            continue
        labels = body.get("labels", {})
        if (name in seen or body.get("host") != domain or body.get("uri") != "/opendata/*"
                or {"hosts", "uris", "filter_func", "remote_addr", "remote_addrs"} & body.keys()
                or labels.get("ouf-exposure") != "public" or body.get("status", 1) != 1):
            return False
        seen.add(name)
        if name == REFUSAL:
            if not terminal_refusal(body):
                return False
        else:
            stem = labels.get("ouf-file-stem")
            if not (match("[a-z0-9]+(?:-[a-z0-9]+)*", stem)
                    and body.get("methods") == ["GET", "HEAD"] and body.get("priority", 0) == 0
                    and body.get("vars") == [["uri", "~~", public_path(stem)]]
                    and object_stream(body.get("plugins"))):
                return False
    return not enabled or seen == {OPEN, REFUSAL}


def public_routes(resources, domain, private_host, private_port):
    """Project only selectors. The second hop retains the original Host and all authorization."""
    result, internal = [], []
    for item in resources:
        if item["kind"] != "routes":
            continue
        body = item["body"]
        labels = body.get("labels")
        exposure = labels.get("ouf-exposure") if isinstance(labels, dict) else None
        if exposure not in ("internal", "public"):
            raise ValueError("Gateway ouf-exposure required")
        if "hosts" in body or "host" in body and not isinstance(body["host"], str):
            raise ValueError("Gateway host selector")
        host = body.get("host", domain)
        if not match("[A-Za-z0-9.-]+", host) or exposure == "public" and host.lower() != domain.lower():
            raise ValueError("Gateway public host")
        if type(body.get("status", 1)) is not int or body.get("status", 1) not in (0, 1):
            raise ValueError("Gateway route status")
        if body.get("status", 1) == 0:
            continue
        refusal = item["id"] == REFUSAL
        if refusal and not (terminal_refusal(body) and exposure == "public" and "host" in body
                            and body.get("uri") == "/opendata/*"):
            raise ValueError("Gateway open data refusal")
        methods = body.get("methods")
        paths = body.get("uris", [body.get("uri")])
        if (("uri" in body) == ("uris" in body) or not isinstance(paths, list) or not paths
                or not all(match(r"/[^*?#\s]+\*?|/", path) for path in paths)
                or not refusal and (not isinstance(methods, list) or not methods
                                    or not all(match("[A-Z]+", m) for m in methods))):
            raise ValueError("Gateway route selector")
        if item["id"] == "public-open-data" and not (
                exposure == "public" and "host" in body and methods == ["GET", "HEAD"] and paths == ["/opendata/*"]):
            raise ValueError("Gateway open data selector")
        if exposure == "internal":
            if host.lower() == domain.lower():
                internal.append((paths, methods))
            continue
        if any(k in body for k in ("filter_func", "remote_addrs")):
            raise ValueError("Unsupported public route selector")
        selectors = {k: body[k] for k in ("uri", "uris", "methods", "vars", "priority") if k in body}
        if selectors.get("priority") == 0:
            selectors.pop("priority")  # Admin read-back may supply this default on return.
        # The public hop must outlive the private route, including the MCP
        # response and the managed picker. Never copy plugins or credentials.
        timeout = body.get("upstream", {}).get("timeout")
        outer = {}
        if timeout and "read" in timeout:
            outer["timeout"] = dict(connect=max(60, timeout.get("connect", 0)),
                                    send=max(60, timeout.get("send", 0)), read=max(60, timeout["read"] + 5))
        result.append(dict(id=item["id"], host=domain, **selectors,
                           upstream=dict(type="roundrobin", scheme="https", pass_host="pass", **outer,
                                         nodes=[dict(host=private_host, port=private_port, weight=1)])))

    def overlaps(x, y):
        return x == y or x.endswith("*") and y.startswith(x[:-1]) or y.endswith("*") and x.startswith(y[:-1])

    # A hostless internal selector would still match a forwarded public request.
    for row in result:
        for paths, methods in internal:
            if ("methods" not in row or set(methods).intersection(row["methods"])) and any(
                    overlaps(x, y) for x in paths for y in row.get("uris", [row.get("uri")])):
                raise ValueError("Gateway public and internal routes overlap")
    return sorted(result, key=lambda row: row["id"])


class Route(NamedTuple):
    minimum: Stage | None  # None reserves the separate Internet decision.
    host: str | None
    methods: str
    paths: tuple[str, ...]
    service: str | None


AVVIO, APERTO = Stage
TABLE_REVIEW = "/api/internal/v1/mcp/table-review/"
PUBLIC = "gateway.publicApiHost"
INTERNAL = "gateway.sourceApi.internalHost"
EXCHANGE = "gateway.rowModel.exchangeHost"

# Closed inventory of publisher selectors. A new ID or path requires review here.
_BASE_ROUTES = {
    "authorization-ths-api": Route(AVVIO, None, "GET POST", ("/trusted-human/authorization/api/proposals/*", "/trusted-human/authorization/api/permissions", "/trusted-human/authorization/api/revocations"), "ouf-onboarding"),
    "authorization-ths-login": Route(AVVIO, None, "GET", ("/oauth2/authorization/ouf-ths", "/login/oauth2/code/ouf-ths"), "ouf-onboarding"),
    "authorization-ths-logout": Route(AVVIO, None, "POST", ("/trusted-human/authorization/logout",), "ouf-onboarding"),
    "authorization-ths-page": Route(AVVIO, None, "GET", ("/trusted-human/authorization/", "/trusted-human/authorization/permissions.js", "/trusted-human/authorization/permissions.css", "/trusted-human/authorization/session.js"), "ouf-onboarding"),
    "codelist-artifact-i-receipt": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/semantic/row-model/codelist/artifact",), "ouf-semantic-registry"),
    "codelist-catalog": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/semantic/row-model/catalog",), "ouf-semantic-registry"),
    "codelist-check-i": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/ingestion/mapping-compatibility",), "ouf-ingestion-runtime"),
    "codelist-check-u": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/udp/mapping-compatibility",), "ouf-udp-object-resolution"),
    "codelist-first-lot": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/ingestion/codelist/first-lot",), "ouf-ingestion-runtime"),
    "codelist-mandate": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v2/onboarding/row-model/codelist/mandate",), "ouf-onboarding"),
    "codelist-manifest-i": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/semantic/row-model/codelist/index",), "ouf-semantic-registry"),
    "codelist-pin-csv": Route(AVVIO, EXCHANGE, "GET", ("/api/internal/v2/onboarding/row-model/pin",), "ouf-onboarding"),
    "codelist-preflight": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/ingestion/lot-preflights",), "ouf-ingestion-runtime"),
    "codelist-probe-mandate": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v2/onboarding/row-model/codelist/probe",), "ouf-onboarding"),
    "codelist-probe-read": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/udp/codelist/probe",), "ouf-udp-object-resolution"),
    "codelist-probe-recheck": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/ingestion/codelist/probe",), "ouf-ingestion-runtime"),
    "codelist-probe-snapshot": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/sources/codelist/probe",), "ouf-source-api-adapter"),
    "codelist-project": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v2/onboarding/row-model/project",), "ouf-onboarding"),
    "codelist-read": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/udp/codelist/read",), "ouf-udp-object-resolution"),
    "codelist-ready-first-lot": Route(AVVIO, EXCHANGE, "HEAD", ("/api/internal/v1/ingestion/codelist/first-lot",), "ouf-ingestion-runtime"),
    "codelist-ready-verify": Route(AVVIO, EXCHANGE, "HEAD", ("/api/internal/v1/semantic/row-model/codelist",), "ouf-semantic-registry"),
    "codelist-recheck": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/ingestion/codelist/recheck",), "ouf-ingestion-runtime"),
    "codelist-snapshot": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/sources/codelist/snapshot",), "ouf-source-api-adapter"),
    "codelist-summary": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v2/onboarding/row-model/read",), "ouf-onboarding"),
    "codelist-verify": Route(AVVIO, EXCHANGE, "POST", ("/api/internal/v1/semantic/row-model/codelist",), "ouf-semantic-registry"),
    "lot-bulk-group": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-handoff-groups",), "ouf-udp-object-resolution"),
    "lot-bulk-manifest": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-manifests",), "ouf-udp-object-resolution"),
    "lot-bulk-original": Route(AVVIO, INTERNAL, "PUT", ("/api/internal/v1/lake/originals/*",), "ouf-udp-object-resolution"),
    "lot-bulk-original-custody": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/lake/original-custody",), "ouf-udp-object-resolution"),
    "mcp-authorization-policy-bundle-read": Route(AVVIO, None, "GET", ("/internal/capabilities/v1/authorization/policy-bundle/active",), "ouf-onboarding"),
    "onboarding-identity-preflight-read": Route(AVVIO, None, "GET", ("/api/udp/v1/governance/internal/identity/preflight",), "ouf-udp-object-resolution"),
    "onboarding-managed-file-read": Route(AVVIO, INTERNAL, "GET", ("/internal/object-storage/v1/content",), "ouf-onboarding"),
    "onboarding-managed-file-read-own": Route(AVVIO, PUBLIC, "GET", ("/internal/object-storage/v1/content",), "ouf-onboarding"),
    "r2b-publication-resolution": Route(AVVIO, None, "GET", ("/api/onboarding/v1/runtime/publications/*",), "ouf-onboarding"),
    "r2b-semantic-reference": Route(AVVIO, None, "GET", ("/api/semantic/v1/references:resolve",), "ouf-semantic-registry"),
    "r2b-semantic-reference-batch": Route(AVVIO, None, "POST", ("/api/semantic/v1/references:resolve-batch",), "ouf-semantic-registry"),
    "r4a-onboarding-ingestion-compatibility": Route(AVVIO, None, "POST", ("/api/internal/v1/onboarding/compatibility/ingestion-runtime",), "ouf-onboarding"),
    "r4a-onboarding-ingestion-compatibility-read": Route(AVVIO, None, "GET", ("/api/internal/v1/onboarding/compatibility/ingestion-runtime",), "ouf-onboarding"),
    "r4a-onboarding-ingestion-configuration-read": Route(AVVIO, None, "GET", ("/api/internal/v1/onboarding/ingestion-configuration",), "ouf-onboarding"),
    "r4a-onboarding-runtime-publications-list": Route(AVVIO, None, "GET", ("/api/onboarding/v1/runtime/publications",), "ouf-onboarding"),
    "r4a-udp-runtime-handoff-write": Route(AVVIO, None, "POST", ("/api/internal/v1/handoffs",), "ouf-udp-object-resolution"),
    "r4a-udp-runtime-lake-write": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/lake/objects",), "ouf-udp-object-resolution"),
    "row-model-assess": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/row-model/assess",), "ouf-semantic-registry"),
    "row-model-assess-ready": Route(AVVIO, INTERNAL, "HEAD", ("/api/internal/v1/semantic/row-model/assess",), "ouf-semantic-registry"),
    "row-model-attest": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/attest",), "ouf-onboarding"),
    "row-model-attest-ready": Route(AVVIO, INTERNAL, "HEAD", ("/api/internal/v2/onboarding/row-model/attest",), "ouf-onboarding"),
    "row-model-authorization-ingestion-decision": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v1/authorization/ingestion-decision",), "ouf-onboarding"),
    "row-model-catalog": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/row-model/catalog",), "ouf-semantic-registry"),
    "row-model-catalog-changed": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/catalog-changed",), "ouf-onboarding"),
    "row-model-catalog-ready": Route(AVVIO, INTERNAL, "HEAD", ("/api/internal/v1/semantic/row-model/catalog",), "ouf-semantic-registry"),
    "row-model-codelist": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/row-model/codelist",), "ouf-semantic-registry"),
    "row-model-csv-evidence": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/csv-evidence",), "ouf-onboarding"),
    "row-model-csv-evidence-ready": Route(AVVIO, INTERNAL, "HEAD", ("/api/internal/v2/onboarding/row-model/csv-evidence",), "ouf-onboarding"),
    "row-model-families": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/row-model/families",), "ouf-semantic-registry"),
    "row-model-handoff-outcomes": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v1/handoff-outcomes",), "ouf-udp-object-resolution"),
    "row-model-handoff-read": Route(AVVIO, EXCHANGE, "GET", ("/api/internal/v1/handoffs/*",), "ouf-udp-object-resolution"),
    "row-model-ingestion-authorization-decisions": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/authorization/decisions",), "ouf-ingestion-runtime"),
    "row-model-ingestion-authorization-decisions-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/authorization/decisions/lookup",), "ouf-ingestion-runtime"),
    "row-model-ingestion-mapping-compatibility": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/mapping-compatibility",), "ouf-ingestion-runtime"),
    "row-model-ingestion-onboarding-decisions": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/onboarding/decisions",), "ouf-ingestion-runtime"),
    "row-model-ingestion-onboarding-decisions-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/onboarding/decisions/lookup",), "ouf-ingestion-runtime"),
    "row-model-ingestion-onboarding-withdrawals": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/onboarding/withdrawals",), "ouf-ingestion-runtime"),
    "row-model-ingestion-onboarding-withdrawals-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/row-model/onboarding/withdrawals/lookup",), "ouf-ingestion-runtime"),
    "row-model-ingestion-quarantines": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/operations/quarantines",), "ouf-ingestion-runtime"),
    "row-model-lot-candidate": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/onboarding/lot-candidates/resolve",), "ouf-onboarding"),
    "row-model-lot-distinct": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/lot-distinct/resolve",), "ouf-ingestion-runtime"),
    "row-model-lot-grant": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/onboarding/lot-grants",), "ouf-onboarding"),
    "row-model-lot-handoffs": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-handoffs",), "ouf-udp-object-resolution"),
    "row-model-lot-preflight": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/ingestion/lot-preflights",), "ouf-ingestion-runtime"),
    "row-model-lot-run": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/onboarding/lot-runs/resolve",), "ouf-onboarding"),
    "row-model-mapping-bundle": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v1/onboarding/mapping-bundles/resolve",), "ouf-onboarding"),
    "row-model-mapping-evidence": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v1/onboarding/mapping-evidence/resolve",), "ouf-onboarding"),
    "row-model-onboarding-ingestion-decision": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v1/onboarding/ingestion-decision",), "ouf-onboarding"),
    "row-model-onboarding-lot-outcomes": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/onboarding/lot-outcomes",), "ouf-onboarding"),
    "row-model-pin": Route(AVVIO, INTERNAL, "GET", ("/api/internal/v2/onboarding/row-model/pin",), "ouf-onboarding"),
    "row-model-pin-ready": Route(AVVIO, INTERNAL, "HEAD", ("/api/internal/v2/onboarding/row-model/pin",), "ouf-onboarding"),
    "row-model-project": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/project",), "ouf-onboarding"),
    "row-model-publication": Route(AVVIO, INTERNAL, "GET", ("/api/onboarding/v1/runtime/publications/resolve",), "ouf-onboarding"),
    "row-model-publication-active": Route(AVVIO, INTERNAL, "GET", ("/api/onboarding/v1/runtime/publications/*",), "ouf-onboarding"),
    "row-model-read": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/read",), "ouf-onboarding"),
    "row-model-reconcile": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/reconcile",), "ouf-onboarding"),
    "row-model-terms": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/row-model/terms",), "ouf-semantic-registry"),
    "row-model-udp-authorization-decision": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-control/AUTHORIZATION/decision",), "ouf-udp-object-resolution"),
    "row-model-udp-authorization-decision-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-control/AUTHORIZATION/decision/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-authorization-decisions": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/authorization/decisions",), "ouf-udp-object-resolution"),
    "row-model-udp-authorization-decisions-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/authorization/decisions/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-installed-authorization": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/mapping-compatibility/installed/AUTHORIZATION",), "ouf-udp-object-resolution"),
    "row-model-udp-installed-onboarding": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/mapping-compatibility/installed/ONBOARDING",), "ouf-udp-object-resolution"),
    "row-model-udp-lot-head-authorization": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-head/AUTHORIZATION",), "ouf-udp-object-resolution"),
    "row-model-udp-lot-head-ingestion": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-head/INGESTION",), "ouf-udp-object-resolution"),
    "row-model-udp-lot-head-onboarding": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-head/ONBOARDING",), "ouf-udp-object-resolution"),
    "row-model-udp-lot-quarantine-onboarding": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-quarantine/ONBOARDING",), "ouf-udp-object-resolution"),
    "row-model-udp-lot-outcomes": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-outcomes",), "ouf-udp-object-resolution"),
    "row-model-udp-mapping-compatibility": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/mapping-compatibility",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-decisions": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/decisions",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-decisions-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/decisions/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-install": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-control/ONBOARDING/install",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-install-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/lot-control/ONBOARDING/install/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-open-data": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/open-data",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-open-data-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/open-data/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-visibility": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/visibility",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-visibility-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/visibility/lookup",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-withdrawals": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/withdrawals",), "ouf-udp-object-resolution"),
    "row-model-udp-onboarding-withdrawals-lookup": Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/udp/row-model/onboarding/withdrawals/lookup",), "ouf-udp-object-resolution"),
    "trusted-human-authorization-delete": Route(AVVIO, None, "DELETE", ("/api/trusted-human/v1/authorization/*",), "ouf-onboarding"),
    "trusted-human-authorization-get": Route(AVVIO, None, "GET", ("/api/trusted-human/v1/authorization/*",), "ouf-onboarding"),
    "trusted-human-authorization-post": Route(AVVIO, None, "POST", ("/api/trusted-human/v1/authorization/*",), "ouf-onboarding"),
    "trusted-human-authorization-put": Route(AVVIO, None, "PUT", ("/api/trusted-human/v1/authorization/*",), "ouf-onboarding"),
    "codelist-propose": Route(APERTO, EXCHANGE, "POST", ("/api/internal/v2/onboarding/row-model/propose",), "ouf-onboarding"),
    "mcp-generic-execution": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute",), "ouf-mcp-server"),
    "mcp-ingestion-run-recovery-link": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.onboarding.ths-links.ingestion-run-recovery",), "ouf-onboarding"),
    "mcp-permissions-propose": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/authorization/propose",), "ouf-onboarding"),
    "mcp-permissions-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/authorization/read",), "ouf-onboarding"),
    "mcp-permissions-status": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/authorization/status",), "ouf-onboarding"),
    "mcp-semantic-discovery-adopt": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/adopt",), "ouf-semantic-registry"),
    "mcp-semantic-discovery-candidates": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/candidates",), "ouf-semantic-registry"),
    "mcp-semantic-discovery-request": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/request",), "ouf-semantic-registry"),
    "mcp-semantic-discovery-status": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/status",), "ouf-semantic-registry"),
    "mcp-semantic-get": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/get",), "ouf-semantic-registry"),
    "mcp-semantic-review-link": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.onboarding.ths-links.semantic-review",), "ouf-onboarding"),
    "mcp-semantic-search": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/search",), "ouf-semantic-registry"),
    "mcp-semantic-search-batch": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/consultation/search-batch",), "ouf-semantic-registry"),
    "public-mcp-endpoint": Route(APERTO, None, "POST", ("/mcp",), "ouf-mcp-server"),
    "public-mcp-oauth-protected-resource": Route(APERTO, None, "GET", ("/.well-known/oauth-protected-resource",), None),
    "r4a-ingestion-human-quarantine-read": Route(APERTO, None, "GET", ("/api/trusted-human/v1/ingestion/quarantine/*",), "ouf-ingestion-runtime"),
    "r4a-ingestion-human-quarantine-retry": Route(APERTO, None, "POST", ("/api/trusted-human/v1/ingestion/quarantine/*",), "ouf-ingestion-runtime"),
    "r4a-udp-human-materialization-retry": Route(APERTO, PUBLIC, "POST", ("/api/udp/v1/governance/materialization/jobs/*",), "ouf-udp-object-resolution"),
    "r4a-udp-human-materialization-review": Route(APERTO, PUBLIC, "GET", ("/api/udp/v1/governance/materialization/jobs/*",), "ouf-udp-object-resolution"),
    "row-model-adopt": Route(APERTO, INTERNAL, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/adopt",), "ouf-semantic-registry"),
    "row-model-catalog-changed-retry": Route(APERTO, INTERNAL, "POST", ("/trusted-human/v1/semantic/row-model/catalog-changed/retry",), "ouf-semantic-registry"),
    "row-model-discovery-assess": Route(APERTO, INTERNAL, "POST", ("/internal/capabilities/v1/execute/semantic/discovery/assess",), "ouf-semantic-registry"),
    "row-model-propose": Route(APERTO, INTERNAL, "POST", ("/api/internal/v2/onboarding/row-model/propose",), "ouf-onboarding"),
    "semantic-approval-request": Route(APERTO, None, "POST", ("/api/semantic/v1/approval-challenges",), "ouf-semantic-registry"),
    "semantic-artifact-propose": Route(APERTO, None, "POST", ("/api/semantic/v1/artifacts",), "ouf-semantic-registry"),
    "semantic-artifact-search": Route(APERTO, None, "GET", ("/api/semantic/v1/search",), "ouf-semantic-registry"),
    "semantic-human-card": Route(APERTO, None, "GET", ("/api/trusted-human/v1/semantic-approval-challenges/*",), "ouf-semantic-registry"),
    "semantic-human-decision": Route(APERTO, None, "POST", ("/api/trusted-human/v1/semantic-approval-challenges/*",), "ouf-semantic-registry"),
    "semantic-human-publish": Route(APERTO, None, "POST", ("/api/trusted-human/v1/semantic-approval-challenges/*",), "ouf-semantic-registry"),
    "semantic-human-terms": Route(APERTO, None, "GET", ("/api/trusted-human/v1/semantic-published-terms",), "ouf-semantic-registry"),
    "semantic-proposal-create": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/create",), "ouf-semantic-registry"),
    "semantic-proposal-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/read",), "ouf-semantic-registry"),
    "semantic-proposal-review": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/review",), "ouf-semantic-registry"),
    "semantic-proposal-validate": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/semantic/validate",), "ouf-semantic-registry"),
    "semantic-rdf-import": Route(APERTO, None, "POST", ("/api/semantic/v1/imports",), "ouf-semantic-registry"),
    "semantic-revision-validate": Route(APERTO, None, "POST", ("/api/semantic/v1/revisions/*",), "ouf-semantic-registry"),
    "ths-codelist-doubts-approve": Route(APERTO, None, "POST", ("/api/udp/v1/governance/codelist/doubts/approve",), "ouf-udp-object-resolution"),
    "ths-codelist-doubts-read": Route(APERTO, None, "POST", ("/api/udp/v1/governance/codelist/doubts/read",), "ouf-udp-object-resolution"),
    "ths-identity-preflight-create": Route(APERTO, None, "POST", ("/api/udp/v1/governance/identity/preflight",), "ouf-udp-object-resolution"),
    "ths-identity-preflight-read": Route(APERTO, None, "GET", ("/api/udp/v1/governance/identity/preflight",), "ouf-udp-object-resolution"),
    "ths-open-data-preview": Route(APERTO, None, "POST", ("/api/udp/v1/open-data/preview",), "ouf-udp-object-resolution"),
    "ths-published-data-read": Route(APERTO, None, "POST", ("/api/udp/v1/objects/published",), "ouf-udp-object-resolution"),
    "ths-resolution-package-confirm": Route(APERTO, None, "POST", ("/api/udp/v1/governance/resolution/issues/package/confirm",), "ouf-udp-object-resolution"),
    "ths-resolution-package-read": Route(APERTO, None, "GET", ("/api/udp/v1/governance/resolution/issues/package",), "ouf-udp-object-resolution"),
    "trusted-human-codelist-doubts": Route(APERTO, None, "GET", ("/trusted-human/codelist-doubts/", "/trusted-human/codelist-doubts/review.js", "/trusted-human/codelist-doubts/review.css", "/trusted-human/codelist-doubts/api/page"), "ouf-onboarding"),
    "trusted-human-codelist-doubts-approve": Route(APERTO, None, "POST", ("/trusted-human/codelist-doubts/api/approve",), "ouf-onboarding"),
    "trusted-human-ingestion-onboarding-readiness": Route(APERTO, None, "POST", ("/api/trusted-human/v1/ingestion/onboarding-readiness",), "ouf-ingestion-runtime"),
    "trusted-human-ingestion-run-abort": Route(APERTO, None, "POST", ("/api/trusted-human/v1/ingestion/runs/*",), "ouf-ingestion-runtime"),
    "trusted-human-ingestion-run-read": Route(APERTO, None, "GET", ("/api/trusted-human/v1/ingestion/runs/*",), "ouf-ingestion-runtime"),
    "trusted-human-ingestion-run-recovery": Route(APERTO, None, "GET POST", ("/trusted-human/ingestion-run-recovery/*",), "ouf-onboarding"),
    "trusted-human-ingestion-run-resume": Route(APERTO, None, "POST", ("/api/trusted-human/v1/ingestion/runs/*",), "ouf-ingestion-runtime"),
    "trusted-human-installation-get": Route(APERTO, None, "GET", ("/api/trusted-human/v1/installations/*",), "ouf-onboarding"),
    "trusted-human-installation-post": Route(APERTO, None, "POST", ("/api/trusted-human/v1/installations/*",), "ouf-onboarding"),
    "trusted-human-managed-file-actions-post": Route(APERTO, None, "POST", ("/api/onboarding/v1/managed-files/*",), "ouf-onboarding"),
    "trusted-human-managed-file-picker": Route(APERTO, None, "GET POST", ("/trusted-human/managed-files/*",), "ouf-onboarding"),
    "trusted-human-managed-file-preview-get": Route(APERTO, None, "GET", ("/api/onboarding/v1/managed-files/*",), "ouf-onboarding"),
    "trusted-human-managed-file-upload": Route(APERTO, None, "POST", ("/api/managed-sources/v1/files",), "ouf-onboarding"),
    "trusted-human-onboarding-approvals-get": Route(APERTO, None, "GET", ("/api/trusted-human/v1/approval-challenges/*",), "ouf-onboarding"),
    "trusted-human-onboarding-approvals-post": Route(APERTO, None, "POST", ("/api/trusted-human/v1/approval-challenges/*",), "ouf-onboarding"),
    "trusted-human-onboarding-lifecycle-get": Route(APERTO, None, "GET", ("/api/onboarding/v1/sources/*",), "ouf-onboarding"),
    "trusted-human-onboarding-lifecycle-post": Route(APERTO, None, "POST", ("/api/onboarding/v1/sources/*",), "ouf-onboarding"),
    "trusted-human-onboarding-lifecycle-put": Route(APERTO, None, "PUT", ("/api/onboarding/v1/sources/*",), "ouf-onboarding"),
    "trusted-human-onboarding-sources-get": Route(APERTO, None, "GET", ("/api/onboarding/v1/sources",), "ouf-onboarding"),
    "trusted-human-onboarding-sources-post": Route(APERTO, None, "POST", ("/api/onboarding/v1/sources",), "ouf-onboarding"),
    "trusted-human-open-data": Route(APERTO, None, "GET", ("/trusted-human/published-data/api/open-data",), "ouf-onboarding"),
    "trusted-human-open-data-post": Route(APERTO, None, "POST", ("/trusted-human/published-data/api/open-data/prepare", "/trusted-human/published-data/api/open-data/preview", "/trusted-human/published-data/api/open-data/decide", "/trusted-human/published-data/api/open-data/stop"), "ouf-onboarding"),
    "trusted-human-published-data": Route(APERTO, None, "GET", ("/trusted-human/published-data/", "/trusted-human/published-data/review.js", "/trusted-human/published-data/review.css", "/trusted-human/published-data/api/rows", "/trusted-human/published-data/api/visibility", "/trusted-human/published-data/api/publications"), "ouf-onboarding"),
    "trusted-human-published-data-post": Route(APERTO, None, "POST", ("/trusted-human/published-data/api/visibility", "/trusted-human/published-data/api/visibility/decide", "/trusted-human/published-data/api/visibility/confirm", "/trusted-human/published-data/api/visibility/seen", "/trusted-human/published-data/api/withdraw"), "ouf-onboarding"),
    "trusted-human-resolution-review": Route(APERTO, None, "GET POST", ("/trusted-human/resolution/*",), "ouf-onboarding"),
    "trusted-human-semantic-review": Route(APERTO, None, "GET POST", ("/trusted-human/semantic/*",), "ouf-onboarding"),
    "codelist-open": Route(APERTO, EXCHANGE, "POST", ("/api/internal/v1/onboarding/managed-file-mcp/create",), "ouf-onboarding"),
    "codelist-source-chat": Route(APERTO, EXCHANGE, "GET", ("/api/internal/v2/onboarding/row-model/source",), "ouf-onboarding"),
    "execute-ouf-ingestion-acquisition-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.ingestion.acquisition.read",), "ingestion-acquisition-reader"),
    "execute-ouf.gateway.operations.incidents": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.gateway.operations.incidents",), "ouf-gateway-control-plane"),
    "execute-ouf.gateway.operations.summary": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.gateway.operations.summary",), "ouf-gateway-control-plane"),
    "execute-ouf.ingestion.operations.incidents": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.ingestion.operations.incidents",), "ouf-ingestion-runtime"),
    "execute-ouf.ingestion.operations.summary": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.ingestion.operations.summary",), "ouf-ingestion-runtime"),
    "execute-ouf.operations.incidents": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.operations.incidents",), "mcp-operational-aggregate"),
    "execute-ouf.operations.summary": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.operations.summary",), "mcp-operational-aggregate"),
    "execute-urban-acquisition-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/urban.acquisition.read",), "udp-acquisition-reader"),
    "execute-urban-object-search": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/urban.object.search",), "ouf-udp-object-resolution"),
    "mcp-codelist-doubts-count": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/codelist.doubt.count",), "ouf-udp-object-resolution"),
    "mcp-generic-recovery": Route(APERTO, PUBLIC, "POST", ("/internal/capabilities/v1/recovery",), "ouf-udp-object-resolution"),
    "mcp-ingestion-history": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.ingestion.history",), "ouf-ingestion-runtime"),
    "mcp-ingestion-status": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.ingestion.status",), "ouf-ingestion-runtime"),
    "mcp-managed-file-create": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/create",), "ouf-onboarding"),
    "mcp-managed-file-handoff": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/handoff",), "ouf-onboarding"),
    "mcp-managed-file-handoff-issue": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/handoff-issue",), "ouf-onboarding"),
    "mcp-managed-file-preview": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/preview",), "ouf-onboarding"),
    "mcp-managed-file-profile": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/profile",), "ouf-onboarding"),
    "mcp-managed-file-review-prepare": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/review-prepare",), "ouf-onboarding"),
    "mcp-managed-file-review-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/review-read",), "ouf-onboarding"),
    "mcp-managed-file-upload": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/managed.file/upload",), "ouf-onboarding"),
    "mcp-operations-explain": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/ouf.operations.explain",), "ouf-ingestion-runtime"),
    "mcp-related-search": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/urban.object.related_search",), "ouf-udp-object-resolution"),
    "mcp-source-revision-prepare": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/source.revision/prepare",), "ouf-onboarding"),
    "mcp-source-revision-read": Route(APERTO, None, "POST", ("/internal/capabilities/v1/execute/source.revision/read",), "ouf-onboarding"),
    "row-model-create": Route(APERTO, INTERNAL, "POST", ("/internal/capabilities/v1/execute/managed.file/create",), "ouf-onboarding"),
    "row-model-get": Route(APERTO, INTERNAL, "POST", ("/internal/capabilities/v1/execute/semantic/get",), "ouf-semantic-registry"),
    "row-model-managed-review-prepare": Route(APERTO, INTERNAL, "POST", ("/internal/capabilities/v1/execute/managed.file/review-prepare",), "ouf-onboarding"),
    "row-model-source": Route(APERTO, INTERNAL, "GET", ("/api/internal/v2/onboarding/row-model/source",), "ouf-onboarding"),
    # D-219 e Recuperi. Selettori del pacchetto, stadio deciso dal sito.
    "r4a-ingestion-human-quarantine-list": Route(APERTO, None, "GET", ("/api/trusted-human/v1/ingestion/quarantine",), "ouf-ingestion-runtime"),
    "r4a-udp-human-materialization-list": Route(APERTO, PUBLIC, "GET", ("/api/udp/v1/governance/materialization/jobs",), "ouf-udp-object-resolution"),
    "semantic-discovery-operations-read": Route(APERTO, PUBLIC, "GET", ("/api/semantic/v1/operations/discovery",), "ouf-semantic-registry"),
    "semantic-discovery-operations-resume": Route(APERTO, PUBLIC, "POST", ("/api/semantic/v1/operations/discovery/incidents/*",), "ouf-semantic-registry"),
    "semantic-human-proposal-create": Route(APERTO, None, "POST", ("/api/semantic/v1/proposal-commands/create",), "ouf-semantic-registry"),
    "semantic-human-proposal-read": Route(APERTO, None, "POST", ("/api/semantic/v1/proposal-commands/read",), "ouf-semantic-registry"),
    "semantic-human-proposal-review": Route(APERTO, None, "POST", ("/api/semantic/v1/proposal-commands/review",), "ouf-semantic-registry"),
    "semantic-human-proposal-validate": Route(APERTO, None, "POST", ("/api/semantic/v1/proposal-commands/validate",), "ouf-semantic-registry"),
}


CSV_BASE = "/api/internal/v1/udp/csv-version"
CSV_OPERATIONS = ("start", "group", "resume", "finish", "lookup", "differences", "lists")
CSV_ROUTES = {"row-model-csv-version-"+op: Route(
    AVVIO, INTERNAL, "POST", (CSV_BASE+"/"+op,), "ouf-udp-object-resolution") for op in CSV_OPERATIONS}
CSV_LISTS = tuple("/api/internal/v2/onboarding/row-model/"+op for op in ("destinations", "destination-selection"))
CSV_ROUTES.update({"row-model-"+path.rsplit("/", 1)[1]: Route(
    APERTO, INTERNAL, "POST", (path,), "ouf-onboarding") for path in CSV_LISTS})


CSV_GRANTS = {
    "row-model-create": (None, "ouf.managed-source.onboarding.create"),
    "row-model-destinations": (None, "ouf.managed-source.onboarding.read"),
    "row-model-destination-selection": (None, "ouf.managed-source.onboarding.read"),
    "row-model-ingestion-mapping-compatibility": ("onboarding", "ouf.ingestion.mapping.check"),
    "row-model-udp-mapping-compatibility": ("onboarding", "ouf.udp.mapping.check"),
    "row-model-udp-onboarding-install": ("onboarding", "ouf.udp.lot.onboarding.install"),
    **{"row-model-csv-version-"+op: ("onboarding", "ouf.udp.mapping.check") for op in CSV_OPERATIONS if op != "lists"},
    "row-model-csv-version-lists": ("ingestion", "udp.candidate.write"),
}


def version_routes_valid(resources, private, enabled):
    """The publisher also revises CREATE, both checks and INSTALL in place."""
    seen = set()
    for item in resources:
        if item["kind"] != "routes":
            continue
        name, body = item["id"], item["body"]
        labels = body.get("labels", {})
        paths = body.get("uris", [body.get("uri", "")])
        if not isinstance(labels, dict) or not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            return False
        if not (name in CSV_ROUTES or "ouf-csv-version" in labels or "ouf-csv-version-sha256" in labels
                or any("/csv-version" in path or path in CSV_LISTS for path in paths)):
            continue
        if not enabled or name not in CSV_GRANTS or name in seen:
            return False
        seen.add(name)
        spec = CSV_ROUTES.get(name) or _BASE_ROUTES[name]
        plugins = body.get("plugins")
        if not isinstance(plugins, dict):
            return False
        oidc = plugins.get("openid-connect")
        guard = plugins.get("serverless-post-function")
        caller, scope = CSV_GRANTS[name]
        if not (labels.get("ouf-exposure") == "internal" and body.get("host") == private
                and "hosts" not in body and "uris" not in body and body.get("uri") == spec.paths[0]
                and body.get("methods") == ["POST"] and body.get("status", 1) == 1
                and labels.get("ouf-csv-version") == "ouf.csv-version.v1"
                and labels.get("ouf-csv-version-sha256") == "d232845b217e5afad83bc7afc5de598354497610cb449bf9d7f940660c9e23ca"
                and isinstance(oidc, dict) and oidc.get("ssl_verify") is True and oidc.get("bearer_only") is True
                and isinstance(guard, dict) and guard.get("functions")
                and labels.get("ouf-caller") == caller and oidc.get("required_scopes") == [scope]
                and (caller is not None or labels.get("ouf-protocol") == "MCP")):
            return False
    return seen == (CSV_GRANTS.keys() if enabled else set())


REFERENCE_BASE = "/api/internal/v1/udp/row-model/onboarding/references"
REFERENCE_ROUTE = "row-model-udp-onboarding-references"
REFERENCE_READ = "row-model-reference-definitions-read"
DOUBTS = "/trusted-human/reference-doubts/"
REFERENCE_ROUTES = {
    REFERENCE_READ: Route(AVVIO, INTERNAL, "POST", ("/api/internal/v1/semantic/reference-definitions/read",),
                          "ouf-semantic-registry"),
    **{REFERENCE_ROUTE+suffix.replace("/", "-"): Route(
        AVVIO, INTERNAL, "POST", (REFERENCE_BASE+suffix,), "ouf-udp-object-resolution")
       for suffix in ("", "/lookup", "/preview")},
    **{"ths-reference-doubts-"+op: Route(
        APERTO, INTERNAL, "POST", ("/api/udp/v1/governance/references/doubts/"+op,), "ouf-udp-object-resolution")
       for op in ("read", "decide")},
    "trusted-human-reference-doubts": Route(APERTO, None, "GET", (DOUBTS, DOUBTS+"review.js", DOUBTS+"review.css", DOUBTS+"api/page"), "ouf-onboarding"),
    "trusted-human-reference-doubts-decide": Route(APERTO, None, "POST", (DOUBTS+"api/decide",), "ouf-onboarding"),
}
REFERENCE_SCOPES = {
    REFERENCE_READ: ["ouf.semantic.reference-definition.read"],
    REFERENCE_ROUTE: ["ouf.udp.onboarding.references.write"],
    REFERENCE_ROUTE+"-lookup": ["ouf.udp.onboarding.references.write"],
    REFERENCE_ROUTE+"-preview": ["ouf.udp.onboarding.references.preview"],
    "ths-reference-doubts-read": ["reference.doubt.read", "urban.object.read", "urban.relationship.read"],
    "ths-reference-doubts-decide": ["reference.doubt.read", "reference.doubt.decide", "authority.override"],
}


def reference_variant(plugins, request, response):
    validation = plugins.get("request-validation", {})
    variants = validation.get("body_schema", {}).get("oneOf", [])
    matches = [v for v in variants if v.get("properties", {}).get("contract", {}).get("const") == request]
    guards = plugins.get("serverless-pre-function", {}).get("functions", [])
    answers = plugins.get("serverless-post-function", {}).get("functions", [])
    if len(variants) != 2 or len(matches) != 1:
        return False
    schema, = matches
    names = {"contract", "recordType", "targetType", "cursor"}
    if request == "ReferenceKeysV1":
        names.update(("binding", "targetSourceId", "relationIri"))
        binding = schema["properties"].get("binding", {})
        scope = {"tenant", "sourceId", "practiceRef", "revision", "configurationHash", "ruleId"}
        if (binding.get("additionalProperties") is not False or set(binding.get("properties", {})) != scope
                or set(binding.get("required", [])) != scope):
            return False
        samples = [v["properties"]["samples"] for v in variants if "samples" in v.get("properties", {})]
        if len(samples) != 1 or samples[0].get("maxItems") != 0:
            return False
    else:
        names.update(("properties", "links", "key"))
    return (validation.get("max_req_body_size") == 1 << 20 and schema.get("additionalProperties") is False
            and set(schema.get("required", [])) == set(schema["properties"]) == names
            and any(request in hook for hook in guards) and any(response in hook for hook in answers))


def reference_routes_valid(resources, private, ths, enabled):
    """Check publisher selectors and credentials. This does not qualify the IAM override."""
    seen = set()
    for item in resources:
        if item["kind"] != "routes":
            continue
        name, body = item["id"], item["body"]
        labels = body.get("labels", {})
        paths = body.get("uris", [body.get("uri", "")])
        if name == "trusted-human-onboarding-review":
            plugins = body.get("plugins", {})
            practice = plugins.get("client-control", {}).get("_meta", {}).get("pre_function", "")
            guards = plugins.get("serverless-pre-function", {}).get("functions", [])
            if enabled and (not all(c in practice for c in ("ReferenceQuestionsV1", "ReferencePreparationV1",
                                                             "ReferenceLocalPreviewResultV1"))
                            or not any("ReferencePrepareV1" in hook and "ReferenceLocalPreviewV1" in hook
                                       for hook in guards)):
                return False
            if not enabled and "ReferenceQuestionsV1" in practice:
                return False
        if name not in REFERENCE_ROUTES:
            if "ouf-reference" in labels or any(
                    p.startswith((REFERENCE_BASE, DOUBTS, "/api/udp/v1/governance/references/",
                                  "/api/internal/v1/semantic/reference-definitions/")) for p in paths):
                return False
            continue
        spec = REFERENCE_ROUTES[name]
        plugins = body.get("plugins", {})
        if (not enabled or name in seen or paths != list(spec.paths) or "hosts" in body
                or ("uri" in body) == ("uris" in body) or body.get("methods") != [spec.methods]
                or body.get("status", 1) != 1 or not plugins.get("serverless-pre-function", {}).get("functions")):
            return False
        seen.add(name)
        if name not in REFERENCE_SCOPES:
            scope = "reference.doubt." + ("read" if spec.methods == "GET" else "decide")
            if "host" in body or labels.get("ouf-exposure") != "public" or labels.get("ouf-capability") != scope:
                return False
            continue
        human = name.startswith("ths-")
        caller = "human" if human else "onboarding-or-udp" if name == REFERENCE_READ else "onboarding"
        oidc = plugins.get("openid-connect", {})
        if not (body.get("host") == private and labels.get("ouf-exposure") == "internal"
                and labels.get("ouf-caller") == caller and labels.get("ouf-capability") == REFERENCE_SCOPES[name][int(name == "ths-reference-doubts-decide")]
                and (not human or ths and labels.get("ouf-ths-client-id") == ths)
                and oidc.get("required_scopes") == REFERENCE_SCOPES[name]
                and oidc.get("ssl_verify") is True and oidc.get("bearer_only") is True
                and plugins.get("proxy-rewrite", {}).get("uri") == spec.paths[0]
                and plugins.get("serverless-post-function", {}).get("functions")):
            return False
        if name == REFERENCE_READ and not reference_variant(
                plugins, "ReferenceCandidatesV1", "ReferenceCandidatesPageV1"):
            return False
        if name == REFERENCE_ROUTE+"-preview" and not reference_variant(
                plugins, "ReferenceKeysV1", "ReferenceKeysPageV1"):
            return False
        if name in (REFERENCE_ROUTE, REFERENCE_ROUTE+"-preview"):
            incoming, outgoing = (labels.get(k) for k in ("ouf-delegation-key-env", "ouf-owner-key-env"))
            expected = ({"$installation":"gateway.rowModel.onboardingDelegationKeyEnv"},
                        {"$installation":"gateway.rowModel.referenceReceiptKeyEnv"}) if isinstance(private, dict) else (
                        "ONBOARDING_OWNER_KEY", "UDP_OWNER_KEY")
            if (incoming, outgoing) != expected:
                return False
    return seen == (REFERENCE_ROUTES.keys() if enabled else set())


def discovery_routes(features):
    return {
        "row-model-meaning-current": Route(APERTO, INTERNAL, "POST", (features.CURRENT_PATH,), "ouf-onboarding"),
        "row-model-discovery-proof": Route(APERTO, INTERNAL, "POST", (features.PROOF_PATH,), "ouf-semantic-registry"),
        "semantic-human-proposal-adopt": Route(APERTO, None, "POST", (features.ADOPT_PATH,), "ouf-semantic-registry"),
    }


def route_inventory(features, *, live=False):
    routes = dict(_BASE_ROUTES)
    if features.discovery_v2(live):
        routes.update(discovery_routes(features))
    routes["public-open-data"] = Route(APERTO if features.enabled("openData") else None,
                                       PUBLIC, "GET HEAD", ("/opendata/*",), "ouf-udp-object-resolution")
    if features.enabled("csvPublicLinks"):
        routes[REFUSAL] = Route(APERTO, PUBLIC, "", ("/opendata/*",), None)
    if features.enabled("references"):
        routes.update(REFERENCE_ROUTES)
    if features.enabled("csvVersion"):
        routes.update(CSV_ROUTES)
    routes["trusted-human-onboarding-review"] = Route(
        APERTO, None, "GET POST", tuple(features.review_paths()), "ouf-onboarding")
    selectors = {}
    for action in features.review_actions():
        rid = "ths-table-review-"+action
        suffix = "" if action == "read" else "/"+action
        selectors[rid] = "^"+TABLE_REVIEW+r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"+suffix+"$"
        routes[rid] = Route(APERTO, None, "GET" if action == "read" else "POST",
                            (TABLE_REVIEW+"*",), "ouf-mcp-server")
    return routes, selectors


# A2 also compiles this policy alone to validate the installation profile.
if __package__:
    from tools.site_profile import first_features
    ROUTES, TABLE_SELECTORS = route_inventory(first_features)
