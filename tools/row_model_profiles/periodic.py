"""Reconcile the C7 candidate with a separately approved read-only inventory."""

import re

from . import H, ROOT, digest, fields, identifier, load, require
from .profile import PROFILE, PROFILE_HASH

DIRECTORY = ROOT / "profiles/row-model"
OVERLAY = DIRECTORY / "periodic-candidate.json"
ROLES = {"semantic", "onboarding", "authorization", "ingestion", "udp", "gateway", "mcp", "iam", "mock"}
EXPORTERS = {"onboarding", "authorization", "ingestion", "udp", "gateway", "mcp"}
SOURCE_FORMS = {"source-api", "source-api-conversation", "analysis-batch-start"}
EXCHANGE_PEERS = {"onboarding": {"ingestion", "udp"}, "authorization": {"ingestion", "udp"}}
CONTEXT = "line a2Hash release profileHash overlayHash images mock"
COMMON_BINDINGS = "host ip cidr port network domain endpoint path container profile"
ROLE_BINDINGS = {
    "onboarding": "rowControlRoutes publication",
    "authorization": "iamControl audit revocations",
    "ingestion": "activation execution vertical mappingBundle controls",
    "udp": "historicalContracts policy recovery",
}
GRANT_CAPABILITIES = ("ouf.onboarding.configuration.read", "ouf.onboarding.mapping-evidence.read",
                      "datalake.write", "udp.candidate.write", "ouf.udp.lot-outcome.write",
                      "ouf.onboarding.lot-outcome.write")


def ref(value):
    require(re.fullmatch(r"ref:[A-Za-z0-9._/-]+", identifier(value)), "PERIODIC_REFERENCE")
    return value


def positive(value):
    require(type(value) is int and 0 < value < 2**53, "PERIODIC_LIMIT")
    return value


def unique(values, validator):
    require(type(values) is list and values, "PERIODIC_COVERAGE")
    require(len({validator(x) for x in values}) == len(values), "PERIODIC_DUPLICATE")
    return set(values)


def external_iam(approved):
    return identifier(approved["images"]["iam"]["revision"]).startswith("ref:")


def inventory(value, approval):
    fields(value, CONTEXT + " legacyHash bundleHash bundleCaptureHash publicManifestHash replicaIds "
           "parametersHash reservations nativeRoutes baseOptions")
    require(H(value) == digest(approval), "PERIODIC_INVENTORY_PIN")
    require(H(load(PROFILE)) == value["profileHash"] == PROFILE_HASH
            and H(load(OVERLAY)) == value["overlayHash"], "PERIODIC_PROFILE_PIN")
    ref(value["line"])
    for key in ("a2Hash", "release", "legacyHash", "bundleHash", "bundleCaptureHash",
                "publicManifestHash", "parametersHash"):
        digest(value[key])
    require(value["images"].keys() == ROLES == value["replicaIds"].keys(), "PERIODIC_ROLES")
    replicas = set()
    for role, pin in value["images"].items():
        fields(pin, "revision digest predecessor predecessorConfig")
        for key in ("digest", "predecessor", "predecessorConfig"):
            digest(pin[key])
        if role == "iam" and external_iam(value):
            ref(pin["revision"])
            require(value["replicaIds"][role] == [], "PERIODIC_EXTERNAL_IAM")
            continue
        require(re.fullmatch("[a-f0-9]{40}", identifier(pin["revision"])), "PERIODIC_REVISION")
        ids = unique(value["replicaIds"][role], ref)
        require(not replicas & ids, "PERIODIC_REPLICA_REUSE")
        replicas.update(ids)
    fields(value["mock"], "number revision digest profileHash")
    require(type(value["mock"]["number"]) is int and value["mock"]["number"] == 7
            and value["mock"]["revision"] == value["images"]["mock"]["revision"]
            and value["mock"]["digest"] == value["images"]["mock"]["digest"], "PERIODIC_MOCK_PIN")
    digest(value["mock"]["profileHash"])
    require(type(value["reservations"]) is list, "PERIODIC_RESERVATIONS")
    if value["reservations"]:
        unique(value["reservations"], digest)
    return value


def channels(overlay):
    """Return C1 paths below the private Gateway, in addition to frozen exchange."""
    limit = overlay["limits"]
    prefix = "/api/internal/v1/"
    rows = []

    def post(path, scope, caller, write=False, response=None):
        rows.append(dict(uri=prefix + path, method="POST", scope="ouf." + scope, caller=caller,
                         maxRequestBytes=limit["writeRequestBytes" if write else "lookupRequestBytes"],
                         maxResponseBytes=response, idempotency="body-hash" if write else None))

    post("ingestion/lot-preflights", "ingestion.lot-preflight.write", "onboarding", True)
    for role in ("onboarding", "authorization"):
        post("udp/mapping-compatibility/installed/" + role.upper(), f"udp.lot.{role}.installed.read", role)
    for role in ("ingestion", "onboarding", "authorization"):
        post("udp/lot-head/" + role.upper(), f"udp.lot.{role}.head.read", role)
    post("onboarding/lot-grants", "onboarding.lot-grant.request", "ingestion", True,
         limit["onboardingResponseBytes"])
    post("onboarding/source-api/run-receipts/{sourceId}", "source.api.run-receipt.report", "ingestion", True,
         limit["onboardingResponseBytes"])
    return rows


def bundle(value, approved, enabled, overlay):
    """Compare the normalized capture of the generated bundle and its exact artifact pin."""
    fields(value, "artifactHash publicManifestHash options routes")
    require(H(value) == approved["bundleCaptureHash"] and value["artifactHash"] == approved["bundleHash"]
            and value["publicManifestHash"] == approved["publicManifestHash"], "PERIODIC_BUNDLE_PIN")
    require(type(value["options"]) is list and type(approved["baseOptions"]) is list
            and all(identifier(s).startswith("--include-") for s in approved["baseOptions"]),
            "PERIODIC_OPTIONS")
    flags = set(approved["baseOptions"])
    require("--include-periodic-lots" not in flags, "PERIODIC_BASE_OPTION")
    if enabled:
        flags.update(overlay["gatewayOptions"])
    require(sorted(value["options"]) == sorted(flags), "PERIODIC_OPTIONS")
    require(type(value["routes"]) is list, "PERIODIC_ROUTES")
    actual = {}
    for route in value["routes"]:
        key = (route["method"], route["uri"])
        require(key not in actual, "PERIODIC_ROUTE_DUPLICATE")
        actual[key] = route
    for expected in channels(overlay):
        key = (expected["method"], expected["uri"])
        if not enabled:
            require(key not in actual, "PERIODIC_ROUTE_WHILE_OFF")
            continue
        require(key in actual, "PERIODIC_MISSING_ROUTE")
        route = actual[key]
        fields(route, "uri method scope caller maxRequestBytes maxResponseBytes idempotency "
               "private tls mtls noStore retries redirects query")
        require(route == dict(expected, private=True, tls=True, mtls=True, noStore=True,
                              retries=0, redirects=False, query=None)
                and type(route["retries"]) is int
                and type(route["maxRequestBytes"]) is int, "PERIODIC_ROUTE")
    if not enabled:
        return
    frozen = load(DIRECTORY / "row-model-exchange.json")["channels"]
    exchange = frozen[:18]
    required = exchange + [row for row in frozen if row["uri"].startswith("/api/internal/v2/")
                           or row["uri"] in ("/api/internal/v1/lake/objects",
                                            "/api/internal/v1/handoffs/{handoffId}",
                                            "/api/internal/v1/handoff-outcomes")]
    for row in required:
        key = (row["method"], row["uri"])
        require(key in actual, "PERIODIC_MISSING_NATIVE_ROUTE")
        route = actual[key]
        require(route["scope"] == row["scope"] and route["private"] is True and route["tls"] is True,
                "PERIODIC_NATIVE_ROUTE")
        if row in exchange:
            require(route["mtls"] is True and type(route["retries"]) is int and route["retries"] == 0
                    and route["caller"] == row["caller"] and type(route["maxRequestBytes"]) is int
                    and route["maxRequestBytes"] == row["maxRequestBytes"],
                    "PERIODIC_EXCHANGE_ROUTE")
        if row.get("query") == ["scopeHash"]:
            require(route["query"] == "scopeHash=[0-9a-f]{64}" and route["maxRequestBytes"] == 0,
                    "PERIODIC_SCOPE_QUERY")
        if "lotHeader" in row:
            require(route["lotHeader"] == row["lotHeader"] and route["legacyWithoutHeader"] is True,
                    "PERIODIC_RAW")
    require(approved["nativeRoutes"].keys() == SOURCE_FORMS, "PERIODIC_ROUTE_FAMILIES")
    families = set()
    for routes in approved["nativeRoutes"].values():
        require(type(routes) is list and routes, "PERIODIC_ROUTE_FAMILIES")
        for expected in routes:
            fields(expected, "method uri hash")
            key = (expected["method"], expected["uri"])
            require(key in actual and key not in families and actual[key]["private"] is True
                    and H(actual[key]) == digest(expected["hash"]), "PERIODIC_NATIVE_ROUTE_PIN")
            families.add(key)


def bindings(parameters, approved, overlay):
    require(H(parameters) == approved["parametersHash"], "PERIODIC_PARAMETERS_PIN")
    fields(parameters, "roles identities fetchScope timeoutMs quota reservations stores")
    require(parameters["roles"].keys() == ROLES and parameters["reservations"]
            and parameters["reservations"] == approved["reservations"], "PERIODIC_PARAMETERS")
    external = external_iam(approved)
    for role, values in parameters["roles"].items():
        expected = "endpoint profile" if role == "iam" and external else (
            COMMON_BINDINGS + " " + ROLE_BINDINGS.get(role, "")).strip()
        fields(values, expected)
        for value in values.values():
            ref(value)
    fetch = identifier(parameters["fetchScope"])
    require(re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", fetch), "PERIODIC_FETCH_SCOPE")
    require(parameters["timeoutMs"].keys() == ROLES == parameters["quota"].keys(), "PERIODIC_LIMITS")
    for group in ("timeoutMs", "quota"):
        for value in parameters[group].values():
            positive(value)
    capabilities = {role: set() for role in ROLES}
    for row in channels(overlay):
        capabilities[row["caller"]].add(row["scope"])
    for row in load(DIRECTORY / "row-model-exchange.json")["channels"][:18]:
        capabilities[row["caller"]].add(row["scope"])
    capabilities["ingestion"].update(GRANT_CAPABILITIES)
    require(not any(fetch in scopes for scopes in capabilities.values()), "PERIODIC_FETCH_SCOPE")
    capabilities["ingestion"].add(fetch)
    identities = parameters["identities"]
    require(identities.keys() == (ROLES - {"iam"} if external else ROLES), "PERIODIC_IDENTITIES")
    clients, certificates, materials = set(), set(), set()
    for role, row in identities.items():
        fields(row, "client certificate certificateFile keyFile trust issuer realm audience tenant tokens exchangePeers")
        client = identifier(row["client"])
        cert = digest(row["certificate"])
        require(client not in clients and cert not in certificates, "PERIODIC_IDENTITY_REUSE")
        clients.add(client)
        certificates.add(cert)
        for name in ("trust", "issuer", "realm", "audience", "tenant"):
            ref(row[name])
        require(row["tokens"].keys() == capabilities[role], "PERIODIC_TOKEN_COVERAGE")
        for material in [row["certificateFile"], row["keyFile"], *row["tokens"].values()]:
            require(ref(material) not in materials, "PERIODIC_MATERIAL_REUSE")
            materials.add(material)
        require(row["exchangePeers"].keys() == EXCHANGE_PEERS.get(role, set()), "PERIODIC_EXCHANGE_PEERS")
        for target, peer in row["exchangePeers"].items():
            fields(peer, "client certificate certificateFile keyFile trust issuer audience tenant")
            receiver = identities[target]
            require(peer["client"] == client and all(peer[k] == receiver[k] for k in ("issuer", "audience", "tenant"))
                    and digest(peer["certificate"]) not in certificates, "PERIODIC_EXCHANGE_IDENTITY")
            certificates.add(peer["certificate"])
            ref(peer["trust"])
            for name in ("certificateFile", "keyFile"):
                require(ref(peer[name]) not in materials, "PERIODIC_MATERIAL_REUSE")
                materials.add(peer[name])
    stores = parameters["stores"]
    fields(stores, "journal projection")
    for store in stores.values():
        fields(store, "volume owner durable writer")
        ref(store["volume"])
        require(store["owner"] == "ingestion" and store["durable"] is True
                and store["writer"] in approved["replicaIds"]["ingestion"], "PERIODIC_CUSTODY")
    require(stores["journal"]["volume"] != stores["projection"]["volume"]
            and stores["journal"]["writer"] == stores["projection"]["writer"], "PERIODIC_CUSTODY")


def replicas(rows, parameters, approved, overlay):
    require(rows.keys() == ROLES, "PERIODIC_REPLICAS")
    for role, captures in rows.items():
        require(set(captures) == set(approved["replicaIds"][role]), "PERIODIC_REPLICAS")
        if role == "iam" and external_iam(approved):
            require(captures == {}, "PERIODIC_EXTERNAL_IAM")
            continue
        identity = parameters["identities"][role]
        names = ("certificateFile", "keyFile", "trust")
        mounts = {identity[name]: "ro" for name in names} | dict.fromkeys(identity["tokens"].values(), "ro")
        for peer in identity["exchangePeers"].values():
            mounts.update({peer[name]: "ro" for name in names})
        for replica, row in captures.items():
            fields(row, "image pins reservations identity mounts stores native settingsHash")
            require(row["image"] == approved["images"][role]["digest"]
                    and row["pins"] == {key: approved[key] for key in ("release", "profileHash", "overlayHash")}
                    and row["reservations"] == parameters["reservations"], "PERIODIC_REPLICA_PIN")
            require(row["identity"] == identity and row["mounts"] == mounts, "PERIODIC_CERT_OR_MOUNT")
            require(row["settingsHash"] == H(parameters["roles"][role]), "PERIODIC_REPLICA_BINDINGS")
            native = dict.fromkeys(overlay["native"].get(role, []), True)
            if role == "udp":
                native.update(load(PROFILE)["udpCandidate"])
            require(H(row["native"]) == H(native), "PERIODIC_NATIVE_BINDINGS")
            access = {}
            if role == "ingestion":
                access = {store["volume"]: "rw" if store["writer"] == replica else "ro"
                          for store in parameters["stores"].values()}
            require(row["stores"] == access, "PERIODIC_STORE_ACCESS")


def check_static(approved, approval, observed):
    inventory(approved, approval)
    overlay = load(OVERLAY)
    fields(observed, "switches legacy bundle parameters replicas m8")
    require(H(observed["legacy"]) == approved["legacyHash"], "PERIODIC_LEGACY_DRIFT")
    settings = observed["switches"]
    core = set(overlay["switches"].values())
    v = set(overlay["qualificationV"])
    require(type(settings) is dict and settings.keys() <= core | v
            and all(type(value) is bool for value in settings.values()), "PERIODIC_SWITCH_LITERAL")
    require(not any(settings.get(key) for key in v), "PERIODIC_V_SEPARATE")
    enabled = settings.get(overlay["switches"]["deploy"], overlay["defaultEnabled"])
    require(all(settings.get(key, False) == enabled for key in core), "PERIODIC_PARTIAL_SWITCHES")
    require(H(observed["m8"]) == H({"batchOptIn": False, "dispatchEnabled": False, "authorizationRef": None}),
            "PERIODIC_M8_SEPARATE")
    bundle(observed["bundle"], approved, enabled, overlay)
    if enabled or observed["parameters"] or observed["replicas"]:
        bindings(observed["parameters"], approved, overlay)
        replicas(observed["replicas"], observed["parameters"], approved, overlay)
    return enabled


def rollback(approved, capture):
    """Check a return receipt after the candidate has stopped taking new work."""
    fields(capture, "startsClosed pending before predecessor")
    require(capture["startsClosed"] is True and type(capture["pending"]) is int and capture["pending"] == 0,
            "PERIODIC_DRAIN_REQUIRED")
    fields(capture["before"], "denials acks reservations")
    fields(capture["predecessor"], "denials acks reservations images")
    for key in ("denials", "acks", "reservations"):
        before, previous = capture["before"][key], capture["predecessor"][key]
        require(type(before) is list and type(previous) is list
                and len(set(before)) == len(before) and len(set(previous)) == len(previous)
                and all(digest(x) for x in before + previous)
                and set(before) <= set(previous), "PERIODIC_RETURN_STATE")
    require(set(approved["reservations"]) <= set(capture["before"]["reservations"]),
            "PERIODIC_RETURN_RESERVATIONS")
    require(capture["predecessor"]["images"] == {
        role: {"image": pins["predecessor"], "config": pins["predecessorConfig"]}
        for role, pins in approved["images"].items()
    }, "PERIODIC_RETURN_PIN")
