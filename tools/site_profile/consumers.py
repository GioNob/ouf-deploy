"""Offline admission of C4 projections. Never construct missing runtime facts."""

from urllib.parse import urlsplit

from tools.iam_profile import profile as iam_profile
from tools.module_release import contract, frame_spec, transport
from tools.platform_restart import profile as restart
from tools.privileged_executor import gateway_policy
from .projections import SPRING
from .schema import Invalid
from .validate import MODULE, require


def _iam(profile, active, files):
    iam = profile["iam"]
    issuer = iam["issuer"]
    seen = set()
    for key in ("issuer", "tokenEndpoint", "jwks", "introspection"):
        url = iam[key]
        require(iam_profile.https(url) and url not in seen, "IAM_ENDPOINT", "$.iam." + key)
        seen.add(url)
    if iam["kind"] == "keycloak-ouf":
        require(iam["caRef"] == profile["pki"]["caRef"], "CA_MISMATCH", "$.iam.caRef")
        try:
            iam_profile.keycloak_limits({"trust": {"issuer": issuer}})
        except iam_profile.Invalid:
            raise Invalid("IAM_ISSUER", "$.iam.issuer") from None
    if "realm" in iam and (iam["kind"] == "keycloak-ouf" or "/realms/" in urlsplit(issuer).path):
        require(urlsplit(issuer).path.endswith("/realms/" + iam["realm"]), "IAM_REALM", "$.iam.issuer")
        for key in ("tokenEndpoint", "jwks", "introspection"):
            require(iam[key].startswith(issuer + "/"), "IAM_ISSUER", "$.iam." + key)
    field = "$.iam.t2ProfileRef"
    if not profile["features"]["t2"]:
        require(files is None, "T2_DISABLED", field)
        return {"status": "DISABLED"}
    require(files and len(files) == 5 and files[0] == iam["t2ProfileRef"], "T2_INPUT_REQUIRED", field)
    _, path, pin, bindings_path, bindings_pin = files
    try:
        doc = iam_profile.read_json(path)
        bindings = iam_profile.read_json(bindings_path)
        require(iam_profile.digest(doc) == pin and iam_profile.digest(bindings) == bindings_pin,
                "T2_DIGEST", field)
        iam_profile.validate(doc, bindings)
    except iam_profile.Invalid:
        raise Invalid("T2_REJECTED", field) from None
    trust = doc["trust"]
    require(doc["installationId"] == profile["site"]["installationId"]
            and all(doc[k] == iam[k] for k in ("kind", "providerId"))
            and all(trust[k] == iam[k] for k in ("issuer", "jwks", "introspection", "caRef")),
            "T2_TRUST", field)
    consumers = [m for m in active.values() if m["module"] == "mcp"]
    require(consumers, "T2_CLIENT", field)
    for mod in consumers:
        gateway = profile["endpoints"][mod["endpointIds"]["gateway"]]
        client = iam["clients"][mod["clientId"]]
        mcp = doc["clients"]["mcp"]
        require(trust["gatewayOrigin"] == gateway["internalOrigin"]
                and all(client.get(k) == mcp[k] for k in ("clientId", "audience", "secretRef"))
                and set(client["scopes"]) == set(mcp["scopes"]), "T2_CLIENT", field)
    return {"status": "VERIFIED", "profileSha256": pin, "bindingsSha256": bindings_pin}


def _gateway(profile, mod, projection, bundle):
    field = "$.manifest.gateways.*"
    source = projection["source"]
    request = {"phase": "plan", "operation": "gateway-release", "sourceRun": str(source["runId"]),
               "artifact": str(source["artifactId"]), "sourcePr": str(source["pullRequest"]),
               "sourceCommit": source["sourceCommit"]}
    require(source == bundle["source"] and gateway_policy.valid_request(request, {"phase"})
            and gateway_policy.match(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml", source["workflow"]),
            "GATEWAY_REQUEST", field + ".source")
    values = projection["values"]
    require(values.keys() | projection["pending"].keys() == {i["name"] for i in bundle["placeholders"]},
            "GATEWAY_FIELDS", field + ".placeholders")
    client = profile["iam"]["clients"][mod["clientId"]]
    for entry in bundle["placeholders"]:
        key, kind = entry["name"], entry["type"]
        if key in projection["pending"]:
            require(projection["pending"][key] == kind and key not in values,
                    "GATEWAY_PENDING", field + ".placeholders")
            continue
        value = values.get(key)
        require(type(value) is (int if kind == "integer" else str), "GATEWAY_TYPE", field + ".placeholders")
        if kind == "secret":
            require(key == "gateway.oidcClientSecretRef" and value == client.get("secretRef"),
                    "GATEWAY_BINDING", field + ".placeholders")
        if key == "gateway.issuerUrl":
            require(value == profile["iam"]["issuer"], "IAM_ISSUER", "$.iam.issuer")
        if key.startswith("iam.ouf.updates."):
            roles = profile["iam"].get("updateRoles", {})
            require(kind == "string" and any(key == "iam." + scope + ".externalRole" and value == role
                                            for scope, role in roles.items()),
                    "GATEWAY_BINDING", "$.iam.updateRoles")
        if key == "gateway.requiredAudience":
            require(value == client["audience"], "AUDIENCE_MISMATCH", "$.iam.clients.*.audience")
        if key.startswith(("services.bindings.", "services.ports.")):
            service = bundle["services"][key.split(".", 2)[2]]
            listener = profile["endpoints"][profile["modules"][service]["endpointIds"]["listen"]]
            expected = (listener["listenPort"] if kind == "integer"
                        else urlsplit(listener["internalOrigin"]).hostname)
            require(value == expected, "GATEWAY_DESTINATION", field + ".services.*")


def _frame(profile, mod, spec):
    section = spec.get("install", spec.get("desired"))
    require(section["binds"] == mod["binds"] and section["user"] == f"{mod['uid']}:{mod['gid']}",
            "BINDING_MISMATCH", MODULE + "binds")
    for field in ("uid", "gid"):
        require(0 < mod[field] < 2**32 - 1, "NONROOT_USER_REQUIRED", MODULE + field)
    mounts = [{"Type": "bind", "ReadOnly": b["mode"] == "ro", "Target": b["target"]}
              for b in section["binds"]]
    try:
        env = frame_spec.validate_env(section["env"])
        frame_spec.check_file_env(env, mounts)
    except contract.Held:
        raise Invalid("FRAME_REJECTED", MODULE + "settings") from None
    values = dict(row.split("=", 1) for row in env)
    if mod["module"] in SPRING:
        db = profile["storage"]["databases"][mod["databaseId"]]
        origin = profile["endpoints"][db["endpointId"]]["internalOrigin"]
        prefix = SPRING[mod["module"]]
        props = section["privateProperties"]
        require(values[prefix + "_DB_URL"] == "jdbc:" + origin + "/" + db["name"]
                and values[prefix + "_DB_USER"] == db["appRole"]
                and props["spring.datasource.password"] == {"secretRef": db["secretRef"]},
                "DATABASE_BINDING", MODULE + "databaseId")
        require(props["server.port"] == mod["readiness"]["port"]
                and values["SPRING_CONFIG_ADDITIONAL_LOCATION"] in {
                    "file:" + b["target"] for b in mod["binds"]
                    if "secretRef" in b and b["mode"] == "ro" and b["target"].endswith(".properties")},
                "SPRING_BINDING", MODULE + "binds")
        if mod["module"] in ("udp", "ingestion"):
            client = profile["iam"]["clients"][mod["clientId"]]
            require(values[prefix + "_IAM_ISSUER"] == profile["iam"]["issuer"]
                    and values[prefix + "_IAM_AUDIENCE"] == client["audience"],
                    "IAM_PROJECTION", MODULE + "clientId")
    if mod["module"] == "mcp":
        for role, name in (("gateway", "MCP_GATEWAY_ENDPOINT"), ("recovery", "MCP_GATEWAY_RECOVERY_ENDPOINT"),
                           ("authorizationBundle", "MCP_AUTHORIZATION_BUNDLE_ENDPOINT")):
            ep = profile["endpoints"][mod["endpointIds"][role]]
            require(values[name] == ep["internalOrigin"] + ep["path"],
                    "MCP_ENDPOINT", MODULE + "endpointIds." + role)
        require(values["MCP_OIDC_CLIENT_ID"] == profile["iam"]["clients"][mod["clientId"]]["clientId"],
                "IAM_PROJECTION", MODULE + "clientId")
        key = "MCP_OIDC_TOKEN_ENDPOINT"
        deferred = section.get("deferredEnv")
        require(deferred == {key: profile["iam"]["tokenEndpoint"]}, "MCP_ENDPOINT", "$.iam.tokenEndpoint")
        try:
            frame_spec.validate_env([{"name": key, "value": deferred[key]}])
        except frame_spec.SpecHeld as error:
            require(error.code == "SECRET_ENV_DENIED", "FRAME_REJECTED", "$.iam.tokenEndpoint")
        else:
            # A change in the native grammar needs review before changing the binding.
            raise Invalid("FRAME_CONTRACT_CHANGED", "$.iam.tokenEndpoint")


def _database(profile, hosts, mod, spec):
    key = mod["databaseId"]
    database = profile["storage"]["databases"][key]
    endpoint = profile["endpoints"][database["endpointId"]]
    host = endpoint["hostId"]
    projected = spec["database"]
    require(projected["databaseId"] == key and projected["endpoint"] == endpoint
            and projected["observer"] == {"hostId": host, "a2Ref": profile["hosts"][host]["a2Ref"]}
            and [h for h, row in hosts.items() if key in row["policy"]["databases"]] == [host],
            "DATABASE_OBSERVER", MODULE + "databaseId")


def _restart(mod, spec, row, observed):
    ready = mod["readiness"]
    # load_profile enforces these exclusions in addition to name().
    require(not any(token in spec["container"].lower() for token in ("retained", "retired", "before-")),
            "RESTART_REJECTED", MODULE + "container")
    try:
        restart.name(spec["container"])
        restart.integer(ready["port"], 65535)
        restart.integer(ready["attempts"], 300)
        restart.safe_path(ready["path"])
        for network in spec["networks"]:
            restart.name(network)
    except restart.Held:
        raise Invalid("RESTART_REJECTED", MODULE + "readiness") from None
    if observed["status"] != "READY":
        require(row is None, "UNOBSERVED_RESOURCE", "$.facts.instances.*")
        return
    require(row == {**observed, "containerName": mod["container"], "readiness": ready,
                    "dependsOn": mod["dependsOn"]}, "RESTART_IDENTITY", "$.facts.instances.*")


def check(profile, active, hosts, manifest, observed, t2):
    """Return only evidence of checks actually performed, bound to the preliminary plan."""
    checks = {"t2": _iam(profile, active, t2), "instances": {}}
    require(hosts.keys() == profile["hosts"].keys(), "PROJECTION_SET", "$.hosts")
    cids, receipts = set(), set()
    for row in observed.values():
        if row["status"] == "READY":
            require(row["receiptSha256"] not in receipts, "RECEIPT_REUSED", "$.facts.instances.*.receiptSha256")
            require(row["cid"] not in cids, "RESOURCE_REUSED", "$.facts.instances.*.observed.cid")
            receipts.add(row["receiptSha256"])
            cids.add(row["cid"])
    for host_id, host in hosts.items():
        local = {key for key, mod in active.items() if mod["hostId"] == host_id}
        packages = local & manifest["packages"].keys()
        ready = {k for k in local if observed[k]["status"] == "READY"}
        require(host["modules"].keys() == local and host["transport"].keys() == packages
                and host["gateway"].keys() == local - packages and host["restart"].keys() == ready
                and host["release"].keys() == ready & packages, "PROJECTION_SET", "$.modules")
        iam = profile["iam"]
        mode = "MANAGED" if iam["kind"] == "keycloak-ouf" else "READ_ONLY"
        tenants = {t for key in local for t in active[key]["tenantIds"]}
        clients = {active[k]["clientId"] for k in local if "clientId" in active[k]}
        require(host["iam"]["mode"] == mode and host["iam"]["issuer"] == iam["issuer"]
                and host["iam"]["tenants"] == {k: profile["tenants"][k] for k in tenants}
                and host["iam"]["clients"] == {k: iam["clients"][k] for k in clients},
                "IAM_PROJECTION", "$.iam.kind")
        for key in sorted(local):
            mod, spec = active[key], host["modules"][key]
            verified = ["environment", "readiness"]
            require(all(spec[k] == mod[k] for k in ("module", "container", "tenantIds", "endpointIds",
                                                    "dependsOn", "readiness", "limits")),
                    "PROJECTION_MISMATCH", "$.modules.*")
            require(spec["predecessor"] == observed[key]["status"]
                    and ("install" in spec) == (observed[key]["status"] == "ABSENT")
                    and ("desired" in spec) == ("install" not in spec), "INSTALL_PHASE", "$.facts.instances.*")
            require(spec["networks"].keys() == set(mod["networkIds"]), "NETWORK_BINDING", MODULE + "networkIds")
            for name, binding in spec["networks"].items():
                net = profile["networks"][name]
                address = net["allocations"][key]
                family = "ipv6" if ":" in address else "ipv4"
                require(binding == {family: address, "aliases": net["aliases"].get(key, [])},
                        "NETWORK_BINDING", MODULE + "networkIds")
            _frame(profile, mod, spec)
            if key in packages:
                package = host["transport"][key]
                require(package == manifest["packages"][key] and spec["ci"] == package["ci"],
                        "TRANSPORT_MISMATCH", "$.manifest.packages.*")
                ci = package["ci"]
                require(ci.get("manifestSchema") != contract.VERTICAL_MOCK_SCHEMA
                        or package["module"] == "vertical-mock",
                        "TRANSPORT_REJECTED", "$.manifest.packages.*.ci.manifestSchema")
                # transport.select can default the prefix only for legacy Onboarding.
                if "artifactPrefix" not in ci:
                    require(package["module"] == "onboarding" and not ci.get("publisherFormat")
                            and ci.get("manifestSchema") != contract.SEMANTIC_SCHEMA,
                            "TRANSPORT_REJECTED", "$.manifest.packages.*.ci.artifactPrefix")
                try:
                    transport.admitted_profile(package)
                    if package["module"] in transport.PUBLISHER_RECEIPT_MODULES:
                        transport.validate_transport_publisher(package)
                    if key in ready:
                        release = host["release"][key]
                        contract.validate_profile_options(release)
                        require(release["oldImage"] == observed[key]["imageId"]
                                and release["predecessor"]["cid"] == observed[key]["cid"]
                                and release["ci"] == package["ci"], "RELEASE_IDENTITY", "$.facts.instances.*")
                except contract.Held:
                    raise Invalid("TRANSPORT_REJECTED", "$.manifest.packages.*") from None
                verified.append("transport")
            else:
                _gateway(profile, mod, host["gateway"][key], manifest["gateways"][key])
                verified.append("gatewayRequest")
            if "databaseId" in mod:
                _database(profile, hosts, mod, spec)
                verified.append("databaseObserver")
            _restart(mod, spec, host["restart"].get(key), observed[key])
            if key in ready:
                verified.append("restartIdentity")
            checks["instances"][key] = {"verified": verified, "deferred": spec["pending"]}
        host["pending"].remove("03:CROSS_VALIDATION")
    checks["crossValidation"] = "VERIFIED"
    return checks
