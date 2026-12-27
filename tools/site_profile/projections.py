"""Pure projections of the private site profile. Never materialize private bindings."""

from ipaddress import ip_address
from urllib.parse import urlsplit

from . import Invalid
from .schema import OPEN_DATA_ORDER, open_data_settings


SPRING = {"udp": "OUF_UDP", "semantic": "OUF_SEM",
          "onboarding": "OUF_ONB", "ingestion": "OUF_ING"}


def normalize(value, path=()):
    """Work on a copy. Binds and Spring profiles are sequences, not sets."""
    if isinstance(value, dict):
        return {key: normalize(value[key], (*path, key)) for key in sorted(value)}
    if isinstance(value, list):
        rows = [normalize(item, (*path, index)) for index, item in enumerate(value)]
        if len(path) == 3 and path[0] == "networks" and path[2] == "flows":
            return sorted(rows, key=lambda row: (row["fromHostId"], row["endpointId"], row["protocol"]))
        if len(path) == 3 and path[0] == "modules" and path[2] in ("binds", "springProfiles"):
            return rows
        return sorted(rows)
    return value


def _lookup(mapping, key, field):
    if not isinstance(key, str) or key not in mapping:
        raise Invalid("UNRESOLVED_REFERENCE", field)
    return mapping[key]


def _endpoint(profile, key):
    return _lookup(profile["endpoints"], key, "$.endpoints.*")


def _check_listener(listener, mod):
    if "listenPort" not in listener or listener.get("hostId") != mod["hostId"]:
        raise Invalid("INVALID_LISTENER", "$.modules.*.endpointIds.listen")


def _url(endpoint):
    return endpoint["internalOrigin"] + endpoint["path"]


def _client(profile, mod):
    return _lookup(profile["iam"]["clients"], mod["clientId"], "$.modules.*.clientId")


def _database(profile, mod):
    db = _lookup(profile["storage"]["databases"], mod["databaseId"], "$.modules.*.databaseId")
    endpoint = _endpoint(profile, db["endpointId"])
    owner = _lookup(profile["hosts"], endpoint.get("hostId"), "$.storage.databases.*.endpointId")
    return {"databaseId": mod["databaseId"], "name": db["name"], "schema": db["schema"],
            "appRole": db["appRole"], "secretRef": db["secretRef"], "endpoint": endpoint,
            "observer": {"hostId": endpoint["hostId"], "a2Ref": owner["a2Ref"]}}


def _private_file(mod, *, target=None, reference=None):
    found = [b for b in mod["binds"] if "secretRef" in b and b["mode"] == "ro"
             and (target is None or b["target"] == target)
             and (reference is None or b["secretRef"] == reference)]
    if len(found) != 1:
        raise Invalid("PRIVATE_BIND_REQUIRED", "$.modules.*.binds")
    return found[0]["target"]


def _spring(profile, mod, endpoints, db, env, install):
    name = mod["module"]
    prefix = SPRING[name]
    origin = db["endpoint"]["internalOrigin"]
    if urlsplit(origin).scheme != "postgresql":
        raise Invalid("POSTGRESQL_REQUIRED", "$.endpoints.*.internalOrigin")
    env[prefix + "_DB_URL"] = "jdbc:" + origin + "/" + db["name"]
    env[prefix + "_DB_USER"] = db["appRole"]
    env["SPRING_PROFILES_ACTIVE"] = ",".join(mod["springProfiles"])
    properties = {"server.port": endpoints["listen"]["listenPort"],
                  "spring.datasource.password": {"secretRef": db["secretRef"]}}
    install["privateProperties"] = properties
    for key in list(env):
        if "." in key or "TOKEN" in key:
            properties[key] = env.pop(key)
    if name in ("udp", "ingestion"):
        env[prefix + "_IAM_ISSUER"] = profile["iam"]["issuer"]
        env[prefix + "_IAM_AUDIENCE"] = _client(profile, mod)["audience"]
    if name == "udp":
        if len(mod["tenantIds"]) != 1:
            raise Invalid("SINGLE_TENANT_REQUIRED", "$.modules.*.tenantIds")
        lake = _lookup(profile["storage"]["s3"], mod["s3Id"], "$.modules.*.s3Id")
        endpoint = _endpoint(profile, lake["endpointId"])
        endpoints["s3"] = endpoint
        env.update(OUF_UDP_TENANT_ID=mod["tenantIds"][0], OUF_UDP_S3_ENDPOINT=_url(endpoint),
                   OUF_UDP_S3_BUCKET=lake["bucket"], OUF_UDP_S3_REGION=lake["region"],
                   OUF_UDP_S3_PATH_STYLE=lake["pathStyle"],
                   OUF_UDP_S3_CREDENTIALS_FILE=_private_file(mod, reference=lake["secretRef"]))
    elif name == "semantic":
        install["mirror"] = env.pop("mirror")
        if env["OUF_SCHEMA_GOV_ENABLED"]:
            env["OUF_SCHEMA_GOV_GATEWAY_BASE_URL"] = _url(endpoints["gateway"])
    elif name == "onboarding":
        env["OUF_ONB_SEMANTIC_GATEWAY_URL"] = _url(endpoints["semantic"])
        env["OUF_ONB_UDP_IDENTITY_GATEWAY_URL"] = _url(endpoints["udpIdentity"])
        properties["ouf.onboarding.object-store.gateway-base-url"] = _url(endpoints["staging"])
    # A credentials or token file can also have the .properties suffix.
    assigned = {v for k, v in (env | properties).items() if k.endswith(("_FILE", "-file"))}
    files = [b["target"] for b in mod["binds"] if "secretRef" in b
             and b["target"].endswith(".properties") and b["target"] not in assigned]
    if len(files) != 1:
        raise Invalid("SPRING_BIND_REQUIRED", "$.modules.*.binds")
    env["SPRING_CONFIG_ADDITIONAL_LOCATION"] = "file:" + files[0]


def _install(profile, mod, endpoints, db):
    env = dict(mod["settings"])
    for key, path in env.items():
        if key.endswith(("_FILE", "-file")):
            _private_file(mod, target=path)
    install = {"user": f"{mod['uid']}:{mod['gid']}", "binds": mod["binds"],
               "bindRoots": profile["hosts"][mod["hostId"]]["paths"]["bindRoots"]}
    if mod["module"] in SPRING:
        _spring(profile, mod, endpoints, db, env, install)
    elif mod["module"] == "mcp":
        client = _client(profile, mod)
        if "secretRef" not in client:
            raise Invalid("MISSING_FIELD", "$.iam.clients.*.secretRef")
        _private_file(mod, target=env["MCP_OIDC_CLIENT_SECRET_FILE"], reference=client["secretRef"])
        env.update(MCP_GATEWAY_ENDPOINT=_url(endpoints["gateway"]),
                   MCP_GATEWAY_RECOVERY_ENDPOINT=_url(endpoints["recovery"]),
                   MCP_AUTHORIZATION_BUNDLE_ENDPOINT=_url(endpoints["authorizationBundle"]),
                   MCP_OIDC_CLIENT_ID=client["clientId"])
        # TOKEN is denied by the native frame grammar. Do not silently drop it.
        install["deferredEnv"] = {"MCP_OIDC_TOKEN_ENDPOINT": profile["iam"]["tokenEndpoint"]}
    install["env"] = [{"name": k, "value": str(v).lower() if type(v) is bool else str(v)}
                      for k, v in sorted(env.items())]
    return install


def _module(profile, key, mod, package, status):
    host = mod["hostId"]
    paths = profile["hosts"][host]["paths"]
    endpoints = {role: _endpoint(profile, ref) for role, ref in mod["endpointIds"].items()}
    _check_listener(endpoints["listen"], mod)
    networks = {}
    for name in mod["networkIds"]:
        network = _lookup(profile["networks"], name, "$.modules.*.networkIds")
        if network["hostId"] != host:
            raise Invalid("NETWORK_HOST", "$.networks.*.hostId")
        address = _lookup(network["allocations"], key, "$.networks.*.allocations.*")
        family = "ipv6" if ":" in address else "ipv4"
        networks[name] = {family: address, "aliases": network["aliases"].get(key, [])}
    result = {k: mod[k] for k in ("module", "container", "tenantIds", "dependsOn", "limits", "readiness")}
    result.update(inbox=paths["inbox"], journal=paths["journal"], endpoints=endpoints,
                  endpointIds=mod["endpointIds"], networks=networks, predecessor=status,
                  pending=_pending(mod, status))
    if any("ipv6" in net for net in networks.values()):
        result["pending"].append("22:IPV6_FRAME")
        result["pending"].sort()
    if package:
        result["ci"] = package["ci"]
    if "databaseId" in mod:
        result["database"] = _database(profile, mod)
        if mod["module"] == "mcp":
            db = profile["storage"]["databases"][mod["databaseId"]]
            result["migration"] = {"role": db["migrationRole"], "secretRef": db["migrationSecretRef"]}
    phase = "install" if status == "ABSENT" else "desired"
    result[phase] = _install(profile, mod, endpoints, result.get("database"))
    return result


def _gateway(profile, active, mod, bundle):
    """Only materialize declared placeholders. Keep unresolved bindings explicit."""
    iam = profile["iam"]
    client = _client(profile, mod)
    field = "$.manifest.gateways.*"
    sources = {
        "installationId": ("string", profile["site"]["installationId"]),
        "revision": ("string", str(profile["site"]["revision"])),
        "gateway.issuerUrl": ("url", iam["issuer"]),
        "caddy.oidcDiscoveryUrl": ("url", iam["issuer"].rstrip("/") + "/.well-known/openid-configuration"),
        "gateway.requiredAudience": ("string", client["audience"]),
        "gateway.oidcClientSecretRef": ("secret", client.get("secretRef")),
    }
    consumers = [m for m in active.values() if m["module"] == "mcp"
                 and m["endpointIds"]["gateway"] == mod["endpointIds"]["listen"]]
    if len(consumers) == 1:
        sources["iam.workloadClients.mcpServer"] = ("string", _client(profile, consumers[0])["clientId"])
    for service, key in sorted(bundle["services"].items()):
        target = _lookup(active, key, field + ".services.*")
        listener = _endpoint(profile, target["endpointIds"]["listen"])
        _check_listener(listener, target)
        sources["services.bindings." + service] = ("string", urlsplit(listener["internalOrigin"]).hostname)
        sources["services.ports." + service] = ("integer", listener["listenPort"])
    values, pending = {}, {}
    for item in bundle["placeholders"]:
        key, kind = item["name"], item["type"]
        if key in values or key in pending:
            raise Invalid("DUPLICATE_PLACEHOLDER", field + ".placeholders")
        expected, value = sources.get(key, (kind, None))
        if kind != expected or (key.startswith("services.ports.") and kind != "integer"):
            raise Invalid("PLACEHOLDER_TYPE", field + ".placeholders")
        if value is None:
            pending[key] = kind
        else:
            values[key] = value
    return {"source": bundle["source"], "values": values, "pending": pending,
            "limits": mod["limits"], "listener": _endpoint(profile, mod["endpointIds"]["listen"])}


def _canonical_san(name):
    try:
        return str(ip_address(name))
    except ValueError:
        return name.lower()


def _pki_by_host(profile):
    pki = profile["pki"]
    common = {k: v for k, v in pki.items() if k != "certificates"}
    result = {host: {**common, "certificates": {}} for host in profile["hosts"]}
    for key, cert in pki["certificates"].items():
        host = cert["hostId"]
        endpoint = _endpoint(profile, key)
        if host not in result or endpoint.get("hostId") != host:
            raise Invalid("CERTIFICATE_TARGET", "$.pki.certificates.*.hostId")
        required = {_canonical_san(endpoint["tlsName"])}
        for origin in ("internalOrigin", "publicOrigin"):
            if origin in endpoint:
                required.add(_canonical_san(urlsplit(endpoint[origin]).hostname))
        if not required.issubset(_canonical_san(name) for name in cert["sans"] if name.isascii()):
            raise Invalid("CERTIFICATE_TARGET", "$.pki.certificates.*.sans")
        result[host]["certificates"][key] = {
            **cert, "requiredSans": sorted(required), "caRef": endpoint["caRef"]}
    return result


def _policy(profile, host):
    storage = profile["storage"]
    return {
        "hostId": host, "host": profile["hosts"][host], "site": profile["site"],
        "features": profile["features"],
        "release": {k: v for k, v in profile["release"].items()
                    if k not in ("manifestRef", "manifestSha256")},
        "networks": {k: v for k, v in profile["networks"].items() if v["hostId"] == host},
        "volumes": {k: v for k, v in storage["volumes"].items() if v["hostId"] == host},
        "s3": {k: {**v, "endpoint": _endpoint(profile, v["endpointId"])}
               for k, v in storage["s3"].items()
               if _endpoint(profile, v["endpointId"]).get("hostId") == host},
        "databases": {k: {**v, "endpoint": _endpoint(profile, v["endpointId"])}
                      for k, v in storage["databases"].items()
                      if _endpoint(profile, v["endpointId"]).get("hostId") == host},
    }


def _pending(mod, status):
    pending = ["22:NATIVE_PROFILE"]
    if status != "READY":
        pending.append("22:RELEASE_REQUIRES_READY")
        pending.append("30:READY_REQUIRED")
    else:
        pending.append("30:RESTART_PROFILE")
    if status == "UNKNOWN":
        pending.append("06:OBSERVATION_REQUIRED")
    if mod["module"] in SPRING:
        pending.extend(["22:SPRING_PRIVATE_PROPERTIES", "23:FLYWAY"])
    if mod["module"] == "onboarding":
        pending.append("22:TOKEN_PROPERTIES")
    if mod["module"] == "ingestion":
        pending.append("22:GATEWAY_LIMITS")
    if mod["module"] == "udp":
        pending.append("22:S3_CA_FILE")
    if mod["module"] == "mcp":
        pending.extend(["22:MCP_OIDC_TOKEN_ENDPOINT", "24:MCP_PUBLISHER_AND_MIGRATION",
                        "24:MCP_MIGRATION_FILE"])
        if "MCP_DATABASE_URL_FILE" not in mod["settings"]:
            pending.append("24:MCP_DATABASE_URL_FILE")
    return sorted(pending)


def _open_data_projection(data):
    """Planned bindings only. Keep these out of the installation environment."""
    limits = data["limits"]
    base = data["publicOrigin"] + data["path"]
    license_info = data["license"]
    national = data["national"]
    udp = {
        "enabled": data["switches"]["udp"], "tenant": data["tenant"],
        "public-base-url": base, "organization": data["publisher"], "ipa": data["ipaCode"],
        "offices": {"[" + k + "]": v for k, v in data["offices"].items()},
        **data["catalog"], "language": data["language"], "file-stem": data["fileStem"],
        "license": {"uri": license_info["uri"], "name": license_info["name"],
                    "type": license_info["type"], "type-label": license_info["typeLabel"]},
        "national": {"tax-code": national["taxCode"], "phone": national["phone"],
                     "plate": national["plate"], "iban-lengths": national["ibanLengths"]},
        "catalog-territorial": data["includeTerritorial"],
        "hold-share": "%d.%02d" % divmod(limits["maxHeldPercent"], 100),
        "min-interval": str(limits["editionIntervalSeconds"]) + "s",
        "draft-hours": limits["draftHours"], "max-workers": limits["maxWorkers"],
        "max-downloads": limits["concurrentDownloads"],
    }
    for key, name in (("themes", "themes"), ("frequencies", "frequencies"),
                      ("hvdCategories", "hvd-categories")):
        udp[name] = {"[" + k + "]": v for k, v in data.get(key, {}).items()}
    gateway = {"count": limits["requestsPerMinute"], "timeWindowSeconds": 60}
    for key in ("downloadsPerAddress", "downloadsTotal", "maxDurationSeconds"):
        gateway[key] = str(limits[key])
    return dict(data, bindings={
        "ouf.udp.open-data": udp, "MCP_OPEN_DATA_PUBLIC_BASE_URL": base,
        "gateway.rateLimits.openData": gateway,
        "OUF_GATEWAY_INCLUDE_OPEN_DATA": str(data["switches"]["gateway"]).lower(),
        "OUF_GATEWAY_OPEN_DATA_PREFIX": data["path"],
        "OUF_GATEWAY_OPEN_DATA_FILE_STEM": data["fileStem"],
    })


def project(profile, active, manifest, observed):
    if active.keys() != observed.keys():
        raise Invalid("UNRESOLVED_REFERENCE", "$.modules.*.hostId")
    pki = _pki_by_host(profile)
    hosts = {}
    open_data = open_data_settings(profile["openData"]) if "openData" in profile else None
    for host in profile["hosts"]:
        local = {k: m for k, m in active.items() if m["hostId"] == host}
        clients = {m["clientId"]: _client(profile, m) for m in local.values() if "clientId" in m}
        tenants = {t: _lookup(profile["tenants"], t, "$.modules.*.tenantIds")
                   for m in local.values() for t in m["tenantIds"]}
        iam = profile["iam"]
        pending = ["03:CROSS_VALIDATION", "06:A2_POLICY", "30:RESTART"]
        if local:
            pending.append("22:VERIFY_PUBLISHER_ZIP_IMAGE")
        if profile["features"]["t2"]:
            pending.append("27:T2_PROFILE")
        if profile["features"]["r3"]:
            pending.append("26:R3_SEPARATE")
        result = hosts[host] = {
            "policy": _policy(profile, host), "pki": pki[host],
            "iam": {**iam, "clients": clients, "tenants": tenants,
                    "mode": "READ_ONLY" if iam["kind"] == "existing-iam" else "MANAGED"},
            "modules": {}, "gateway": {}, "transport": {}, "release": {}, "restart": {},
            "pending": pending,
        }
        if open_data and any(m["module"] in OPEN_DATA_ORDER for m in local.values()):
            result["openData"] = _open_data_projection(open_data)
        for key, mod in local.items():
            obs = observed[key]
            package = manifest["packages"].get(key)
            spec = _module(profile, key, mod, package, obs["status"])
            if package:
                result["transport"][key] = package
            else:
                gateway = _gateway(profile, active, mod, manifest["gateways"][key])
                result["gateway"][key] = gateway
                if gateway["pending"]:
                    pending.append("22:GATEWAY_BINDINGS")
            if obs["status"] == "READY":
                resource = {**obs, "containerName": mod["container"]}
                result["restart"][key] = {**resource, "readiness": mod["readiness"],
                                          "dependsOn": mod["dependsOn"]}
                if package:
                    result["release"][key] = {
                        **{k: spec[k] for k in ("module", "container", "ci", "networks", "readiness",
                                                "inbox", "journal")},
                        "oldImage": obs["imageId"], "predecessor": resource,
                    }
            result["modules"][key] = spec
        result["pending"] = sorted(set(pending))
    return hosts
