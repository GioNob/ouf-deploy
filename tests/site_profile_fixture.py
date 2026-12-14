"""Synthetic C7 cases. No host inspection, files, sockets or credential material."""

import hashlib
from ipaddress import IPv4Network, IPv6Network
import json


def _host(host, domain):
    root = f"/fixture/{host}"
    return {
        "dnsName": f"{host}.{domain}", "roles": ["runner", "a2"],
        "runnerLabel": f"label-{host}", "runnerName": f"runner-{host}",
        "runnerAccount": "fixture", "runnerUnit": f"runner-{host}.service",
        "runnerRepository": "fixture/deploy", "a2Ref": f"ref:a2/{host}",
        "seedRef": f"ref:seed/{host}",
        "paths": {"rootClone": root + "/clone", "runner": root + "/runner",
                  "inbox": root + "/inbox", "journal": root + "/journal",
                  "bindRoots": [root + "/data", root + "/private"]},
        "capacity": {"cpuMillis": 8000, "memoryBytes": 8 << 30, "diskBytes": 64 << 30},
    }


def _iam(kind, domain, clients, tenant):
    issuer = f"https://iam.{domain}/realms/fixture"
    return {
        "kind": kind, "providerId": "fixture-provider", "realm": "fixture",
        "issuer": issuer, "jwks": issuer + "/keys", "introspection": issuer + "/inspect",
        "tokenEndpoint": issuer + "/token", "caRef": "ref:ca",
        "clients": {name: {"clientId": f"fixture-{name}", "audience": "fixture-api",
                           "scopes": ["fixture.read"], "claims": {"tenant": tenant},
                           "secretRef": f"ref:client/{name}"} for name in clients},
    }


def _settings():
    return {
        "udp": {"OUF_UDP_HISTORICAL_CONTRACT_CATALOG_PATH": "/data/catalog",
                "OUF_UDP_GRID_MANIFEST": "/data/grid"},
        "semantic": {"OUF_SCHEMA_GOV_ENABLED": False, "OUF_DISCOVERY_WORKER_ENABLED": False,
                     "mirror": False},
        "gateway": {},
        "onboarding": {"OUF_ONB_SEMANTIC_TOKEN_FILE": "/private/semantic",
                       "OUF_ONB_UDP_IDENTITY_TOKEN_FILE": "/private/identity",
                       "OUF_ONB_PREVIEW_CURSOR_KEY_FILE": "/private/preview",
                       "OUF_ONBOARDING_FILES_CSV_MAX_BYTES": 1 << 20,
                       "ouf.onboarding.object-store.read-path": "/read",
                       "ouf.onboarding.object-store.token-file": "/private/staging"},
        "ingestion": {"OUF_ING_GATEWAY_READ_KEY_FILE": "/private/read",
                      "ouf.ingestion.activation.token-file": "/private/activation",
                      "OUF_ING_VERTICAL_ENABLED": False},
        "mcp": {"MCP_OIDC_CLIENT_SECRET_FILE": "/private/oidc",
                "MCP_FINGERPRINT_KEY_FILE": "/private/fingerprint",
                "MCP_DATABASE_URL_FILE": "/private/connection"},
    }


def _database(name):
    return {
        "endpointId": "db", "name": f"fixture_{name}", "schema": f"schema_{name}",
        "ownerRole": f"owner_{name}", "migrationRole": f"migration_{name}",
        "migrationSecretRef": f"ref:migration/{name}", "appRole": f"app_{name}",
        "secretRef": f"ref:db/{name}", "backupRef": f"ref:backup/{name}",
        "extensions": {"udp": ["postgis", "pgcrypto"],
                       "semantic": ["pg_trgm", "pgcrypto"]}.get(name, []),
    }


def _bind(target, reference):
    return {"target": target, "secretRef": reference, "mode": "ro"}


def _build(count, kind, *, ipv6=False):
    domain = f"site-{count}.invalid"
    tenant = f"tenant-{count}"
    host_ids = ("core", "edge", "store")[:count]
    hosts = {host: _host(host, domain) for host in host_ids}
    # Compute disjoint synthetic subnets in memory. No machine-derived addresses.
    networks = {}
    subnets = {}
    for i, host in enumerate(hosts):
        subnet = (IPv6Network(((0x20010DB8 << 96) + (i << 64), 64)) if ipv6
                  else IPv4Network((bytes((10, count, i, 0)), 24)))
        subnets[host] = subnet
        networks[f"net-{count}-{host}"] = {
            "hostId": host, "cidr": str(subnet), "allocations": {}, "aliases": {}, "flows": [],
        }

    endpoints, certificates, modules, databases = {}, {}, {}, {}
    clients = ("udp", "gateway", "ingestion", "mcp")
    settings = _settings()
    owners = {name: "core" for name in settings}
    owners.update(mcp="edge" if count >= 2 else "core", db="store" if count == 3 else "core",
                  lake="core")
    for index, (name, host) in enumerate(owners.items(), 1):
        dns = f"{name}.{domain}"
        # The IPv6 SAN case uses the first host address for the Gateway.
        address = str(subnets[host][1 if ipv6 and name == "gateway" else index + 1])
        port = 10000 + count * 100 + index
        scheme = "postgresql" if name == "db" else "https"
        endpoints[name] = {
            "hostId": host, "listenAddress": address, "listenPort": port,
            "internalOrigin": f"{scheme}://{dns}:{port}", "tlsName": dns,
            "caRef": "ref:ca", "path": "/",
        }
        certificates[name] = {"hostId": host, "sans": [dns], "certRef": f"ref:cert/{name}",
                              "keyRef": f"ref:key/{name}"}
        net = f"net-{count}-{host}"
        network = networks[net]
        if name not in settings:
            continue
        network["allocations"][name] = address
        network["aliases"][name] = [f"local-{name}"]
        roles = {"listen": name}
        if name in ("mcp", "ingestion"):
            roles["gateway"] = "gateway"
        if name == "mcp":
            roles.update(recovery="recovery", authorizationBundle="bundle")
        if name == "onboarding":
            roles.update(staging="staging", semantic="semantic-route", udpIdentity="identity")
        binds = []
        module = modules[name] = {
            "module": name, "enabled": True, "hostId": host, "tenantIds": [tenant],
            "networkIds": [net], "endpointIds": roles, "container": f"fixture-{count}-{name}",
            "dependsOn": ["gateway"] if name in ("mcp", "ingestion", "onboarding") else [],
            "uid": 1000, "gid": 1000, "binds": binds, "settings": settings[name],
            "readiness": {"port": port, "path": "/ready", "attempts": 5},
            "limits": {"cpuMillis": 500, "memoryBytes": 256 << 20, "maxInFlight": 8},
        }
        if name in clients:
            module["clientId"] = name
        if name != "gateway":
            module["databaseId"] = name
            databases[name] = _database(name)
        if name not in ("gateway", "mcp"):
            module["springProfiles"] = ["file-first"] if name == "semantic" else ["install"]
            binds.append(_bind("/private/application.properties", f"ref:properties/{name}"))
        for key, target in settings[name].items():
            if key.endswith(("_FILE", "-file")):
                reference = "ref:client/mcp" if key == "MCP_OIDC_CLIENT_SECRET_FILE" else (
                    f"ref:{name}/{target.rsplit('/', 1)[1]}")
                binds.append(_bind(target, reference))

    modules["udp"]["s3Id"] = "lake"
    modules["udp"]["binds"].extend([
        {"volumeId": "catalog", "target": "/data", "mode": "ro"},
        _bind("/private/lake", "ref:lake"),
    ])
    for route in ("staging", "semantic-route", "identity", "recovery", "bundle"):
        endpoints[route] = {k: endpoints["gateway"][k]
                            for k in ("hostId", "internalOrigin", "tlsName", "caRef")}
        endpoints[route]["path"] = "/" + route
    for name in ("gateway", "recovery", "bundle", "db"):
        for source in sorted({owners[m] for m in databases} if name == "db" else {owners["mcp"]}):
            host = endpoints[name]["hostId"]
            if host != source:
                networks[f"net-{count}-{host}"]["flows"].append({
                    "fromHostId": source, "endpointId": name,
                    "protocol": "postgresql" if name == "db" else "https",
                })

    return {
        "contract": "ouf.site-profile.v1",
        "site": {"installationId": f"fixture-{count}", "entityId": "fixture", "revision": 1,
                 "domains": [domain], "timeZone": "Etc/UTC"},
        "tenants": {tenant: {"entityId": "fixture", "roles": ["reader"], "domains": [domain]}},
        "hosts": hosts, "networks": networks, "endpoints": endpoints,
        "iam": _iam(kind, domain, clients, tenant),
        "pki": {"caRef": "ref:ca", "renewBeforeDays": 10, "certificates": certificates,
                "installerKeyRef": "ref:installer/key", "attestorKeyRef": "ref:attestor/key",
                "installerPublicKeyRef": "ref:installer/public",
                "attestorPublicKeyRef": "ref:attestor/public"},
        "storage": {
            "databases": databases,
            "volumes": {"catalog": {"hostId": "core", "path": "/fixture/core/data/catalog",
                                    "uid": 1000, "gid": 1000, "mode": "0750",
                                    "backupRef": "ref:backup/catalog"}},
            "s3": {"lake": {"endpointId": "lake", "bucket": "fixture", "region": "fixture",
                            "pathStyle": True, "secretRef": "ref:lake", "backupRef": "ref:backup/lake"}},
        },
        "modules": modules,
        "features": {"r3": False, "t2": False, "batch": False, "vertical": False},
        "release": {"manifestRef": "ref:manifest", "manifestSha256": "a" * 64,
                    "deployCommit": "b" * 40, "concurrency": 1, "timeoutSeconds": 60,
                    "maxAttempts": 3, "maxElapsedSeconds": 300,
                    "versions": {"system": "1.0", "tools": "2.0", "image": "3.0"}},
    }


def v1(*, ipv6=True):
    return _build(1, "keycloak-ouf", ipv6=ipv6)


def v2(remote_db=False):
    return _build(3 if remote_db else 2, "keycloak-ouf")


def v3():
    """Each topology with managed and existing IAM, independently mutable."""
    for count in (1, 2, 3):
        for kind in ("keycloak-ouf", "existing-iam"):
            yield _build(count, kind)


def c4_bytes(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(obj):
    return hashlib.sha256(c4_bytes(obj)).hexdigest()


def approved(profile):
    """Synthetic CI inventory. Pin it before the test introduces any changes."""
    release = profile["release"]
    packages, gateways = {}, {}
    for key, mod in sorted(profile["modules"].items()):
        if not mod["enabled"]:
            continue
        name = mod["module"]
        ci = {"repository": "fixture/" + name, "workflow": "ci.yml", "pullRequest": 2,
              "runId": 3, "runAttempt": 1, "artifactId": 4,
              "zipSha256": sha(key), "sourceCommit": sha("source-" + key)[:40]}
        if name == "gateway":
            ci["repository"] = "fixture/ouf-api-gateway"
            kinds = {"installationId": "string", "revision": "string", "gateway.issuerUrl": "url",
                     "gateway.requiredAudience": "string", "caddy.oidcDiscoveryUrl": "url",
                     "gateway.oidcClientSecretRef": "secret", "gateway.delegationKeyEnv": "secret",
                     "iam.workloadClients.mcpServer": "string"}
            services = {"ouf-onboarding": "onboarding", "ouf-semantic-registry": "semantic"}
            for service in services:
                kinds["services.bindings." + service] = "string"
                kinds["services.ports." + service] = "integer"
            gateways[key] = {"source": ci, "services": services,
                             "placeholders": [{"name": k, "type": t} for k, t in sorted(kinds.items())]}
            continue
        ci.update(sourceTree=sha("tree-" + key)[:40], imageName="fixture-" + name,
                  imageId="sha256:" + sha("image-" + key))
        if name != "onboarding":
            ci["artifactPrefix"] = name + "-image"
        if name == "mcp":
            ci.update(publisherFormat="acquisition-mcp", tag="fixture", sourceBranch="fixture/test",
                      publisherCommit=sha("publisher")[:40], transportSha256=sha("transport"))
        else:
            ci["manifestSchema"] = f"ouf.{name}-tested-image.v1"
        packages[key] = {"module": name, "ci": ci}
    manifest = {"contract": "ouf.site-ci.v1", "manifestRef": release["manifestRef"],
                "deployCommit": release["deployCommit"], "packages": packages, "gateways": gateways}
    release["manifestSha256"] = sha(manifest)
    return manifest


def facts_by_host(profile):
    return {key: {"contract": "ouf.site-facts.v1", "hostId": key, "a2Ref": host["a2Ref"],
                  "installationId": profile["site"]["installationId"],
                  "revision": profile["site"]["revision"],
                  "deployCommit": profile["release"]["deployCommit"],
                  "instances": {k: {"status": "ABSENT"} for k, m in profile["modules"].items()
                                if m["enabled"] and m["hostId"] == key}}
            for key, host in profile["hosts"].items()}


def ready(profile, key, generation="first"):
    mod = profile["modules"][key]
    observed = {"cid": sha([key, generation]), "imageId": "sha256:" + sha("previous-" + key),
                "frameSha256": sha(["frame", key, generation])}
    native = {"operation": "module-install", "status": "READY", "readyHttp": 204,
              "planSha256": sha(["native-plan", key, generation]), **observed}
    return {"status": "READY", "hostId": mod["hostId"], "instanceId": key,
            "container": mod["container"], "observed": observed, "planSha256": native["planSha256"],
            "nativeReceipt": c4_bytes(native).decode(), "receiptSha256": sha(native)}
