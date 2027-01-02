"""C2/C3 checks on the closed, normalized source. No DNS or filesystem probes."""

from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from tools.module_release import contract, frame_spec
from .schema import Invalid, check_credential_keys


MODULE = "$.modules.*."
NETWORK = "$.networks.*."
ENDPOINT = "$.endpoints.*."
VOLUME = "$.storage.volumes.*."
CLIENT = "$.iam.clients.*."
GATEWAY_SERVICE = "$.manifest.gateways.*.services.*"


def require(ok, code, field):
    if not ok:
        raise Invalid(code, field)


def resolve(mapping, key, field):
    require(key in mapping, "UNRESOLVED_REFERENCE", field)
    return mapping[key]


def unique(seen, value, field):
    require(value not in seen, "COLLISION", field)
    seen.add(value)


def dns(name):
    if ":" in name:
        try:
            return str(ip_address(name))
        except ValueError:
            pass
    return name.rstrip(".").lower()


def _origin(value):
    origin = urlsplit(value)
    defaults = {"https": 443, "http": 80, "postgresql": 5432}
    require(origin.scheme in defaults, "INVALID_PROTOCOL", ENDPOINT + "internalOrigin")
    return origin.scheme, dns(origin.hostname), origin.port or defaults[origin.scheme]


def _order(profile, active):
    require(active, "EMPTY_PLAN", "$.modules")
    graph = TopologicalSorter()
    containers = set()
    totals = defaultdict(int)
    for key, mod in active.items():
        host = resolve(profile["hosts"], mod["hostId"], MODULE + "hostId")
        unique(containers, (mod["hostId"], mod["container"]), MODULE + "container")
        require(contract.matches(contract.NAME, mod["container"]), "INVALID_NAME", MODULE + "container")
        for field in ("cpuMillis", "memoryBytes"):
            totals[mod["hostId"], field] += mod["limits"][field]
            require(totals[mod["hostId"], field] <= host["capacity"][field],
                    "CAPACITY_EXCEEDED", "$.hosts.*.capacity." + field)
        tenants = set(mod["tenantIds"])
        require(tenants <= profile["tenants"].keys(), "UNRESOLVED_REFERENCE", MODULE + "tenantIds")
        for dep in mod["dependsOn"]:
            target = resolve(profile["modules"], dep, MODULE + "dependsOn")
            require(target["enabled"], "DISABLED_DEPENDENCY", MODULE + "dependsOn")
            require(tenants <= set(target["tenantIds"]), "TENANT_MISMATCH", MODULE + "dependsOn")
        graph.add(key, *mod["dependsOn"])
    try:
        return list(graph.static_order())
    except CycleError:
        raise Invalid("DEPENDENCY_CYCLE", MODULE + "dependsOn") from None


def _path(raw, field):
    try:
        return frame_spec.path(raw)
    except contract.Held:
        raise Invalid("INVALID_PATH", field) from None


def _roots(profile):
    names = defaultdict(set)
    roots = defaultdict(list)
    for key, host in profile["hosts"].items():
        for field in ("dnsName", "runnerLabel", "runnerName", "a2Ref"):
            value = host[field]
            if field == "dnsName":
                value = dns(value)
            unique(names[field], value if field == "a2Ref" else value.casefold(), "$.hosts.*." + field)
        require(contract.valid_repository(host["runnerRepository"]), "RUNNER_REPOSITORY",
                "$.hosts.*.runnerRepository")
        paths = host["paths"]
        reserved = []
        for name in ("rootClone", "runner", "inbox", "journal", "bindRoots"):
            field = "$.hosts.*.paths." + name
            entries = paths[name] if name == "bindRoots" else [paths[name]]
            for raw in entries:
                path = _path(raw, field)
                require(frame_spec.disjoint(path, reserved), "PATH_OVERLAP", field)
                reserved.append(path)
                if name == "bindRoots":
                    require(frame_spec.disjoint(path, frame_spec.SYSTEM), "BIND_ROOT_DENIED", field)
                    roots[key].append(path)
    sources = defaultdict(list)
    for vol in profile["storage"]["volumes"].values():
        host = vol["hostId"]
        resolve(profile["hosts"], host, VOLUME + "hostId")
        path = _path(vol["path"], VOLUME + "path")
        require(any(root in path.parents for root in roots[host]) and path.name != "docker.sock",
                "BIND_SOURCE_DENIED", VOLUME + "path")
        require(frame_spec.disjoint(path, sources[host]), "PATH_OVERLAP", VOLUME + "path")
        sources[host].append(path)
        require(not int(vol["mode"], 8) & 0o002, "UNSAFE_MODE", VOLUME + "mode")
        for field in ("uid", "gid"):
            require(vol[field] < 2**32 - 1, "INVALID_OWNER", VOLUME + field)


def _binds(profile, mod, claim, writers):
    targets, directories = [], []
    for index, bind in enumerate(mod["binds"]):
        field = MODULE + f"binds[{index}]."
        target = _path(bind["target"], field + "target")
        require(frame_spec.disjoint(target, targets), "PATH_OVERLAP", field + "target")
        targets.append(target)
        if "secretRef" in bind:
            claim("secret", bind["secretRef"], field + "secretRef")
            continue
        directories.append(target)
        key = bind["volumeId"]
        vol = resolve(profile["storage"]["volumes"], key, field + "volumeId")
        require(vol["hostId"] == mod["hostId"], "VOLUME_HOST", field + "volumeId")
        claim("volume", key, field + "volumeId")
        mode = int(vol["mode"], 8)
        owner = vol["uid"] == mod["uid"]
        group = vol["gid"] == mod["gid"]
        rights = (mode >> (6 if owner else 3 if group else 0)) & 7
        if bind["mode"] == "rw":
            unique(writers, key, field + "volumeId")
            require(owner and group, "VOLUME_OWNER", field + "volumeId")
            require(rights == 7, "VOLUME_ACCESS", VOLUME + "mode")
        else:
            # frame_spec.bind_owners and bind_facts for dirRo. Group membership
            # can grant read access but cannot grant custody or group write.
            require(vol["uid"] in (0, mod["uid"]), "BIND_SOURCE_CUSTODY", field + "volumeId")
            require(not mode & 0o022, "BIND_SOURCE_CUSTODY", VOLUME + "mode")
            require((owner or group) and (rights & 5) == 5, "VOLUME_ACCESS", field + "volumeId")
    if mod["module"] == "udp":
        for name in ("OUF_UDP_HISTORICAL_CONTRACT_CATALOG_PATH", "OUF_UDP_GRID_MANIFEST"):
            field = MODULE + "settings." + name
            path = _path(mod["settings"][name], field)
            require(any(root in path.parents for root in directories), "MISSING_VOLUME", field)


def _resources(profile, active, targets):
    domains = set(map(dns, profile["site"]["domains"]))
    for tenant in profile["tenants"].values():
        require(tenant["entityId"] == profile["site"]["entityId"],
                "FOREIGN_ENTITY", "$.tenants.*.entityId")
        require(set(map(dns, tenant["domains"])) <= domains, "FOREIGN_DOMAIN", "$.tenants.*.domains")
    clients = profile["iam"]["clients"]
    names = set()
    for client in clients.values():
        unique(names, client["clientId"], CLIENT + "clientId")
        for field, expected in (("iss", profile["iam"]["issuer"]), ("aud", client["audience"])):
            require(client["claims"].get(field, expected) == expected, "IAM_CLAIM", CLIENT + "claims.*")
    storage = profile["storage"]
    identities = {"databases": {}, "s3": {}}
    for kind in ("databases", "s3"):
        for key, item in storage[kind].items():
            path = "$.storage." + kind + ".*."
            endpoint = resolve(profile["endpoints"], item["endpointId"], path + "endpointId")
            origin = endpoint["internalOrigin"]
            if kind == "databases":
                require("hostId" in endpoint and urlsplit(origin).scheme == "postgresql",
                        "DATABASE_ENDPOINT", path + "endpointId")
                identity = (targets[item["endpointId"]], item["name"], item["schema"])
                require(item["migrationSecretRef"] != item["secretRef"],
                        "CREDENTIAL_REUSED", path + "migrationSecretRef")
                require(item["appRole"] not in (item["ownerRole"], item["migrationRole"]),
                        "DATABASE_ROLE", path + "appRole")
            else:
                require(urlsplit(origin).scheme == "https", "S3_ENDPOINT", path + "endpointId")
                destination = targets.get(item["endpointId"]) or _origin(origin)
                identity = (destination, item["bucket"])
            identities[kind][key] = identity
    owners, writers = {}, set()
    for mod in active.values():
        tenants = frozenset(mod["tenantIds"])

        def claim(kind, key, field):
            require(owners.setdefault((kind, key), tenants) == tenants, "TENANT_MISMATCH", field)

        for name, kind in (("databaseId", "databases"), ("s3Id", "s3"), ("clientId", "clients")):
            if name not in mod:
                continue
            item = resolve(clients if kind == "clients" else storage[kind], mod[name], MODULE + name)
            identity = mod[name] if kind == "clients" else identities[kind][mod[name]]
            claim(kind, identity, MODULE + name)
            for field in ("secretRef", "migrationSecretRef"):
                if field in item:
                    claim("secret", item[field], MODULE + name)
            if kind == "clients":
                for field in ("tenant", "tenant_id"):
                    if field in item["claims"]:
                        require(tenants == {item["claims"][field]}, "TENANT_MISMATCH", CLIENT + "claims.*")
        _binds(profile, mod, claim, writers)
    # Also reject duplicate declarations within a tenant or outside the active graph.
    for kind, field in (("databases", "schema"), ("s3", "bucket")):
        resources = set()
        for identity in identities[kind].values():
            unique(resources, identity, "$.storage." + kind + ".*." + field)


def _usable(ip, subnet):
    return (ip in subnet and ip != subnet.network_address
            and (ip.version != 4 or ip != subnet.broadcast_address)
            and not (ip.is_multicast or ip.is_loopback or ip.is_unspecified))


def _networks(profile, active):
    subnets, aliases, allocations = {}, defaultdict(dict), {}
    for key, net in profile["networks"].items():
        resolve(profile["hosts"], net["hostId"], NETWORK + "hostId")
        require(contract.matches(contract.NAME, key) and key not in ("host", "none", "bridge", "default"),
                "NETWORK_NAME", "$.networks.*")
        subnet = ip_network(net["cidr"])
        for other, allocated in subnets.items():
            if profile["networks"][other]["hostId"] == net["hostId"]:
                require(not subnet.overlaps(allocated), "SUBNET_OVERLAP", NETWORK + "cidr")
        subnets[key] = subnet
        require(net["aliases"].keys() <= net["allocations"].keys(),
                "ALIAS_WITHOUT_ALLOCATION", NETWORK + "aliases.*")
        for instance, raw in net["allocations"].items():
            field = NETWORK + "allocations.*"
            mod = resolve(active, instance, field)
            require(key in mod["networkIds"] and mod["hostId"] == net["hostId"], "NETWORK_HOST", field)
            ip = ip_address(raw)
            require(_usable(ip, subnet), "INVALID_ALLOCATION", field)
            require((key, ip) not in allocations, "COLLISION", field)
            allocations[key, ip] = instance
            labels = net["aliases"].get(instance, [])
            require(len(set(map(dns, labels))) == len(labels), "INVALID_ALIAS", NETWORK + "aliases.*")
            for alias in [mod["container"], *labels]:
                require(contract.matches(contract.NAME, alias)
                        and aliases[key].setdefault(dns(alias), instance) == instance,
                        "INVALID_ALIAS", NETWORK + "aliases.*")
    for instance, mod in active.items():
        for key in mod["networkIds"]:
            net = resolve(profile["networks"], key, MODULE + "networkIds")
            resolve(net["allocations"], instance, NETWORK + "allocations.*")
    return subnets, aliases, allocations


def _listener_modules(active, gateways):
    # Resolve one service at a time so its listener is checked before the next
    # reference. Multiple services can share the same listener owner.
    remaining = active.copy()
    for gateway in sorted(gateways):
        for _, key in sorted(gateways[gateway]["services"].items()):
            require(isinstance(key, str) and key in active, "UNRESOLVED_REFERENCE", GATEWAY_SERVICE)
            if key in remaining:
                yield key, remaining.pop(key)
    yield from remaining.items()


def _address_networks(address, attached, subnets, allocations, owner):
    # Infrastructure (owner=None) uses unallocated addresses. A module
    # needs its own allocation, including when its socket binds a wildcard.
    return {n for n in attached
            if _usable(address, subnets[n]) and allocations.get((n, address)) == owner}


def _listener_address(ep, attached, subnets, allocations, owner):
    require(attached, "LISTENER_NETWORK", ENDPOINT + "listenAddress")
    address = ip_address(ep["listenAddress"])
    require(address.is_unspecified or _address_networks(address, attached, subnets, allocations, owner),
            "LISTENER_ADDRESS", ENDPOINT + "listenAddress")


def _origin_networks(name, listener, attached, subnets, allocations, owner):
    try:
        address = ip_address(name)
    except ValueError:
        return attached  # DNS names are checked against the certificate and alias scope.
    bind = ip_address(listener["listenAddress"])
    if bind.is_unspecified:
        attached = _address_networks(address, attached, subnets, allocations, owner)
    require(attached and (bind.is_unspecified or address == bind),
            "ORIGIN_ADDRESS", ENDPOINT + "internalOrigin")
    return attached


def _listeners(profile, active, subnets, allocations, gateways):
    endpoints = profile["endpoints"]
    certs = profile["pki"]["certificates"]
    for key, cert in certs.items():
        endpoint = resolve(endpoints, key, "$.pki.certificates.*")
        require(cert["hostId"] in profile["hosts"] and endpoint.get("hostId") == cert["hostId"],
                "CERTIFICATE_TARGET", "$.pki.certificates.*.hostId")
    sockets = defaultdict(set)
    listeners, networks, owners = defaultdict(list), {}, {}
    tls_listeners = defaultdict(list)
    for key, ep in endpoints.items():
        if "hostId" in ep:
            resolve(profile["hosts"], ep["hostId"], ENDPOINT + "hostId")
        if "listenPort" not in ep:
            continue
        host, port = ep["hostId"], ep["listenPort"]
        address = ip_address(ep["listenAddress"])
        taken = sockets[host, port]
        require(not taken or not (address.is_unspecified or address in taken
                                  or any(ip.is_unspecified for ip in taken)),
                "LISTENER_COLLISION", ENDPOINT + "listenPort")
        taken.add(address)
        networks[key] = {n for n, subnet in subnets.items()
                         if profile["networks"][n]["hostId"] == host and address.version == subnet.version
                         and (address.is_unspecified or address in subnet)}
        identity = _origin(ep["internalOrigin"])
        listeners[identity].append(key)
        tls_listeners[host, identity[0], dns(ep["tlsName"]), port].append(key)
    for key, mod in _listener_modules(active, gateways):
        ref = mod["endpointIds"]["listen"]
        field = MODULE + "endpointIds.listen"
        ep = resolve(endpoints, ref, field)
        require(ref in networks and ep["hostId"] == mod["hostId"] and ref not in owners,
                "INVALID_LISTENER", field)
        require(urlsplit(ep["internalOrigin"]).scheme in ("http", "https"), "INVALID_PROTOCOL", field)
        probe_port = ep["listenPort"]
        if mod["module"] == "mcp":
            from .access import MCP_LOCAL_PORT
            require(urlsplit(ep["internalOrigin"]).scheme == "https", "TLS_REQUIRED", ENDPOINT + "internalOrigin")
            require(probe_port != MCP_LOCAL_PORT, "INVALID_LISTENER", field)
            if probe_port == 8080:
                probe_port = MCP_LOCAL_PORT
        owners[ref] = key
        networks[ref].intersection_update(mod["networkIds"])
        _listener_address(ep, networks[ref], subnets, allocations, key)
        require(probe_port == mod["readiness"]["port"], "READINESS_PORT", MODULE + "readiness.port")
    for ref, attached in networks.items():
        if ref not in owners:
            _listener_address(endpoints[ref], attached, subnets, allocations, None)
    targets, route_networks = {}, {}
    for key, ep in endpoints.items():
        scheme, name, port = _origin(ep["internalOrigin"])
        if "publicOrigin" in ep:
            require(urlsplit(ep["publicOrigin"]).scheme == "https", "TLS_REQUIRED", ENDPOINT + "publicOrigin")
        host = ep.get("hostId")
        candidates = listeners.get((scheme, name, port), [])
        if host is None and not candidates:
            continue
        if host is not None:
            candidates = [ref for ref in candidates if endpoints[ref]["hostId"] == host]
        if not candidates:
            # A second DNS name can reach the same TLS listener only if unambiguous
            # and covered by its certificate (checked below).
            candidates = tls_listeners[host, scheme, dns(ep["tlsName"]), port]
            require(scheme != "http" and candidates, "UNRESOLVED_REFERENCE",
                    ENDPOINT + "internalOrigin")
        require(len(candidates) == 1, "AMBIGUOUS_LISTENER", ENDPOINT + "internalOrigin")
        ref = candidates[0]
        targets[key] = ref
        listener = endpoints[ref]
        require("listenPort" not in ep or key == ref, "AMBIGUOUS_LISTENER", ENDPOINT + "internalOrigin")
        require(port == listener["listenPort"], "LISTENER_PORT", ENDPOINT + "internalOrigin")
        route_networks[key] = _origin_networks(name, listener, networks[ref], subnets, allocations, owners.get(ref))
        require(ep["caRef"] == listener["caRef"] == profile["pki"]["caRef"],
                "CA_MISMATCH", ENDPOINT + "caRef")
        require(dns(ep["tlsName"]) == dns(listener["tlsName"]), "TLS_NAME", ENDPOINT + "tlsName")
        if scheme != "http" or "publicOrigin" in ep:
            cert = resolve(certs, ref, "$.pki.certificates.*")
            names = {name, ep["tlsName"]}
            if "publicOrigin" in ep:
                names.add(urlsplit(ep["publicOrigin"]).hostname)
            require(set(map(dns, names)) <= {dns(s) for s in cert["sans"] if s.isascii()},
                    "CERTIFICATE_TARGET", "$.pki.certificates.*.sans")
    return targets, route_networks, owners


def _routable(name):
    name = dns(name)
    return ("." in name and not name.endswith(".localhost") and ":" not in name
            and not name.replace(".", "").isdigit())


def _iam_aliases(iam, active, aliases):
    for field in ("issuer", "tokenEndpoint", "jwks", "introspection"):
        name = dns(urlsplit(iam[field]).hostname)
        if not any(name in entries for entries in aliases.values()):
            continue
        for mod in active.values():
            if "clientId" in mod:
                visible = {aliases[n][name] for n in mod["networkIds"] if name in aliases[n]}
                require(len(visible) == 1, "ALIAS_SCOPE", "$.iam." + field)


def check_routes(profile, active, manifest, source_networks):
    subnets, aliases, allocations = _networks(profile, active)
    target, networks, owners = _listeners(profile, active, subnets, allocations, manifest["gateways"])
    _resources(profile, active, target)
    _iam_aliases(profile["iam"], active, aliases)
    declared_aliases = {name for entries in aliases.values() for name in entries}
    endpoints, clients = profile["endpoints"], profile["iam"]["clients"]
    host_dns = {dns(host["dnsName"]): key for key, host in profile["hosts"].items()}
    flows = set()
    for net_id in profile["networks"]:
        # Diagnostics refer to the original array, before C4 sorts the flows.
        for i, flow in enumerate(source_networks[net_id]["flows"]):
            field = NETWORK + f"flows[{i}]."
            source, key = flow["fromHostId"], flow["endpointId"]
            resolve(profile["hosts"], source, field + "fromHostId")
            ep = resolve(endpoints, key, field + "endpointId")
            require(key in target and net_id in networks[key], "FLOW_NETWORK", field + "endpointId")
            require(flow["protocol"] == urlsplit(ep["internalOrigin"]).scheme,
                    "FLOW_PROTOCOL", field + "protocol")
            if source != endpoints[target[key]]["hostId"]:
                require(flow["protocol"] in ("https", "postgresql"), "TLS_REQUIRED", ENDPOINT + "internalOrigin")
            unique(flows, (source, key, net_id), field + "endpointId")

    def connect(mod, key, field):
        ep = resolve(endpoints, key, field)
        origin = urlsplit(ep["internalOrigin"])
        name, source = dns(origin.hostname), mod["hostId"]
        ref = target.get(key)
        owner = owners.get(ref)
        host = endpoints[ref]["hostId"] if ref else None
        remote = source != host
        if name in declared_aliases:
            visible = {aliases[n][name] for n in mod["networkIds"] if name in aliases[n]}
            require(not remote and visible == {owner}
                    and any(aliases[n].get(name) == owner for n in networks[key] if n in mod["networkIds"]),
                    "ALIAS_SCOPE", ENDPOINT + "internalOrigin")
        if remote:
            require(origin.scheme in ("https", "postgresql"), "TLS_REQUIRED", ENDPOINT + "internalOrigin")
            require(_routable(name), "REMOTE_DNS", ENDPOINT + "internalOrigin")
            require(name == dns(ep["tlsName"]), "TLS_NAME", ENDPOINT + "tlsName")
            if ref:
                require(host_dns.get(name, host) == host, "REMOTE_DNS", ENDPOINT + "internalOrigin")
                require(any((source, key, n) in flows for n in networks[key]), "MISSING_FLOW", NETWORK + "flows")
        elif not set(mod["networkIds"]).intersection(networks[key]):
            require(any((source, key, n) in flows for n in networks[key]), "NETWORK_UNREACHABLE", field)
        if owner:
            require(set(mod["tenantIds"]) <= set(active[owner]["tenantIds"]), "TENANT_MISMATCH", field)
            return active[owner]

    for key, mod in active.items():
        if mod["module"] == "mcp":
            destinations = [resolve(endpoints, ref, MODULE + "endpointIds." + role)
                            for role, ref in mod["endpointIds"].items() if role != "listen"]
            require(len({(_origin(ep["internalOrigin"]), ep["path"]) for ep in destinations}) == len(destinations),
                    "DUPLICATE_DESTINATION", MODULE + "endpointIds")
        for name, kind in (("databaseId", "databases"), ("s3Id", "s3")):
            if name in mod:
                connect(mod, profile["storage"][kind][mod[name]]["endpointId"], MODULE + name)
        for role, ref in mod["endpointIds"].items():
            if role == "listen":
                continue
            field = MODULE + "endpointIds." + role
            peer = connect(mod, ref, field)
            require(urlsplit(endpoints[ref]["internalOrigin"]).scheme in ("https", "http"),
                    "INVALID_PROTOCOL", field)
            if role not in ("recovery", "authorizationBundle"):
                require(peer and peer["module"] == "gateway", "GATEWAY_REQUIRED", field)
            if role == "gateway" and "clientId" in mod:
                require(clients[mod["clientId"]]["audience"] == clients[peer["clientId"]]["audience"],
                        "AUDIENCE_MISMATCH", CLIENT + "audience")
        if mod["module"] == "gateway":
            for _, service in sorted(manifest["gateways"][key]["services"].items()):
                connect(mod, active[service]["endpointIds"]["listen"], GATEWAY_SERVICE)


def check_source(profile, active):
    maps = [(profile["release"]["versions"], "$.release.versions")]
    maps.extend((c["claims"], CLIENT + "claims") for c in profile["iam"]["clients"].values())
    for mapping, field in maps:
        check_credential_keys(mapping, field)
        require(not contract.inline_secret(mapping), "INLINE_CREDENTIAL", field)
    order = _order(profile, active)
    _roots(profile)
    return order
