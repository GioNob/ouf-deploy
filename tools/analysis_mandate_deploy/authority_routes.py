"""Read APISIX routing and resolve its explicit upstreams within the approved topology."""

import ipaddress
import json
import re
import sys
from urllib.parse import urlsplit

from .authority_inventory import MAX_BYTES, command, decode, digest, mounted, read, require
from .pki import private_path


COLLECTIONS = ("routes", "stream_routes", "services", "upstreams", "plugin_configs", "global_rules")
ADMIN = r"""
import http.client
import json
import sys

key, port, resources, limit = json.load(sys.stdin)
result = {}
for resource in resources:
    client = http.client.HTTPConnection("localhost", port, timeout=4)
    try:
        client.request("GET", "/apisix/admin/" + resource,
                       headers={"X-API-KEY": key, "Accept": "application/json"})
        response = client.getresponse()
        body = response.read(limit + 1)
        if response.status != 200 or len(body) > limit:
            raise ValueError()
        result[resource] = body.decode("utf-8")
    finally:
        client.close()
print(json.dumps(result))
"""


def yaml_document(raw):
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node)
            require(key not in result, "APISIX_DUPLICATE_KEY")
            result[key] = loader.construct_object(value_node)
        return result

    Loader.add_constructor("tag:yaml.org,2002:map", mapping)
    document = yaml.load(raw, Loader=Loader)
    require(isinstance(document, dict), "APISIX_YAML")
    return document


def admin_collections(spec, row):
    pid = row["State"]["Pid"]
    require(row["State"]["Running"] and type(pid) is int and pid > 0, "APISIX_NOT_RUNNING")
    key = read(private_path(spec["adminKeyFile"])).decode("ascii").strip()
    require(bool(re.fullmatch(r"[!-~]{1,2048}", key)), "APISIX_ADMIN_KEY")
    encoded = json.dumps([key, spec["adminPort"], COLLECTIONS, MAX_BYTES]).encode("ascii")
    raw = decode(command("nsenter", "--target", str(pid), "--net", "--", sys.executable,
                         "-I", "-c", ADMIN, data=encoded, timeout=35))
    require(set(raw) == set(COLLECTIONS), "APISIX_INVENTORY")
    result = {}
    for collection, body in raw.items():
        payload = decode(body.encode("utf-8"))
        entries = payload["list"]
        require(isinstance(entries, list) and type(payload["total"]) is int
                and len(entries) == payload["total"], "APISIX_INCOMPLETE_LIST")
        result[collection] = []
        for item in entries:
            value = item["value"]
            require(isinstance(value, dict) and item["key"].endswith("/" + str(value["id"])),
                    "APISIX_BAD_RESOURCE")
            result[collection].append(value)
    return result


def collections(spec, row):
    config = yaml_document(mounted(row, spec["configPath"], readonly=True, since_start=True))
    deployment = config["deployment"]
    if spec["mode"] == "standalone":
        require(deployment["role"] == "data_plane"
                and deployment["role_data_plane"]["config_provider"] == "yaml", "APISIX_PROVIDER")
        raw = mounted(row, spec["routesPath"], readonly=True, since_start=True)
        require(raw.rstrip().endswith(b"#END"), "APISIX_YAML_INCOMPLETE")
        document = yaml_document(raw)
        routes = {key: document.get(key, []) or [] for key in COLLECTIONS}
    else:
        admin = deployment["admin"]
        require(deployment["role"] == "traditional"
                and deployment["role_traditional"]["config_provider"] == "etcd"
                and admin.get("https_admin", False) is False
                and admin["admin_listen"]["port"] == spec["adminPort"], "APISIX_PROVIDER")
        routes = admin_collections(spec, row)
    return routes, digest(config)


def endpoints(proxy, containers):
    available = {}
    networks = proxy["NetworkSettings"]["Networks"]
    for name, row in containers.items():
        if not row["State"]["Running"]:
            continue
        for network, peer in row["NetworkSettings"]["Networks"].items():
            if network not in networks or not peer["NetworkID"] or peer["NetworkID"] != networks[network]["NetworkID"]:
                continue
            for address in (peer.get("IPAddress"), peer.get("GlobalIPv6Address")):
                if not address:
                    continue
                address = str(ipaddress.ip_address(address))
                for alias in {name, *(peer.get("Aliases") or []), *(peer.get("DNSNames") or [])}:
                    available.setdefault(alias.lower(), set()).add((name, address))
                available.setdefault(address, set()).add((name, address))
    return available


def target(node):
    if isinstance(node, dict):
        host, port = node["host"], node["port"]
    else:
        raw = urlsplit("//" + node)
        require(not (raw.path or raw.query or raw.fragment or raw.username or raw.password), "APISIX_NODE")
        host, port = raw.hostname, raw.port
    require(isinstance(host, str) and type(port) is int and 0 < port <= 65535, "APISIX_NODE")
    try:
        return str(ipaddress.ip_address(host)), port
    except ValueError:
        require(bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host)), "APISIX_NODE")
        return host.lower(), port


def upstream_nodes(upstream, available, external, proxy):
    require(not (upstream.get("discovery_type") or upstream.get("service_name")), "APISIX_DYNAMIC_UPSTREAM")
    nodes = upstream["nodes"]
    require(isinstance(nodes, (dict, list)) and nodes, "APISIX_EMPTY_UPSTREAM")
    if not isinstance(nodes, dict):
        require(all(isinstance(node, dict) for node in nodes), "APISIX_NODE")
    resolved = set()
    for node in nodes:
        host, port = target(node)
        if host in available:
            matches = available[host]
            require(len({name for name, _ in matches}) == 1, "APISIX_AMBIGUOUS_UPSTREAM")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                verify_dns(proxy, host, {address for _, address in matches})
            resolved.update((host, port, name, address) for name, address in matches)
        else:
            # An explicitly approved non-Docker endpoint is still resolved at the proxy.
            require(host in external and port in external[host]["ports"], "APISIX_UNRESOLVED_UPSTREAM")
            addresses = set(external[host]["addresses"])
            verify_dns(proxy, host, addresses)
            require(not (addresses & set(available)), "APISIX_EXTERNAL_SHADOW")
            resolved.update((host, port, "", address) for address in addresses)
    return resolved


def verify_dns(proxy, host, expected):
    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        # Enter the resolver and hosts view without creating a Docker exec object.
        pid = proxy["State"]["Pid"]
        require(proxy["State"]["Running"] and type(pid) is int and pid > 0, "APISIX_RESOLVER_NOT_RUNNING")
        raw = command("nsenter", "--target", str(pid), "--net", "--mount", "--root", "--wd=/", "--",
                      "/usr/bin/getent", "ahosts", host)
        actual = {str(ipaddress.ip_address(line.split()[0])) for line in raw.decode("ascii").splitlines()}
    else:
        actual = {literal}
    require(actual == expected, "APISIX_DNS_DRIFT")


def indexed(rows):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), "APISIX_COLLECTION")
    table = {}
    for row in rows:
        identity = row["id"]
        require(type(identity) in (str, int) and str(identity) and str(identity) not in table, "APISIX_RESOURCE_ID")
        table[str(identity)] = row
    return table


def resolve_routes(routes, available, spec, proxy):
    tables = {name: indexed(rows) for name, rows in routes.items()}
    resolved = set()
    observed_local = set()

    def upstream(row):
        if row.get("upstream_id") is not None:
            require(str(row["upstream_id"]) in tables["upstreams"], "APISIX_MISSING_UPSTREAM")
        if "upstream" in row:
            resolved.update(upstream_nodes(row["upstream"], available, spec["externalTargets"], proxy))
        return "upstream" in row or row.get("upstream_id") is not None

    for row in tables["upstreams"].values():
        resolved.update(upstream_nodes(row, available, spec["externalTargets"], proxy))
    service_targets = {identity: upstream(row) for identity, row in tables["services"].items()}
    for collection in ("routes", "stream_routes"):
        for identity, row in tables[collection].items():
            if "plugin_config_id" in row:
                require(str(row["plugin_config_id"]) in tables["plugin_configs"], "APISIX_MISSING_PLUGIN_CONFIG")
            has_upstream = upstream(row)
            if "service_id" in row:
                service = str(row["service_id"])
                require(service in service_targets, "APISIX_MISSING_SERVICE")
                has_upstream = has_upstream or service_targets[service]
            if not has_upstream:
                observed_local.add(f"{collection}/{identity}")
    require(observed_local == set(spec["localRoutes"]), "APISIX_ROUTE_UNRESOLVED")
    return digest([tables, sorted(resolved)])


def routing_inventory(node, containers):
    result = {}
    for name, spec in node["apisix"].items():
        row = containers[name]
        routes, config = collections(spec, row)
        result[name] = digest([config, resolve_routes(routes, endpoints(row, containers), spec, row)])
    return result
