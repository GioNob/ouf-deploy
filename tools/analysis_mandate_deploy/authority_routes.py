"""Resolve APISIX routing within the approved topology."""

import ipaddress
import json
import re
import sys
from urllib.parse import urlsplit

from .authority_inventory import MAX_BYTES, Denied, command, decode, digest, mounted, read, require
from .pki import private_path


COLLECTIONS = ("routes", "stream_routes", "services", "upstreams", "plugin_configs",
               "global_rules", "consumers", "consumer_groups")
NON_FORWARDING = {
    "basic-auth", "key-auth", "jwt-auth", "consumer-restriction", "ip-restriction",
    "limit-conn", "limit-count", "limit-req", "cors", "prometheus", "request-id",
    "response-rewrite", "proxy-rewrite", "real-ip", "uri-blocker", "fault-injection",
}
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


def yaml_document(raw, *, reason="APISIX_YAML_INVALID"):
    try:
        import yaml
    except ImportError:
        raise Denied(reason) from None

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
    try:
        document = yaml.load(raw, Loader=Loader)
    except (yaml.YAMLError, ValueError, TypeError, OverflowError, RecursionError) as failure:
        if isinstance(failure, Denied) and reason == "APISIX_YAML_INVALID":
            raise
        raise Denied(reason) from None
    require(isinstance(document, dict), reason)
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
            identity = value.get("username") if collection == "consumers" else value.get("id")
            require(identity is not None and item["key"].endswith("/" + str(identity)),
                    "APISIX_BAD_RESOURCE")
            result[collection].append(value)
    return result


def collections(spec, row):
    config = yaml_document(mounted(row, spec["configPath"], readonly=True, since_start=True))
    require(not any(config.get(key) for key in ("ext-plugin", "wasm", "plugin_attr"))
            and not any(config.get("apisix", {}).get(key) for key in
                        ("extra_lua_path", "extra_lua_cpath", "enable_control"))
            and not any(key.startswith("nginx_config") and "snippet" in str(config[key])
                        for key in config), "APISIX_FORWARDING_UNRESOLVED")
    deployment = config["deployment"]
    if spec["mode"] == "standalone":
        require(deployment["role"] == "data_plane"
                and deployment["role_data_plane"]["config_provider"] == "yaml", "APISIX_PROVIDER")
        raw = mounted(row, spec["routesPath"], readonly=True, since_start=True)
        require(raw.rstrip().endswith(b"#END"), "APISIX_YAML_INCOMPLETE")
        document = yaml_document(raw)
        routes = {key: document.get(key, []) for key in COLLECTIONS}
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


def indexed(rows, key="id"):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), "APISIX_COLLECTION")
    table = {}
    for row in rows:
        identity = row[key]
        require(type(identity) in (str, int) and str(identity) and str(identity) not in table, "APISIX_RESOURCE_ID")
        table[str(identity)] = row
    return table


def resolve_routes(routes, available, spec, proxy):
    tables = {name: indexed(rows, "username" if name == "consumers" else "id")
              for name, rows in routes.items()}
    resolved = set()
    observed_local = set()

    def upstream(row):
        require(isinstance(row, dict), "APISIX_FORWARDING_UNRESOLVED")
        if row.get("upstream_id") is not None:
            require(str(row["upstream_id"]) in tables["upstreams"], "APISIX_MISSING_UPSTREAM")
        if "upstream" in row:
            resolved.update(upstream_nodes(row["upstream"], available, spec["externalTargets"], proxy))
        return "upstream" in row or row.get("upstream_id") is not None

    def plugins(row):
        configured = row.get("plugins", {})
        require(isinstance(configured, dict) and not any(key in row for key in
                ("script", "script_id", "filter_func", "plugin_metadata")), "APISIX_FORWARDING_UNRESOLVED")
        forwards = fallback = default_match = False
        for name, config in configured.items():
            require(isinstance(config, dict), "APISIX_FORWARDING_UNRESOLVED")
            # Even a filtered/disabled branch is inspected. It is part of the approved bundle.
            if name in NON_FORWARDING:
                continue
            require(name == "traffic-split", "APISIX_FORWARDING_UNRESOLVED")
            rules = config.get("rules")
            require(isinstance(rules, list) and rules, "APISIX_FORWARDING_UNRESOLVED")
            for rule in rules:
                require(isinstance(rule, dict) and isinstance(rule.get("weighted_upstreams"), list)
                        and rule["weighted_upstreams"], "APISIX_FORWARDING_UNRESOLVED")
                for branch in rule["weighted_upstreams"]:
                    require(isinstance(branch, dict) and set(branch) <= {"upstream", "upstream_id", "weight"},
                            "APISIX_FORWARDING_UNRESOLVED")
                    explicit = upstream(branch)
                    require(explicit or "weight" in branch, "APISIX_FORWARDING_UNRESOLVED")
                    forwards |= explicit
                    fallback |= not explicit
                default_match |= not rule.get("match")
        return forwards, fallback, default_match

    for row in tables["upstreams"].values():
        resolved.update(upstream_nodes(row, available, spec["externalTargets"], proxy))
    service_targets = {identity: upstream(row) for identity, row in tables["services"].items()}
    plugin_targets = {collection: {identity: plugins(row) for identity, row in table.items()}
                      for collection, table in tables.items() if collection != "upstreams"}
    inherited = [target for collection in ("global_rules", "consumers", "consumer_groups")
                 for target in plugin_targets.get(collection, {}).values()]
    for collection in ("routes", "stream_routes"):
        for identity, row in tables[collection].items():
            base_upstream = upstream(row)
            targets = [plugin_targets[collection][identity], *inherited]
            if "plugin_config_id" in row:
                plugin_config = str(row["plugin_config_id"])
                require(plugin_config in tables["plugin_configs"], "APISIX_MISSING_PLUGIN_CONFIG")
                targets.append(plugin_targets["plugin_configs"][plugin_config])
            if "service_id" in row:
                service = str(row["service_id"])
                require(service in service_targets, "APISIX_MISSING_SERVICE")
                base_upstream |= service_targets[service]
                targets.append(plugin_targets["services"][service])
            require(base_upstream or not any(fallback for _, fallback, _ in targets),
                    "APISIX_FORWARDING_UNRESOLVED")
            forwards = any(forward for forward, _, _ in targets)
            if not base_upstream and not forwards:
                observed_local.add(f"{collection}/{identity}")
            elif not base_upstream:
                require(any(forward and default for forward, _, default in targets),
                        "APISIX_FORWARDING_UNRESOLVED")
    require(observed_local == set(spec["localRoutes"]), "APISIX_ROUTE_UNRESOLVED")
    return digest([tables, sorted(resolved)])


def routing_inventory(node, containers):
    result = {}
    for name, spec in node["apisix"].items():
        row = containers[name]
        try:
            routes, config = collections(spec, row)
            result[name] = digest([config, resolve_routes(routes, endpoints(row, containers), spec, row)])
        except Denied:
            raise
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
            raise Denied("APISIX_CONFIGURATION_INVALID") from None
    return result
