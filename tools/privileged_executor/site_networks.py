"""Step 10. Only the locked, root-owned promotion installer invokes run()."""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
import os
from pathlib import Path, PurePosixPath
import socket
import stat
import subprocess
import sys
import time
import types
from urllib.parse import urlsplit

if __name__ != "a2_site_networks":
    from . import promotion
    from tools.module_release import contract, frame_spec, docker
    from tools.site_profile import schema
    from tools.site_profile.validate import check_source, check_routes

bootstrap = promotion.bootstrap
require, canonical, digest = bootstrap.require, bootstrap.canonical, promotion.digest
OP = "site-networks"
RECONCILE = "NETWORK_RECONCILIATION_REQUIRED"
DRIFT = "NETWORK_PLAN_DRIFT"
SCOPE = "PROMOTION_SCOPE"
INVENTORY = "NETWORK_INVENTORY_UNPROVEN"
REVIEW = "NETWORK_REVIEW_REQUIRED"
REVIEW_CONTRACT = "ouf.site-networks-review.v1"


@contextmanager
def dependencies(inst, cfg):
    """Reuse the actual 03 validators and Engine adapter without importing a checkout."""
    if __name__ != "a2_site_networks":
        yield
        return

    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob", cfg["deployCommit"] + ":" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # schema.py reads one adjacent data file. Verify its chain and exact bytes.
    name = "config/site-profile/profile.schema.json"
    path = inst.REPO / name
    bootstrap.root_tree(path)
    require(path.is_file() and path.read_bytes() == blob(name), DRIFT)
    modules = ("tools", "tools.module_release", "tools.site_profile", "tools.module_release.contract",
               "tools.module_release.frame_spec", "tools.module_release.postgres",
               "tools.module_release.docker", "tools.site_profile.schema", "tools.site_profile.validate")
    saved = {k: sys.modules.get(k) for k in modules}
    try:
        for key in modules:
            module = sys.modules[key] = types.ModuleType(key)
            parent, _, short = key.rpartition(".")
            if parent:
                setattr(sys.modules[parent], short, module)
            if key.count(".") < 2:
                module.__path__ = []
                continue
            source = key.replace(".", "/") + ".py"
            module.__file__, module.__package__ = str(inst.REPO / source), parent
            exec(compile(blob(source), source, "exec"), vars(module))
            if short == "validate":
                globals().update(check_source=module.check_source, check_routes=module.check_routes)
            else:
                globals()[short] = module
        yield
    finally:
        for key, old in saved.items():
            if old is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = old


def desired(site, manifest, host):
    """Compile the pinned source. A flow belongs to the destination network."""
    require(host in site["hosts"] and digest(manifest) == site["release"]["manifestSha256"], SCOPE)
    active = {k: m for k, m in site["modules"].items() if m["enabled"]}
    try:
        schema.validate(site)
        check_source(site, active)
        check_routes(site, active, manifest, site["networks"])
    except schema.Invalid as exc:
        raise bootstrap.Invalid(exc.code, exc.field) from None

    endpoints = site["endpoints"]
    networks, bindings, listeners, peers, volumes = {}, {}, {}, {}, {}
    aliases = {name.lower().rstrip(".") for net in site["networks"].values()
               for names in net["aliases"].values() for name in names}
    aliases.update(mod["container"].lower() for mod in active.values())
    local = {k: m for k, m in active.items() if m["hostId"] == host}
    labels = {"ouf.site": site["site"]["installationId"], "ouf.host": host, "ouf.owner": OP}
    subnets = {}
    for key, ep in endpoints.items():
        if ep.get("hostId") == host and "listenPort" in ep:
            listeners[key] = [ep["listenAddress"], ep["listenPort"]]
    for name, net in sorted(site["networks"].items()):
        subnet = ip_network(net["cidr"])
        require(subnet.version == 4, "IPV6_FRAME_PENDING", "$.networks.*.cidr")
        require(not any(subnet.overlaps(other) for other in subnets.values()),
                "SUBNET_OVERLAP", "$.networks.*.cidr")
        subnets[name] = subnet
        for flow in net["flows"]:
            source, key = flow["fromHostId"], flow["endpointId"]
            if source != host or net["hostId"] == host:
                continue
            ep = endpoints[key]
            origin = urlsplit(ep["internalOrigin"])
            candidates = [e for e in endpoints.values() if e.get("hostId") == net["hostId"]
                          and "listenPort" in e and e["tlsName"].lower() == ep["tlsName"].lower()
                          and e["listenPort"] == (origin.port or {"https": 443, "postgresql": 5432}[origin.scheme])
                          and urlsplit(e["internalOrigin"]).scheme == origin.scheme]
            dns = origin.hostname.rstrip(".")
            require(len(candidates) == 1 and key not in peers and dns == ep["tlsName"].lower().rstrip(".")
                    and dns not in aliases and "." in dns and not dns.endswith(".localhost")
                    and not dns.replace(".", "").isdigit(),
                    "FLOW_DESTINATION", "$.networks.*.flows")
            listener = candidates[0]
            address = listener["listenAddress"]
            if ip_address(address).is_unspecified:
                owners = [k for k in net["allocations"]
                          if endpoints[active[k]["endpointIds"]["listen"]] == listener]
                require(len(owners) == 1, "FLOW_DESTINATION", "$.endpoints.*.listenAddress")
                address = net["allocations"][owners[0]]
            peers[key] = {"network": name, "hostId": net["hostId"], "cidr": str(subnet),
                          "dns": origin.hostname, "port": listener["listenPort"],
                          "address": address, "protocol": origin.scheme,
                          "endpoint": ep["internalOrigin"] + ep["path"]}
        if net["hostId"] != host:
            continue
        reserved = set(net["allocations"].values()) | {a for a, _ in listeners.values()}
        gateway = next((str(ip) for ip in subnet.hosts() if str(ip) not in reserved), None)
        require(gateway and subnet.prefixlen < 31, "SUBNET_EXHAUSTED", "$.networks.*.cidr")
        bridge = "br-" + digest([labels, name])[:12]
        networks[name] = {"Name": name, "Driver": "bridge", "Labels": labels,
                          "Options": {"com.docker.network.bridge.name": bridge},
                          "IPAM": {"Driver": "default", "Config": [{"Subnet": str(subnet), "Gateway": gateway}]}}
        for instance, ip in net["allocations"].items():
            bindings.setdefault(instance, {})[name] = {
                "ipv4": ip, "aliases": sorted(net["aliases"].get(instance, []))}
    for key, vol in sorted(site["storage"]["volumes"].items()):
        if vol["hostId"] != host:
            continue
        require(contract.matches(contract.NAME, key) and len(key) >= 2,
                "VOLUME_POLICY", "$.storage.volumes.*")
        path = PurePosixPath(vol["path"])
        root, = (r for r in site["hosts"][host]["paths"]["bindRoots"] if PurePosixPath(r) in path.parents)
        users = {k: b["mode"] for k, m in local.items() for b in m["binds"] if b.get("volumeId") == key}
        volumes[key] = {"path": str(path), "root": root, "users": users, "uid": vol["uid"],
                        "gid": vol["gid"], "mode": int(vol["mode"], 8),
                        "engine": {"Name": key, "Driver": "local", "Labels": labels,
                                   "Options": {"type": "none", "o": "bind", "device": str(path)}}}
    return {"hostId": host, "networks": networks, "bindings": bindings, "listeners": listeners,
            "containerNames": {k: m["container"] for k, m in local.items()},
            "volumes": volumes, "peers": peers,
            "subnets": {key: str(net) for key, net in subnets.items()}}


def directory_specs(spec):
    result = {}
    for vol in spec["volumes"].values():
        path = PurePosixPath(vol["path"])
        for parent in reversed(path.parents):
            if parent.is_relative_to(vol["root"]):
                result[str(parent)] = None  # root-only structural ancestor
        result[str(path)] = {k: vol[k] for k in ("uid", "gid", "mode")}
    return result


@contextmanager
def parent_fd(path):
    with ExitStack() as stack:
        fd = None
        for part in PurePosixPath(path).parent.parts:
            fd = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            require(info.st_uid == 0 and not info.st_mode & 0o022, "BIND_PARENT_CUSTODY")
        yield fd


def directory(path, policy, *, create=False):
    """A missing parent is allowed only if itself an approved pending action."""
    with parent_fd(path) as parent:
        name = PurePosixPath(path).name
        if create:
            os.mkdir(name, 0o700, dir_fd=parent)
        try:
            fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except FileNotFoundError:
            require(not create, RECONCILE)
            return None
        try:
            if create:
                if policy:
                    os.fchown(fd, policy["uid"], policy["gid"])
                    os.fchmod(fd, policy["mode"])
                os.fsync(fd)
                os.fsync(parent)
            info = os.fstat(fd)
            actual = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
            require(actual == policy if policy else info.st_uid == 0 and not info.st_mode & 0o022,
                    "VOLUME_PERMISSIONS", "$.storage.volumes.*")
            return dict(actual, dev=info.st_dev, ino=info.st_ino)
        finally:
            os.close(fd)


def ip_json(*args):
    return bootstrap.decode(subprocess.check_output(
        ["/usr/sbin/ip", "-j", *args], env={"PATH": "/usr/sbin:/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10))


def listening_ports():
    # Include dual-stack wildcards. Docker's published ports can also exist
    # without a userspace listener, and are collected separately below.
    ports = []
    for family in ("tcp", "tcp6"):
        lines = Path("/proc/net", family).read_text(encoding="ascii").splitlines()
        require("local_address" in lines[0], INVENTORY)
        for line in lines[1:]:
            fields = line.split()
            if fields[3] == "0A":
                address, port = fields[1].split(":")
                raw = b"".join(int(address[i:i+8], 16).to_bytes(4, sys.byteorder)
                               for i in range(0, len(address), 8))
                ip = ip_address(raw)
                ports.append([str(getattr(ip, "ipv4_mapped", None) or ip), int(port, 16)])
    return ports


class Linux:
    def __init__(self, path):
        bootstrap.root_tree(path.parent)
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o002, INVENTORY)
        self.engine = docker.Docker({"dockerSocket": str(path)})
        self.identity = [info.st_dev, info.st_ino]

    def inventory(self):
        api = self.engine.api
        networks, containers = {}, []
        for row in api("GET", "/networks"):
            require(contract.matches(contract.SHA, row["Id"]), INVENTORY)
            net = api("GET", "/networks/" + row["Id"])
            require(net["Id"] == row["Id"] and net["Name"] not in networks, INVENTORY)
            networks[net["Name"]] = net
        for row in api("GET", "/containers/json?all=1"):
            doc = self.engine.inspect(row["Id"])
            require(doc["Id"] == row["Id"], INVENTORY)
            containers.append({"name": doc["Name"].lstrip("/"), "id": doc["Id"],
                               "networks": doc["NetworkSettings"]["Networks"],
                               "ports": doc["HostConfig"]["PortBindings"], "mounts": doc["Mounts"]})
        volumes = api("GET", "/volumes")
        require(not volumes["Warnings"] and (volumes["Volumes"] is None
                                             or isinstance(volumes["Volumes"], list)), INVENTORY)
        interfaces = {row["ifname"]: {"index": row["ifindex"],
                                      "addresses": sorted(a["local"] + "/" + str(a["prefixlen"])
                                                          for a in row["addr_info"] if a["family"] == "inet")}
                      for row in ip_json("address", "show")}
        routes = [{k: row[k] for k in ("dst", "dev", "table", "type", "gateway", "prefsrc") if k in row}
                  for row in ip_json("-4", "route", "show", "table", "all")]
        return {"socket": self.identity, "networks": networks, "volumes": volumes["Volumes"] or [],
                "containers": containers, "interfaces": interfaces, "routes": routes,
                "ports": listening_ports()}

    def resolve(self, name, port):
        return {row[4][0] for row in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)}

    def connect(self, address, port):
        route, = ip_json("-4", "route", "get", address)
        require(route["dev"] != "lo" and route.get("type", "unicast") == "unicast", "FLOW_ROUTE")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(4)
            probe.connect((address, port))
            require(probe.getpeername() == (address, port)
                    and probe.getsockname()[0] == route["prefsrc"], "FLOW_ROUTE")
        return {"interface": route["dev"], "source": route["prefsrc"]}

    def read_directory(self, path, policy):
        return directory(path, policy)

    def create(self, action, spec):
        kind, name = action
        if kind == "directory":
            return directory(name, directory_specs(spec)[name], create=True)
        if kind == "network":
            result = self.engine.api("POST", "/networks/create",
                                     dict(spec["networks"][name], CheckDuplicate=True))
            require(not result.get("Warning") and contract.matches(contract.SHA, result["Id"]), RECONCILE)
            return result["Id"]
        require(kind == "volume", SCOPE)
        result = self.engine.api("POST", "/volumes/create", spec["volumes"][name]["engine"])
        return volume_id(result)


def volume_id(row):
    # Local volumes have no network-style UUID. Pin their native identity.
    fields = ("Name", "Driver", "Mountpoint", "CreatedAt")
    require(all(isinstance(row[k], str) and row[k] for k in fields), INVENTORY)
    return {k: row[k] for k in fields}


def probe_flows(spec, adapter, interfaces):
    facts, probes = {}, []
    for key, peer in sorted(spec["peers"].items()):
        start = time.monotonic_ns()
        addresses = adapter.resolve(peer["dns"], peer["port"])
        require(len(addresses) == 1, "FLOW_DNS", "$.endpoints.*.internalOrigin")
        address, = addresses
        ip, subnet = ip_address(address), ip_network(peer["cidr"])
        require(ip in subnet and ip not in (subnet.network_address, subnet.broadcast_address)
                and not (ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified)
                and address == peer["address"],
                "FLOW_DNS", "$.endpoints.*.internalOrigin")
        route = adapter.connect(address, peer["port"])
        link = interfaces[route["interface"]]
        require(route["source"] in {a.split("/")[0] for a in link["addresses"]}, "FLOW_ROUTE")
        facts[key] = dict(route, address=address, port=peer["port"], ifindex=link["index"])
        probes.append({"name": "dns-tcp", "endpointId": key, "status": "VERIFIED",
                       "durationMs": (time.monotonic_ns() - start) // 1_000_000})
    return facts, probes


def network_facts(spec, live, resources):
    subnets = {k: ip_network(v) for k, v in spec["subnets"].items()}
    bridges, frame = {}, {}
    for key, net in live["networks"].items():
        if key not in spec["networks"]:
            pools = net["IPAM"]["Config"]
            require(pools or net["Driver"] in ("host", "null"), INVENTORY)
            for pool in pools or []:
                require(not any(ip_network(pool["Subnet"]).overlaps(s) for s in subnets.values()),
                        "SUBNET_OCCUPIED", "$.networks.*.cidr")
            continue
        target = spec["networks"][key]
        pool, = target["IPAM"]["Config"]
        require(all(net[k] == target[k] for k in ("Name", "Driver", "Labels", "Options"))
                and net["Scope"] == "local" and net["Internal"] is False and net["EnableIPv6"] is False
                and net["IPAM"]["Driver"] == "default" and not net["IPAM"].get("Options")
                and net["IPAM"]["Config"] == [pool] and contract.matches(contract.SHA, net["Id"]),
                "NETWORK_FOREIGN", "$.networks.*")
        bridge = target["Options"]["com.docker.network.bridge.name"]
        link = live["interfaces"][bridge]
        require(link["addresses"] == [pool["Gateway"] + "/" + str(subnets[key].prefixlen)],
                "INTERFACE_DRIFT")
        bridges[bridge] = key
        frame[key] = {"NetworkID": net["Id"], "ips": [], "aliases": []}
        resources["network:" + key] = {"NetworkID": net["Id"], "ifindex": link["index"],
                                        "interface": bridge, "gateway": pool["Gateway"]}
    for key, target in spec["networks"].items():
        bridge = target["Options"]["com.docker.network.bridge.name"]
        require(bridge in bridges or bridge not in live["interfaces"], "INTERFACE_OCCUPIED")
        if bridge in bridges:
            require(any(r.get("dev") == bridge and r["dst"] == str(subnets[key])
                        and r.get("type", "unicast") == "unicast" and not r.get("gateway")
                        for r in live["routes"]), "INTERFACE_ROUTE")
            resources["network:" + key]["routesSha256"] = digest(sorted(
                (r for r in live["routes"] if r.get("dev") == bridge), key=canonical))
        for dev, link in live["interfaces"].items():
            if dev != bridge:
                require(not any(ip_network(ip, strict=False).overlaps(subnets[key])
                                for ip in link["addresses"]), "INTERFACE_OCCUPIED")
        for route in live["routes"]:
            if route["dst"] == "default":
                continue
            dst = ip_network(route["dst"])
            if dst.overlaps(subnets[key]):
                require(bridge in bridges and route.get("dev") == bridge and not route.get("gateway")
                        and (dst == subnets[key] or dst.prefixlen == 32 and str(dst.network_address) in {
                            resources["network:" + key]["gateway"], str(subnets[key].broadcast_address),
                            str(subnets[key].network_address)}), "SUBNET_OCCUPIED", "$.networks.*.cidr")
    return frame, bridges


def storage_facts(spec, live, adapter, resources):
    paths = directory_specs(spec)
    missing, identities = set(), set()
    for path, policy in paths.items():
        if str(PurePosixPath(path).parent) in missing:
            missing.add(path)
            continue
        row = adapter.read_directory(path, policy)
        if row is None:
            missing.add(path)
            continue
        identity = row["dev"], row["ino"]
        require(identity not in identities, "DIRECTORY_ALIAS")
        identities.add(identity)
        resources["directory:" + path] = row
    seen = set()
    for row in live["volumes"]:
        key = row["Name"]
        require(key not in seen, INVENTORY)
        seen.add(key)
        if key not in spec["volumes"]:
            device = (row["Options"] or {}).get("device")
            if device and device.startswith("/"):
                require(frame_spec.disjoint(PurePosixPath(device), [PurePosixPath(v["path"])
                        for v in spec["volumes"].values()]), "VOLUME_FOREIGN")
            continue
        vol = spec["volumes"][key]
        require(vol["path"] not in missing and row["Scope"] == "local"
                and all(row[k] == v for k, v in vol["engine"].items()), "VOLUME_FOREIGN")
        resources["volume:" + key] = volume_id(row)
    return [["directory", path] for path in paths if path in missing] + [
        ["volume", key] for key in spec["volumes"] if key not in seen]


def check_consumers(spec, live, frame):
    ports = list(live["ports"])
    sources = [PurePosixPath(v["path"]) for v in spec["volumes"].values()]
    attached = {key: set() for key in frame}
    for doc in live["containers"]:
        require(doc["name"] not in spec["containerNames"].values(), "CONTAINER_OCCUPIED")
        for mount in doc["mounts"]:
            require(mount.get("Name") not in spec["volumes"] and
                    (not mount.get("Source") or frame_spec.disjoint(PurePosixPath(mount["Source"]), sources)),
                    "VOLUME_IN_USE")
        for key, bindings in (doc["ports"] or {}).items():
            if key.endswith("/tcp"):
                ports.extend([b["HostIp"], int(b["HostPort"])] for b in bindings or [] if b["HostPort"])
        for key, endpoint in (doc["networks"] or {}).items():
            if key not in spec["networks"]:
                continue
            require(key in frame and endpoint["NetworkID"] == frame[key]["NetworkID"], INVENTORY)
            if endpoint["IPAddress"]:
                attached[key].add(doc["id"])
                frame[key]["ips"].append(endpoint["IPAddress"])
            fixed = (endpoint["IPAMConfig"] or {}).get("IPv4Address")
            if fixed:
                frame[key]["ips"].append(fixed)
            frame[key]["aliases"].extend([doc["name"], *(endpoint["Aliases"] or []),
                                          *(endpoint.get("DNSNames") or [])])
    for address, port in ports:
        for ip, requested in spec["listeners"].values():
            if requested == port:
                require(address and not ip_address(address).is_unspecified
                        and not ip_address(ip).is_unspecified and ip_address(address) != ip_address(ip),
                        "PORT_OCCUPIED", "$.endpoints.*.listenPort")
    for key, facts in frame.items():
        require(set(live["networks"][key]["Containers"]) == attached[key], INVENTORY)
        for field in ("ips", "aliases"):
            facts[field] = sorted(set(facts[field]))
        require(not set(facts["ips"]).intersection(ip for ip, _ in spec["listeners"].values()),
                "IPV4_OCCUPIED")
    for instance, bindings in spec["bindings"].items():
        existing = {key: binding for key, binding in bindings.items() if key in frame}
        for key in existing:
            require(spec["containerNames"][instance].lower() not in {a.lower() for a in frame[key]["aliases"]},
                    "ALIAS_UNAVAILABLE", "$.networks.*.aliases")
        if existing:
            try:
                frame_spec.validate_networks(existing, frame)
            except frame_spec.SpecHeld as exc:
                raise bootstrap.Invalid(exc.code, "$.networks.*") from None


def observe(spec, adapter):
    resources = {}
    live = adapter.inventory()
    frame, bridges = network_facts(spec, live, resources)
    check_consumers(spec, live, frame)
    pending = [["network", key] for key in spec["networks"] if key not in frame]
    pending.extend(storage_facts(spec, live, adapter, resources))
    flows, probes = probe_flows(spec, adapter, live["interfaces"])
    for key, facts in frame.items():
        resources["network:" + key].update(facts)
    # Exclude only the expected effects of our own CREATEs. No raw inventory
    # (container configuration, unrelated mounts etc.) goes into the journal.
    baseline = {"socket": live["socket"],
                "interfaces": {k: v for k, v in live["interfaces"].items() if k not in bridges},
                "routes": sorted((r for r in live["routes"] if r.get("dev") not in bridges), key=canonical),
                "ports": sorted(live["ports"]),
                "containers": sorted(c["id"] for c in live["containers"]),
                "networks": {k: n["Id"] for k, n in live["networks"].items() if k not in frame},
                "volumes": sorted(v["Name"] for v in live["volumes"] if v["Name"] not in spec["volumes"])}
    state = {"inventorySha256": digest(baseline), "resources": resources,
             "flows": flows, "pending": pending}
    return state, probes


def check_paths(site, cfg):
    paths = site["hosts"][cfg["hostId"]]["paths"]
    require(all(paths[k] == v for k, v in cfg["paths"].items()), DRIFT)


def authorize(inst, cfg, source, args):
    root, host = inst.ROOT, cfg["hostId"]
    require(args.target_id == host and args.operation == OP and args.mode in ("plan", "apply")
            and promotion.RESERVED[OP] == ("10", "host", ("inventory",), ("plan", "apply")), SCOPE)
    require(inst.inspect(args.profile, initial=True) == (source, canonical(cfg)), DRIFT)
    journal, seed, initial = promotion.base(root, inst.ENTRY, inst.RULE, cfg, source)
    manifest, reviews = promotion.history(root, journal, cfg, seed, initial)
    site = promotion.record(journal / "a2-site.json", SCOPE)
    ci = promotion.record(journal / "a2-site-ci.json", SCOPE)
    require(digest(site) == cfg["profileSha256"] and digest(ci) == cfg["manifestSha256"], DRIFT)
    check_paths(site, cfg)
    scope = {"operation": OP, "targetId": host}
    mandate = promotion.record(journal / f"a2-mandate-{digest(scope)}.json", promotion.MANDATE)
    identity = promotion.identity(cfg, site, host)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, **scope, "phase": "apply", "seedReceiptSha256": seed,
                **{k: mandate.get(k) for k in ("inventoryPlanSha256", "validFrom", "validUntil", "dockerSocket")}}
    promotion.matches(mandate, expected, promotion.MANDATE)
    path = Path(mandate["dockerSocket"])
    require(path.is_absolute() and ".." not in path.parts and str(path) == mandate["dockerSocket"]
            and all(not path.is_relative_to(Path(p)) for p in site["hosts"][host]["paths"]["bindRoots"]),
            promotion.MANDATE)
    promotion.admitted(root, journal, cfg, manifest, "host-inventory", host, mandate["inventoryPlanSha256"])
    promotion.current(mandate, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))
    pins = {**identity, **scope, "step": "10", "seedRef": cfg["seedRef"],
            "configSha256": digest(cfg), "mandateSha256": digest(mandate),
            "inventoryPlanSha256": mandate["inventoryPlanSha256"], "promotionSha256": digest(manifest)}
    return journal, site, ci, path, pins, reviews


def after_one(before, after, created=None):
    kind, name = before["pending"][0]
    key = kind + ":" + name
    row = after["resources"].get(key)
    require(row and key not in before["resources"], RECONCILE)
    expected = {**before, "pending": before["pending"][1:],
                "resources": {**before["resources"], key: row}}
    promotion.matches(after, expected, RECONCILE)
    if created is not None:
        promotion.matches(row["NetworkID"] if kind == "network" else row, created, RECONCILE)


def journal_path(journal, attempt, suffix):
    return journal / f"site-networks-{attempt:08d}.{suffix}.json"


def proposal(pins, spec, state, attempt, previous=None, original=None, prior_intent=None):
    plan = {"contract": "ouf.site-networks-plan.v1", **pins, "phase": "plan", "status": "PLANNED",
            "desiredSha256": digest(spec), "target": spec, "factsSha256": digest(state), "before": state}
    if original:
        plan["resume_plan"] = original
        plan["previousIntentSha256"] = prior_intent
    return bootstrap.bind_attempt(plan, attempt, previous)


def receipt(intent, state, probes, status, finished, duration):
    plan = intent["plan"]
    resources = state["resources"]
    networks = {key.partition(":")[2]: {k: row[k] for k in ("NetworkID", "ips", "aliases")}
                for key, row in resources.items() if key.startswith("network:")}
    result = {**{k: v for k, v in plan.items() if k not in ("before", "target")},
              **{k: intent["review"][k] for k in ("reviewRef", "runId", "runAttempt", "jobId")},
              "contract": "ouf.install-receipt.v1", "phase": "apply", "status": status,
              "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": duration,
              "intentSha256": digest(intent), "readbackSha256": digest(state),
              "resources": resources, "networks": networks, "flows": state["flows"],
              "probes": probes, "artifacts": [], "migrations": []}
    if status == "UNCERTAIN":
        result["reasonCode"] = RECONCILE
    return result


def reviewed(journal, plan, used):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(review, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(review)), REVIEW)
    return review


def history(journal, pins, spec, state, used, resume):
    """Match every started effect to one observed addition, including after a crash."""
    files = set(journal.glob("site-networks-*"))
    previous = original = prior_intent = None
    attempt = 1

    def take(path):
        require(path in files, RECONCILE)
        files.remove(path)
        return promotion.record(path, RECONCILE)

    while files:
        intent = take(journal_path(journal, attempt, "intent"))
        before = intent["plan"]["before"]
        plan = proposal(pins, spec, before, attempt, previous, original, prior_intent)
        require(set(intent) == {"plan", "review", "startedAt"}, RECONCILE)
        promotion.matches(intent["plan"], plan, RECONCILE)
        approval = reviewed(journal, plan, used)
        promotion.matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        original = original or plan["planSha256"]
        result_path = journal_path(journal, attempt, "result")
        result = take(result_path) if result_path in files else None
        following = journal_path(journal, attempt + 1, "intent")
        final = (promotion.record(following, RECONCILE)["plan"]["before"]
                 if following in files else state)
        checkpoints = []
        for i in range(len(before["pending"])):
            path = journal_path(journal, attempt, f"effect-{i:08d}")
            if path not in files:
                break
            marker = take(path)
            promotion.matches(marker, {"intentSha256": digest(intent), "before": marker["before"]}, RECONCILE)
            checkpoints.append(marker["before"])
        chain = [*checkpoints, final]
        promotion.matches(before, chain[0], RECONCILE)
        for old, new in zip(chain, chain[1:]):
            after_one(old, new)
        if result is not None:
            duration = result["durationMs"]
            require(type(duration) is int and duration >= 0
                    and bootstrap.utc_timestamp(result["finishedAt"]) >= started, RECONCILE)
            if result["status"] == "READY":
                require(not files and not final["pending"]
                        and (resume is None or resume == plan.get("resume_plan")), RECONCILE)
                expected = receipt(intent, final, result["probes"], "READY", result["finishedAt"], duration)
                promotion.matches(result, expected, RECONCILE)
                require([p["endpointId"] for p in result["probes"]] == sorted(spec["peers"])
                        and all(type(p["durationMs"]) is int and p["durationMs"] >= 0
                                and p == {"name": "dns-tcp", "status": "VERIFIED",
                                          "durationMs": p["durationMs"], "endpointId": p["endpointId"]}
                                for p in result["probes"]), RECONCILE)
                return None, result
            # UNCERTAIN records only the last *verified* state. The final effect
            # may have completed before its readback or before process death.
            require(any(canonical(result) == canonical(receipt(
                intent, observed, [], "UNCERTAIN", result["finishedAt"], duration))
                for observed in chain[-2:]), RECONCILE)
            previous = digest(result)
        else:
            # No closed result after abrupt termination. Bind the exact open
            # intent and all markers in the reviewed recovery proposal.
            previous = None
        prior_intent = digest(intent)
        attempt += 1
    require(resume == original, RECONCILE)
    return proposal(pins, spec, state, attempt, previous, original, prior_intent), None


def execute(inst, args, source, cfg, adapter_factory):
    journal, site, ci, path, pins, reviews = authorize(inst, cfg, source, args)
    spec = desired(site, ci, cfg["hostId"])
    adapter = adapter_factory(path)
    state, _ = observe(spec, adapter)
    promotion.matches(authorize(inst, cfg, source, args)[4], pins, DRIFT)
    plan, ready = history(journal, pins, spec, state, reviews, args.resume_plan_sha256)
    if ready:
        require(args.mode == "plan" or args.plan_sha256 == ready["planSha256"], DRIFT)
        return {"status": "UNCHANGED", "planSha256": ready["planSha256"],
                "previousReceiptSha256": digest(ready), "readbackSha256": digest(state)}
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, reviews)

    def verify():
        fresh, checks = observe(spec, adapter_factory(path))
        promotion.matches(fresh, state, DRIFT)
        promotion.matches(reviewed(journal, plan, reviews), review, REVIEW)
        # Recheck both grants after the potentially slow flow probes.
        current = authorize(inst, cfg, source, args)
        promotion.matches(current[4], pins, DRIFT)
        return checks

    verify()
    attempt = plan["attempt"]
    started = datetime.now(timezone.utc)
    clock = time.monotonic_ns()
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}
    bootstrap.append_record(inst, journal_path(journal, attempt, "intent"), intent)
    status = "UNCERTAIN"
    try:
        for index, action in enumerate(plan["before"]["pending"]):
            verify()
            marker = {"intentSha256": digest(intent), "before": state}
            bootstrap.append_record(inst, journal_path(journal, attempt, f"effect-{index:08d}"), marker)
            created = adapter.create(action, spec)
            observed, _ = observe(spec, adapter)
            after_one(state, observed, created)
            state = observed
        probes = verify()
        require(not state["pending"], RECONCILE)
        # Reread the exact prefix before closing. Reconciliation may observe
        # the last addition, but can never infer a missing CREATE from a retry.
        history(journal, pins, spec, state, set(), plan.get("resume_plan", plan["planSha256"]))
        status = "READY"
    except Exception:
        raise bootstrap.Invalid(RECONCILE, "$.paths.journal") from None
    finally:
        finished = datetime.now(timezone.utc)
        require(finished >= started, RECONCILE)
        result = receipt(intent, state, probes if status == "READY" else [], status,
                         finished.isoformat(), (time.monotonic_ns() - clock) // 1_000_000)
        bootstrap.append_record(inst, journal_path(journal, attempt, "result"), result)
    return result


def run(inst, args, source, cfg):
    """No adapter, destination, policy or code path is selected by the runner."""
    try:
        with dependencies(inst, cfg):
            result = execute(inst, args, source, cfg, Linux)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(INVENTORY, "$.networks.*") from None
    print(canonical(result).decode())
