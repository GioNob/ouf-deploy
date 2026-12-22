"""Step 10. Only the locked, root-owned promotion installer invokes run()."""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
import os
from pathlib import Path, PurePosixPath
import posixpath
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
VOLUME_ID_FIELDS = ("Name", "Driver", "Mountpoint", "CreatedAt")


def resolved(raw, *, policy=None):
    """Resolve Linux paths, including links *before* .. and not-yet-created leaves."""
    code = policy or INVENTORY
    require(isinstance(raw, str) and raw.startswith("/") and "\0" not in raw, code)
    path = "/" + raw.lstrip("/")
    try:
        if hasattr(posixpath, "ALLOW_MISSING"):
            path = posixpath.realpath(path, strict=posixpath.ALLOW_MISSING)
        else:
            # Older Python: resolve each existing prefix strictly. Do not
            # interpret dangling symlinks, loops or access errors as absence.
            current = "/"
            for part in PurePosixPath(path).parts[1:]:
                if part == "..":
                    current = posixpath.dirname(current)
                    continue
                current = posixpath.join(current, part)
                try:
                    current = posixpath.realpath(current, strict=True)
                except FileNotFoundError:
                    require(not posixpath.lexists(current), code)
            path = current
    except OSError:
        raise bootstrap.Invalid(code, "$.paths") from None
    result = PurePosixPath("/" + path.lstrip("/"))
    require(not policy or str(result) == raw, code)
    return result


def socket_path(raw, roots):
    path = resolved(raw, policy=promotion.MANDATE)
    require(frame_spec.disjoint(path, [resolved(r, policy=promotion.MANDATE) for r in roots]),
            promotion.MANDATE)
    return Path(str(path))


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


def iam_listener(site):
    """Only a declared HTTPS listener at the exact issuer origin is a site peer."""
    iam = site["iam"]
    issuer = urlsplit(iam["issuer"])
    origin = "https://" + issuer.netloc
    listeners = [key for key, ep in site["endpoints"].items()
                 if "listenPort" in ep and ep["internalOrigin"] == origin]
    if not listeners:
        return None
    require(len(listeners) == 1, "FLOW_DESTINATION", "$.iam.issuer")
    key, = listeners
    ep = site["endpoints"][key]
    require(issuer.scheme == "https" and issuer.hostname == ep["tlsName"]
            and ep["listenPort"] == (issuer.port or 443)
            and ep["caRef"] == iam["caRef"] == site["pki"]["caRef"], "FLOW_DESTINATION", "$.iam.issuer")
    return key


def iam_bridge(site, listener):
    """A managed host service can bind only the bridge gateway in its C3 subnet."""
    if not listener or site["iam"]["kind"] != "keycloak-ouf":
        return None
    ep = site["endpoints"][listener]
    address = ip_address(ep["listenAddress"])
    matches = [name for name, net in site["networks"].items()
               if net["hostId"] == ep["hostId"] and address in ip_network(net["cidr"])]
    require(len(matches) == 1 and address.version == 4 and not address.is_unspecified
            and not address.is_link_local and not address.is_loopback and not address.is_multicast
            and str(address) not in site["networks"][matches[0]]["allocations"].values()
            and not any(key != listener and other.get("hostId") == ep["hostId"]
                        and other.get("listenAddress") == str(address)
                        for key, other in site["endpoints"].items()),
            "IAM_HOST_ADDRESS", "$.endpoints.*.listenAddress")
    return matches[0]


def source_networks(site, manifest, local, key, *, host_network=None):
    """Include indirect references used by the profile's route validator."""
    networks = set()
    if host_network:
        networks.add(host_network)
    listener = iam_listener(site)
    for instance, mod in local.items():
        refs = {ref for role, ref in mod["endpointIds"].items() if role != "listen"}
        for field, kind in (("databaseId", "databases"), ("s3Id", "s3")):
            if field in mod:
                refs.add(site["storage"][kind][mod[field]]["endpointId"])
        if mod["module"] == "gateway":
            refs.update(site["modules"][service]["endpointIds"]["listen"]
                        for service in manifest["gateways"][instance]["services"].values())
        if key in refs or (key == listener and mod["enabled"] and mod.get("clientId") in site["iam"]["clients"]):
            networks.update(mod["networkIds"])
    require(networks, "FLOW_SOURCE", "$.networks.*.flows")
    return sorted(networks)


def desired(site, manifest, host):
    """Compile the pinned source. A flow belongs to the destination network."""
    require(host in site["hosts"] and digest(manifest) == site["release"]["manifestSha256"], SCOPE)
    active = {k: m for k, m in site["modules"].items() if m["enabled"]}
    try:
        schema.validate(site)
        # 03 checks the syntax for all hosts. Only this host can resolve its paths.
        paths = site["hosts"][host]["paths"]
        for raw in [*paths["bindRoots"], *(paths[k] for k in bootstrap.PATHS)]:
            resolved(raw, policy="INVALID_PATH")
        for vol in site["storage"]["volumes"].values():
            if vol["hostId"] == host:
                resolved(vol["path"], policy="INVALID_PATH")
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
    issuer = iam_listener(site)
    bridge_id = iam_bridge(site, issuer)
    # C3 has no IAM databaseId. Only explicit flows to non-module DBs can
    # originate here. Steps 12 and 14 authorize the exact database separately.
    dedicated = set()
    if bridge_id and endpoints[issuer]["hostId"] == host:
        module_dbs = {m.get("databaseId") for m in site["modules"].values()}
        dedicated = {db["endpointId"] for key, db in site["storage"]["databases"].items()
                     if key not in module_dbs}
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
            host_network = bridge_id if key in dedicated else None
            peers[key] = {"network": name, "hostId": net["hostId"], "cidr": str(subnet),
                          "sources": source_networks(site, manifest, local, key, host_network=host_network),
                          "dns": origin.hostname, "port": listener["listenPort"],
                          "address": address, "protocol": origin.scheme,
                          "endpoint": ep["internalOrigin"] + ep["path"]}
            if host_network:
                require(origin.scheme == "postgresql" and ep.get("hostId") == net["hostId"]
                        and "listenPort" in ep and all(h == net["hostId"] or dns_name(row["dnsName"]) != dns
                                                       for h, row in site["hosts"].items()),
                        "FLOW_DESTINATION", "$.networks.*.flows")
                peers[key]["hostListener"] = issuer
        if net["hostId"] != host:
            continue
        reserved = set(net["allocations"].values()) | {a for a, _ in listeners.values()}
        gateway = (listeners[issuer][0] if name == bridge_id else
                   next((str(ip) for ip in subnet.hosts() if str(ip) not in reserved), None))
        require(gateway and subnet.prefixlen < 31, "SUBNET_EXHAUSTED", "$.networks.*.cidr")
        bridge = "br-" + digest([labels, name])[:12]
        networks[name] = {"Name": name, "Driver": "bridge", "Labels": labels,
                          "Options": {"com.docker.network.bridge.name": bridge},
                          "IPAM": {"Driver": "default", "Config": [{"Subnet": str(subnet), "Gateway": gateway}]}}
        for instance, ip in net["allocations"].items():
            bindings.setdefault(instance, {})[name] = {
                "ipv4": ip, "aliases": sorted(net["aliases"].get(instance, []))}
    if issuer and endpoints[issuer]["hostId"] != host and any("clientId" in mod for mod in local.values()):
        require(issuer in peers, "MISSING_FLOW", "$.networks.*.flows")
    if dedicated:
        require(any(endpoints[key].get("hostId") == host or key in peers for key in dedicated),
                "MISSING_FLOW", "$.networks.*.flows")
    for key, vol in sorted(site["storage"]["volumes"].items()):
        if vol["hostId"] != host:
            continue
        require(contract.matches(contract.NAME, key) and len(key) >= 2,
                "VOLUME_POLICY", "$.storage.volumes.*")
        path = resolved(vol["path"], policy="INVALID_PATH")
        root, = (r for r in paths["bindRoots"] if resolved(r, policy="INVALID_PATH") in path.parents)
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
        path = resolved(vol["path"], policy="INVALID_PATH")
        root = resolved(vol["root"], policy="INVALID_PATH")
        require(root in path.parents, "BIND_SOURCE_DENIED")
        for parent in reversed(path.parents):
            if parent.is_relative_to(root):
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


def published_ports(bindings, *, assigned):
    for key, entries in (bindings or {}).items():
        if key.endswith("/tcp"):
            for entry in entries or []:
                port = int(entry["HostPort"] or 0)
                require(0 <= port <= 65535 and (port or not assigned), INVENTORY)
                if port:
                    yield [entry["HostIp"], port]


def dns_name(name):
    require(isinstance(name, str) and name.rstrip("."), INVENTORY)
    return name.rstrip(".").lower()


def names(row, field):
    values = row.get(field) or []
    require(isinstance(values, list), INVENTORY)
    return {dns_name(v) for v in values}


def docker_dns(fd, resolver, name):
    """Use only the network namespace. The binary and filesystem remain A2's."""
    addresses = set()
    for kind in ("A", "AAAA"):
        answer = subprocess.check_output(
            ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "/usr/bin/dig", "-r",
             "+time=2", "+tries=1", "+noall", "+comments", "+answer", "@" + resolver,
             "-t", kind, "-q", dns_name(name) + "."],
            env={"PATH": "/usr/bin:/bin"}, pass_fds=(fd,), timeout=5,
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL).decode("ascii")
        require("status: NOERROR," in answer, "FLOW_DNS")
        for line in answer.splitlines():
            if line and not line.startswith(";"):
                fields = line.split()
                require(len(fields) == 5 and fields[2:4] == ["IN", kind], "FLOW_DNS")
                addresses.add(str(ip_address(fields[4])))
    return addresses


# The observer may also have the default bridge. Pin both the interface
# and source IP so the kernel cannot select that bridge for this flow.
TCP_PROBE = """
import socket
import sys

device, source, address, port = sys.argv[1:]
peer = (address, int(port))
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
    probe.settimeout(4)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + bytes(1))
    probe.bind((source, 0))
    probe.connect(peer)
    if probe.getpeername() != peer or probe.getsockname()[0] != source:
        sys.exit(1)
"""


def docker_tcp(fd, device, source, peer):
    try:
        subprocess.run(
            ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "/usr/bin/python3", "-I", "-B", "-S",
             "-c", TCP_PROBE, device, source, peer["address"], str(peer["port"])],
            env={"PATH": "/usr/bin:/bin"}, pass_fds=(fd,), timeout=6, check=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise bootstrap.Invalid("FLOW_ROUTE", "$.networks.*.flows") from None


def check_summary(summary, endpoints):
    require(summary.keys() == endpoints.keys(), INVENTORY)
    for key, row in summary.items():
        endpoint = endpoints[key]
        for field in ("NetworkID", "EndpointID", "IPAddress", "IPPrefixLen",
                      "GlobalIPv6Address", "GlobalIPv6PrefixLen"):
            if field in row:
                require(row[field] == endpoint[field], INVENTORY)
        for field in ("Aliases", "DNSNames"):
            if field in row:
                require(names(row, field) == names(endpoint, field), INVENTORY)
        if row.get("IPAMConfig"):
            for field in ("IPv4Address", "IPv6Address"):
                require(row["IPAMConfig"].get(field) == (endpoint["IPAMConfig"] or {}).get(field), INVENTORY)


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
            require(net["Id"] == row["Id"] and net["Name"] == row["Name"]
                    and net["Name"] not in networks, INVENTORY)
            networks[net["Name"]] = net
        self.network_ids = {name: net["Id"] for name, net in networks.items()}
        for row in api("GET", "/containers/json?all=1"):
            doc = self.engine.inspect(row["Id"])
            require(doc["Id"] == row["Id"] and contract.matches(contract.SHA, doc["Id"])
                    and ("Names" not in row or doc["Name"] in row["Names"]), INVENTORY)
            settings = doc["NetworkSettings"]
            if "NetworkSettings" in row:
                check_summary(row["NetworkSettings"]["Networks"] or {}, settings["Networks"] or {})
            reported = [[p.get("IP", ""), int(p["PublicPort"])] for p in row.get("Ports") or []
                        if p["Type"] == "tcp" and p.get("PublicPort")]
            containers.append({"name": doc["Name"].lstrip("/"), "id": doc["Id"],
                               "hostname": (doc.get("Config") or {}).get("Hostname"),
                               "running": doc["State"]["Running"], "dns": doc["HostConfig"].get("Dns"),
                               "networks": settings["Networks"], "published": settings["Ports"],
                               "reported": reported,
                               "ports": doc["HostConfig"]["PortBindings"], "mounts": doc["Mounts"]})
        volumes = api("GET", "/volumes")
        require(not volumes["Warnings"] and (volumes["Volumes"] is None
                                             or isinstance(volumes["Volumes"], list)), INVENTORY)
        interfaces = {row["ifname"]: {"index": row["ifindex"], "master": row.get("master"),
                                      "peer": row.get("link_index"),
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

    def probe_network(self, peer, network, network_id, observer):
        cid = observer["cid"]
        doc = self.engine.inspect(cid)
        endpoint = doc["NetworkSettings"]["Networks"][network]
        require(doc["Id"] == cid and endpoint["NetworkID"] == network_id and not doc["HostConfig"].get("Dns")
                and set(doc["NetworkSettings"]["Networks"]) <= {"bridge", network}
                and endpoint["IPAddress"] == observer["ipv4"] and doc["State"]["Running"], INVENTORY)
        config = Path(doc["ResolvConfPath"])
        require(config.is_absolute() and config.name == "resolv.conf" and config.parent.name == cid
                and config.resolve(strict=True) == config and config.is_file(), INVENTORY)
        raw = config.read_text(encoding="ascii")
        resolver, = [line.split()[1] for line in raw.splitlines()
                     if line.split()[:1] == ["nameserver"]]
        require(ip_address(resolver).is_loopback, "FLOW_DNS")
        pid = doc["State"]["Pid"]
        require(type(pid) is int and pid > 1, INVENTORY)
        fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
        try:
            require(not os.path.samestat(os.fstat(fd), os.stat("/proc/self/ns/net"))
                    and os.path.samestat(os.fstat(fd), os.stat(doc["NetworkSettings"]["SandboxKey"])), INVENTORY)
            links = bootstrap.decode(subprocess.check_output(
                ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "/usr/sbin/ip", "-j", "address", "show"],
                env={"PATH": "/usr/sbin:/usr/bin:/bin"}, pass_fds=(fd,), timeout=5,
                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            link, = [row for row in links if observer["ipv4"] in {a["local"] for a in row["addr_info"]}]
            addresses = docker_dns(fd, resolver, peer["dns"])
            require(addresses == {peer["address"]}, "FLOW_DNS", "$.endpoints.*.internalOrigin")
            docker_tcp(fd, link["ifname"], observer["ipv4"], peer)
        finally:
            os.close(fd)
        current = self.engine.inspect(cid)
        check_summary(doc["NetworkSettings"]["Networks"], current["NetworkSettings"]["Networks"])
        require(current["Id"] == cid and current["State"]["Running"]
                and current["State"]["Pid"] == pid
                and current["NetworkSettings"]["SandboxID"] == doc["NetworkSettings"]["SandboxID"]
                and not current["HostConfig"].get("Dns")
                and current["ResolvConfPath"] == str(config) and config.read_text(encoding="ascii") == raw,
                INVENTORY)
        return link["link_index"], link["ifindex"]

    def route(self, address):
        route, = ip_json("-4", "route", "get", address)
        require(route["dev"] != "lo" and route.get("type", "unicast") == "unicast", "FLOW_ROUTE")
        return {"interface": route["dev"], "source": route["prefsrc"]}

    def read_directory(self, path, policy):
        return directory(path, policy)

    def source_identity(self, path):
        # A foreign bind may be a file and has no profile custody policy.
        try:
            info = os.stat(path)
        except FileNotFoundError:
            return None
        return info.st_dev, info.st_ino

    def tree_identities(self, root):
        """Identities of root and of every entry below it, links not followed."""
        found = set()
        top = self.source_identity(root)
        if top is None:
            return found
        found.add(top)
        for base, dirs, names in os.walk(root, followlinks=False):
            for name in dirs + names:
                info = os.lstat(os.path.join(base, name))
                found.add((info.st_dev, info.st_ino))
        return found

    def create(self, action, spec):
        kind, name = action
        if kind == "directory":
            return directory(name, directory_specs(spec)[name], create=True)
        if kind == "network":
            return self.engine.api("POST", "/networks/create",
                                   dict(spec["networks"][name], CheckDuplicate=True))
        if kind == "observer":
            observer = spec["dnsObservers"][name]
            require(observer["connect"] is True, SCOPE)
            self.engine.api("POST", "/networks/" + self.network_ids[name] + "/connect",
                            {"Container": observer["cid"], "EndpointConfig": {
                                "IPAMConfig": {"IPv4Address": observer["ipv4"]}}})
            return observer
        require(kind == "volume", SCOPE)
        return self.engine.api("POST", "/volumes/create", spec["volumes"][name]["engine"])


def returned_identity(action, reply):
    """Project even incomplete replies without validating or logging Engine diagnostics."""
    kind, _ = action
    fields = reply if isinstance(reply, dict) else {}
    if kind == "network":
        return fields.get("Id")
    if kind == "volume":
        return {key: fields.get(key) for key in VOLUME_ID_FIELDS}
    return reply


def volume_id(row):
    # Local volumes have no network-style UUID. Pin their native identity.
    require(all(isinstance(row[k], str) and row[k] for k in VOLUME_ID_FIELDS), INVENTORY)
    resolved(row["Mountpoint"], policy=INVENTORY)
    return {k: row[k] for k in VOLUME_ID_FIELDS}


def probe_flows(spec, adapter, interfaces, frame, pending, resources):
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
        route = adapter.route(address)
        link = interfaces[route["interface"]]
        require(route["source"] in {a.split("/")[0] for a in link["addresses"]}, "FLOW_ROUTE")
        facts[key] = dict(route, address=address, port=peer["port"], ifindex=link["index"])
        verified = []
        for network in peer["sources"]:
            if network not in frame or ["observer", network] in pending:
                continue
            veth = adapter.probe_network(peer, network, frame[network]["NetworkID"],
                                         spec.get("dnsObservers", {}).get(network))
            if "observer:" + network in resources:
                # Account for exactly the veth pair created by the approved CONNECT.
                bridge = resources["network:" + network]["interface"]
                dev, = [dev for dev, link in interfaces.items() if link.get("master") == bridge
                        and not link["addresses"] and (link["index"], link["peer"]) == veth]
                proof = {"device": dev, **interfaces[dev]}
                row = resources["observer:" + network]
                require(row.setdefault("link", proof) == proof, INVENTORY)
            verified.append(network)
        probes.append({"name": "dns-tcp", "endpointId": key, "sources": verified,
                       "status": "VERIFIED" if verified == peer["sources"] else "PREFLIGHT",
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
    missing, identities, leaves = set(), set(), set()
    sources = [resolved(v["path"], policy="INVALID_PATH") for v in spec["volumes"].values()]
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
        if policy:
            leaves.add(identity)
        resources["directory:" + path] = row

    managed = check_mounts(live, adapter, sources, identities, leaves, managed=spec["volumes"])
    for key, row in managed.items():
        vol = spec["volumes"][key]
        require(resolved((row.get("Options") or {}).get("device"), policy="VOLUME_FOREIGN")
                == resolved(vol["path"], policy="VOLUME_FOREIGN"), "VOLUME_FOREIGN")
        require(vol["path"] not in missing and row["Scope"] == "local"
                and all(row[k] == v for k, v in vol["engine"].items()), "VOLUME_FOREIGN")
        resources["volume:" + key] = volume_id(row)
    return [["directory", path] for path in paths if path in missing] + [
        ["volume", key] for key in spec["volumes"] if key not in managed]


def check_mounts(live, adapter, sources, identities, leaves, *, managed=(), readonly=(), denial=None):
    """Reject Docker access to protected trees. Return owned volumes for owner validation."""
    ancestors = []

    def leaf_ancestors():
        if not ancestors:
            ancestors.append({adapter.source_identity(parent) for source in sources
                              for parent in source.parents} - {None})
        return ancestors[0]

    def foreign_source(raw, code):
        path = resolved(raw)
        require(frame_spec.disjoint(path, sources), code)
        # realpath cannot reveal a bind mount. Check the source against
        # every managed directory and its ancestors against volume leaves
        # only, so siblings under the same approved root remain disjoint.
        if identities:
            require(adapter.source_identity(path) not in identities, code)
            if leaves:
                require(all(adapter.source_identity(p) not in leaves for p in path.parents), code)
                # A bind alias of an ANCESTOR of a volume leaf also exposes the leaf.
                require(adapter.source_identity(path) not in leaf_ancestors(), code)

    in_use = denial or "VOLUME_IN_USE"
    foreign = denial or "VOLUME_FOREIGN"
    for doc in live["containers"]:
        for mount in doc["mounts"]:
            require(mount.get("Name") not in managed, in_use)
            if (mount.get("Type") == "bind" and mount.get("RW") is False
                    and (doc["name"], mount.get("Source")) in readonly):
                continue
            if mount.get("Source"):
                foreign_source(mount["Source"], in_use)
            else:
                require(mount.get("Type") not in ("bind", "volume"), in_use)
    seen, owned = set(), {}
    for row in live["volumes"]:
        key = row["Name"]
        require(key not in seen, INVENTORY)
        seen.add(key)
        if key in managed:
            owned[key] = row
            continue
        options = row["Options"] or {}
        device = options.get("device")
        if {"bind", "rbind"}.intersection((options.get("o") or "").split(",")) or (
                device and device.startswith(("/", "./", "../"))):
            foreign_source(device, foreign)
        if row.get("Mountpoint"):
            foreign_source(row["Mountpoint"], foreign)
    return owned


def endpoint_facts(doc, endpoint, member, subnet):
    """Network inspect omits Aliases/DNSNames on some Engine versions."""
    address = endpoint["IPAddress"]
    require(member.get("Name") == doc["name"] and member.get("EndpointID") == endpoint.get("EndpointID")
            and member.get("EndpointID")
            and contract.matches(contract.SHA, member["EndpointID"])
            and member["IPv4Address"] == f"{address}/{subnet.prefixlen}"
            and endpoint["IPPrefixLen"] == subnet.prefixlen and ip_address(address) in subnet
            and not member.get("IPv6Address") and not endpoint.get("GlobalIPv6Address"), INVENTORY)
    for field in ("Aliases", "DNSNames"):
        if field in member:
            require(names(member, field) == names(endpoint, field), INVENTORY)
    return {"endpoint": member["EndpointID"], "address": address, "name": doc["name"],
            "aliases": sorted(names(endpoint, "Aliases")), "dns": sorted(names(endpoint, "DNSNames"))}


def host_ip(address):
    ip = ip_address(address)
    return getattr(ip, "ipv4_mapped", None) or ip


def consumer_facts(spec, live, frame, resources, *, installed=False):
    """Cross-check both Engine views and reconstruct the pre-installation endpoint frame."""
    ports = list(live["ports"])
    attached = {key: {} for key in frame}
    observers = {v["cid"]: k for k, v in spec.get("dnsObservers", {}).items()}
    instances = {name: key for key, name in spec["containerNames"].items()}
    services = {}
    service_labels = {key: set() for key in frame}
    # Keep projected DNS names separate from the observed endpoint frame.
    # A pending CONNECT can publish these even on a future network.
    projected = {key: set() for key in spec["networks"]}
    observer_names = {}
    pending = []
    seen = set()
    for doc in live["containers"]:
        cid = doc["id"]
        require(contract.matches(contract.SHA, cid) and cid not in seen, INVENTORY)
        seen.add(cid)
        automatic = {dns_name(doc["name"]), cid[:12]}
        if doc.get("hostname"):
            automatic.add(dns_name(doc["hostname"]))
        if cid in observers:
            target = observers[cid]
            observer = spec["dnsObservers"][target]
            require(doc["running"] and not doc["dns"] and set(doc["networks"]) <= {"bridge", target},
                    INVENTORY)
            observer_names[target] = automatic
            if target not in doc["networks"]:
                require(observer["connect"] is True, SCOPE)
                pending.append(["observer", target])
        instance = instances.get(doc["name"])
        if instance is not None:
            require(installed, "CONTAINER_OCCUPIED")
            bindings = spec["bindings"][instance]
            require(cid not in observers and instance not in services.values()
                    and bindings and bindings.keys() == doc["networks"].keys(), INVENTORY)
            services[cid] = instance
        ports.extend(published_ports(doc["ports"], assigned=False))
        ports.extend(published_ports(doc.get("published"), assigned=True))
        ports.extend(doc.get("reported", []))
        for key, endpoint in (doc["networks"] or {}).items():
            if key not in spec["networks"]:
                continue
            require(key in frame and endpoint["NetworkID"] == frame[key]["NetworkID"], INVENTORY)
            member = live["networks"][key]["Containers"].get(cid)
            address = endpoint["IPAddress"]
            require(bool(address) == (member is not None), INVENTORY)
            fixed = (endpoint["IPAMConfig"] or {}).get("IPv4Address")
            if fixed:
                require(not address or fixed == address, INVENTORY)
            if instance is not None:
                binding = bindings[key]
                aliases = names(binding, "aliases")
                require(address == binding["ipv4"]
                        and names(endpoint, "Aliases") in (aliases, aliases | {cid[:12]})
                        and names(endpoint, "DNSNames") <= aliases | {dns_name(doc["name"]), cid[:12]},
                        INVENTORY)
                attached[key][cid] = endpoint_facts(doc, endpoint, member, ip_network(spec["subnets"][key]))
                labels = automatic | aliases
                require(service_labels[key].isdisjoint(labels), "ALIAS_UNAVAILABLE")
                service_labels[key].update(labels)
                # Only the sealed, pre-existing endpoints contribute to step 10's digest.
                continue
            require(not installed or address, INVENTORY)
            if address:
                require(address not in frame[key]["ips"], INVENTORY)
                attached[key][cid] = endpoint_facts(doc, endpoint, member, ip_network(spec["subnets"][key]))
                frame[key]["ips"].append(address)
            if cid in observers:
                require(address == observer["ipv4"], INVENTORY)
                resources["observer:" + key] = {"binding": observer, "endpoint": attached[key][cid]}
            if fixed:
                frame[key]["ips"].append(fixed)
            labels = {dns_name(doc["name"]), *names(endpoint, "Aliases"), *names(endpoint, "DNSNames")}
            frame[key]["aliases"].extend(labels)
            if cid in observers:
                observer_names[key].update(labels)
            else:
                projected[key].update(automatic, labels)
    require(observers.keys() <= seen, INVENTORY)
    for key, facts in frame.items():
        require(live["networks"][key]["Containers"].keys() == attached[key].keys(), INVENTORY)
        facts["endpointsSha256"] = digest({c: e for c, e in attached[key].items()
                                           if c not in observers and c not in services})
        if ["observer", key] in pending:
            require(spec["dnsObservers"][key]["ipv4"] not in facts["ips"], "IPV4_OCCUPIED")
        for field in ("ips", "aliases"):
            facts[field] = sorted(set(facts[field]))
        require(not set(facts["ips"]).intersection(ip for ip, _ in spec["listeners"].values()),
                "IPV4_OCCUPIED")
    for key, labels in observer_names.items():
        require(projected[key].isdisjoint(labels), "ALIAS_UNAVAILABLE")
        projected[key].update(labels)
    for key, labels in service_labels.items():
        require(projected[key].isdisjoint(labels), "ALIAS_UNAVAILABLE")
        projected[key].update(labels)
    return sorted(ports), sorted(pending), projected


def check_consumers(spec, live, frame, resources):
    """Step 10 preflight: every planned binding must still be free."""
    ports, pending, projected = consumer_facts(spec, live, frame, resources)
    for address, port in ports:
        for ip, requested in spec["listeners"].values():
            if requested == port:
                require(address and not host_ip(address).is_unspecified
                        and not host_ip(ip).is_unspecified and host_ip(address) != host_ip(ip),
                        "PORT_OCCUPIED", "$.endpoints.*.listenPort")
    for instance, bindings in spec["bindings"].items():
        for key, binding in bindings.items():
            labels = {dns_name(spec["containerNames"][instance]), *names(binding, "aliases")}
            require(projected[key].isdisjoint(labels), "ALIAS_UNAVAILABLE", "$.networks.*.aliases")
            projected[key].update(labels)
        existing = {key: binding for key, binding in bindings.items() if key in frame}
        if existing:
            try:
                frame_spec.validate_networks(existing, frame)
            except frame_spec.SpecHeld as exc:
                raise bootstrap.Invalid(exc.code, "$.networks.*") from None
    check_flow_dns(spec, projected)
    return ports, pending


def check_flow_dns(spec, projected):
    for peer in spec["peers"].values():
        dns = dns_name(peer["dns"])
        for key in peer["sources"]:
            # Docker also looks up <alias>.<network> before forwarding.
            require(projected[key].isdisjoint({dns, dns.removesuffix("." + dns_name(key))}), "FLOW_DNS")


def observe(spec, adapter):
    resources = {}
    live = adapter.inventory()
    frame, bridges = network_facts(spec, live, resources)
    ports, observers = check_consumers(spec, live, frame, resources)
    pending = [["network", key] for key in spec["networks"] if key not in frame]
    pending.extend(observers)
    pending.extend(storage_facts(spec, live, adapter, resources))
    flows, probes = probe_flows(spec, adapter, live["interfaces"], frame, pending, resources)
    observer_links = {v["link"]["device"] for k, v in resources.items() if k.startswith("observer:")}
    for key, facts in frame.items():
        resources["network:" + key].update(facts)
    # Exclude only the expected effects of our own CREATEs. No raw inventory
    # (container configuration, unrelated mounts etc.) goes into the journal.
    baseline = {"socket": live["socket"],
                "interfaces": {k: v for k, v in live["interfaces"].items()
                               if k not in bridges and k not in observer_links},
                "routes": sorted((r for r in live["routes"] if r.get("dev") not in bridges), key=canonical),
                "ports": ports,
                "containers": sorted([c["id"], c["name"]] for c in live["containers"]),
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
    if "dnsObservers" in mandate:
        expected["dnsObservers"] = mandate["dnsObservers"]
    promotion.matches(mandate, expected, promotion.MANDATE)
    path = socket_path(mandate["dockerSocket"], site["hosts"][host]["paths"]["bindRoots"])
    promotion.admitted(root, journal, cfg, manifest, "host-inventory", host, mandate["inventoryPlanSha256"])
    promotion.current(mandate, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))
    pins = {**identity, **scope, "step": "10", "seedRef": cfg["seedRef"],
            "configSha256": digest(cfg), "mandateSha256": digest(mandate),
            "inventoryPlanSha256": mandate["inventoryPlanSha256"], "promotionSha256": digest(manifest)}
    return journal, site, ci, path, pins, reviews, mandate.get("dnsObservers", {})


def bind_observers(spec, observers):
    sources = {n for peer in spec["peers"].values() for n in peer["sources"]}
    require(isinstance(observers, dict) and observers.keys() == sources, promotion.MANDATE)
    seen = set()
    for key, row in observers.items():
        require(set(row) == {"cid", "ipv4", "connect"} and type(row["connect"]) is bool
                and contract.matches(contract.SHA, row["cid"]) and row["cid"] not in seen, promotion.MANDATE)
        seen.add(row["cid"])
        subnet = ip_network(spec["subnets"][key])
        ip = ip_address(row["ipv4"])
        reserved = {net[key]["ipv4"] for net in spec["bindings"].values() if key in net}
        reserved.update(ip for ip, _ in spec["listeners"].values())
        reserved.add(spec["networks"][key]["IPAM"]["Config"][0]["Gateway"])
        require(ip in subnet and ip not in (subnet.network_address, subnet.broadcast_address)
                and str(ip) == row["ipv4"] and str(ip) not in reserved, promotion.MANDATE)
    if sources:
        spec["dnsObservers"] = observers


def effect_identity(action, state):
    kind, name = action
    row = state["resources"].get(kind + ":" + name)
    if row and kind == "observer":
        return row["binding"]
    return row["NetworkID"] if row and kind == "network" else row


def after_one(before, after):
    kind, name = before["pending"][0]
    key = kind + ":" + name
    row = after["resources"].get(key)
    require(row and key not in before["resources"], RECONCILE)
    expected = {**before, "pending": before["pending"][1:],
                "resources": {**before["resources"], key: row}}
    if kind == "observer":
        network = "network:" + name
        prior = before["resources"][network]
        endpoint = row["endpoint"]
        expected["resources"][network] = dict(prior,
            ips=sorted({*prior["ips"], endpoint["address"]}),
            aliases=sorted({*prior["aliases"], dns_name(endpoint["name"]),
                            *endpoint["aliases"], *endpoint["dns"]}))
    promotion.matches(after, expected, RECONCILE)


def journal_path(journal, attempt, suffix):
    return journal / f"site-networks-{attempt:08d}.{suffix}.json"


def seal_path(root, attempt):
    # 06 has a closed allowlist inside ROOT. Use its separately locked,
    # root-owned parent, independent of the recoverable journal.
    return root.with_name(f"{root.name}-site-networks-{attempt:08d}.closed.json")


def close_result(inst, attempt, result):
    path = seal_path(inst.ROOT, attempt)
    bootstrap.root_tree(path.parent)
    seal = bootstrap.closure(attempt, digest(result))
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(canonical(seal))
        stream.flush()
        os.fsync(stream.fileno())
    inst.sync_dir(path.parent)
    promotion.matches(promotion.record(path, RECONCILE), seal, RECONCILE)


def proposal(pins, spec, state, attempt, previous=None, original=None, prior_intent=None, decision=None):
    plan = {"contract": "ouf.site-networks-plan.v1", **pins, "phase": "plan", "status": "PLANNED",
            "desiredSha256": digest(spec), "target": spec, "factsSha256": digest(state), "before": state}
    if original:
        plan["resume_plan"] = original
        plan["previousIntentSha256"] = prior_intent
        if decision:
            plan["reconciliation"] = decision
    return bootstrap.bind_attempt(plan, attempt, previous)


def receipt(intent, state, probes, status, finished, duration, effect=None):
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
        if effect:
            result["lastEffect"] = effect
    return result


def reviewed(journal, plan, used):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(review, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(review)), REVIEW)
    return review


def history(root, journal, pins, spec, state, used, resume):
    """Match every started effect to one observed addition, including after a crash."""
    files = set(journal.glob("site-networks-*")) | set(root.parent.glob(root.name + "-site-networks-*"))
    previous = original = prior_intent = decision = None
    attempt = 1

    def take(path):
        require(path in files, RECONCILE)
        files.remove(path)
        return promotion.record(path, RECONCILE)

    while files:
        intent = take(journal_path(journal, attempt, "intent"))
        before = intent["plan"]["before"]
        plan = proposal(pins, spec, before, attempt, previous, original, prior_intent, decision)
        decision = None
        require(set(intent) == {"plan", "review", "startedAt"}, RECONCILE)
        promotion.matches(intent["plan"], plan, RECONCILE)
        approval = reviewed(journal, plan, used)
        promotion.matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        original = original or plan["planSha256"]
        result_path = journal_path(journal, attempt, "result")
        result = take(result_path) if result_path in files else None
        if result is not None:
            promotion.matches(take(seal_path(root, attempt)), bootstrap.closure(attempt, digest(result)), RECONCILE)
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
        effect = None
        for i, (old, new) in enumerate(zip(chain, chain[1:])):
            after_one(old, new)
            path = journal_path(journal, attempt, f"returned-{i:08d}")
            effect = None
            if path not in files:
                # Only a final, interrupted CREATE may have lost its response.
                require(i == len(checkpoints) - 1 and (result is None or result["status"] == "UNCERTAIN"),
                        RECONCILE)
                continue
            response = take(path)
            action = old["pending"][0]
            promotion.matches(response, {"intentSha256": digest(intent), "action": action,
                                         "returned": response["returned"]}, RECONCILE)
            observed = effect_identity(action, new)
            effect = {**response, "observed": observed}
            if canonical(observed) != canonical(response["returned"]):
                require(i == len(checkpoints) - 1 and (result is None or result["status"] == "UNCERTAIN"),
                        RECONCILE)
                # A normal job review cannot implicitly adopt another identity.
                decision = {"contract": "ouf.site-networks-reconciliation.v1",
                            "decision": "ACCEPT_OBSERVED", "hostId": pins["hostId"],
                            "planSha256": plan["planSha256"], "effect": effect,
                            "receiptSha256": digest(result) if result else None}
                path = journal / f"a2-reconcile-{digest(intent)}.json"
                promotion.matches(promotion.record(path, RECONCILE), decision, RECONCILE)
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
                                          "sources": spec["peers"][p["endpointId"]]["sources"],
                                          "durationMs": p["durationMs"], "endpointId": p["endpointId"]}
                                for p in result["probes"]), RECONCILE)
                return None, result
            # Never substitute today's observation for a different recorded one.
            effects = [effect, dict(effect, observed=None)] if effect else [None]
            require(any(canonical(result) == canonical(receipt(
                intent, observed, [], "UNCERTAIN", result["finishedAt"], duration, last))
                for observed in chain[-2:] for last in effects), RECONCILE)
            previous = digest(result)
        else:
            # No closed result after abrupt termination. Bind the exact open
            # intent and all markers in the reviewed recovery proposal.
            previous = None
        prior_intent = digest(intent)
        attempt += 1
    require(resume == original, RECONCILE)
    return proposal(pins, spec, state, attempt, previous, original, prior_intent, decision), None


def execute(inst, args, source, cfg, adapter_factory):
    journal, site, ci, path, pins, reviews, observers = authorize(inst, cfg, source, args)
    spec = desired(site, ci, cfg["hostId"])
    bind_observers(spec, observers)
    adapter = adapter_factory(path)
    state, _ = observe(spec, adapter)
    promotion.matches(authorize(inst, cfg, source, args)[4], pins, DRIFT)
    plan, ready = history(inst.ROOT, journal, pins, spec, state, reviews, args.resume_plan_sha256)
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
        if "reconciliation" in plan:
            decision = journal / ("a2-reconcile-" + plan["previousIntentSha256"] + ".json")
            promotion.matches(promotion.record(decision, RECONCILE), plan["reconciliation"], RECONCILE)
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
    effect = None
    try:
        for index, action in enumerate(plan["before"]["pending"]):
            verify()
            marker = {"intentSha256": digest(intent), "before": state}
            bootstrap.append_record(inst, journal_path(journal, attempt, f"effect-{index:08d}"), marker)
            effect = None
            reply = adapter.create(action, spec)
            created = returned_identity(action, reply)
            response = {"intentSha256": marker["intentSha256"], "action": action, "returned": created}
            effect = {**response, "observed": None}
            bootstrap.append_record(inst, journal_path(journal, attempt, f"returned-{index:08d}"), response)
            observed, _ = observe(spec, adapter)
            effect["observed"] = effect_identity(action, observed)
            # Readback validates the native network/volume identity. Record
            # both sides even when Engine also returned a warning.
            promotion.matches(effect["observed"], created, RECONCILE)
            if action[0] in ("network", "volume"):
                require(not reply.get("Warning") and not reply.get("Warnings"), RECONCILE)
            after_one(state, observed)
            state = observed
        probes = verify()
        require(not state["pending"] and all(p["status"] == "VERIFIED" for p in probes), RECONCILE)
        # Reread the exact prefix before closing. Reconciliation may observe
        # the last addition, but can never infer a missing CREATE from a retry.
        history(inst.ROOT, journal, pins, spec, state, set(), plan.get("resume_plan", plan["planSha256"]))
        status = "READY"
    except Exception:
        raise bootstrap.Invalid(RECONCILE, "$.paths.journal") from None
    finally:
        finished = datetime.now(timezone.utc)
        require(finished >= started, RECONCILE)
        result = receipt(intent, state, probes if status == "READY" else [], status,
                         finished.isoformat(), (time.monotonic_ns() - clock) // 1_000_000, effect)
        bootstrap.append_record(inst, journal_path(journal, attempt, "result"), result)
        close_result(inst, attempt, result)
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
