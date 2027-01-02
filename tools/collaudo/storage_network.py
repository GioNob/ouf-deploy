"""Live S3 boundary. Enter only the network namespace, never the container filesystem."""
import ipaddress
import json
import subprocess
import sys

from tools.cert_autorenew import runtime
from tools.site_profile.d213 import storage_endpoint

CLIENTS = {"onboarding", "udp"}
PROBE = """
import errno, json, socket, sys
results = []
for port in sys.argv[2:]:
    with socket.socket() as sock:
        sock.settimeout(2)
        code = sock.connect_ex((sys.argv[1], int(port)))
        silent = code in (errno.EAGAIN, errno.ETIMEDOUT)
        if not silent and code not in (0, errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH):
            sys.exit(75)
        results.append(None if silent else code == 0)
print(json.dumps(results))
"""


def refuse(reason):
    print("Rete del deposito —", reason, file=sys.stderr, flush=True)
    return False


def connect(pid, address, ports):
    result = subprocess.run(["/usr/bin/nsenter", "-t", str(pid), "-n", "--", sys.executable,
                             "-I", "-B", "-c", PROBE, str(ipaddress.IPv4Address(address)), *map(str, ports)],
                            capture_output=True, timeout=5+2*len(ports))
    if result.returncode:
        raise TimeoutError
    return json.loads(result.stdout)


def check(src, cfg):
    services = src.batch["recovery"]["services"]
    edge = src.site.get("recovery", {}).get("caddy")
    if (edge is not None) != ("caddy" in services):
        return refuse("profilo pubblico discordante")
    private = cfg["renewal"]["network"]
    ordinary = src.site["postgres"]["network"]
    ip, port = cfg["ip"], cfg["renewal"]["port"]
    inside = [cfg[k] for k in ("master", "volume", "filer")]
    if (private in (ordinary, services.get("etcd", {}).get("network"))
            or cfg["renewal"]["clients"].keys() != CLIENTS or not CLIENTS <= services.keys()
            or services["storage"]["network"] != private or services["storage"]["networkId"] != cfg["networkId"]):
        return refuse(f"configurazione discordante")

    def inspect(*args):
        return json.loads(runtime.docker({"socket": src.site["dockerSocket"]}, *args))

    def network():
        fmt = ("[{{json .Id}},{{json .Driver}},{{json .Internal}},{{json .EnableIPv6}},"
               "{{json .IPAM.Config}},{{json .Containers}}]")
        row = inspect("network", "inspect", "-f", fmt, private)
        row[-1] = {cid: member["Name"] for cid, member in (row[-1] or {}).items()}
        return row

    snapshot = network()
    ident, driver, internal, ipv6, subnets, members = snapshot
    if (ident != cfg["networkId"] or driver != "bridge" or internal is not True or ipv6
            or [s["Subnet"] for s in subnets] != [cfg["subnet"]] or len(members) != 3):
        return refuse(f"rete diversa da quella dichiarata: {snapshot[1:]}")
    # Network inspect omits reservations of stopped containers.
    for cid in {raw.decode() for raw in src.identifiers()} - members.keys():
        if private in inspect("inspect", "--type", "container", "-f", "{{json .NetworkSettings.Networks}}", cid):
            return refuse(f"un servizio spento occupa la rete: {cid[:12]}")

    fmt = ("[{{json .Id}},{{json .State.Pid}},{{json .State.StartedAt}},{{json .NetworkSettings.Networks}},"
           "{{json .HostConfig.PortBindings}},{{json .HostConfig.PublishAllPorts}},{{json .NetworkSettings.Ports}}]")
    def frame(role):
        row = json.loads(src.service(role, "inspect", "-f", fmt))
        for endpoint in row[3].values():
            endpoint.pop("MacAddress", None)
        return row

    frames = {role: frame(role) for role in services}
    for role, (cid, pid, _, nets, ports, publish, live) in frames.items():
        if pid <= 1:
            raise TimeoutError
        if role == "caddy":
            from scripts.a5.tls_pubblico import firewall
            expected = firewall(src.ingress("public").address)
            bound = {k:v for k,v in (live or {}).items() if v}
            if edge["name"] != services[role]["name"] or publish or ports != expected or bound != expected:
                return refuse("pubblicazione Caddy discordante")
        elif ports or publish or any((live or {}).values()):
            return refuse(f"{role} pubblica una porta")
        if role not in CLIENTS | {"storage"}:
            if private in nets:
                return refuse(f"{role} non deve stare sulla rete del deposito")
            continue
        name = services[role]["name"]
        expected = {private}
        address, alias = ip, cfg["renewal"]["host"]
        if role in CLIENTS:
            expected.add(ordinary)
            address = storage_endpoint(cfg, role, name)["ipv4"]
            alias = name
        ep = nets.get(private, {})
        if (nets.keys() != expected or members.get(cid) != name
                or ep.get("NetworkID") != ident or ep.get("IPAddress") != address
                or (ep.get("IPAMConfig") or {}).get("IPv4Address") != address
                or alias not in (ep.get("Aliases") or [])):
            return refuse(f"{role}: indirizzo, nome o reti diversi da quelli dichiarati: {nets}")

    def listening():
        sockets = src.listeners("storage")
        local = {p for kind, a, p in sockets if kind == "tcp" and a.is_loopback}
        exposed = {(kind, str(a), p) for kind, a, p in sockets if not a.is_loopback}
        if exposed - {("tcp", ip, port)}:
            return refuse(f"il deposito ascolta su altre porte: {sorted(exposed)}")
        if not set(inside) <= local or not exposed:
            raise TimeoutError
        return True

    if not listening():
        return False
    for role in sorted(services.keys() - {"storage"}):
        result = connect(frames[role][1], ip, [port, *inside])
        if role in CLIENTS and None in result:
            raise TimeoutError
        # Docker drops the packets of a container with an outside network, like Caddy, instead of refusing them.
        # The same address answers the two clients in this same check, so silence here is a closed door.
        result = [bool(open_) for open_ in result]
        if result != [role in CLIENTS, False, False, False]:
            return refuse(f"da {role} porte raggiungibili {result}, attese solo per chi usa il deposito")
    # A stopped server or a replacement namespace never counts as a rejection.
    if not listening():
        return False
    if snapshot != network() or any(frame(r) != f for r, f in frames.items()):
        raise TimeoutError
    return True
