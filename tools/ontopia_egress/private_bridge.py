"""A single bridge for the relay, shared only with the dedicated data plane."""
import hashlib
from ipaddress import IPv4Network
import json
from pathlib import Path

from tools.cert_autorenew.adapters import save
from . import fence as f

GW = "ouf-catalog-gateway"
ROOT = f.HOME
OWNER = "ouf.catalog.live"
QUOTA = Path("/var/lib/ouf-catalog-gateway")
STATE = Path("/var/lib")/f.UNIT
OPTIONS = f.OPTIONS | {"com.docker.network.bridge.enable_icc": "true"}


def peers(config):
    subnet = IPv4Network(config["bridge"])
    f.require(subnet.prefixlen == 29 and subnet.is_private and not (
        subnet.is_loopback or subnet.is_link_local or subnet.is_reserved or subnet.is_unspecified),
        "private /29 required")
    return str(subnet[2]), str(subnet[3])


def rules(config, replace=False):
    gateway, relay = peers(config)
    uplink = config["fence"]["uplink"]
    prefix = f"delete table inet {f.TABLE}\n" if replace else ""
    src = f'iifname "{f.BRIDGE}"'
    same = f'{src} oifname "{f.BRIDGE}"'
    # Created empty, then filled, as in fence.rules.
    return prefix + f'''create table inet {f.TABLE} {{ comment "{f.UNIT}"; }}
table inet {f.TABLE} {{
    set allowed {{
        type ipv4_addr
        flags timeout
    }}
    chain to_host {{
        type filter hook input priority -10; policy accept;
        {src} drop
    }}
    chain outbound {{
        type filter hook forward priority -10; policy accept;
        {src} ct status dnat drop
        {same} ip saddr {gateway} ip daddr {relay} tcp dport 8443 ct direction original accept
        {same} ip saddr {relay} ip daddr {gateway} tcp sport 8443 ct direction reply ct state established accept
        {src} oifname "{uplink}" ip saddr {relay} ct direction original ip daddr @allowed tcp dport 443 accept
        {src} drop
        oifname "{f.BRIDGE}" ip daddr {relay} ct direction reply ct state established accept
        oifname "{f.BRIDGE}" drop
    }}
}}
'''


BRIDGE_HOOK = Path("/proc/sys/net/bridge/bridge-nf-call-iptables")


def bridge_filter(load=False):
    # Docker's ICC is enabled only with the IPv4 bridge hook enforced.
    # No IPv6 endpoints, no NET_RAW or NET_ADMIN on either peer.
    # A fresh kernel has no hook: both peers stay off until a refresh loads it.
    if load and not BRIDGE_HOOK.exists():
        f.run("modprobe", "br_netfilter")
    f.require(BRIDGE_HOOK.exists() and BRIDGE_HOOK.read_text().strip() == "1",
              "IPv4 bridge filtering required")


def network(config, create=False):
    owner = config["gateway"]["installation"]
    if f.NETWORK not in f.run("docker", "network", "ls", "--format", "{{.Name}}").splitlines():
        if not create:
            return None
        f.require(not (Path("/sys/class/net")/f.BRIDGE).exists(), "bridge occupied")
        args = ["docker", "network", "create", "--driver", "bridge", "--subnet", config["bridge"],
                "--label", OWNER+"="+owner]
        for key, value in OPTIONS.items():
            args.extend(["--opt", key+"="+value])
        f.run(*args, f.NETWORK)
    net = json.loads(f.run("docker", "network", "inspect", f.NETWORK))[0]
    f.require((net["Labels"] or {}).get(OWNER) == owner and net["Driver"] == "bridge"
              and not net["EnableIPv6"] and not net["Internal"]
              and [e["Subnet"] for e in net["IPAM"]["Config"]] == [config["bridge"]]
              and all(net["Options"].get(k) == v for k, v in OPTIONS.items())
              and all(c["Name"] in (GW, f.APP) for c in (net["Containers"] or {}).values()),
              "foreign or shared bridge")
    return net


def owned(name, config):
    if name not in f.run("docker", "ps", "-a", "--format", "{{.Names}}").splitlines():
        return None
    fields = [f'(index .Config.Labels "{OWNER}")', ".State.Running",
              ".HostConfig.RestartPolicy.Name", ".HostConfig.Privileged", ".HostConfig.PortBindings",
              ".HostConfig.CapDrop", ".Config.Image", ".HostConfig.ReadonlyRootfs",
              ".HostConfig.CapAdd", ".HostConfig.Dns", ".Config.User",
              ".HostConfig.Memory", ".HostConfig.MemorySwap", ".Mounts"]
    # Read only requested and assigned addresses. No environment or MACs.
    endpoints = ('[{{range $name,$endpoint := .NetworkSettings.Networks}}'
                 '[{{json $name}},{{json $endpoint.IPAddress}},{{json $endpoint.IPAMConfig}},{{json $endpoint.Aliases}}],'
                 '{{end}}null]')
    fmt = "[" + ",".join("{{json "+field+"}}" for field in fields) + "," + endpoints + "]"
    owner, running, restart, privileged, ports, caps, image, readonly, added, dns, user, memory, swap, mounts, endpoints = json.loads(
        f.run("docker", "container", "inspect", "--format", fmt, name))
    networks = {key: dict(IPAddress=ip, IPAMConfig=ipam, aliases=aliases or [])
                for key, ip, ipam, aliases in endpoints[:-1]}
    gateway = config["gateway"]
    f.require(owner == gateway["installation"], "foreign container")
    return dict(running=running, networks=networks, restart=restart, privileged=privileged,
                added=added, dns=dns, user=user, memory=memory, swap=swap, mounts=mounts,
                ports=ports, caps=caps, image=image, readonly=readonly)


def inspect(config, name):
    info = owned(name, config)
    gateway = config["gateway"]
    gw, relay = peers(config)
    targets = {f.NETWORK: relay} if name == f.APP else {
        f.NETWORK: gw, gateway["network"]: gateway["address"]}
    image = config["fence" if name == f.APP else "gateway"]["image"]
    size = (f.GATEWAY_MIB if name == GW else f.RELAY_MIB) << 20
    state, target = (QUOTA, "/quota") if name == GW else (STATE, "/state")
    f.require(info and info["memory"] == info["swap"] == size and any(
        m["Type"] == "bind" and m["Source"] == str(state) and m["Destination"] == target and m["RW"]
        for m in info["mounts"]), "catalog budget or state drift")
    f.require(info and info["restart"] == "no" and not info["privileged"] and not info["ports"]
              and not info["added"] and info["image"] == image
              and info["dns"] == [f.resolver(config["fence"])]
              and (name == GW or (info["readonly"] and info["user"] == "10001:10001"))
              and ("ALL" if name == f.APP else "NET_RAW") in
              [v.removeprefix("CAP_") for v in info["caps"]]
              and not (info["networks"].keys() - targets.keys()), "container drift")
    for net, address in targets.items():
        endpoint = info["networks"].get(net, {})
        if name == GW and net == gateway["network"]:
            f.require(gateway["hostname"] in endpoint.get("aliases", []), "missing gateway alias")
        if info["running"]:
            f.require(endpoint.get("IPAddress") == address, "unexpected address")
        else:
            f.require((endpoint.get("IPAMConfig") or {}).get("IPv4Address") == address,
                      "static attachment required")
    return info["running"]


def stop_port(config):
    info = owned(f.APP, config)
    if info and info["running"]:
        f.run("docker", "kill", f.APP)


def prepare(config):
    bridge_filter(load=True)
    f.require(network(config), "bridge absent")
    text = f.owned_table()
    source = rules(config)
    record = ROOT/"fence.json"
    if not text or not record.exists() or json.loads(record.read_bytes()) != dict(source=source, listed=text):
        stop_port(config)
        f.run("nft", "-f", "-", data=rules(config, bool(text)))
        listed = f.owned_table()
        f.require("set allowed" in listed and "chain to_host" in listed and "chain outbound" in listed, "missing fence")
        save(record, dict(source=source, listed=listed))
    addresses, hosts, status = f.destinations(config["fence"])
    f.update_set(addresses)
    data = "127.0.0.1 localhost\n" + hosts
    if (ROOT/"hosts").read_text() != data:
        (ROOT/"hosts").write_text(data, encoding="ascii")
    return status


def port_command(config):
    args = f.create_args(config["fence"])
    args[args.index(f"type=bind,src=/etc/{f.UNIT}/tls,dst=/tls,readonly")] = (
        f"type=bind,src={ROOT}/tls,dst=/tls,readonly")
    return [*args[:-1], f"--memory-swap={f.RELAY_MIB}m", "--ip", peers(config)[1], "--label", OWNER+"="+config["gateway"]["installation"],
            "--sysctl=net.ipv6.conf.all.disable_ipv6=1", args[-1]]


def activate(config):
    # The server loads TLS at start. The Gateway reopens its pair on each request.
    restarted = False
    path = ROOT/"served"
    current = hashlib.sha256((ROOT/"tls/server.pem").read_bytes()).hexdigest()
    if inspect(config, f.APP) and (not path.exists() or path.read_text() != current):
        stop_port(config)
    if not inspect(config, f.APP):
        bridge_filter()
        f.require(f.owned_table(), "fence absent")
        f.run("docker", "start", f.APP)
        f.require(inspect(config, f.APP), "port failed")
        path.write_text(current)
        restarted = True
    if not inspect(config, GW):
        f.run("docker", "start", GW)
        f.require(inspect(config, GW), "gateway failed")
        restarted = True
    return restarted


def verify(config):
    bridge_filter()
    source = rules(config)
    table = f.owned_table()
    f.require(network(config) and table and json.loads((ROOT/"fence.json").read_bytes()) ==
              dict(source=source, listed=table), "invalid fence")
    f.require(inspect(config, f.APP) and inspect(config, GW), "stopped container")
    return f.active_sources(f.plan(config["fence"])["sources"])
