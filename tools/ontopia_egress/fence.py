"""Optional, local-only Docker installation for live catalogs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
UNIT = "ouf-catalog-egress"
HOME = Path("/opt") / UNIT
UNITS = Path("/etc/systemd/system")
OPS = HERE.parents[1] / "ops"
DNS = HERE / "semantic_provider_dns.py" if HERE == HOME else (
    HERE.parent / "semantic_cohort_admission/cohort-draft/tools/semantic_provider_dns.py")
spec = importlib.util.spec_from_file_location("catalog_dns", DNS)
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)

BRIDGE = "br-ouf-cat"
NETWORK = "ouf-catalog"
APP = "ouf-ontopia-egress"
# Three concurrent answers of at most 8 MiB for each catalogue, plus their decoding and a 16 MiB cache.
RELAY_MIB = 768
# One worker with a single family of routes. It never carries the uploads of the site's private APISIX.
GATEWAY_MIB = 384
TABLE = "ouf_catalog"
OWNER = "ouf.catalog.owner"
SITE = "/usr/local/sbin/ouf-catalog-control"
OPTIONS = {"com.docker.network.bridge.name": BRIDGE,
           "com.docker.network.bridge.enable_icc": "false"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def application_config(config):
    return json.dumps({k: config[k] for k in ("tlsName", "catalogs")}, sort_keys=True)


def plan(config):
    require(config["control"] in ("site", "local"), "unknown control")
    require(re.fullmatch(r"(?:[a-z0-9][a-z0-9./:_-]*@)?sha256:[0-9a-f]{64}",
                         config["image"]), "local immutable image required")
    if config["control"] == "local":
        require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", config["uplink"])
                and config["uplink"] not in (BRIDGE, "lo"), "invalid uplink")
    ipaddress.ip_address(config["resolver"])
    for cidr in config["exclude_cidrs"]:
        ipaddress.IPv4Network(cidr)
    require(set(config) == {"control", "resolver", "uplink", "image", "exclude_cidrs",
                            "tlsName", "catalogs"}, "invalid configuration keys")
    require(re.fullmatch(r"[a-z0-9.-]+", config["tlsName"]), "invalid TLS name")
    sources = {}
    require(1 <= len(config["catalogs"]) <= 16, "invalid catalog count")
    for e in config["catalogs"]:
        validate_entry(e)
        ident = e["id"]
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", ident)
                and ident not in sources, "invalid or duplicate catalog")
        raw = e["baseUrl"]
        url = urlsplit(raw)
        host = url.hostname or ""
        require(raw == "https://" + host + url.path
                and (not url.path or re.fullmatch(PATH, url.path))
                and len(raw + e["queryPath"]) <= 2048
                and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,63}", host)
                and not host.endswith((".localhost", ".local", ".internal", ".arpa")),
                "invalid HTTPS origin")
        try:
            sources[ident] = dns.hostname(host)
        except dns.DNSDenied:
            raise ValueError("invalid hostname") from None
    require(sum(c["concurrency"] for c in config["catalogs"]) <= 24, "invalid concurrency")
    require(len(application_config(config)) <= 131072, "application configuration too large")
    return dict(control=config["control"], bridge=BRIDGE, sources=sources)


def lookup(config, host):
    # Only the configured question. An incomplete CNAME answer grants nothing.
    def query(resolver, port, name, kind, deadline):
        if name != host:
            raise dns.DNSDenied()
        return dns.exchange(resolver, port, name, kind, deadline)

    start = time.monotonic()
    try:
        answer = dns.resolve_type(config["resolver"], 53, host, 1, start + 2, query=query)
        ips = [ipaddress.IPv4Address(a) for a in answer["addresses"]]
        excludes = [ipaddress.IPv4Network(c) for c in (
            "192.0.0.0/24", "192.88.99.0/24", *config["exclude_cidrs"])]
        if (not 1 <= len(ips) <= 32 or any(
                not ip.is_global or ip.is_multicast or ip.is_reserved
                or any(ip in net for net in excludes) for ip in ips)):
            return [], 0
        return ips, start + min(60, min(answer["ttls"]))
    except (dns.DNSDenied, ValueError, OSError):
        return [], 0


def destinations(config):
    sources = plan(config)["sources"]
    names = sorted(set(sources.values()))
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        results = list(pool.map(lambda host: lookup(config, host), names))
    addresses, hosts, status = {}, [], {}
    for host, (ips, expiry) in zip(names, results):
        remaining = math.floor(expiry - time.monotonic())
        for ident, name in sources.items():
            if name == host:
                status[ident] = "ok" if remaining > 0 else "unavailable"
        if remaining > 0:
            for address in ips:
                ip = str(address)
                addresses[ip] = max(addresses.get(ip, 0), remaining)
                hosts.append(f"{ip} {host}\n")
    return addresses, "".join(hosts), status


def rules(config, addresses, replace):
    # Atomic replacement. No unconditional established-flow exception.
    prefix = f"delete table inet {TABLE}\n" if replace else ""
    elements = timed_elements(addresses)
    fill = f"elements = {{ {elements} }}" if elements else ""
    source = f'iifname "{BRIDGE}"'
    # nft 1.0.9 drops the body of "create table" without an error: fill it apart.
    return prefix + f'''create table inet {TABLE} {{ comment "{UNIT}"; }}
table inet {TABLE} {{
    set allowed {{
        type ipv4_addr
        flags timeout
        {fill}
    }}
    chain to_host {{
        type filter hook input priority -10; policy accept;
        {source} meta nfproto ipv4 tcp sport 8443 ct direction reply ct state established accept
        {source} drop
    }}
    chain outbound {{
        type filter hook forward priority -10; policy accept;
        {source} ct status dnat drop
        {source} oifname "{config["uplink"]}" ct direction original ip daddr @allowed tcp dport 443 accept
        {source} drop
    }}
}}
'''


def run(*args, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=25,
                            stdin=subprocess.DEVNULL if data is None else None)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed")
    return result.stdout.strip()


def owned_table():
    tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
    if not any(t.get("family") == "inet" and t.get("name") == TABLE
               for t in (item.get("table", {}) for item in tables)):
        return ""
    text = run("nft", "-n", "-s", "-t", "list", "table", "inet", TABLE)
    if not re.match(rf'table inet {TABLE}\s*\{{\s*comment "{UNIT}"', text):
        raise RuntimeError("foreign nft table")
    return text


def timed_elements(addresses):
    return ", ".join(f"{ip} timeout {ttl}s" for ip, ttl in sorted(addresses.items()))


def update_set(addresses):
    target = f"inet {TABLE} allowed"
    batch = f"flush set {target}\n"
    if addresses:
        batch += f"add element {target} {{ {timed_elements(addresses)} }}\n"
    run("nft", "-f", "-", data=batch)


def install_rules(config, addresses):
    batch = rules(config, addresses, bool(owned_table()))
    run("nft", "-f", "-", data=batch)
    # nft prints rules its own way (dnat becomes 0x20). Remember its text, never predict it.
    record = dict(source=rules(config, {}, False), listed=owned_table())
    (HOME / "fence.json").write_text(json.dumps(record), encoding="utf-8")


def refresh(config):
    running = inspect_owned(config)
    if config["control"] == "site":
        run(SITE, "check", data=json.dumps(plan(config)))
        status = {name: "site" for name in plan(config)["sources"]}
    else:
        if not running or not owned_table():
            install_rules(config, {})
        addresses, hosts, status = destinations(config)
        update_set(addresses)
        # Keep the inode mounted read-only in the container.
        path = HOME / "hosts"
        content = "127.0.0.1 localhost\n" + hosts
        if not path.exists() or path.read_text(encoding="ascii") != content:
            path.write_text(content, encoding="ascii")
    if not running:
        run("docker", "start", APP)
    return status


PATH = r"(?:/[A-Za-z0-9_-][A-Za-z0-9_.~-]*)+"


def validate_entry(entry):
    fields = {"id", "name", "authority", "order", "baseUrl", "queryPath", "profile",
              "graph", "namespaces", "metadataPrefixes", "ca", "credentialFile",
              "timeoutSeconds", "maxRequestBytes", "maxResponseBytes", "concurrency",
              "quotaPerMinute"}
    require(fields == set(entry), "invalid catalog fields")
    for field in ("name", "profile", "graph", "authority", "ca"):
        require(isinstance(entry[field], str) and entry[field].strip(), "missing catalog field")
    require(len(entry["name"]) <= 100 and entry["name"].isprintable(), "invalid name")
    for field, minimum in (("namespaces", 1), ("metadataPrefixes", 0)):
        values = entry[field]
        require(isinstance(values, list) and minimum <= len(values) <= 32
                and all(isinstance(s, str) and s.endswith(("/", "#")) for s in values),
                "invalid prefixes")
    require(entry["authority"] in ("HIGH", "MEDIUM", "LOW"), "invalid authority")
    for field, cap in dict(order=65535, timeoutSeconds=30, maxRequestBytes=65536,
                           maxResponseBytes=8388608, concurrency=16, quotaPerMinute=600).items():
        require(type(entry[field]) is int and 1 <= entry[field] <= cap, "invalid limit or order")
    require(re.fullmatch(PATH, entry["queryPath"]), "invalid query path")
    for path, prefix in ((entry["credentialFile"], "/run/secrets"), (entry["ca"], "/ca")):
        if path is not None and not (prefix == "/ca" and path == "system"):
            require(re.fullmatch(prefix + r"/[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,100}", path),
                    "file reference required")


def resource(network):
    if network:
        found = run("docker", "network", "ls", "--format", "{{.Name}}").splitlines()
        if NETWORK not in found:
            return None
        info = json.loads(run("docker", "network", "inspect", NETWORK))[0]
        if ((info["Labels"] or {}).get(OWNER) != UNIT or info["Driver"] != "bridge"
                or info["EnableIPv6"] or info["Internal"]
                or any(info["Options"].get(k) != v for k, v in OPTIONS.items())
                or any(c["Name"] != APP for c in (info["Containers"] or {}).values())):
            raise RuntimeError("foreign or shared network")
        return info
    if APP not in run("docker", "ps", "-a", "--format", "{{.Names}}").splitlines():
        return None
    # Inspect only public settings. Never fetch the container environment.
    fields = {"owner": f'(index .Config.Labels "{OWNER}")', "running": ".State.Running",
              "restart": ".HostConfig.RestartPolicy.Name", "image": ".Config.Image",
              "network": ".HostConfig.NetworkMode", "networks": ".NetworkSettings.Networks",
              "caps": ".HostConfig.CapDrop", "dns": ".HostConfig.Dns",
              "readonly": ".HostConfig.ReadonlyRootfs", "privileged": ".HostConfig.Privileged"}
    template = "{" + ",".join('"' + k + '":{{json ' + v + '}}' for k, v in fields.items()) + "}"
    info = json.loads(run("docker", "container", "inspect", "--format", template, APP))
    if info["owner"] != UNIT:
        raise RuntimeError("foreign container")
    return info


def resolver(config):
    # Docker's embedded resolver must never fall back to host DNS in local mode.
    return "192.0.2.53" if config["control"] == "local" else config["resolver"]


def inspect_owned(config):
    net = resource(True)
    info = resource(False)
    if (not net or not info or info["network"] != NETWORK or info["restart"] != "no"
            or info["image"] != config["image"] or info["caps"] != ["ALL"]
            or info["privileged"] or not info["readonly"] or info["dns"] != [resolver(config)]
            or set(info["networks"] or {}) - {NETWORK}
            or (info["running"] and set(info["networks"]) != {NETWORK})):
        raise RuntimeError("invalid catalog network or container")
    return info["running"]


def create_args(config):
    args = ["docker", "create", "--pull=never", "--name", APP, "--label", OWNER + "=" + UNIT,
            "--restart=no", "--network", NETWORK, "--dns", resolver(config), "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=10001:10001",
            "--pids-limit=64", f"--memory={RELAY_MIB}m",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", f"type=bind,src={HOME}/catalogs.json,dst=/config/catalogs.json,readonly",
            "--mount", f"type=bind,src=/etc/{UNIT}/tls,dst=/tls,readonly",
            "--mount", f"type=bind,src=/var/lib/{UNIT},dst=/state"]
    mounts = set()
    for entry in config["catalogs"]:
        if entry["ca"] != "system":
            mounts.add(entry["ca"])
        if entry["credentialFile"]:
            mounts.add(entry["credentialFile"])
    for path in sorted(mounts):
        args += ["--mount", f"type=bind,src=/etc/{UNIT}{path},dst={path},readonly"]
    if config["control"] == "local":
        args += ["--mount", f"type=bind,src={HOME}/hosts,dst=/etc/hosts,readonly"]
    args.append(config["image"])
    return args


def unit_paths():
    return [UNITS / (UNIT + ext) for ext in (".service", ".timer")]


def preflight():
    if HOME.is_symlink() or (HOME.exists() and not (HOME / "fence.py").is_file()):
        raise RuntimeError("installation path occupied")
    for path in unit_paths():
        if path.is_symlink() or (path.exists() and path.read_bytes() != (
                OPS / "systemd" / path.name).read_bytes()):
            raise RuntimeError("unit path occupied")


def in_sync(config):
    files = {HOME / src.name: src.read_bytes() for src in (Path(__file__), DNS)}
    files[HOME / "catalogs.json"] = application_config(config).encode()
    return (all(p.is_file() for p in unit_paths()) and (HOME / "hosts").is_file()
            and all(p.is_file() and p.read_bytes() == data for p, data in files.items()))


def apply(config):
    preflight()
    old = installed()
    if old and old["control"] != config["control"]:
        raise RuntimeError("remove before changing control")
    if config["control"] == "local":
        owned_table()
    else:
        run(SITE, "check", data=json.dumps(plan(config)))
    run("docker", "image", "inspect", "--format", "{{.Id}}", config["image"])
    network = resource(True)
    app = resource(False)
    if not network and (Path("/sys/class/net") / BRIDGE).exists():
        raise RuntimeError("bridge name occupied")
    if app and network and old == config and in_sync(config):
        run("systemctl", "enable", "--now", UNIT + ".timer")
        return refresh(config)
    if app:
        run("docker", "rm", "-f", APP)
    if not network:
        args = ["docker", "network", "create", "--driver", "bridge", "--label", OWNER + "=" + UNIT]
        for key, value in OPTIONS.items():
            args.extend(["--opt", key + "=" + value])
        run(*args, NETWORK)
    HOME.mkdir(exist_ok=True, mode=0o755)
    for src in (Path(__file__), DNS, *(OPS / "systemd" / p.name for p in unit_paths())):
        dest = UNITS if src.suffix != ".py" else HOME
        (dest / src.name).write_bytes(src.read_bytes())
    (HOME / "catalogs.json").write_text(application_config(config), encoding="utf-8")
    (HOME / "hosts").write_text("", encoding="ascii")
    for name in ("catalogs.json", "hosts"):
        (HOME / name).chmod(0o644)
    (HOME / "config.json").write_text(json.dumps(config), encoding="utf-8")
    run(*create_args(config))
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", UNIT + ".timer")
    return refresh(config)


def verify(config):
    if not inspect_owned(config):
        raise RuntimeError("container stopped")
    for verb in ("is-enabled", "is-active"):
        run("systemctl", verb, UNIT + ".timer")
    if config["control"] == "site":
        run(SITE, "check", data=json.dumps(plan(config)))
    else:
        path = HOME / "fence.json"
        record = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        text = owned_table()
        if not text or record != dict(source=rules(config, {}, False), listed=text):
            raise RuntimeError("incomplete fence")
    result = plan(config)
    if config["control"] == "local":
        result["destinations"] = active_sources(result["sources"])
    return result


def active_sources(sources):
    data = json.loads(run("nft", "-j", "list", "set", "inet", TABLE, "allowed"))
    current = next(item["set"] for item in data["nftables"] if "set" in item)
    active = set()
    for entry in current.get("elem", []):
        element = entry["elem"]
        require(0 < element["timeout"] <= 60000, "invalid destination lifetime")
        if element["expires"] > 0:
            active.add(element["val"])
    names, expected = set(), set()
    for line in (HOME / "hosts").read_text(encoding="ascii").splitlines():
        address, name = line.split()
        if name in sources.values() and address in active:
            names.add(name)
            expected.add(address)
    require(expected == active, "unexpected destination")
    return {ident: name in names for ident, name in sources.items()}


def remove():
    preflight()
    config = installed()
    network = resource(True)
    app = resource(False)
    if unit_paths()[1].exists():
        run("systemctl", "disable", "--now", UNIT + ".timer")
    if app:
        run("docker", "rm", "-f", APP)
    if network:
        run("docker", "network", "rm", NETWORK)
    if config and config["control"] == "local" and owned_table():
        run("nft", "delete", "table", "inet", TABLE)
    for path in unit_paths():
        path.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    if HOME.exists():
        for name in ("hosts", "fence.json", "catalogs.json", "config.json", DNS.name, "fence.py"):
            (HOME / name).unlink(missing_ok=True)
        HOME.rmdir()
    return {"removed": True}


def read(path):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "duplicate configuration key")
        return dict(pairs)
    config = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    plan(config)
    return config


def installed():
    path = HOME / "config.json"
    return read(path) if path.exists() else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "verify", "remove", "refresh"))
    parser.add_argument("config", type=Path, nargs="?")
    args = parser.parse_args()
    if (args.action in ("plan", "apply")) != bool(args.config):
        parser.error("supply configuration only for plan and apply")
    if args.action == "plan":
        return plan(read(args.config))
    import fcntl
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    with open("/run/" + UNIT + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "remove":
            return remove()
        if args.action == "apply":
            return apply(read(args.config))
        config = installed()
        if not config:
            raise RuntimeError("not installed")
        return verify(config) if args.action == "verify" else refresh(config)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "invalid input or operation failed")
