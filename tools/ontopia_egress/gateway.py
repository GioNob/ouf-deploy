"""Materialize the approved Gateway bundle (task 924/928) and D-213 client binding."""
import hashlib
import http.client
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlsplit, urlencode

from tools.cert_autorenew import adapters, identity
from . import fence as f, projection
from . import private_bridge as net

ROOT = net.ROOT
SEMANTIC = ROOT/"semantic"
CONF = "/usr/local/apisix/conf/"
IDENTITY = ("installation", "issuer", "audience", "workload", "scope", "tenants")


def binding(config):
    gateway = config["gateway"]
    return dict(liveCatalog=dict(
        **{k: gateway[k] for k in IDENTITY}, oidcSecretRef="$ENV://CATALOG_OIDC",
        tlsName=config["fence"]["tlsName"], peerAddress=net.peers(config)[1],
        trustedCertificateFile="/catalog/trust.pem", clientCertificateFile="/catalog/client.pem",
        clientKeyFile="/catalog/client.key", rateLimitFile="/catalog/quota.json",
        rateLimitStateDirectory="/quota"))


def validate(config):
    from tools.cert_autorenew import settings
    from .certificates import rows
    f.require(set(config) == {"fence", "gateway", "bridge", "settings", "semantic"}, "configuration fields")
    fence, g = config["fence"], config["gateway"]
    projection.files(config)
    result = f.plan(fence)
    f.require(fence["control"] == "local", "private bridge requires local enforcement")
    paths = ("trust", "listener", "key", "oidcEnv", "semanticSecret")
    f.require(set(g) == {*IDENTITY, *paths, "image", "hostname", "address", "network",
                         "issuerAddress", "uid", "semanticUid", "quota"}, "gateway fields")
    f.plan(dict(fence, image=g["image"]))
    for key in paths:
        f.require(re.fullmatch(r"/[A-Za-z0-9._/-]+", g[key])
                  and not set(g[key][1:].split("/")) & {"", ".", ".."}, "file reference")
    f.require(len({g[k] for k in paths}) == len(paths), "separate credentials")
    for key in ("hostname", "installation"):
        f.require(len(g[key]) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                                            for part in g[key].split(".")), "private host")
    f.require(all(len(s) <= 64 for s in (fence["tlsName"], g["hostname"]))
              and len({g["hostname"], fence["tlsName"], urlsplit(g["issuer"]).hostname}) == 3,
              "separate identities")
    f.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", g["network"])
              and g["network"] != f.NETWORK and g["address"] != g["issuerAddress"], "internal network")
    for key in ("address", "issuerAddress"):
        a = IPv4Address(g[key])
        f.require(a.is_private and not (a.is_reserved or a.is_loopback or a.is_link_local
                  or a.is_unspecified or a in IPv4Network(config["bridge"])), "private address")
    for key in ("uid", "semanticUid"):
        f.require(type(g[key]) is int and 0 < g[key] < 2**31, "worker uid")
    f.require(set(g["quota"]) == {"count", "timeWindowSeconds"}, "quota")
    for k, cap in (("count", 1000), ("timeWindowSeconds", 3600)):
        f.require(type(g["quota"][k]) is int and 1 <= g["quota"][k] <= cap, "quota")
    for key in ("workload", "scope", "audience"):
        f.require(re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", g[key]), "service binding")
    table = rows(config, ROOT)
    settings.resolve(table, config["settings"])
    return dict(result, route="semantic-live-catalog", roles=list(table),
                network=g["network"], workload=g["workload"], publishedPorts=[])


def plan(config):
    from tools.live_catalog import Catalog
    from tools.materialize_semantic_provider_runtime import compile_plan, hostname
    result = validate(config)
    for entry in config["fence"]["catalogs"]:
        Catalog(entry)
    for field in ("hostname", "installation"):
        hostname(config["gateway"][field])
    compile_plan(binding(config))
    return result


def secret(path, *, group=None):
    path = Path(path)
    adapters.guard(path)
    info = path.stat()
    site_file = (group is not None and info.st_uid == 0 and info.st_gid == group
                 and info.st_mode & 0o777 == 0o440)
    f.require((site_file or not info.st_mode & 0o077) and 0 < info.st_size <= 4096,
              "private input required")
    value = path.read_bytes().strip()
    f.require(value, "empty input")
    return value


def render(config):
    import yaml
    from tools.materialize_semantic_provider_tls import materialize_tls
    g = config["gateway"]
    identity.validate(dict(chain=g["trust"], names=[g["hostname"]], usage=["server"], uri=None),
                      Path(g["listener"]), Path(g["key"]))
    f.require(re.fullmatch(rb"CATALOG_OIDC=[!-~]+", secret(g["oidcEnv"])), "OIDC reference")
    cert = Path(g["listener"]).read_text("ascii")
    key = secret(g["key"]).decode("ascii") + "\n"
    transport = dict(listenAddress=g["address"], listenPort=9443,
                     serverHostname=g["hostname"], sslResourceId="catalog")
    bundle = materialize_tls(binding(config), transport, certificate_pem=cert, private_key_pem=key)
    runtime = bundle["runtimeConfiguration"]
    runtime["apisix"]["dns_resolver"] = ["127.0.0.11"]
    return {"config.yaml": yaml.safe_dump(runtime).encode(),
            "apisix.yaml": yaml.safe_dump(bundle["resources"]).encode()+b"\n#END\n"}


def project(config):
    g = config["gateway"]
    return {**projection.files(config), "client-semantic": secret(g["semanticSecret"], group=g["semanticUid"])}


def changed(runtime):
    return any(not (ROOT/k).is_file() or (ROOT/k).read_bytes() != v for k, v in runtime.items())


def install(config, runtime):
    g = config["gateway"]
    # APISIX configuration is file-mounted. Replacing an inode under a
    # running process would leave the old listener loaded.
    plane = net.owned(net.GW, config)
    if plane and changed(runtime):
        f.run("docker", "rm", "-fv", net.GW)
        plane = None
    adapters.atomic(ROOT/"catalog/quota.json", json.dumps(g["quota"]).encode(), g["uid"])
    SEMANTIC.mkdir(exist_ok=True)
    SEMANTIC.chmod(0o755)
    for name, data in project(config).items():
        adapters.atomic(SEMANTIC/name, data, g["semanticUid"])
    if not plane:
        for name, data in runtime.items():
            adapters.atomic(ROOT/name, data, g["uid"])
        args = ["docker", "create", "--pull=never", "--restart=no", "--name", net.GW,
                f"--memory={f.GATEWAY_MIB}m", f"--memory-swap={f.GATEWAY_MIB}m",
                "--label", net.OWNER+"="+g["installation"], "--cap-drop=NET_RAW",
                "--dns", f.resolver(config["fence"]),
                "--network", g["network"], "--network-alias", g["hostname"], "--ip", g["address"],
                "--env-file", g["oidcEnv"], "--sysctl=net.ipv6.conf.all.disable_ipv6=1",
                "--mount", f"type=bind,src={ROOT}/catalog,dst=/catalog,readonly",
                "--mount", f"type=bind,src={net.QUOTA},dst=/quota"]
        for name in runtime:
            args.extend(["--mount", f"type=bind,src={ROOT/name},dst={CONF+name},readonly"])
        f.run(*args, g["image"])
    # Resume a create interrupted immediately before the private bridge attachment.
    if not plane or pending_attachment(config, plane):
        f.run("docker", "network", "connect", "--ip", net.peers(config)[0], f.NETWORK, net.GW)


def pending_attachment(config, plane):
    return not plane["running"] and plane["networks"].keys() == {config["gateway"]["network"]}


def request(host, address, port, context, path, body=None, headers=None, leaf=None):
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=3)
    connect = connection._create_connection
    connection._create_connection = lambda dest, *args: connect((address, dest[1]), *args)
    try:
        connection.connect()
        if leaf:
            f.require(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
                      == identity.fingerprint(leaf), "unexpected listener")
        connection.request("POST" if body else "GET", path, body, headers or {})
        response = connection.getresponse()
        data = response.read(32769)
        f.require(len(data) <= 32768, "oversize response")
        return response.status, response.headers, data
    finally:
        connection.close()


def token(g):
    auth = json.loads((SEMANTIC/"live.json").read_bytes())["ouf"]["semantic"]["providers"]["live"]["gateway-auth"]
    url = urlsplit(auth["token-endpoint"])
    f.require(auth["token-endpoint"] == g["issuer"].rstrip("/")+"/protocol/openid-connect/token",
              "issuer mismatch")
    form = urlencode(dict(grant_type="client_credentials", client_id=auth["client-id"],
                          client_secret=secret(SEMANTIC/"client-semantic"), scope=auth["scope"]))
    status, _, data = request(url.hostname, g["issuerAddress"], url.port or 443,
                              ssl.create_default_context(cafile=g["trust"]), url.path, form,
                              {"Content-Type": "application/x-www-form-urlencoded"})
    if status >= 500:
        raise TimeoutError("issuer unavailable")
    f.require(status == 200, "service credential rejected")
    value = json.loads(data)["access_token"]
    f.require(re.fullmatch(r"[A-Za-z0-9_.-]+", value), "token format")
    return value


def probe(config):
    g = config["gateway"]
    # 924's health command uses just the mounted leaf as its trust anchor
    # and makes a fresh verified connection to /ready inside the relay.
    until = time.monotonic()+20
    while time.monotonic() < until:
        try:
            f.run("docker", "exec", f.APP, "python", "-B", "-m", "tools.live_http", "health")
            break
        except RuntimeError:
            time.sleep(.1)
    else:
        raise TimeoutError("relay listener unavailable")
    tls = ssl.create_default_context(cafile=g["trust"])
    args = (g["hostname"], g["address"], 9443, tls, "/catalogs")
    leaf = Path(g["listener"])
    until = time.monotonic()+20
    while time.monotonic() < until:
        try:
            if request(*args, leaf=leaf)[0] == 401:
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.1)
    else:
        raise TimeoutError("private listener unavailable")
    status, _, data = request(*args, headers={"Authorization": "Bearer "+token(g)}, leaf=leaf)
    expected = sorted(({k: e[k] for k in ("name", "id", "authority", "order", "profile")}
                       for e in config["fence"]["catalogs"]), key=lambda item: (item["order"], item["id"]))
    f.require(status == 200 and json.loads(data) == expected, "catalog probe failed")
