"""Validate a reference-only profile and materialize private D-104 bindings."""

import argparse
from dataclasses import dataclass
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from . import clock, pki, signing


CONTRACT = "ouf.deploy.analysis-mandate.references.v1"
MCP_PREFIX = "MCP_ANALYSIS_BATCH_"
AUTH_PREFIX = "ouf.authorization.analysis-mandate."
STATE_PATH = "/internal/analysis-batch/v1/state"
LINKS = ("gateway", "authorization")
CHANNELS = ("authorization", "rights", "mcpState", "semantic")
SIGNING_KEYS = signing.SIGNING_KEYS
MCP_STATE = {
    "STATE_LISTEN": "mcpStateListen", "STATE_CA_FILE": "mcpStateClientCaFile",
    "STATE_CERT_FILE": "mcpStateServerCertFile", "STATE_KEY_FILE": "mcpStateServerKeyFile",
    "STATE_GATEWAY_CERT_SHA256": "mcpStateGatewayCertSha256",
}
LISTEN = ("gatewayClientCaFile", "gatewayServerCertFile", "gatewayServerKeyFile")
NAMES = {
    "installationId", "issuer", "audience", "workload", "thsClient",
    "gatewayUrl", "mcpGatewayCaFile", "mcpCertFile", "mcpKeyFile", "mcpCertSha256", "humanRelayCertSha256",
    "authorizationGatewayCertSha256", "authorizationRightsUrl", "authorizationRightsSslBundle",
    "authorizationServerSslBundle",
    *MCP_STATE.values(), *LISTEN,
    *(channel + suffix for channel in CHANNELS for suffix in ("Url", "CaFile", "CertFile", "KeyFile")),
    *(link + suffix for link in LINKS for suffix in ("BindIp", "PeerIps", "IngressInterface")),
}
FILE_BINDING = r"/[^\x00-\x1f]+"
PIN = r"[0-9a-f]{64}"
INTERFACE = r"[A-Za-z0-9_.-]{1,15}"
DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def matches(value, pattern, name):
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        raise ValueError(f"invalid {name}")
    return value


def origin(value, name, path=None):
    matches(value, r"[!-~]{1,2048}", name)
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ValueError(f"invalid HTTPS endpoint for {name}") from None
    try:
        ip_address(parsed.hostname or "")
    except ValueError:
        hostname = parsed.hostname or ""
        dns = "." in hostname and all(re.fullmatch(DNS_LABEL, part) for part in hostname.split("."))
    else:
        dns = False
    if (parsed.scheme != "https" or not dns or parsed.username is not None or "@" in parsed.netloc
            or "?" in value or "#" in value or "\\" in value or "%" in parsed.netloc
            or parsed.netloc.endswith(":") or port == 0
            or (path is None and parsed.path != "")
            or (path not in (None, "") and parsed.path != path)
            or (path == "" and (not parsed.path.startswith("/") or parsed.path == "/"))):
        raise ValueError(f"invalid HTTPS endpoint for {name}")
    return parsed


def private_address(value):
    try:
        address = ip_address(value)
    except ValueError:
        raise ValueError("invalid ACL or listener address") from None
    if (not address.is_private or address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved or "%" in value
            or getattr(address, "ipv4_mapped", None) is not None):
        raise ValueError("ACL requires dedicated private unicast addresses")
    return address


@dataclass(frozen=True)
class Link:
    destination: object
    sources: tuple
    interface: str
    port: int


def resolve(profile, environ):
    """Compile the installation profile using the preparation environment.

    Validate the reference names before looking up any values. The
    Gateway reads signing ENV references from its own environment, so
    these bindings retain their names.

    File bindings carry absolute container paths, and certificate pins
    carry SHA-256 digests.
    """
    refs = signing.validate_references(profile, CONTRACT, NAMES)
    values = {}
    for key, ref in refs.items():
        if key in signing.SIGNING_ENV:
            values[key] = ref
            continue
        if ref not in environ:
            raise ValueError(f"binding missing for {key}")
        values[key] = matches(environ[ref], r"[ -~]{1,4096}", key)
        if key.endswith("File"):
            matches(values[key], FILE_BINDING, key)
            if any(part in ("", ".", "..") for part in values[key][1:].split("/")):
                raise ValueError(f"invalid absolute file binding for {key}")
        if key.endswith("Sha256"):
            matches(values[key], PIN, key)

    for key in ("installationId", "issuer", "audience", "workload", "thsClient"):
        matches(values[key], r"[!-~]{1,512}", key)
    for key in ("authorizationRightsSslBundle", "authorizationServerSslBundle"):
        matches(values[key], r"[a-z][a-z0-9-]{0,62}", key)
    if values["authorizationRightsSslBundle"] == values["authorizationServerSslBundle"]:
        raise ValueError("Authorization client and server bundles must be distinct")
    pins = [value for key, value in values.items() if key.endswith("Sha256")]
    if len(set(pins)) != len(pins):
        raise ValueError("leaf certificate pins must be distinct across roles")
    # Workload keys are kept in separate custody and dedicated to their TLS role.
    keys = [value for key, value in values.items() if key.endswith("KeyFile") and key not in signing.SIGNING_FILES]
    if len(set(keys)) != len(keys):
        raise ValueError("TLS role key file bindings must be distinct")
    signing.validate_signing_paths(values)
    for key in ("gatewayUrl", "authorizationUrl", "semanticUrl"):
        origin(values[key], key)
    for key in ("rightsUrl", "authorizationRightsUrl"):
        origin(values[key], key, "")
    origin(values["mcpStateUrl"], "mcpStateUrl", STATE_PATH)
    host, separator, port = values["mcpStateListen"].rpartition(":")
    if not separator or not matches(port, r"[0-9]{1,5}", "mcpStateListen") or not 1 <= int(port) <= 65535:
        raise ValueError("invalid mcpStateListen")
    if private_address(host.removeprefix("[").removesuffix("]")).version == 6 and not (
            host.startswith("[") and host.endswith("]")):
        raise ValueError("IPv6 state listener requires brackets")

    links = {}
    for name in LINKS:
        dest = private_address(values[name + "BindIp"])
        if name == "gateway" and dest.version != 4:
            raise ValueError("Gateway listener requires an IPv4 binding")
        sources = tuple(private_address(item) for item in values[name + "PeerIps"].split(","))
        if (len(set(sources)) != len(sources)
                or any(peer.version != dest.version or peer == dest for peer in sources)):
            raise ValueError(f"invalid ACL peers for {name}")
        interface = matches(values[name + "IngressInterface"], INTERFACE, name)
        port = origin(values[name + "Url"], name).port or 443
        links[name] = Link(dest, sources, interface, port)
    if (links["gateway"].destination == links["authorization"].destination
            or links["authorization"].destination in links["gateway"].sources
            or set(links["gateway"].sources) & set(links["authorization"].sources)):
        raise ValueError("MCP, Gateway and Authorization require distinct network identities")
    if values["gatewayUrl"] == values["authorizationUrl"]:
        raise ValueError("Gateway and Authorization require distinct endpoints")
    return values, links


def gateway(values, link, *, local=False):
    return {
        "contract": "ouf.analysis.batch.installation.v2",
        **{key: values[key] for key in ("installationId", "issuer", "audience", "workload", *signing.signing_fields(values))},
        **{channel: {field[0].lower() + field[1:]: values[channel + field]
                     for field in ("Url", "CaFile", "CertFile", "KeyFile")}
           for channel in CHANNELS if not local or channel != "rights"},
        "clockSkewMs": 2000, "timeoutSeconds": 5, "readinessSeconds": 10,
        "maxResultBytes": 264192, "dispatchCapacity": 4,
        "listen": {
            "host": str(link.destination), "port": link.port,
            **dict(zip(("caFile", "certFile", "keyFile"), (values[key] for key in LISTEN))),
            "mcpCertSha256": values["mcpCertSha256"], "humanRelayCertSha256": values["humanRelayCertSha256"],
        },
    }


def gateway_v3(values, link, store, timeout):
    if not 1 <= timeout <= 10 or type(timeout) is not int:
        raise ValueError("M8 timeout")
    if set(signing.signing_fields(values)) != signing.SIGNING_FILES:
        raise ValueError("M8 signing files")
    signing.validate_signing_paths(values)
    result = gateway(values, link, local=True)
    result.update(contract="ouf.analysis.batch.installation.v3", store=store,
                  localClock=dict(mode="linux-adjtimex", maxErrorMs=clock.MAX_ERROR_MS, holdoverMs=10000),
                  rowModelEnabled=True, rowModelV2Enabled=True, columnMeaningEnabled=True,
                  csvReaderProofsEnabled=True, timeoutSeconds=timeout)
    return result


def mcp(values, enabled):
    bindings = {
        "GATEWAY_ENDPOINT": "gatewayUrl", "GATEWAY_CA_FILE": "mcpGatewayCaFile",
        "WORKLOAD_CERT_FILE": "mcpCertFile", "WORKLOAD_KEY_FILE": "mcpKeyFile",
        **MCP_STATE,
    }
    return {MCP_PREFIX + env: values[key] if enabled else "" for env, key in bindings.items()}


def authorization(values, link, enabled):
    bindings = {
        "gateway-cert-sha256": "authorizationGatewayCertSha256",
        "installation": "installationId", "issuer": "issuer", "mcp-workload": "workload",
        "ths-client": "thsClient", "rights-uri": "authorizationRightsUrl",
        "rights-ssl-bundle": "authorizationRightsSslBundle",
    }
    return {
        **{AUTH_PREFIX + prop: values[key] for prop, key in bindings.items()},
        AUTH_PREFIX + "enabled": enabled, AUTH_PREFIX + "clock-skew-ms": 2000,
        "server.address": str(link.destination), "server.port": link.port,
        "server.ssl.enabled": True, "server.ssl.client-auth": "need",
        "server.ssl.bundle": values["authorizationServerSslBundle"],
    }


def table_name(name, installation):
    return f"ouf_d104_{name}_" + hashlib.sha256(installation.encode("ascii")).hexdigest()[:16]


def acl_tables(table):
    return (
        ("inet", table, ("input", "forward", "output"), "iifname"),
        ("bridge", f"{table}_bridge", ("forward",), "ibrname"),
    )


def acl(name, link, installation, fenced):
    family = "ip" if link.destination.version == 4 else "ip6"
    target = f"{family} daddr {link.destination} tcp dport {link.port}"
    sources = ", ".join(map(str, link.sources))
    table = table_name(name, installation)
    # One transaction replaces both families, including on first install.
    lines = []
    for nft_family, nft_table, hooks, interface_key in acl_tables(table):
        qualified = f"{nft_family} {nft_table}"
        lines.extend([f"add table {qualified}", f"delete table {qualified}", f"table {qualified} {{",
                      "  chain peers {"])
        if not fenced:
            lines.append(f'    meta {interface_key} "{link.interface}" {family} saddr {{ {sources} }} return')
        lines.extend(["    counter drop", "  }"])
        for hook in hooks:
            decision = "counter drop" if hook == "output" else "jump peers"
            lines.extend([f"  chain {hook} {{",
                          f"    type filter hook {hook} priority -5; policy accept;",
                          f"    {target} {decision}", "  }"])
        lines.append("}")
    return "\n".join([*lines, ""])


def write_private(output, content):
    directory = pki.private_path(output.parent, directory=True)
    with (directory / output.name).open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("artifact", choices=("validate", "gateway", "mcp", "authorization",
                                             "gateway-acl", "authorization-acl",
                                             "gateway-fence", "authorization-fence"))
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        profile = load(args.profile)
        values, links = resolve(profile, os.environ)
        if args.artifact == "validate":
            if args.output:
                raise ValueError("validate does not write a file")
            print("D104_PROFILE_VALID")
            return 0
        if not args.output:
            raise ValueError("materialization requires a private output file")
        enabled = profile["batchOptIn"]
        if args.artifact == "gateway":
            data = gateway(values, links["gateway"])
        elif args.artifact == "mcp":
            data = mcp(values, enabled)
        elif args.artifact == "authorization":
            data = authorization(values, links["authorization"], enabled)
        else:
            name, mode = args.artifact.split("-")
            write_private(args.output, acl(name, links[name], values["installationId"], mode == "fence" or not enabled))
            return 0
        write_private(args.output, json.dumps(data, indent=2) + "\n")
    except (OSError, ValueError) as error:
        print(str(error) if not isinstance(error, (OSError, UnicodeError)) else "profile file operation failed",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
