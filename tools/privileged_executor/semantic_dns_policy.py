"""Installation declaration shared by the Semantic planner and profile checks."""
import re
import socket


SEMANTIC_BINDING = "services.bindings.ouf-semantic-registry"
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.I)
ENDPOINT_ALIAS = re.compile(r"[A-Za-z0-9_.-]{1,128}")
MAX_ENDPOINT_ALIASES = 16


def is_dns_label(value):
    if not isinstance(value, str) or not DNS_LABEL.fullmatch(value):
        return False
    try:
        socket.inet_aton(value)
    except OSError:
        return True
    return False


def profile_binding(cfg):
    # The explicit list also opts in to the first DNS cutover. Earlier profiles
    # used the same binding key for an APISIX hostname that can be an old CID.
    if "semanticBackendAliases" not in cfg:
        return None
    gateway = cfg.get("gateway", {})
    alias = gateway.get("values", {}).get(SEMANTIC_BINDING)
    if not is_dns_label(alias):
        raise ValueError("SEMANTIC_DNS_LABEL_REQUIRED")
    aliases = cfg["semanticBackendAliases"]
    if (not isinstance(aliases, list) or len(aliases) >= MAX_ENDPOINT_ALIASES
            or not all(isinstance(a, str) and ENDPOINT_ALIAS.fullmatch(a) for a in aliases)
            or len({a.lower() for a in [alias, *aliases]}) != 1 + len(aliases)):
        raise ValueError("SEMANTIC_DNS_ALIASES_REQUIRED")
    if not gateway.get("container") or not cfg.get("socket") or gateway.get("dockerSocket") != cfg["socket"]:
        raise ValueError("SEMANTIC_DNS_ENGINE_DRIFT")
    return alias, aliases
