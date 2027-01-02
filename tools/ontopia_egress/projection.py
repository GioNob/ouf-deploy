"""One catalog model. Keep external addresses and credentials out of Spring."""
import json
import re
from urllib.parse import urlsplit

from . import fence as f

POLICY = "MIRROR_THEN_LIVE"
FILES = ("live.json", "live.properties")
MOUNT = "/live-catalog/"
IMPORT = "file:" + MOUNT + FILES[1]


def web(value):
    f.require(isinstance(value, str) and len(value) <= 2048 and value.isprintable()
              and not re.search(r'[\s?<>\\^|\x60"{}]|%(?![0-9A-Fa-f]{2})', value),
              "invalid catalog URI")
    uri = urlsplit(value)
    f.require(uri.scheme in ("http", "https") and uri.hostname and uri.username is None
              and (uri.port is None or uri.port > 0), "invalid catalog origin")


def duration(value, maximum, minimum=0):
    match = re.fullmatch(r"([0-9]+)(ms|s|m|h|d)", value) if isinstance(value, str) else None
    scale = dict(ms=1, s=1000, m=60000, h=3600000, d=86400000)
    f.require(match and minimum <= int(match[1])*scale[match[2]] <= maximum, "invalid duration")


def provider(entry, options, origin):
    f.validate_entry(entry)
    ident = entry["id"]
    f.require(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", ident) and entry["profile"] == "sparql-v1",
              "invalid catalog profile")
    limits = {"max-candidates": 16, "max-search-words": 3, "min-matched-words": 3}
    f.require(isinstance(options, dict) and options.keys() ==
              {"probe-term", "probe-resource", "h-lazy", "connect-timeout", *limits}, "provider fields")
    duration(options["connect-timeout"], 30000, 1)
    for key, cap in limits.items():
        f.require(type(options[key]) is int and 1 <= options[key] <= cap, "search limit")
    for key in ("namespaces", "metadataPrefixes"):
        prefixes = entry[key]
        f.require(len(set(prefixes)) == len(prefixes), "duplicate prefix")
        for value in prefixes:
            web(value)
    web(entry["graph"])
    probe, resource = options["probe-term"], options["probe-resource"]
    # Semantic's actual binder also applies its own DiscoveryStopWords list.
    f.require(isinstance(probe, str) and 2 <= len(probe) <= 32
              and all(word.isalpha() for word in probe.split("_")), "invalid probe")
    f.require(isinstance(resource, str) and any(
        resource.startswith(ns) and len(resource)-len(ns) <= 160
        and re.fullmatch(r"[\w-]+(?:[/#.-][\w-]+){0,7}", resource[len(ns):])
        for ns in entry["namespaces"]), "probe outside catalog")
    lazy = options["h-lazy"]
    f.require(isinstance(lazy, dict) and lazy.keys() ==
              {"profile-ttl", "max-queries", "accept-threshold", "local-threshold"}, "h-lazy fields")
    duration(lazy["profile-ttl"], 7*86400000)
    f.require(type(lazy["max-queries"]) is int and 1 <= lazy["max-queries"] <= 6
              and all(type(lazy[k]) in (int, float) for k in ("accept-threshold", "local-threshold"))
              and 0 < lazy["accept-threshold"] <= lazy["local-threshold"] <= 100, "h-lazy limits")
    path = "/catalogs/" + ident
    return {**{k: entry[k] for k in ("id", "name", "authority", "order", "profile", "concurrency")},
            **options, "gateway-base-url": origin, "search-path": path+"/search", "fetch-path": path+"/fetch",
            "namespace-prefixes": entry["namespaces"],
            "h-lazy": {**lazy, "graph": entry["graph"], "metadata-prefixes": entry["metadataPrefixes"]},
            "request-timeout": str(entry["timeoutSeconds"])+"s",
            "max-request-bytes": entry["maxRequestBytes"], "max-response-bytes": entry["maxResponseBytes"]}


def providers(config):
    g = config["gateway"]
    entries = config["fence"]["catalogs"]
    options = config["semantic"]
    f.require(isinstance(entries, list) and 1 <= len(entries) <= 16 and isinstance(options, dict)
              and options.keys() == {e["id"] for e in entries} and len(entries) == len(options)
              and len({e["order"] for e in entries}) == len(entries), "catalog inventory")
    f.require(re.fullmatch(r"[a-z0-9.-]+", g["hostname"]), "private gateway name")
    origin = "https://" + g["hostname"] + ":9443"
    rows = [provider(e, options[e["id"]], origin) for e in entries]
    f.require(sum(row["concurrency"] for row in rows) <= 24, "catalog concurrency")
    auth = {"enabled": True, "token-endpoint": g["issuer"].rstrip("/")+"/protocol/openid-connect/token",
            "client-id": g["workload"], "client-secret-file": MOUNT+"client-semantic", "scope": g["scope"],
            "request-timeout": "5s", "refresh-skew": "10s", "max-response-bytes": 32768}
    return {"source-policy": POLICY, "ontopia-mirror": {"enabled": True}, "schema-gov": {"enabled": False},
            "live": {"gateway-auth": auth}, "catalogs": sorted(rows, key=lambda row: row["order"])}


def indexed(value, key="ouf"):
    if isinstance(value, dict):
        for name, child in value.items():
            yield from indexed(child, key+"."+name)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from indexed(child, f"{key}[{i}]")
    else:
        text = str(value).lower() if isinstance(value, bool) else str(value)
        f.require("${" not in text and text.isprintable(), "invalid Spring value")
        escaped = json.dumps(text, ensure_ascii=True)[1:-1].replace(" ", r"\ ")
        yield key+"="+escaped+"\n"


def files(config):
    try:
        doc = dict(semantic=dict(providers=providers(config)))
        return {"live.json": json.dumps(dict(ouf=doc), sort_keys=True, allow_nan=False).encode(),
                "live.properties": "".join(sorted(indexed(doc))).encode("ascii")}
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        raise ValueError("LIVE_CATALOG_CONFIGURATION_INVALID") from None
