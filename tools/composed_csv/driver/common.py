"""JSON del contratto 103, parametri del banco e diagnostica."""
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID


class Divergence(Exception):
    """Solo messaggi costanti del driver, mai il testo di un errore remoto."""


def require(condition, reason):
    if not condition:
        raise Divergence(reason)


def parse(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "chiave JSON duplicata")
        return obj

    def invalid(_):
        raise Divergence("numero non finito")

    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def canonical(obj):
    def ordered(value):
        if isinstance(value, dict):
            return {k: ordered(value[k]) for k in sorted(value, key=lambda x: x.encode("utf-16-be"))}
        if isinstance(value, list):
            return [ordered(v) for v in value]
        require(not isinstance(value, float) and
                (type(value) is not int or abs(value) < 2**53), "numero non canonico")
        return value

    return json.dumps(ordered(obj), ensure_ascii=False, separators=(",", ":")).encode()


def fingerprint(obj):
    return digest(canonical(obj))


def uuid(value):
    require(type(value) is str and str(UUID(value)) == value and UUID(value).int, "UUID non valido")
    return value


def sha(value):
    require(isinstance(value, str) and re.fullmatch("sha256:[0-9a-f]{64}", value), "digest non valido")
    return value


def conforms(value, schema):
    """Sottoinsieme esatto usato da config.schema.json, non un validatore MCP."""
    if "oneOf" in schema:
        return sum(conforms(value, opt) for opt in schema["oneOf"]) == 1
    match schema["type"]:
        case "string":
            return (type(value) is str and len(value.strip()) >= schema.get("minLength", 0)
                    and ("pattern" not in schema or re.fullmatch(schema["pattern"], value) is not None))
        case "integer":
            return type(value) is int and value >= schema["minimum"]
        case "object":
            props = schema["properties"]
            return (type(value) is dict and set(schema["required"]) <= value.keys() <= props.keys()
                    and all(conforms(v, props[k]) for k, v in value.items()))
    return False


def config(path):
    schema = parse(Path(__file__).with_name("config.schema.json").read_bytes())
    doc = parse(path.read_bytes())
    require(conforms(doc, schema), "configurazione fuori schema")
    origin = urlsplit(doc["gateway"])
    require(origin.scheme == "https" and origin.hostname and origin.username is None
            and doc["gateway"] == "https://" + origin.netloc and "\\" not in origin.netloc,
            "origine HTTPS del Gateway non valida")
    for group in (doc, doc["upload"]):
        for key in group:
            if key.endswith("File"):
                group[key] = path.parent / group[key]
    return doc
