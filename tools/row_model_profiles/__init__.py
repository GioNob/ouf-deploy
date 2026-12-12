"""Offline comparisons only. No environment lookup, secret output or apply."""

import hashlib
import json
import re
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "JSON_FIELDS")


def identifier(value):
    require(isinstance(value, str) and value.strip() == value and value, "EMPTY_REFERENCE")
    return value


def uuid(value):
    require(str(UUID(identifier(value))) == value, "UUID")
    return value


def digest(value):
    require(re.fullmatch("sha256:[a-f0-9]{64}", identifier(value)), "DIGEST")
    return value


def canonical(obj):
    def ordered(value):
        if isinstance(value, dict):
            return {k: ordered(value[k]) for k in sorted(value, key=lambda s: s.encode("utf-16-be"))}
        if isinstance(value, list):
            return [ordered(x) for x in value]
        require(value is None or type(value) in (str, bool)
                or type(value) is int and abs(value) < 2**53, "JSON_TYPE")
        return value

    return json.dumps(ordered(obj), ensure_ascii=False, separators=(",", ":")).encode()


def H(obj):
    return "sha256:" + hashlib.sha256(canonical(obj)).hexdigest()


def load(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "DUPLICATE_KEY")
        return obj

    obj = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique)
    canonical(obj)
    return obj
