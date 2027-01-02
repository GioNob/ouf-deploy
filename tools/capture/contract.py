"""The shipped schemas are the runtime contracts. Only their vocabulary is supported."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from platform_restart.profile import Held, canonical, custody, private_dir, require, sha, unique

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 ** 2
GIB = 1024 ** 3
CHUNK = MIB
VERSION = "1"


def read_json(path):
    with path.open("rb") as stream:
        return json.load(stream, object_pairs_hook=unique)


def validate(value, spec):
    if "const" in spec:
        require(value == spec["const"], "INVALID_CONSTANT")
    if "enum" in spec:
        require(value in spec["enum"], "INVALID_CHOICE")
    kind = spec.get("type")
    types = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
    if kind is None:
        return
    require(type(value) is types[kind], "INVALID_TYPE")
    if kind == "object":
        require(set(spec["required"]) <= value.keys() <= spec["properties"].keys(), "INVALID_FIELDS")
        for key, item in value.items():
            validate(item, spec["properties"][key])
    elif kind == "array":
        require(len(value) >= spec["minItems"], "MISSING_ITEMS")
        require(len(set(map(canonical, value))) == len(value), "DUPLICATE_ITEM")
        for item in value:
            validate(item, spec["items"])
    elif kind == "integer":
        require(value >= spec["minimum"], "INVALID_LIMIT")
    elif kind == "string":
        require(len(value) >= spec.get("minLength", 1), "EMPTY_STRING")
        if "pattern" in spec:
            require(re.fullmatch(spec["pattern"], value), "INVALID_STRING")


def schema(name):
    return read_json(ROOT / "contracts" / (name + "-v1.schema.json"))


def registry():
    document = read_json(ROOT / "tools/privileged_executor/host-register.json")
    validate(document, schema("configuration-register"))
    entries = {e["id"]: e for e in document["entries"]}
    require(len(entries) == len(document["entries"]), "DUPLICATE_ID")
    return entries


def mapping(rows, key):
    result = {r[key]: r["id"] for r in rows}
    require(len(result) == len(rows), "AMBIGUOUS_SELECTOR")
    return result


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def profile(path, entries):
    custody(path)
    require(path.stat().st_mode & 0o077 == 0, "PRIVATE_PROFILE_REQUIRED")
    cfg = read_json(path)
    if cfg.get("schema") == "ouf.capture-profile.v2":
        return survey_profile(cfg, path)
    validate(cfg, schema("capture-profile"))
    for key in ("postgres", "etcd", "inventory", "images", "paths", "excludePaths",
                "units", "volumes", "databases"):
        rows = cfg["postgres"][key] if key == "databases" else cfg[key]
        for row in rows if isinstance(rows, list) else [rows]:
            require(key in entries.get(row["id"], {}).get("selector", {}).get("bindings", []),
                    "INVALID_REGISTER_BINDING")
    for key in ("paths", "excludePaths"):
        mapping(cfg[key], "path")
    for key, field in (("units", "pattern"), ("volumes", "name"), ("absent", "id")):
        mapping(cfg[key], field)
    dbs = mapping(cfg["postgres"]["databases"], "name")
    require(cfg["postgres"]["database"] in dbs and "capture.iam" in dbs.values(), "IAM_DATABASE_REQUIRED")
    for row in cfg["postgres"]["omitTableData"]:
        require(row["database"] in dbs and row["database"] not in ("postgres", "template0", "template1"),
                "INVALID_FILTER_DATABASE")
    absent = {row["id"] for row in cfg["absent"]}
    require(absent <= entries.keys(), "INVALID_ABSENCE")
    owners = {r["id"] for r in cfg["secretOwners"]}
    required = {k for k, e in entries.items() if e.get("kind") and e["secrets"]}
    require(len(owners) == len(cfg["secretOwners"]) and owners == required, "SECRET_CUSTODY_MISSING")
    output = Path(cfg["outputDir"])
    paths = [r["path"] for key in ("paths", "excludePaths") for r in cfg[key]]
    for value in [str(path), *paths, cfg["dockerSocket"], str(output),
                  *(cfg[k]["path"] for k in ("docker", "age", "nice"))]:
        require(value.startswith("/") and str(Path(value)) == value and ".." not in Path(value).parts
                and not value.startswith("//"), "INVALID_PATH")
    require(all(not (output.is_relative_to(p) or Path(p).is_relative_to(output))
                for p in [path, *paths]), "OUTPUT_OVERLAP")
    require(not set(mapping(cfg["paths"], "path")) & set(mapping(cfg["excludePaths"], "path")),
            "AMBIGUOUS_SELECTOR")
    require("capture.r3-keys" in {r["id"] for r in cfg["excludePaths"]}, "R3_EXCLUSIONS_REQUIRED")
    private_dir(output)
    return cfg


def survey_profile(cfg, path):
    from .survey import CLASSES
    base = schema("capture-profile")
    keys = set(base["required"]) - {"paths", "excludePaths", "units", "volumes", "absent", "inventory", "images"}
    if "proposal" in cfg:
        require(not cfg["proposal"]["decisions"], "PROPOSAL_DECISIONS_PENDING")
        cfg = {k: v for k, v in cfg.items() if k != "proposal"}
    require(cfg.keys() == keys | {"survey"}, "INVALID_PROFILE_FIELDS")
    for key in keys - {"schema", "postgres", "etcd"}:
        validate(cfg[key], base["properties"][key])
    for key, fields in (("postgres", ("container", "user", "database")), ("etcd", ("container",))):
        require(cfg[key].keys() == set(fields), "INVALID_DATABASE_BINDING")
        for field in fields:
            validate(cfg[key][field], base["properties"][key]["properties"][field])
    s = cfg["survey"]
    s.setdefault("scope", "completo")
    s.setdefault("iamDatabase", "")
    require(s.keys() - {"lab", "omissions", "links", "smallMiB"} == set("scope run iamDatabase roots denied rules sources defaults public destination "
                            "keycloak gatewayPrefix storage proxy workflows".split()), "INVALID_SURVEY_FIELDS")
    require(s["scope"] == "completo" and re.fullmatch("[0-9a-f]{32}", s["run"])
            and s["roots"] and s["denied"] and s["sources"] and s["rules"], "INVALID_SURVEY")
    require(type(s.get("smallMiB", 16)) is int and s.get("smallMiB", 16) > 0, "INVALID_LIMIT")
    for key, reason in s.get("omissions", {}).items():
        require(key and isinstance(reason, str) and reason.strip() and reason.isprintable(), "INVALID_OMISSION")
    require(isinstance(s.get("links", []), list), "INVALID_LINK")
    for pattern, field, table, column in s.get("links", []):
        require(all(isinstance(x, str) and x for x in (pattern, field, table, column))
                and len(table.split("/")) == 3, "INVALID_LINK")
    if s["keycloak"].get("mode") == "iam-data":
        require(not s["iamDatabase"] and set(s["keycloak"]) == {"mode", "container"}, "IAM_BINDING")
        validate(s["keycloak"]["container"], base["properties"]["postgres"]["properties"]["container"])
    else:
        validate(s["iamDatabase"], base["properties"]["postgres"]["properties"]["database"])
        require(s["keycloak"] == {"mode": "postgres"} or "tokenFile" in s["keycloak"], "IAM_AUTH_REQUIRED")
    for kind, pattern, cls, family in s["rules"]:
        require(kind in ("volume", "file", "table", "layer", "etcd") and pattern and cls in CLASSES
                and re.fullmatch("[A-Za-z0-9_.-]+", family), "INVALID_CLASSIFICATION")
    require(isinstance(s["public"], list) and isinstance(s["defaults"], dict)
            and {"keycloak", "gateway"} <= s["sources"].keys(), "COMPARISON_INPUTS")
    dest = s["destination"]
    require(dest["mode"] in ("local", "ssh", "pull"), "INVALID_DESTINATION")
    owners = {r["id"] for r in cfg["secretOwners"]}
    required = {k for k, e in registry().items() if e.get("kind") and e["secrets"]}
    require(owners == required and len(owners) == len(cfg["secretOwners"]), "SECRET_CUSTODY_MISSING")
    output = PurePosixPath(cfg["outputDir"])
    require(output.name == s["run"] and len(cfg["recipients"]) == 1, "CAPTURE_RUN_DIRECTORY")
    for filename in [*s["roots"], *s["denied"], cfg["dockerSocket"], cfg["outputDir"], str(path),
                     s["workflows"], *(cfg[k]["path"] for k in ("nice", "age", "docker"))]:
        p = PurePosixPath(filename)
        require(p.is_absolute() and ".." not in p.parts and str(p) == filename and filename != "/",
                "INVALID_PATH")
    for files in s["sources"].values():
        require(isinstance(files, list), "SOURCES_REQUIRED")
        for filename in files:
            require(PurePosixPath(filename).is_absolute() and ".." not in PurePosixPath(filename).parts, "INVALID_PATH")
    if Path(output).exists():
        private_dir(output)
    else:
        private_dir(output.parent)
    return cfg
