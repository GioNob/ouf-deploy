"""Settings that need the approved dossier, shared by its producer and the release executor."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from .contract import Held, require


SCHEMA = "ouf.row-model.release-step.v1"
# The first spelling is the key used in the approved visibility / parameters files.
NAMES = {
    "gateway": ("OUF_GATEWAY_INCLUDE_ROW_MODEL_V2", "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE",
                "OUF_GATEWAY_INCLUDE_PUBLISHED_DATA", "OUF_GATEWAY_INCLUDE_OPEN_DATA",
                "OUF_GATEWAY_OPEN_DATA_PREFIX", "OUF_GATEWAY_OPEN_DATA_FILE_STEM"),
    "udp": ("OUF_UDP_DEFERRED_VISIBILITY_ENABLED", "ouf.udp.published-data.enabled",
            "OUF_UDP_VISIBILITY_ENABLED", "OUF_UDP_PERMITS_NOT_BEFORE", "OUF_UDP_ONBOARDING_WORKLOAD",
            "OUF_UDP_AUTHORIZATION_WORKLOAD", "OUF_UDP_INGESTION_WORKLOAD", "ouf.udp.mapping-reader"),
    "ingestion": ("ouf.ingestion.mapping-bundle.withdrawal-client",),
    "semantic": ("OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT", "OUF_SEM_ROW_MODEL_CLIENT_ID"),
    "onboarding": ("OUF_ONB_ROW_MODEL_ENABLED", "OUF_ONB_ROW_MODEL_V2_ENABLED",
                   "OUF_ONB_ROW_MODEL_CSV_COLUMN_ACCESS_V1", "OUF_ONB_ROW_CONTROL_ENABLED",
                   "ouf.authorization.ths.enabled", "ouf.onboarding.published-data.enabled",
                   "OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED", "OUF_ONB_ROW_MODEL_PERMITS_NOT_BEFORE",
                   "OUF_ONB_ROW_MODEL_WORKLOAD_CLIENT", "OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT",
                   "OUF_ONB_ROW_MODEL_INGESTION_CLIENT", "OUF_ONB_ROW_MODEL_UDP_CLIENT",
                   "OUF_ONB_ROW_MODEL_INGESTION_NEXT_CLIENT", "OUF_ONB_ROW_MODEL_UDP_NEXT_CLIENT"),
    "mcp": ("OUF_DISPLAY_TIME_ZONE", "MCP_OPEN_DATA_PUBLIC_BASE_URL"),
}
OPEN_DATA = "oufudpopendata"  # Every setting under ouf.udp.open-data.
YAML_SUFFIXES = (".yaml", ".yml")


def spellings(name):
    """Spring reads dots, hyphens, underscores and case as the same name."""
    names = {name, re.sub("^OUF_ONB_", "OUF_ONBOARDING_", name),
             re.sub("^OUF_SEM_ROW_MODEL_", "OUF_SEMANTIC_ROW_MODEL_REMOTE_", name)}
    return {re.sub("[._-]", "", n).lower() for n in names}


OWNERS = {alias: module for module, names in NAMES.items() for name in names for alias in spellings(name)}


def key(name):
    return re.sub("[._-]", "", name).lower()


def owner(name):
    return "udp" if key(name).startswith(OPEN_DATA) else OWNERS.get(key(name))


def switch(name):
    return bool(owner(name)) and bool(re.search("enabled$|columnaccessv1$|^oufgatewayinclude", key(name)))


def flatten(value, prefix=""):
    if isinstance(value, dict):
        for name, item in value.items():
            yield from flatten(item, prefix + str(name) + ".")
    else:
        yield prefix[:-1], str(value).lower() if type(value) is bool else str(value)


def yaml_assignments(text):
    # A2 already uses PyYAML. Keep scalar spelling (in particular, "off" and
    # "False" must not become an explicit "false") and visit every document.
    try:
        import yaml

        class Loader(yaml.SafeLoader):
            pass

        for kind in ("bool", "int", "float", "timestamp", "null"):
            Loader.add_constructor("tag:yaml.org,2002:" + kind, Loader.construct_scalar)
        for document in yaml.load_all(text, Loader=Loader):
            yield from flatten(document)
    except Exception:
        raise Held("DOSSIER_YAML_INVALID") from None


def assignments(text, suffix=""):
    """Names and values in JSON, YAML, Java properties and -D options, whatever the file is called."""
    if suffix in YAML_SUFFIXES:
        yield from yaml_assignments(text)
        return
    try:
        yield from flatten(json.loads(text))
        return
    except (ValueError, RecursionError):
        pass
    # A mount can have an arbitrary name. A flow mapping is also possible
    # there, but braces in Java properties and options need not be YAML.
    if re.search(r"(?m)^\s*\{|:\s*[\{&*]", text):
        try:
            rows = list(yaml_assignments(text))
        except Held:
            pass
        else:
            if any(name for name, _ in rows):
                yield from rows
                return
    text = re.sub(r"\\\r?\n[ \t\f]*", "", text)
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
    yield from re.findall(r"-D([^\s=\"']{1,200})=([^\s\"']*)", text)
    parents = []
    for line in text.splitlines():
        row = re.match(r"([ \t\f]*)[\"']?([\w.-][^\s\"':=]*)[\"']?[ \t\f]*[:=]?[ \t\f]*(.*)", line)
        if not row:
            continue
        indent, name, value = len(row[1]), row[2], row[3]
        parents = [p for p in parents if p[0] < indent]
        path = ".".join([p[1] for p in parents] + [name])
        parents.append((indent, name))
        if value[:1] in ("{", "&", "*") and key(path)[:3] == "ouf" and any(
                n.startswith(key(path)) for n in (*OWNERS, OPEN_DATA)):
            yield OPEN_DATA, None
        if name != path:
            yield name, value
        yield path, re.sub("^([\"'])(.*)\\1$", r"\2", value)


def mounted(bind):
    """Custody was checked with the delta. Read the same bytes once more, by their fingerprint."""
    raw = Path(bind["source"]).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == bind["sha256"], "BIND_DIGEST_CHANGED")
    return raw


def changes(delta):
    """Sensitive names touched by a delta that validate_delta has accepted. None is a removal."""
    for row in delta.get("env", []):
        if owner(row["name"]):
            yield row["name"], row["after"]
        else:
            before, after = (dict(assignments(row[side] or "")) for side in ("before", "after"))
            for name in before.keys() | after.keys():
                if owner(name) and before.get(name) != after.get(name):
                    yield name, after.get(name)
    for bind in delta.get("binds", []):
        raw = mounted(bind)
        target = PurePosixPath(bind["target"])
        suffix = target.suffix.lower()
        parts = target.parts
        names = [name for i in range(1, len(parts)) if owner(name := ".".join(parts[i:]))]
        structured = suffix in (".json", *YAML_SUFFIXES) or raw.lstrip().startswith((b"{", b"["))
        if suffix not in (".properties", ".args") and re.search(rb"(?m)^\s*[\w.-]+:(?:\s|$)", raw):
            structured = True
        try:
            text = raw.decode("utf-8-sig" if structured or names else "latin1")
        except UnicodeDecodeError:
            raise Held("DOSSIER_INVALID_UTF8") from None
        # In a Spring configtree the path of the file is the name.
        for name in names:
            yield name, text.rstrip("\r\n")
        yield from (row for row in assignments(text, suffix) if owner(row[0]))


def review(profile):
    """What a plan shows of the dossier. Empty when nothing sensitive changes, or it only switches off."""
    changed = list(changes(profile.get("configDelta", {})))
    if all(switch(name) and value == "false" for name, value in changed):
        return {}
    pin = profile.get("dossier")
    require(isinstance(pin, dict) and pin.keys() == {"path", "sha256"}, "DOSSIER_REQUIRED")
    try:
        from store import trusted
        raw = trusted(pin["path"], private=True).read_bytes()
        receipt = json.loads(raw)
        known = {alias: value for name, value in receipt["expected"].items() for alias in spellings(name)}
        current = datetime.fromisoformat(receipt["expiresAt"]) > datetime.now(timezone.utc)
        shown = {"dossierApprovalHash": receipt["approvalHash"], "dossierStep": receipt["step"]}
        valid = hashlib.sha256(raw).hexdigest() == pin["sha256"] and receipt["schema"] == SCHEMA
        module = receipt["module"]
    except Exception:
        valid = False
    require(valid, "DOSSIER_RECEIPT")
    require(module == profile["module"], "DOSSIER_MODULE")
    require(current, "DOSSIER_EXPIRED")
    require(all(value is not None and known.get(key(name)) == value for name, value in changed), "DOSSIER_VALUE")
    return shown


def lines(plan):
    return [f"Fascicolo {plan['dossierApprovalHash']} passo {plan['dossierStep']}"] if "dossierStep" in plan else []


def receipt(plan):
    return {k: plan[k] for k in ("configDeltaSha256", "dossierApprovalHash", "dossierStep") if k in plan}
