"""Shared vocabulary of the offline dossier and the installed release executor."""
from datetime import datetime, timezone
import json
import re
from itertools import chain


SCHEMA = "ouf.row-model.release-step.v1"
# The first spelling is the key used in the approved visibility / parameters files.
SWITCHES = {
    "gateway": ("OUF_GATEWAY_INCLUDE_ROW_MODEL_V2", "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE",
                "OUF_GATEWAY_INCLUDE_PUBLISHED_DATA", "OUF_GATEWAY_INCLUDE_OPEN_DATA"),
    "udp": ("OUF_UDP_DEFERRED_VISIBILITY_ENABLED", "ouf.udp.published-data.enabled",
            "OUF_UDP_VISIBILITY_ENABLED", "ouf.udp.open-data.enabled"),
    "onboarding": ("OUF_ONB_ROW_MODEL_ENABLED", "OUF_ONB_ROW_MODEL_V2_ENABLED",
                   "OUF_ONB_ROW_MODEL_CSV_COLUMN_ACCESS_V1", "OUF_ONB_ROW_CONTROL_ENABLED",
                   "ouf.authorization.ths.enabled", "ouf.onboarding.published-data.enabled",
                   "OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED"),
}
PARAMETERS = {
    "udp": ("OUF_UDP_PERMITS_NOT_BEFORE", "OUF_UDP_ONBOARDING_WORKLOAD",
            "OUF_UDP_AUTHORIZATION_WORKLOAD", "OUF_UDP_INGESTION_WORKLOAD", "ouf.udp.mapping-reader"),
    "ingestion": ("ouf.ingestion.mapping-bundle.withdrawal-client",),
    "semantic": ("OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT", "OUF_SEM_ROW_MODEL_CLIENT_ID"),
    "onboarding": ("OUF_ONB_ROW_MODEL_PERMITS_NOT_BEFORE", "OUF_ONB_ROW_MODEL_WORKLOAD_CLIENT",
                   "OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT", "OUF_ONB_ROW_MODEL_INGESTION_CLIENT",
                   "OUF_ONB_ROW_MODEL_UDP_CLIENT", "OUF_ONB_ROW_MODEL_INGESTION_NEXT_CLIENT",
                   "OUF_ONB_ROW_MODEL_UDP_NEXT_CLIENT"),
    "mcp": ("OUF_DISPLAY_TIME_ZONE", "MCP_OPEN_DATA_PUBLIC_BASE_URL"),
    "gateway": ("OUF_GATEWAY_OPEN_DATA_PREFIX", "OUF_GATEWAY_OPEN_DATA_FILE_STEM"),
}
OPEN_DATA = {"udp": "ouf.udp.open-data", "gateway": "gateway.rateLimits.openData"}


def key(name):
    # Spring permits both removal of a hyphen and its replacement with an underscore.
    return re.sub(r"[._-]", "", name).lower()


def spellings(name):
    yield key(name)
    if name.startswith("OUF_ONB_"):
        yield key(name.replace("OUF_ONB_", "OUF_ONBOARDING_"))
    if name.startswith("OUF_SEM_ROW_MODEL_"):
        yield key(name.replace("OUF_SEM_ROW_MODEL_", "OUF_SEMANTIC_ROW_MODEL_REMOTE_"))


OWNERS = {alias: module for group in (SWITCHES, PARAMETERS) for module, names in group.items()
          for name in names for alias in spellings(name)}
FLAGS = {alias for names in SWITCHES.values() for name in names for alias in spellings(name)}


def owner(name):
    normalized = key(name)
    if normalized in OWNERS:
        return OWNERS[normalized]
    for module, prefix in OPEN_DATA.items():
        if normalized.startswith(key(prefix)):
            return module


def environment(delta):
    rows = delta.get("env")
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict) or not isinstance(name := row.get("name"), str):
                continue
            if owner(name):
                yield name, row.get("after")
            elif name == "SPRING_APPLICATION_JSON":
                # Removing an entire JSON object also removes its old settings.
                before, after = (json_settings(row.get(side)) for side in ("before", "after"))
                for field in before.keys() | after.keys():
                    if field not in before or field not in after or before[field] != after[field]:
                        yield field, after.get(field)


def json_settings(raw):
    settings = {}

    def collect(obj, prefix):
        if isinstance(obj, dict):
            for name, value in obj.items():
                collect(value, prefix + name + ".")
        elif owner(prefix[:-1]):
            settings[prefix[:-1]] = str(obj).lower() if type(obj) is bool else obj

    if isinstance(raw, str):
        try:
            collect(json.loads(raw), "")
        except (ValueError, RecursionError):
            pass  # validate_value owns malformed JSON.
    return settings


def admit(profile, changes, check):
    """Only explicit switch closures are independent of the forward authorization."""
    values = list(changes)
    if all(key(k) in FLAGS and v == "false" for k, v in values):
        return None
    spec = profile.get("dossier")
    check(isinstance(spec, dict), "DOSSIER_REQUIRED")
    check(spec.keys() == {"approvalHash", "module", "step", "expected", "receipt"}
          and isinstance(spec["approvalHash"], str) and re.fullmatch("sha256:[a-f0-9]{64}", spec["approvalHash"])
          and type(spec["step"]) is int and spec["step"] > 0
          and isinstance(spec["expected"], dict) and isinstance(spec["receipt"], dict), "DOSSIER_INVALID")
    check(spec["module"] == profile.get("module") and all(owner(k) == spec["module"] for k, _ in values),
          "DOSSIER_MODULE")
    pin = spec["receipt"]
    check(pin.keys() == {"path", "sha256"} and isinstance(pin["path"], str)
          and isinstance(pin["sha256"], str) and re.fullmatch("[a-f0-9]{64}", pin["sha256"]), "DOSSIER_RECEIPT")
    check(all(isinstance(name, str) and owner(name) == spec["module"] and isinstance(value, str)
              for name, value in spec["expected"].items()), "DOSSIER_VALUE")
    expected = {}
    for name, value in spec["expected"].items():
        for alias in spellings(name):
            check(alias not in expected or expected[alias] == value, "DOSSIER_AMBIGUOUS")
            expected[alias] = value
    for name, value in values:
        check(isinstance(value, str) and expected.get(key(name)) == value, "DOSSIER_VALUE")
    return spec


def verify(spec, check):
    """Read only the private file pinned by the reviewed installation."""
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    try:
        from store import Held, bound_bytes
    except ImportError:
        check(False, "DOSSIER_RECEIPT")
    try:
        receipt = json.loads(bound_bytes(spec["receipt"], private=True), object_pairs_hook=unique)
        expires = datetime.fromisoformat(receipt["expiresAt"])
    except (Held, OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        check(False, "DOSSIER_RECEIPT")
    approved = {k: v for k, v in spec.items() if k != "receipt"}
    check(receipt == dict(approved, schema=SCHEMA, expiresAt=receipt["expiresAt"])
          and type(receipt["step"]) is int, "DOSSIER_MISMATCH")
    check(expires.tzinfo is not None and expires > datetime.now(timezone.utc), "DOSSIER_EXPIRED")


def properties(stream):
    """Java logical lines, escaped keys and the three property separators."""
    def unescape(text):
        def decode(match):
            char = match[1]
            if char.startswith("u") and len(char) == 5:
                return chr(int(char[1:], 16))
            return {"t": "\t", "r": "\r", "n": "\n", "f": "\f"}.get(char, char)
        return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", decode, text)

    pending = ""
    # A single final backslash at EOF is a continuation with an empty last part.
    for line in chain(stream, ("",)):
        line = line.rstrip("\r\n").lstrip(" \t\f")
        if not pending and line.startswith(("#", "!")):
            continue
        line = pending + line
        if (len(line) - len(line.rstrip("\\"))) % 2:
            pending = line[:-1]
            continue
        pending = ""
        if not line or line[0] not in "oOmMgG\\":
            continue
        match = re.match(r"((?:\\.|[^\\:= \t\f]+)*)[ \t\f]*[:=]?[ \t\f]*(.*)", line)
        name = unescape(match[1])
        if owner(name):
            yield name, unescape(match[2])
