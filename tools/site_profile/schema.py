"""Read the private v1 source. No network, environment or binding resolution."""

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from tools.module_release import contract


_SCHEMA_FILE = Path(__file__).resolve().parents[2] / "config/site-profile/profile.schema.json"
SCHEMA = json.loads(_SCHEMA_FILE.read_text(encoding="utf-8"))
_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}


class Invalid(ValueError):
    """Only public codes, schema field names, wildcards and indices can escape."""

    def __init__(self, code, field="$"):
        self.code = code
        self.field = field
        self.hint = _open_data_hint(code, field) if field.startswith("$.openData") else ""
        super().__init__(f"{code} {field}" + (" — " + self.hint if self.hint else ""))


class _Pairs(list):
    """JSON object whose keys have not yet been collapsed into a dict."""


def _resolve(rule):
    if "$ref" in rule:
        return SCHEMA["$defs"][rule["$ref"].removeprefix("#/$defs/")]
    return rule


def _shapes(rule):
    """Public names available before a module discriminator can be trusted."""
    if rule is False:
        return
    rule = _resolve(rule)
    yield rule
    for branch in rule.get("allOf", ()):
        yield from _shapes(branch)
    for branch in ("then", "else"):
        if branch in rule:
            yield from _shapes(rule[branch])


def _unpack(value, rules, field):
    if isinstance(value, _Pairs):
        shapes = [shape for rule in rules for shape in _shapes(rule)]
        maps = [rule["additionalProperties"] for rule in shapes if "propertyNames" in rule]
        names = {}
        for rule in shapes:
            for name, child in rule.get("properties", {}).items():
                names.setdefault(name, []).append(child)

        def location(key):
            return field + "." + ("*" if maps else key if key in names else "?")

        seen = set()
        for key, _ in value:
            if key in seen:
                raise Invalid("DUPLICATE_KEY", location(key))
            seen.add(key)
        return {key: _unpack(item, maps or names.get(key, ()), location(key))
                for key, item in value}
    if isinstance(value, list):
        items = [rule["items"] for rule in rules if rule and "items" in rule]
        return [_unpack(item, items, f"{field}[{i}]") for i, item in enumerate(value)]
    if value is _INVALID_NUMBER:
        raise Invalid("INVALID_NUMBER", field)
    return value


_INVALID_NUMBER = object()


def loads(data):
    """Accept only UTF-8 bytes or already decoded JSON text. Return validated data."""
    try:
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        if not isinstance(data, str):
            raise Invalid("INVALID_JSON")
        pairs = json.loads(data, object_pairs_hook=_Pairs,
                           parse_float=lambda _: _INVALID_NUMBER,
                           parse_constant=lambda _: _INVALID_NUMBER)
        profile = _unpack(pairs, (SCHEMA,), "$")
    except Invalid:
        raise
    except (ValueError, RecursionError):
        pass
    else:
        return validate(profile)
    # Do not retain a JSONDecodeError (document) or UnicodeDecodeError (bytes).
    raise Invalid("INVALID_JSON")


def read_profile(path):
    """Read only the caller-selected private document."""
    try:
        data = Path(path).read_bytes()
    except (OSError, ValueError, TypeError):
        pass
    else:
        return loads(data)
    raise Invalid("READ_FAILED")


def _network_value(value, name):
    """Check address syntax and URL authority locally, without resolving hosts."""
    try:
        if name == "address":
            ipaddress.ip_address(value)
        elif name == "cidr":
            ipaddress.ip_network(value, strict=True)
        elif name in ("origin", "https"):
            parts = urlsplit(value)
            if not parts.hostname or parts.port == 0:
                return False
            if ":" in parts.hostname or re.fullmatch(r"[0-9.]+", parts.hostname):
                ipaddress.ip_address(parts.hostname)
            elif not re.search(SCHEMA["$defs"]["dns"]["pattern"], parts.hostname):
                return False
    except ValueError:
        return False
    return True


def _matches(value, rule):
    try:
        _check(value, rule, "$")
    except Invalid:
        return False
    return True


def check_credential_keys(mapping, field):
    """Recognize compound names and standalone client names inside namespaces."""
    for key, value in mapping.items():
        if ":" in key:
            if (contract.credential_name(key.replace(":", "_"))
                    or any(contract.credential_name(part) for part in key.split(":"))):
                raise Invalid("INLINE_CREDENTIAL", field)
        elif contract.credential_name(key) and not contract.env_reference(key, value):
            raise Invalid("INLINE_CREDENTIAL", field)


def _object(value, rule, field):
    for name in rule.get("required", ()):
        if name not in value:
            raise Invalid("MISSING_FIELD", field + "." + name)
    for name, others in rule.get("dependentRequired", {}).items():
        if name in value:
            for other in others:
                if other not in value:
                    raise Invalid("MISSING_FIELD", field + "." + other)
    if len(value) < rule.get("minProperties", 0):
        raise Invalid("EMPTY_MAP", field)
    if "propertyNames" in rule:
        if any(not _matches(key, rule["propertyNames"]) for key in value):
            raise Invalid("INVALID_KEY", field + ".*")
        # A credential key identifies the violation even if its value is not a version.
        if field in ("$.release.versions", "$.iam.clients.*.claims"):
            check_credential_keys(value, field)
        for key in sorted(value):
            _check(value[key], rule["additionalProperties"], field + ".*")
        return
    properties = rule.get("properties", {})
    for name, child in properties.items():
        if name in value:
            _check(value[name], child, field + "." + name)
    if rule.get("additionalProperties") is False and value.keys() - properties.keys():
        raise Invalid("UNKNOWN_FIELD", field + ".?")


def _array(value, rule, field):
    if len(value) < rule.get("minItems", 0):
        raise Invalid("EMPTY_LIST", field)
    if "items" in rule:
        seen = set()
        for i, item in enumerate(value):
            child = f"{field}[{i}]"
            _check(item, rule["items"], child)
            if rule.get("uniqueItems"):  # Only lists of strings use uniqueItems.
                if item in seen:
                    raise Invalid("DUPLICATE_ITEM", child)
                seen.add(item)
    if "contains" in rule and not any(_matches(item, rule["contains"]) for item in value):
        raise Invalid("MISSING_ITEM", field)


def _check(value, rule, field):
    """Evaluate just the keywords and local definitions of the bundled schema."""
    if rule is False:
        raise Invalid("FORBIDDEN_FIELD", field)
    name = rule.get("$ref", "").split("/")[-1]
    rule = _resolve(rule)
    if "type" in rule and type(value) is not _TYPES[rule["type"]]:
        raise Invalid("WRONG_TYPE", field)
    if "const" in rule and (type(value) is not type(rule["const"]) or value != rule["const"]):
        raise Invalid("INVALID_VALUE", field)
    if "enum" in rule and value not in rule["enum"]:
        raise Invalid("INVALID_VALUE", field)
    if type(value) is dict:
        _object(value, rule, field)
    elif type(value) is list:
        _array(value, rule, field)
    elif type(value) is int:
        if value < rule.get("minimum", value) or value > rule.get("maximum", value):
            raise Invalid("OUT_OF_RANGE", field)
    elif type(value) is str:
        if (re.search(r"[\ud800-\udfff]", value)
                or ("pattern" in rule and not re.search(rule["pattern"], value))
                or not _network_value(value, name)):
            raise Invalid("INVALID_FORMAT", field)
    if "if" in rule:
        branch = "then" if _matches(value, rule["if"]) else "else"
        if branch in rule:
            _check(value, rule[branch], field)
    for child in rule.get("allOf", ()):
        _check(value, child, field)


OPEN_DATA_ORDER = ("semantic", "udp", "gateway", "mcp", "onboarding")


def _open_data_hint(code, field):
    if code == "MISSING_FIELD":
        return "Compilare il campo obbligatorio come nell’esempio openData."
    if code == "UNKNOWN_FIELD":
        return "Rimuovere la proprietà non prevista dallo schema."
    if code == "UNRESOLVED_REFERENCE":
        return "Usare un identificativo presente in tenants."
    if code == "TOO_MANY_ROOTS":
        return "Ridurre a 32 le radici distinte."
    if field.endswith(".license.type"):
        return "Usare l’IRI HTTPS del tipo nel vocabolario italiano licences."
    if field.endswith(".publicOrigin"):
        return "Usare un’origine HTTPS senza percorso, credenziali, query o frammento."
    if field.endswith(".license.uri"):
        return "Usare un URI HTTPS normalizzato senza credenziali, query o frammento."
    if code == "BASE_MISMATCH":
        return "Usare publicOrigin seguito da path, senza barra finale."
    if code == "ADDRESS_LIMIT":
        return "Ridurre downloadsPerAddress entro downloadsTotal."
    if code == "INVALID_PATTERN":
        return "Usare il modello italiano o lettere, cifre, classi semplici e ripetizioni."
    if code == "OPEN_DATA_ORDER":
        return "Attivare prima il modulo indicato."
    if code == "STABLE_ROW_IDS_REQUIRED":
        return "Verificare gli identificativi stabili prima di pianificare l’attivazione."
    rule = SCHEMA["$defs"]["open-data"]
    for part in field.split(".")[2:]:
        rule = _resolve(rule.get("properties", {}).get(part, rule.get("additionalProperties") or {}))
    if "minimum" in rule:
        return f"Inserire un intero da {rule['minimum']} a {rule['maximum']}."
    if code == "INVALID_KEY":
        if ".ibanLengths" in field:
            return "Usare due lettere maiuscole per il Paese."
        if ".offices" in field:
            return "Usare lettere ASCII, cifre, trattino o sottolineatura e punti non iniziali."
        return "Usare codici con lettere ASCII, cifre, trattino o sottolineatura."
    if rule == SCHEMA["$defs"]["openDataText"]:
        return "Inserire testo non vuoto senza caratteri di controllo, salvo tabulazioni e a capo."
    if field.endswith(".path"):
        return "Usare un prefisso libero come /dati-aperti, minuscolo e senza barra finale."
    if field.endswith(".language"):
        return "Usare l’IRI UE della lingua con codice di tre lettere maiuscole."
    if field.endswith(".email"):
        return "Inserire una casella funzionale completa di dominio."
    if code == "EMPTY_MAP":
        return "Inserire almeno una voce."
    if "pattern" in rule:
        return "Usare il formato " + rule["pattern"]
    return "Seguire lo schema openData e i valori dell’esempio per questo campo."


def _national_patterns(national, defaults):
    # Java Pattern and Python re differ. Accept the tested UDP patterns verbatim
    # or a common subset without groups, nested classes or engine-specific escapes.
    atom = r"(?:[a-zA-Z0-9 ._-]|\\[dsw+().-]|\[[a-zA-Z0-9 ._-]+\])"
    repeat = r"(?:[?*+]|\{[0-9]{1,4}(?:,[0-9]{1,4})?\})?"
    for key in ("taxCode", "plate", "phone"):
        pattern = national[key]
        if pattern == defaults[key]:
            continue
        if re.fullmatch(r"\^?(?:" + atom + repeat + r")+\$?", pattern):
            try:
                re.compile(pattern)
                continue
            except re.error:
                pass
        raise Invalid("INVALID_PATTERN", "$.openData.national." + key)


def open_data_settings(value):
    """Resolve the installation defaults and check a planned prefix of the activation."""
    _check(value, SCHEMA["properties"]["openData"], "$.openData")
    folder = _SCHEMA_FILE.parents[2] / "profiles/row-model"
    defaults = json.loads((folder / "open-data-defaults.json").read_bytes())
    limits = defaults["limits"] | value["limits"]
    value = defaults | value | {"limits": limits}
    _check(value, SCHEMA["properties"]["openData"], "$.openData")
    _national_patterns(value["national"], defaults["national"])
    if limits["downloadsPerAddress"] > limits["downloadsTotal"]:
        raise Invalid("ADDRESS_LIMIT", "$.openData.limits.downloadsPerAddress")
    base = value["publicOrigin"] + value["path"]
    for name in ("udpPublicBaseUrl", "mcpPublicBaseUrl"):
        if value.get(name, base) != base:
            raise Invalid("BASE_MISMATCH", "$.openData." + name)
    for url, field in ((base, "publicOrigin"), (value["license"]["uri"], "license.uri")):
        parts = urlsplit(url)
        host = parts.hostname.rstrip(".")
        numeric_suffix = ("." in host and ":" not in host and host.split(".")[-1][0].isdigit()
                          and not re.fullmatch(r"[0-9.]+", host))
        if (numeric_suffix or re.search(r'//|(?:^|/)\.{1,2}(?:/|$)|[<>"{}|^\x60\[\]]|%(?![0-9a-fA-F]{2})',
                                        parts.path) or re.search(r"[\x80-\x9f]", parts.path)):
            raise Invalid("INVALID_FORMAT", "$.openData." + field)
    switches = value["switches"]
    if any(switches.values()) and not value["stableRowIds"]:
        raise Invalid("STABLE_ROW_IDS_REQUIRED", "$.openData.stableRowIds")
    for previous, current in zip(OPEN_DATA_ORDER, OPEN_DATA_ORDER[1:]):
        if switches[current] and not switches[previous]:
            raise Invalid("OPEN_DATA_ORDER", "$.openData.switches." + previous)
    path = folder / "open-data-roots.json"
    roots = json.loads(path.read_bytes()) | value.get("roots", {})
    for name in ("person", "organization", "address"):
        _check(roots.get(name), SCHEMA["$defs"]["openDataRoots"], "$.openData.roots." + name)
    if len(set().union(*roots.values())) > 32:
        raise Invalid("TOO_MANY_ROOTS", "$.openData.roots")
    return dict(value, roots=roots)


def validate(profile):
    """Validate an in-memory object. Use loads/read_profile at the JSON boundary."""
    _check(profile, SCHEMA, "$")
    if "openData" in profile:
        settings = open_data_settings(profile["openData"])
        if settings["tenant"] not in profile["tenants"]:
            raise Invalid("UNRESOLVED_REFERENCE", "$.openData.tenant")
    seen = set()
    for key in ("installerKeyRef", "attestorKeyRef", "installerPublicKeyRef", "attestorPublicKeyRef"):
        reference = profile["pki"][key]
        if reference in seen:
            raise Invalid("DUPLICATE_AUTHORITY_REF", "$.pki." + key)
        seen.add(reference)
    return profile
