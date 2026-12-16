"""Offline LOCAL contract shared by the D-104 compiler and CSV projections."""
import re
from urllib.parse import urlsplit

from . import signing


MCP_PREFIX = "MCP_ANALYSIS_BATCH_"
AUTH_PREFIX = "ouf.authorization.analysis-mandate."
RUN_ENV = "OUF_ANALYSIS_RUN_ENABLED"
V3 = "ouf.analysis.batch.installation.v3"
CLOCK = {"mode": "linux-adjtimex", "maxErrorMs": 1000}
KC = "local.keycloak."
REQUIRED = {
    *("local." + name for name in ("tenant", "plan-client", "audience", "operator-role",
                                   "revoke-scope", "freshness-ms")),
    *(KC + name for name in ("realm", "token-uri", "introspection-uri", "users-uri", "client-id",
                             "secret-file", "ssl-bundle", "tenant-attribute", "actor-attribute",
                             "tenant-claim", "timeout-ms", "max-bytes")),
}
NUMBERS = {"local.freshness-ms", KC + "timeout-ms", KC + "max-bytes"}
OPTIONAL = {"local.probe", KC + "scopes-attribute"}
EXTERNAL = {"rights-uri", "rights-ssl-bundle"}
IDENTITY = r"[!-~]{1,512}"
TOKEN = r"[A-Za-z0-9_:./-]{1,128}"


def validate_references(profile, contract, names):
    if not isinstance(profile, dict) or profile.get("mandateMode", "EXTERNAL") not in ("EXTERNAL", "LOCAL"):
        raise ValueError("invalid mandateMode")
    base = profile.copy()
    required = names
    if base.pop("mandateMode", "EXTERNAL") == "LOCAL":
        refs = base.get("references")
        if not isinstance(refs, dict):
            raise ValueError("invalid references")
        required = {key for key in names if not key.startswith(("rights", "authorizationRights"))}
        required.update(REQUIRED, OPTIONAL.intersection(refs))
    return signing.validate_references(base, contract, required)


def selected(values):
    # The closed reference check permits this required field only for explicit LOCAL.
    return "local.tenant" in values


def validate_bindings(values):
    """Check LOCAL parameters or return the two EXTERNAL endpoints for origin validation."""
    if not selected(values):
        return ("rightsUrl", "authorizationRightsUrl")
    settings = {key: value for key, value in values.items() if key.startswith("local.")}
    validate(settings, issuer=values["issuer"], workload=values["workload"], ths=values["thsClient"],
             installation=values["installationId"], server_bundle=values["authorizationServerSslBundle"])
    if any(value == settings[KC + "secret-file"] for key, value in values.items() if key.endswith("File")):
        raise ValueError(KC + "secret-file")
    return ()


def gateway_contract(values):
    if selected(values):
        return {"contract": V3, "localClock": CLOCK.copy()}
    return {"contract": "ouf.analysis.batch.installation.v2"}


def authorization_rights(values):
    if not selected(values):
        return {"rights-uri": values["authorizationRightsUrl"],
                "rights-ssl-bundle": values["authorizationRightsSslBundle"]}
    settings = {"mode": "LOCAL"}
    for key, value in values.items():
        if key.startswith("local."):
            settings[key] = int(value) if key in NUMBERS else value
    return settings


def require(condition, key):
    if not condition:
        raise ValueError(key)


def endpoint(value, key):
    # java.net.URI requires a host and an already normalized path. Accept
    # DNS names only, and compare the authority case-insensitively as URI.equals does.
    require(isinstance(value, str) and value.startswith("https://")
            and re.fullmatch(r"[!-~]{1,4096}", value), key)
    try:
        uri = urlsplit(value)
        port = uri.port
    except ValueError:
        raise ValueError(key) from None
    host = uri.hostname or ""
    require(re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", uri.netloc) and port != 0
            and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                    for label in host.split("."))
            and ("." not in host or host.split(".")[-1][0].isalpha()), key)
    require("?" not in value and "#" not in value
            and re.fullmatch(r"[/A-Za-z0-9._~!$&'()*+,=:@-]+", uri.path)
            and "//" not in uri.path and not {".", ".."}.intersection(uri.path.split("/")), key)
    return host, port, uri.path


def validate(settings, *, issuer, workload, ths, installation, server_bundle):
    """Validate textual installation parameters without opening any referenced file."""
    for key in sorted(REQUIRED):
        require(key in settings, key)
    require(settings.keys() <= REQUIRED | OPTIONAL, "local")
    for key, value in (("issuer", issuer), ("mcp-workload", workload), ("ths-client", ths),
                       ("installation", installation)):
        require(isinstance(value, str) and re.fullmatch(IDENTITY, value), key)
    for key, value in settings.items():
        require(isinstance(value, str), key)
    for key in ("local.tenant", "local.plan-client", "local.audience", "local.revoke-scope",
                KC + "client-id", KC + "ssl-bundle"):
        require(re.fullmatch(IDENTITY, settings[key]), key)
    for key in ("local.operator-role", "local.probe", KC + "tenant-attribute", KC + "actor-attribute",
                KC + "scopes-attribute", KC + "tenant-claim"):
        if key in settings:
            require(re.fullmatch(TOKEN, settings[key]), key)
    plan = settings["local.plan-client"]
    require(plan != workload and ths != workload, "mcp-workload")
    require(settings[KC + "client-id"] not in (plan, ths, workload), KC + "client-id")
    require(settings[KC + "ssl-bundle"] != server_bundle, KC + "ssl-bundle")
    attrs = [settings.get(KC + name + "-attribute") for name in ("tenant", "actor", "scopes")]
    require(len(set(attrs)) == 3, KC + "tenant-attribute")
    path = settings[KC + "secret-file"]
    require(re.fullmatch(r"/[!-~]+", path) and "\\" not in path
            and not {"", ".", ".."}.intersection(path[1:].split("/")), KC + "secret-file")

    realm = settings[KC + "realm"]
    require(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}", realm), KC + "realm")
    suffix = "/realms/" + realm
    require(endpoint(issuer, "issuer")[2].endswith(suffix), "issuer")
    token = endpoint(settings[KC + "token-uri"], KC + "token-uri")
    introspect = endpoint(settings[KC + "introspection-uri"], KC + "introspection-uri")
    users = endpoint(settings[KC + "users-uri"], KC + "users-uri")
    require(suffix + "/" in token[2], KC + "token-uri")
    require(suffix + "/" in introspect[2] and token != introspect, KC + "introspection-uri")
    require(users[2].endswith(suffix + "/users"), KC + "users-uri")

    def number(key, low, high):
        value = settings[key]
        require(re.fullmatch(r"[0-9]{1,6}", value) and low <= int(value) <= high, key)
        return int(value)

    freshness = number("local.freshness-ms", 1, 30000)
    number(KC + "timeout-ms", 1, min(10000, freshness))
    number(KC + "max-bytes", 512, 262144)
