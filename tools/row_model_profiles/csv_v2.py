"""Preflight of independent, normalized CSV v2 exports. No site I/O."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import re
from urllib.parse import urlsplit

from . import H, ROOT, load
from .selection import TRIPLE, instant

PROFILE = ROOT / "profiles/row-model/csv-v2.json"
if __package__ == "row_model_profiles":
    from module_release.contract import digest as release_digest
    from module_release.frame_spec import SpecHeld, directory_mount, disjoint, path
    if Path(__file__).with_name("local.py").is_file():  # Isolated A2 library
        from . import local
        PROFILE = Path(__file__).with_name("csv-v2.json")
    else:  # Source checkout with tools/ on sys.path
        from analysis_mandate_deploy import local
else:
    from tools.analysis_mandate_deploy import local
    from tools.module_release.contract import digest as release_digest
    from tools.module_release.frame_spec import SpecHeld, directory_mount, disjoint, path

AUTH_PREFIX, MCP_PREFIX, RUN_ENV = local.AUTH_PREFIX, local.MCP_PREFIX, local.RUN_ENV
PIN = "sha256:80673ddd8bd13b84220ae8602f52605e6bf3b5c6f823010640d8a0507b6b1306"
FORWARD = ("activate", "direct")
INVERSE = ("rollback", "restore")
PHASES = ("install", *FORWARD, *INVERSE)
A2_MODULES = ("onboarding", "ingestion", "udp", "mcp")
ROLES = ("mcp", "semantic", "onboarding", "authorization", "ingestion", "udp")
O = "OUF_ONB_ROW_MODEL_"
I = "ouf.ingestion.mapping-bundle."


PRIVATE = {"MCP_GATEWAY_PRIVATE_" + key for key in ("ENDPOINT", "CA_FILE", "CERT_FILE", "KEY_FILE")}
LISTENER = {"rowModelEnabled", "rowModelV2Enabled"}
LIVE_CATALOG = {"semantic": "ouf.semantic.row-model.live-catalog",
                "mcp": "OUF_ANALYSIS_CSV_MISSING_TERMS_ENABLED"}
COLUMN_ACCESS = "ouf.onboarding.row-model.csv-column-access-v1"
SWITCH_GROUPS = {
    "liveCatalog": LIVE_CATALOG,
    "localKey": {
        # OUF_GATEWAY_INCLUDE_ROW_MODEL_V2 is already mandatory in the pinned profile.
        "gateway": "--csv-local-key",
        "udp": "ouf.udp.deferred-visibility.csv-local-key-enabled",
        "ingestion": I + "csv-local-key-enabled",
        "semantic": "ouf.semantic.row-model.csv-local-key-enabled",
        "onboarding": "ouf.onboarding.row-model.csv-local-key-enabled",
        "mcp": "OUF_ANALYSIS_CSV_LOCAL_KEY_ENABLED",
    },
    "columnAccess": {"onboarding": COLUMN_ACCESS},
}


class Mismatch(ValueError):
    """Only trusted property names may leave the preflight."""


def check(ok, name):
    if not ok:
        raise Mismatch(name)


def closed(actual, keys, prefix):
    check(type(actual) is dict, prefix)
    for key in keys:
        check(key in actual, prefix + "." + key)
    check(actual.keys() == set(keys), prefix)


def host(value, synthetic):
    return bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", value)
                or synthetic and re.fullmatch(r"<[a-z0-9-]+>", value))


def url(value, synthetic, origin=False):
    parsed = urlsplit(value)
    return (parsed.scheme == "https" and host(parsed.hostname or "", synthetic)
            and parsed.username is None and parsed.port != 0 and not parsed.query and not parsed.fragment
            and not set(parsed.path.split("/")) & {".", ".."} and not (origin and parsed.path))


def upload_network(value, synthetic):
    # ManagedFilePickerPage admits cleartext only for loopback or the
    # explicitly opted-in internal legacy binding.
    parsed = urlsplit(value)
    check(not parsed.username and parsed.port != 0 and not parsed.query and not parsed.fragment, "owners.upload")
    if value.startswith("https://") and url(value, synthetic):
        return "false"
    check(value.startswith("http://"), "owners.upload")
    if parsed.hostname in ("localhost", "127.0.0.1"):
        return "false"
    check(parsed.netloc == "ouf-apisix:9080", "owners.upload")
    return "true"


def references(values, synthetic, *, use_local=False):
    keys = "tenant issuer oidc audience installation thsClient ths publicGateway host exchange batch listen manifest picker upload"
    if not use_local:
        keys += " rights"
    keys += " onboardingBundle authorizationBundle csvEnvironment csvPartition semanticOrigin"
    peers = "ingestionPeer csvGatewayPeer udpGatewayPeer stateLeaf authorizationPeer onboardingPeer relayLeaf".split()
    leaves = [role + "Leaf" for role in ROLES]
    closed(values, [*keys.split(), *ROLES, *leaves, *peers], "owners")
    for key, value in values.items():
        name = "owners." + key
        if key == "tenant":
            # PeriodicPreflight measures Java UTF-16 code units. No normalization.
            check(type(value) is str and re.fullmatch(r"[^\s\x00-\x1f\x7f]+", value)
                  and len(value.encode("utf-16-le", "surrogatepass")) <= 512, name)
            continue
        check(type(value) is str and re.fullmatch(r"[^\s\\?#@]+", value), name)
        try:
            if key in ("publicGateway", "host", "exchange"):
                check(host(value, synthetic), name)
            elif key == "upload":
                upload_network(value, synthetic)
            elif key in ("issuer", "oidc", "ths", "batch", "rights", "picker", "semanticOrigin"):
                check(url(value, synthetic, key in ("ths", "batch", "semanticOrigin")), name)
            elif key == "listen":
                hostname, _, port = value.rpartition(":")
                check(host(hostname, synthetic) and 0 < int(port) <= 65535, name)
            elif key in leaves + peers + ["manifest"]:
                check(re.fullmatch("[0-9a-f]{64}", value), name)
            else:
                check(re.fullmatch(r"[A-Za-z0-9._:-]+", value), name)
        except ValueError:
            raise Mismatch(name) from None
    for group in (ROLES, leaves, ("authorizationPeer", "csvGatewayPeer"),
                  ("ingestionLeaf", "ingestionPeer"), ("mcpLeaf", "relayLeaf"),
                  ("host", "exchange", "publicGateway")):
        seen = set()
        for key in group:
            check(values[key].lower() not in seen, "owners." + key)
            seen.add(values[key].lower())
    check(values["onboardingBundle"] != values["authorizationBundle"], "owners.authorizationBundle")
    origin = "https://" + values["host"]
    return dict(values, origin=origin, publicOrigin="https://" + values["publicGateway"],
                exchangeOrigin="https://" + values["exchange"],
                execute="https://" + values["publicGateway"] + "/internal/capabilities/v1/execute")


def routes(profile, observed, delegated, scopes, refs):
    matrix = profile["routes"]
    human = profile["delegatedScopes"]
    closed(delegated, ("caller", "gateway", "receiver"), "delegatedScopes")
    closed(observed, ("caller", "gateway", "receiver"), "routes")
    expected = {"human": set(human.values())}
    for side, rows in observed.items():
        check(delegated[side] == human, "delegatedScopes." + side)
        prefix = "routes." + side
        closed(rows, matrix, prefix)
        for key, route in matrix.items():
            name = prefix + "." + key
            row = rows[key]
            check(type(row) is list and len(row) == len(route), name)
            for column, actual, want in zip(("caller", "receiver", "method", "path", "scope", "host"), row, route):
                if column == "host":
                    want = refs[want[1:]]
                check(actual == want, name + "." + column)
    for caller, _, _, _, scope, *_ in matrix.values():
        if scope:
            for role in caller.split("-or-"):
                expected.setdefault(role, set()).add(scope)
    closed(scopes, expected, "scopes")
    for role, required in expected.items():
        check(scopes[role] == sorted(required), "scopes." + role)


def validate_value(name, value, rule, refs, matrix, now, synthetic):
    if rule == "@tenant":
        check(value == refs["tenant"], name)
        return
    check(type(value) is str and re.fullmatch(r"[^\s\\?#@]+", value), name)
    kind, _, key = rule.partition(":")
    try:
        if rule.startswith("@"):
            valid = value == refs[rule[1:]]
        elif rule == "pickerNetwork":
            valid = value == upload_network(refs["upload"], synthetic)
        elif kind == "pin":
            valid = value == "sha256:" + refs[key]
        elif kind == "public":
            valid = value == refs["publicOrigin"] + matrix[key][3]
        elif kind in ("route", "path"):
            valid = value == (refs["origin"] if kind == "route" else "") + matrix[key][3]
        elif rule in ("rw", "dirRo", "file"):
            valid = path(value)
        elif rule == "triple":
            valid = value.split(",") == TRIPLE
        elif rule == "instant":
            since = instant(value)
            valid = "T" in value and (now is None or since <= now)
        elif rule == "url":
            valid = url(value, synthetic)
        elif rule == "host":
            valid = host(value, synthetic)
        elif rule in ("positive", "port"):
            valid = value.isdecimal() and 0 < int(value) <= (65535 if rule == "port" else 2**31 - 1)
        elif rule == "scope":
            valid = re.fullmatch(r"[a-z][a-z0-9.-]+", value) and value not in {r[4] for r in matrix.values()}
        elif rule == "envName":
            valid = re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", value)
        elif rule == "id":
            valid = re.fullmatch(r"[A-Za-z0-9_.:-]+", value)
        else:
            valid = value == rule
        check(valid, name)
    except (SpecHeld, ValueError, OverflowError):
        raise Mismatch(name) from None


def volumes(values, declared, matrix, credentials, scopes, refs):
    counts = {"ingestion": 4, "onboarding": 2, "udp": 1}
    closed(declared, counts, "directories")
    closed(credentials, ("ingestion", "udp", "onboarding", "authorization"), "credentials")
    sources = []
    for module, rows in declared.items():
        name = "directories." + module
        check(type(rows) is list and len(rows) == counts[module], name)
        targets = {}
        for row in rows:
            try:
                # The actual site roots and private exclusions are checked again by A2.
                policy = dict(bindRoots=[row["root"]], journal="/opt/ouf-a2/journal",
                              inbox="/opt/ouf-a2/inbox", dockerSocket="/run/docker.sock")
                directory_mount(row, policy)
                source, target = path(row["source"]), path(row["target"])
                check(disjoint(source, sources) and disjoint(target, targets), name)
                sources.append(source)
                targets[target] = row["mode"]
            except (KeyError, TypeError, SpecHeld):
                raise Mismatch(name) from None
        props = values[module]
        roles = ("onboarding", "authorization") if module == "onboarding" else (module,)
        used_csv = set()
        api_roots = []
        for role in roles:
            label = "credentials." + role
            account = credentials[role]
            closed(account, ("apiDirectory", "csvDirectory", "client", "tokens"), label)
            try:
                api, csv = path(account["apiDirectory"]), path(account["csvDirectory"])
            except (SpecHeld, TypeError):
                raise Mismatch(label) from None
            check(account["client"] == refs[role], label + ".client")
            check(targets.get(csv) == "dirRo" and csv not in used_csv
                  and disjoint(api, [csv]), label + ".csvDirectory")
            used_csv.add(csv)
            api_roots.append(api)
            # One file per OAuth scope. The closed projection deliberately
            # has no source claim, even an empty or null one.
            check(account["tokens"] == [dict(scope=s, file=str(csv / s)) for s in scopes[role]],
                  label + ".tokens")
            if role == "ingestion":
                check(api == path(props[I + "token-directory"]), I + "token-directory")
                check(csv == path(props[I + "csv-token-directory"]), I + "csv-token-directory")
            elif role == "udp":
                check(api == path(props["OUF_UDP_EXECUTION_TOKEN_FILE"]).parent, "OUF_UDP_EXECUTION_TOKEN_FILE")
                key = "ouf.udp.execution.csv-token-directory"
                check(csv == path(props[key]), key)
        check(all(disjoint(root, used_csv) for root in api_roots), "credentials." + module)
        if module == "ingestion":
            used = set()
            for field, mode in (("directory", "rw"), ("authority-directory", "rw"), ("token-directory", "dirRo")):
                target = path(props[I + field])
                check(target not in used and targets.get(target) == mode, I + field)
                used.add(target)
            key = "ouf.ingestion.activation.token-file"
            token_dir = path(props[I + "token-directory"])
            check(path(props[key]) == token_dir / matrix["publication"][4], key)
        elif module == "onboarding":
            key = "ouf.onboarding.object-store.token-file"
            check(disjoint(path(props[key]), used_csv), key)
            for route in ("catalog", "assess"):
                key = O + route.upper() + "_TOKEN_FILE"
                token = path(props[key])
                check(token.parent == path(credentials[module]["csvDirectory"]) and token.name == matrix[route][4], key)


def control_routes(export, profile, refs, now):
    """Match the closed 125o document to the independent Gateway and IAM exports."""
    name = "OUF_ONB_ROW_CONTROL_ROUTES_FILE"
    control = export["rowControlRoutes"]
    check(isinstance(control, dict) and control.keys() == {"path", "document"}
          and control["path"] == export["properties"]["onboarding"][name], name)
    doc = control["document"]
    check(isinstance(doc, dict) and doc.keys() == {"routes"} and isinstance(doc["routes"], list), name)
    matrix = profile["routes"]
    operations = profile["rowControlOperations"]
    routes_by_path = {refs["origin"] + matrix[k][3]: k for k in operations}
    required = set(operations) - set(profile["apiOnly"])
    seen = set()
    for row in doc["routes"]:
        check(isinstance(row, dict) and all(isinstance(v, str) and re.fullmatch(r"\S+", v)
                                            for v in row.values()), name)
        key = routes_by_path.get(row.get("url"))
        source = row.get("sourceId")
        check(key and source and (source == "$CSV" or not source.startswith("$")), name)
        check((source, key) not in seen, name)
        seen.add((source, key))
        role, recipient, _, route, scope = matrix[key]
        account = export["credentials"][role]
        expected = dict(tenant=refs["tenant"], sourceId=source, producer=role.upper(),
                        recipient="INGESTION_RUNTIME" if recipient == "ingestion" else "UDP",
                        operation=operations[key], url=refs["origin"] + route, clientId=refs[role],
                        sslBundle=refs[role + "Bundle"], scope=scope)
        if source == "$CSV":
            check(key in required, name)
            expected["tokenFile"] = str(path(account["csvDirectory"]) / scope)
        else:
            # Explicit API rows cannot consume a renewable CSV credential.
            try:
                check(path(account["apiDirectory"]) in path(row.get("tokenFile")).parents, name)
            except SpecHeld:
                raise Mismatch(name) from None
            expected["tokenFile"] = row["tokenFile"]
        if key + "-lookup" in matrix:
            expected["lookupUrl"] = refs["origin"] + matrix[key + "-lookup"][3]
        if operations[key] == "PREFLIGHT":
            until = row.get("policyUntil", "")
            try:
                check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", until), name)
                expiry = instant(until)
                check(now is None or expiry > now, name)
            except ValueError:
                raise Mismatch(name) from None
            expected.update(gatewayCertificateSha256="sha256:" + refs["ingestionPeer"],
                            fetchScope=profile["grantCapabilities"]["content"], policyUntil=until)
        check(row == expected, name)
    check({key for source, key in seen if source == "$CSV"} == required, name)


def credential_files(export, matrix, modules):
    """Compare validated file references only, without opening site material."""
    channels = {}

    def bind(filename, channel, name):
        check(channels.setdefault(filename, channel) == channel, name)

    # Includes the catalog and assessment files checked against their CSV roots.
    for role, account in export["credentials"].items():
        for token in account["tokens"]:
            bind(token["file"], token["scope"], "credentials." + role + ".tokens")
    props = export["properties"]
    for module, key, route in (
        ("ingestion", "ouf.ingestion.activation.token-file", "publication"),
        ("udp", "OUF_UDP_EXECUTION_TOKEN_FILE", "publication"),
        ("onboarding", "ouf.onboarding.object-store.token-file", "content-own"),
    ):
        bind(props[module][key], matrix[route][4], key)
    for row in export["rowControlRoutes"]["document"]["routes"]:
        bind(row["tokenFile"], row["scope"], "OUF_ONB_ROW_CONTROL_ROUTES_FILE")

    iam = AUTH_PREFIX + local.KC + "secret-file"
    if iam in props["onboarding"]:
        # Include non-credential documents (notably the routes file) and
        # directory targets, even when no token currently occupies them.
        reserved = {fields[key] for module, fields in props.items() for key in fields
                    if modules[module][key][1] in ("file", "dirRo", "rw")}
        reserved.update(account[key] for account in export["credentials"].values()
                        for key in ("apiDirectory", "csvDirectory"))
        check(props["onboarding"][iam] not in reserved, iam)

    # Private keys and client secrets have a dedicated purpose, not an OAuth scope.
    for module, fields in props.items():
        for key in sorted(fields):
            if key.endswith(("_KEY_FILE", "_SECRET_FILE", ".key-file", ".secret-file")):
                bind(fields[key], (module, key), key)


def changes(before, after):
    return [{"name": key, "before": before.get(key), "after": after.get(key)}
            for key in sorted(before.keys() | after.keys()) if before.get(key) != after.get(key)]


def installation_options(export, modules, refs, use_local):
    # Extend only the freshly loaded contract. Each selected group is indivisible.
    for selector, switches in SWITCH_GROUPS.items():
        if export.get(selector, False):
            for module, key in switches.items():
                modules[module][key] = ("switch", "true")
    if not use_local:
        return
    modules["gateway"].update({
        "--analysis-batch-contract": ("activate", local.V3),
        "contract": ("activate", local.V3),
        "localClock.mode": ("activate", local.CLOCK["mode"]),
        "localClock.maxErrorMs": ("activate", str(local.CLOCK["maxErrorMs"])),
    })
    bindings = modules["onboarding"]
    for key in local.EXTERNAL:
        del bindings[AUTH_PREFIX + key]
    bindings[AUTH_PREFIX + "mode"] = ("activate", "LOCAL")
    auth = export["properties"]["onboarding"]
    check(type(auth) is dict, "onboarding")
    fields = local.REQUIRED | {key for key in local.OPTIONAL if AUTH_PREFIX + key in auth}
    settings = {key: auth.get(AUTH_PREFIX + key) for key in fields}
    try:
        local.validate(settings, issuer=refs["issuer"], workload=refs["mcp"], ths=refs["thsClient"],
                       installation=refs["installation"], server_bundle=auth.get("server.ssl.bundle"))
    except ValueError as exc:
        raise Mismatch(AUTH_PREFIX + str(exc)) from None
    check(settings["local.tenant"] == refs["tenant"], AUTH_PREFIX + "local.tenant")
    for key in sorted(fields):
        bindings[AUTH_PREFIX + key] = ("activate", "validatedLocal")


def mcp_plan(before, replicas):
    """Only the RUN and batch entries of each replica's ENV belong in this export."""
    def staged(reason):
        return {"phases": ["install", "activate"], "reason": reason}

    if replicas is None:
        return staged("MCP_REPLICA_INPUT_EMPTY")
    closed(replicas, ("expected", "observed"), "mcpReplicas")
    expected, observed = replicas["expected"], replicas["observed"]
    check(type(expected) is list and all(type(k) is str and k.strip() for k in expected)
          and type(observed) is dict, "mcpReplicas")
    if not expected or len(expected) != len(observed) or set(expected) != observed.keys():
        return staged("MCP_REPLICA_COVERAGE")
    if before.get(RUN_ENV) != "false":
        return staged("MCP_RUN_NOT_DISABLED")
    for entries in observed.values():
        check(type(entries) is list and all(type(e) is str and (
            e.partition("=")[0] == RUN_ENV or e.startswith(MCP_PREFIX)) for e in entries), "mcpReplicas")
        if any(e.startswith(MCP_PREFIX) for e in entries):
            return staged("MCP_BATCH_ENV_PRESENT")
        if entries != [RUN_ENV + "=false"]:
            return staged("MCP_RUN_NOT_DISABLED")
    return {"phases": ["direct"]}


def udp_replicas(replicas, reader):
    """Every UDP instance must hide or show the same lots, the one answering the search included.

    An instance without the reader, or with another one, hides the CSV data
    without any error. Never name the instance in the refusal.
    """
    name = "udpReplicas"
    closed(replicas, ("expected", "search", "mappingReader"), name)
    expected, search, observed = (replicas[k] for k in ("expected", "search", "mappingReader"))
    check(type(expected) is list and expected and all(type(k) is str and k.strip() for k in expected)
          and len(set(expected)) == len(expected) and type(search) is str and search in expected
          and type(observed) is dict and observed.keys() == set(expected), name)
    for value in observed.values():
        check(value == reader, "ouf.udp.mapping-reader")


def prepare(export, *, now=None, synthetic=False, admit=True):
    """Produce property deltas. Only pre_apply can admit a phase.

    admit=False rebuilds the same plan without consulting the clock. Use it
    only for an already approved export, an inverse or a retained state.

    With direct=true, mcpReplicas.expected lists the replica IDs and
    mcpReplicas.observed maps each ID to the RUN and batch ENV entries,
    retaining duplicates. Never supply the entire process environment.
    Check mcpPlan before proposing direct or its exact inverse restore.
    The ordinary rollback always ends at the installed, disabled baseline.

    udpReplicas.expected lists all UDP instances, search names the one which
    answers the chatbot and mappingReader gives the value proposed for each.
    """
    profile = load(PROFILE)
    check(H(profile) == PIN, "profile")
    check(type(export) is dict, "export")
    keys = ("contract owners properties before directories routes delegatedScopes scopes "
            "identities credentials grantCapabilities rowControlRoutes").split()
    direct = export.get("direct", False)
    check(type(direct) is bool, "direct")
    if direct and "mcpReplicas" in export:
        keys.append("mcpReplicas")
    optional = ("direct", "mandateMode", "udpReplicas", *SWITCH_GROUPS)
    closed(export, keys + [k for k in optional if k in export], "export")
    check(export.get("mandateMode", "EXTERNAL") in ("EXTERNAL", "LOCAL"), "mandateMode")
    for selector in SWITCH_GROUPS:
        check(type(export.get(selector, False)) is bool, selector)
    use_local = export.get("mandateMode") == "LOCAL"
    check(export["contract"] == profile["contract"], "contract")
    matrix = profile["routes"]
    refs = references(export["owners"], synthetic, use_local=use_local)
    for endpoint in ("picker", "upload"):
        check(urlsplit(refs[endpoint]).path == matrix[endpoint][3], "owners." + endpoint)
    routes(profile, export["routes"], export["delegatedScopes"], export["scopes"], refs)
    check(export["grantCapabilities"] == profile["grantCapabilities"], "grantCapabilities.content")
    closed(export["identities"], ROLES, "identities")
    for role, identity in export["identities"].items():
        expected = dict(tenant=refs["tenant"], client=refs[role], issuer=refs["issuer"],
                        audience=refs["audience"], certificate=refs[role + "Leaf"])
        closed(identity, expected, "identities." + role)
        for key, value in expected.items():
            check(identity[key] == value, "identities." + role + "." + key)
    modules = profile["modules"]
    closed(export["properties"], modules, "properties")
    closed(export["before"], modules, "before")
    installation_options(export, modules, refs, use_local)
    if "udpReplicas" in export:
        udp_replicas(export["udpReplicas"], refs["udp"])
    result = {}
    plan = {"modules": result, "pending": profile["pending"]}
    now = (now or datetime.now(timezone.utc)) if admit else None
    for module, bindings in modules.items():
        target = export["properties"][module]
        old = export["before"][module]
        if module == "mcp" and isinstance(target, dict) and PRIVATE.isdisjoint(target):
            bindings = {k: v for k, v in bindings.items() if k not in PRIVATE}
        closed(target, bindings, module)
        check(type(old) is dict, "before." + module)
        # Preserve explicit false values left by rollback without emitting a delta.
        old = old.copy()
        for switches in SWITCH_GROUPS.values():
            key = switches.get(module)
            if key is not None and key not in bindings and key in old:
                check(old[key] == "false", key)
                del old[key]
        check(old.keys() <= bindings.keys(), "before." + module)
        off = {}
        for key, (stage, rule) in bindings.items():
            value = target[key]
            if rule != "validatedLocal":
                validate_value(key, value, rule, refs, matrix, now, synthetic)
            if stage == "inherit":
                check(old.get(key) == value, key)
                off[key] = value
            elif stage == "fixed":
                check(key not in old or old[key] == value, key)
                off[key] = value
            elif stage == "switch":
                check(key not in old or old[key] == "false", key)
                off[key] = "false"
            else:
                check(key not in old, key)
        result[module] = dict(install=changes(old, off), activate=changes(off, target),
                              rollback=changes(target, off))
        if direct:
            if module == "mcp":
                plan["mcpPlan"] = mcp_plan(old, export.get("mcpReplicas"))
                if "reason" in plan["mcpPlan"]:
                    continue
            result[module].update(direct=changes(old, target), restore=changes(target, old))
    gateway = export["properties"]["gateway"]
    delegation = gateway["gateway.delegationKeyEnv"]
    for key, (_, rule) in modules["gateway"].items():
        if rule == "envName" and key != "gateway.delegationKeyEnv":
            check(gateway[key] != delegation, key)
    onboarding = export["properties"]["onboarding"]
    if not use_local:
        check(onboarding["server.ssl.bundle"] != onboarding[AUTH_PREFIX + "rights-ssl-bundle"], "server.ssl.bundle")
    # Public pre-practice reads and API controls have their own credentials.
    csv_scopes = {role: sorted({row[4] for key, row in matrix.items()
                               if role in row[0].split("-or-") and key not in profile["apiOnly"]
                               and row[-1] != "@publicGateway"})
                  for role in ("onboarding", "authorization", "ingestion", "udp")}
    volumes(export["properties"], export["directories"], matrix, export["credentials"], csv_scopes, refs)
    control_routes(export, profile, refs, now)
    credential_files(export, matrix, modules)
    return plan


def plan_phase(export, phase, *, now=None, admit):
    """Return the plan only when all six modules can take this phase together."""
    check(phase in PHASES, "phase")
    if phase in ("direct", "restore"):
        check(type(export) is dict and export.get("direct") is True, "phase")
    result = prepare(export, now=now, admit=admit)
    if any(phase not in phases for phases in result["modules"].values()):
        raise Mismatch(result["mcpPlan"]["reason"])
    # Approved fragments and inverses stay reproducible without this inventory.
    check(not admit or phase not in FORWARD or "udpReplicas" in export, "udpReplicas")
    return result


def compare(export, phase, proposed, *, now=None):
    """Recompute and compare all six proposals without granting execution."""
    result = plan_phase(export, phase, now=now, admit=phase not in INVERSE)
    closed(proposed, result["modules"], "delta")
    for module, phases in result["modules"].items():
        rows = proposed[module]
        check(type(rows) is list, "delta." + module)
        for index, expected in enumerate(phases[phase]):
            check(index < len(rows) and rows[index] == expected, expected["name"])
        check(len(rows) == len(phases[phase]), "delta." + module)
    return result


def pre_apply(export, phase, proposed, *, now=None):
    """Validate all six candidate projections together, before handing any to an executor."""
    result = compare(export, phase, proposed, now=now)
    check_admission(result, phase)
    return deepcopy(proposed)


def check_admission(plan, phase):
    if phase in FORWARD and plan["pending"]:
        raise Mismatch(next(iter(plan["pending"])))


def offline(args):
    try:
        data = load(args.path)
        if args.mode == "csv-example":
            result = prepare(data, synthetic=True)
            if "reason" in result.get("mcpPlan", {}):
                print("MCP / install + activate / " + result["mcpPlan"]["reason"])
            for name in result["pending"]:
                print("DA CONFERMARE / " + name)
        else:
            closed(data, ("export", "phase", "proposed"), "request")
            pre_apply(data["export"], data["phase"], data["proposed"])
    except Mismatch as exc:
        raise SystemExit("HELD / " + str(exc)) from None


def gateway_delivery(rows):
    # The listener consumes JSON. Build/CI switches remain textual.
    def native(key, value):
        if key == "localClock.maxErrorMs":
            check(value in (None, str(local.CLOCK["maxErrorMs"])), key)
            return None if value is None else int(value)
        check(value in (None, "true", "false"), "gateway.listener")
        return None if value is None else value == "true"

    return [dict(row, before=native(row["name"], row["before"]), after=native(row["name"], row["after"]))
            if row["name"] in LISTENER or row["name"] == "localClock.maxErrorMs" else row for row in rows]


def environment(key):
    """Spring canonical property to environment, with explicit YAML overrides."""
    if key == COLUMN_ACCESS:
        return O + "CSV_COLUMN_ACCESS_V1"
    if key == "ouf.onboarding.row-control.csv-gateway-cert-sha256":
        return "OUF_ONB_ROW_CONTROL_CSV_GATEWAY_CERT_SHA256"
    if key == "OUF_ONB_ROW_MODEL_ISSUER_PUBLIC_KEY":
        return "OUF_ONBOARDING_ROWMODEL_ISSUERPUBLICKEY"
    if key == "ouf.ingestion.activation.token-file":
        return "OUF_INGESTION_ACTIVATION_TOKEN_FILE"
    return key.replace("-", "").replace(".", "_").upper()


def projection(export, plans, module, phase):
    """Derive A2 inputs from the validated six-module plan."""
    check(module in A2_MODULES, "module")
    rows = [dict(row, name=environment(row["name"])) for row in plans[module][phase]]
    directories = export["directories"].get(module, [])
    delta = {"env": rows, "directories": directories}
    # Freeze the entire projected ENV subset, including inherited switches
    # and absent M8 settings. A2 compares this again against the real CREATE.
    projected = {environment(k): v for k, v in export["properties"][module].items()}
    if phase not in FORWARD:
        inverse = phase if phase in INVERSE else "rollback"
        for row in plans[module][inverse]:
            projected[environment(row["name"])] = row["after"]
    if module == "mcp":
        for key in PRIVATE:
            projected.setdefault(key, None)
    if module == "onboarding" and export.get("mandateMode") == "LOCAL":
        for key in sorted(local.EXTERNAL | local.OPTIONAL):
            projected.setdefault(environment(AUTH_PREFIX + key), None)
    return delta, projected


def fragment(export, plans, module, phase, *, retain=False):
    """The only form of an A2 fragment. The executor rebuilds it and compares.

    "apply" carries the delta of the phase. "retain" states that the result of
    the phase is already in service and carries no delta, so that an image
    update keeps the same values and directories. An empty delta is retained.
    """
    delta, expected = projection(export, plans, module, phase)
    if retain:
        delta["env"] = []
    applied = bool(delta["env"])
    proof = {"phase": phase, "export": H(export), "module": module, "expected": expected,
             "delta": release_digest(delta), "retained": [] if applied else delta["directories"],
             "mode": "apply" if applied else "retain", "source": deepcopy(export)}
    return {"csvV2": proof, **({"configDelta": delta} if applied else {})}


def rebuild(proof):
    """Reproduce an approved fragment from its export alone, at any later time."""
    phase, retain = proof["phase"], proof["mode"] == "retain"
    plan = plan_phase(proof["source"], phase, admit=False)
    if not retain:
        check_admission(plan, phase)
    return fragment(proof["source"], plan["modules"], proof["module"], phase, retain=retain)
