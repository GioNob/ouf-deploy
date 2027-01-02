"""Check a private preparation in memory. Return no deployable grants."""

import hmac
import os
import re
import stat
from pathlib import Path

from tools.analysis_mandate_deploy import profile as mandate
from . import H, ROOT, channels, digest, fields, identifier, load, require
from .selection import UNITS, instant
from .visibility import OPTIONAL, SETTINGS, Refused, combination, exposed

PROFILE = ROOT / "profiles/row-model/profile.json"
LEGACY = {
    "OUF_UDP_IAM_ENABLED", "OUF_ING_IAM_ENABLED",
    "OUF_SEM_REVIEW_BATCH_ENABLED", "OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED",
    "OUF_ING_VERTICAL_ENABLED", "OUF_UDP_MATERIALIZATION_RECOVERY_ENABLED",
    "OUF_GATEWAY_INCLUDE_SOURCE_API", "OUF_GATEWAY_INCLUDE_SOURCE_API_CONVERSATION",
    "OUF_GATEWAY_INCLUDE_SCHEMA_CHANGE", "OUF_GATEWAY_INCLUDE_HANDOFF_OUTCOME_READ",
    "OUF_SEM_ROW_MODEL_ENABLED", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED",
    "OUF_ONB_ROW_MODEL_ENABLED", "OUF_ANALYSIS_ROW_MODEL_ENABLED",
    "OUF_GATEWAY_INCLUDE_ROW_MODEL",
}


# The second client of a role, only while its credentials change.
NEXT = {role: f"OUF_ONB_ROW_MODEL_{role}_NEXT_CLIENT" for role in ("INGESTION", "UDP")}


def switches(matrix):
    return {name for owners in matrix.values() for name in owners.values()
            if name.endswith(("_ENABLED", ".enabled")) or name.startswith("OUF_GATEWAY_INCLUDE_")}


def off(matrix, existing, supplied):
    """Delta for a fresh scope or preservation of exactly reviewed older settings."""
    require(existing.keys() <= LEGACY and supplied.keys() <= switches(matrix), "UNKNOWN_SWITCH")
    delta = {}
    for name in switches(matrix):
        old = existing.get(name, "false")
        require(old in ("true", "false") and supplied.get(name, old) == old, "SWITCH_CHANGE")
        if name not in existing:
            delta[name] = "false"
    actual = existing | delta
    chain = ("OUF_SEM_ROW_MODEL_ENABLED", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED",
             "OUF_ONB_ROW_MODEL_ENABLED", "OUF_ANALYSIS_ROW_MODEL_ENABLED")
    for parent, child in zip(chain, chain[1:]):
        if actual[child] == "true":
            require(actual[parent] == "true", "PARTIAL_ROW")
    return delta


def gateway(settings, batch, bundle, manifest_pin):
    flags = load(PROFILE)["bindings"]["gateway"]
    require(type(batch) is bool and settings.keys() <= set(flags.values())
            and all(value in ("true", "false") for value in settings.values()), "GATEWAY_LITERAL")
    options = {flag for flag, name in flags.items() if settings.get(name) == "true"}
    if batch:
        options.add("--include-analysis-batch-start")
    require("--include-row-model" not in options or batch, "BATCH_SIGNATURE_REQUIRED")
    require("--include-row-model-exchange" not in options or "--include-row-model-v2" in options,
            "EXCHANGE_REQUIRES_V2")
    fields(bundle, "options publicManifestHash privateOnly grant")
    require(type(bundle["options"]) is list and sorted(options) == sorted(bundle["options"])
            and bundle["publicManifestHash"] == digest(manifest_pin)
            and bundle["privateOnly"] is True and bundle["grant"] is False, "GATEWAY_BUNDLE")


def render(profile, candidates, refs, existing, supplied):
    """candidates holds the independently extracted property -> binding matrix."""
    require(H(profile) == "sha256:7d0d6ab537adea72f5b70dd4af41127a38c090e49ae18f8fa05c2a2d5fed34c8",
            "OFF_PROFILE")
    matrix = profile["bindings"]
    require(candidates == matrix, "CANDIDATE_BINDINGS")
    require(refs.keys() == profile["installationRefs"].keys(), "REFERENCE_GROUPS")
    for group, keys in profile["installationRefs"].items():
        rows = refs[group]
        if group == "perHost":
            require(rows.keys() == matrix.keys() | {"vertical", "authorization", "iam"}, "HOSTS")
            rows = rows.values()
        else:
            rows = [rows]
        for row in rows:
            require(row.keys() == set(keys) and all(re.fullmatch("ref:[A-Za-z0-9._/-]+", identifier(v))
                                                    for v in row.values()), "REFERENCE_ONLY")
    require(refs["gateway"]["startKeyVersion"] != refs["semantic"]["csvKeyVersion"], "KEY_REUSE")
    require(all(refs["authorization"][k] != refs["onboarding"][k] for k in
                ("client", "sslBundle", "tokenDirectory")), "PRODUCER_IDENTITY")
    delta = off(matrix, existing, supplied)
    result = {owner: {prop: delta[name] for prop, name in bindings.items() if name in delta}
            for owner, bindings in matrix.items()}
    result["udp"].update(profile["udpCandidate"])
    return result


def parameters(values, catalog_pin, selection, checksums):
    """Compare supplied private parameters with the pins of their respective owners."""
    matrix = load(PROFILE)["bindings"]
    required = {v for row in matrix.values() for v in row.values()} - switches(matrix)
    require(required - {*OPTIONAL, *NEXT.values()} <= values.keys() <= required, "PARAMETERS")
    for name, value in values.items():
        if name in OPTIONAL or name in NEXT.values() and value == "":
            continue
        identifier(value)
        if name.endswith(("_URL", "_URI", "_ENDPOINT")):
            mandate.origin(value, name, "")
        if name.endswith("_ISSUER"):
            mandate.origin(value, name, "" if "/" in value[8:] else None)
        if name.endswith(("_FILE", "_PATH", ".directory", "-directory", "-decision-path")):
            require(re.fullmatch(mandate.FILE_BINDING, value)
                    and all(p not in ("", ".", "..") for p in value[1:].split("/")), "BIND_PATH")
        if name.endswith((".poll-ms", ".max-partition-bytes", "_POLL_MS")):
            require(re.fullmatch("[1-9][0-9]*", value) and int(value) < 2**63, "LIMIT")
    ing = "ouf.ingestion.mapping-bundle."
    require(values[ing + "onboarding-decision-path"] == "/api/internal/v1/onboarding/ingestion-decision"
            and values[ing + "authorization-decision-path"] == "/api/internal/v1/authorization/ingestion-decision"
            and len({values[ing + k] for k in ("directory", "authority-directory", "token-directory")}) == 3
            and digest(values[ing + "client-certificate-sha256"]) !=
            digest(values[ing + "gateway-certificate-sha256"]), "INGESTION_BINDINGS")
    require(values["SPRING_FLYWAY_LOCATIONS"] == load(PROFILE)["udpCandidate"]["SPRING_FLYWAY_LOCATIONS"]
            and values["OUF_ONB_ROW_MODEL_V2_UNITS_HASH"] == selection[UNITS + "_HASH"], "BINDING_PIN")
    require(values["OUF_UDP_ONBOARDING_WORKLOAD"] == values[ing + "withdrawal-client"]
            == values["OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT"]
            == values["OUF_ONB_ROW_MODEL_WORKLOAD_CLIENT"], "WORKLOAD")
    readers = {role: [values[f"OUF_ONB_ROW_MODEL_{role}_CLIENT"], *filter(None, [values.get(second)])]
               for role, second in NEXT.items()}
    clients = [values[f"OUF_UDP_{k}_WORKLOAD"] for k in ("ONBOARDING", "AUTHORIZATION")]
    clients += [values["OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT"], *readers["INGESTION"], *readers["UDP"]]
    # UDP and Onboarding refuse the same client in two roles.
    require(len(set(clients)) == len(clients) and values["OUF_UDP_INGESTION_WORKLOAD"] in readers["INGESTION"]
            and values["ouf.udp.mapping-reader"] in readers["UDP"], "WORKLOAD")
    require(values["OUF_SEM_ROW_MODEL_TENANT"] == values["ouf.ingestion.activation.tenant-id"]
            == values["OUF_UDP_TENANT_ID"] == values["OUF_ONB_ROW_MODEL_WORKLOAD_TENANT"]
            and values["OUF_SEM_ROW_MODEL_CLIENT_ID"] == values["OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT"], "IAM_BINDING")
    require(values["OUF_SEM_ROW_MODEL_CATALOG_HASH"] ==
            values["OUF_ANALYSIS_TABLE_CATALOG_HASH"] == digest(catalog_pin)
            and all(values[k] == selection[k] for k in (UNITS, UNITS + "_HASH")), "PIN")
    require(checksums and len(checksums) == len(set(checksums))
            and all(digest(s) for s in checksums)
            and values["ouf.ingestion.mapping-bundle.publication-checksums"].split(",") == checksums,
            "PUBLICATION_CHECKSUM")


def open_data(installation):
    """Optional open-data section shared with the private site profile."""
    if "openData" not in installation:
        return {}
    from tools.site_profile.schema import Invalid, open_data_settings
    try:
        return {"openData": open_data_settings(installation["openData"])}
    except Invalid as exc:
        raise Refused(str(exc)) from None


def visibility(effective, values):
    """The prepared settings as the modules would receive them. Switches outside the matrix stay off."""
    known = effective | values
    require(not combination({name: known.get(name, default) for name, default in load(SETTINGS).items()}),
            "VISIBILITY_SETTINGS")


def csv_mounts(mounts, replicas, version, start_key, start_path):
    """Use only with local synthetic files or an isolated mount verifier."""
    require(mounts and set(mounts) == set(replicas) and len(replicas) == len(mounts)
            and identifier(version) != identifier(start_key), "CSV_COVERAGE")
    previous = None
    start_path = Path(start_path)
    require(start_path.is_absolute() and start_path.is_file() and not start_path.is_symlink(), "START_FILE")
    with start_path.open("rb") as stream:
        start_material = stream.read(33)
    require(start_material, "START_FILE")
    for mount in mounts.values():
        fields(mount, "version readOnly path")
        require(mount["version"] == version and mount["readOnly"] is True, "CSV_MOUNT")
        path = Path(mount["path"])
        require(path.is_absolute() and not any(p.is_symlink() or
                getattr(p, "is_junction", lambda: False)() for p in (path, *path.parents)), "CSV_LINK")
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 32, "CSV_FILE")
        with path.open("rb") as stream:
            require(os.path.samestat(info, os.fstat(stream.fileno())), "CSV_RACE")
            data = stream.read(33)
        require(len(data) == 32 and (previous is None or hmac.compare_digest(previous, data)), "CSV_KEY")
        require(not hmac.compare_digest(data, start_material), "START_REUSE")
        previous = data


def flyway(captures, replicas):
    expected = load(PROFILE)["udpCandidate"]
    require(replicas and len(set(replicas)) == len(replicas) and set(replicas) == captures.keys(), "UDP_REPLICAS")
    for phases in captures.values():
        fields(phases, "start restart")
        for capture in phases.values():
            fields(capture, "environment history view")
            require(capture["environment"] == expected
                    and capture["history"][-2:] == ["48|188485382", "49|989364107"]
                    and capture["view"] == "ouf_udp.lot_control_ready", "FLYWAY_V49")


def control(routes, identities, values, tenant, source, origin, visibility=False):
    """RowControlGateway route file plus independently pinned IAM/TLS observations.

    The file holds the channels of one API source, or the template that every approved CSV uses.
    """
    fields(routes, "routes")
    mandate.origin(origin, "privateGateway")
    rows = routes["routes"]
    require(type(rows) is list and rows, "CONTROL_COVERAGE")
    scope = rows[0].get("sourceId")
    require(scope in (source, channels.TEMPLATE), "CONTROL_BINDING")
    template = scope == channels.TEMPLATE
    known = channels.catalogue(scope)
    present, unique = {}, {}
    for route in rows:
        path = route["url"].removeprefix(origin)
        require(path in known and path not in present and route["url"] == origin + path, "CONTROL_ROUTE")
        channel = present[path] = known[path]
        negotiated = {"exchangeUrl"} & route.keys() if channel["operation"] in ("CHECK", "PREFLIGHT") else set()
        require(route.keys() == channel["fields"] | negotiated, "JSON_FIELDS")
        for name in negotiated:
            require(route[name].endswith(path), "CONTROL_BINDING")
            mandate.origin(route[name].removesuffix(path), name)
        token = route["tokenFile"]
        require(all(route[k] == channel[k] for k in ("operation", "producer", "recipient", "scope"))
                and route["tenant"] == tenant and route["sourceId"] == scope
                and route.get("lookupUrl", route["url"] + "/lookup") == route["url"] + "/lookup"
                and re.fullmatch(mandate.FILE_BINDING, token) and all(x not in ("", ".", "..")
                    for x in token[1:].split("/")), "CONTROL_BINDING")
        if channel["operation"] == "PREFLIGHT":
            digest(route["gatewayCertificateSha256"])
            identifier(route["fetchScope"])
            if not template:
                instant(route["policyUntil"])
        identity = identities[route["scope"]]
        fields(identity, "client certificate boundCertificate sslBundle tokenFile issuer audience tenant sourceId scope")
        producer, recipient = route["producer"], route["recipient"]
        prefix = "OUF_UDP_" if recipient == "UDP" else "OUF_ING_"
        require(identity["client"] == route["clientId"] == values["OUF_UDP_" + producer + "_WORKLOAD"]
                and digest(identity["certificate"]) == identity["boundCertificate"]
                and identity["issuer"] == values[prefix + "IAM_ISSUER"]
                and identity["audience"] == values[prefix + "IAM_AUDIENCE"]
                and all(identity[k] == route[k] for k in ("sslBundle", "tokenFile", "tenant", "sourceId", "scope")),
                "CERTIFICATE_CLIENT")
        for k in ("sslBundle", "certificate", "tokenFile"):
            key = (k, identifier(identity[k]))
            # The template has one TLS identity for each producer, an API source also one for each recipient.
            owner = route["scope"] if k == "tokenFile" else producer if template else (producer, recipient)
            require(unique.setdefault(key, owner) == owner, "CONTROL_REUSE")
    require(channels.required(known, scope, present, visibility) <= present.keys()
            and identities.keys() == {row["scope"] for row in present.values()}, "CONTROL_COVERAGE")


def recovery(session, origin):
    fields(session, "trusted origin cookie header cookieHash headerHash")
    mandate.origin(origin, "trustedOrigin")
    config = load(PROFILE)["semanticRecovery"]
    require(session["trusted"] is True and session["origin"] == origin
            and session["cookie"] == config["cookie"] and session["header"] == config["header"]
            and digest(session["cookieHash"]) == session["headerHash"], "SEMANTIC_CSRF")


def csv_before_page(rows, replicas, version, start_key):
    require(rows.keys() == set(replicas) and replicas and len(replicas) == len(set(replicas))
            and version != start_key, "CSV_COVERAGE")
    for row in rows.values():
        fields(row, "version readOnly checkedBeforeFirstPage sameMaterial separateFromStart")
        require(row["version"] == version and all(row[k] is True for k in row if k != "version"), "CSV_KEY")


def packaged(bundle, channels, *, open_data=None):
    routes = [r["body"] for r in bundle["resources"] if r["kind"] == "routes"]
    require(len(channels) >= 16, "CHANNELS")
    for row in channels[:16]:
        exposed(routes, row)
    public = [r["body"] for r in bundle["resources"] if r["kind"] == "routes"
              and (r.get("id") == "public-open-data" or r["body"].get("name") == "public-open-data")]
    if not open_data or not open_data["switches"]["gateway"]:
        opened = [r for r in routes if r.get("name") == "public-open-data"
                  or "open-data" in r.get("uri", "").split("/")]
        if public or opened:
            raise Refused("GATEWAY_BUNDLE_WITH_OPEN_DATA: openData.switches.gateway")
    else:
        extra = [row for row in channels
                 if "open-data" in row["uri"].split("/") or row["uri"].endswith("/families")]
        require(len(extra) == 3, "OPEN_DATA_CHANNELS")
        for row in extra:
            exposed(routes, row)
        if len(public) != 1 or public[0].get("uri") != open_data["path"] + "/*":
            raise Refused("openData.path — usare una sola rotta public-open-data con path seguito da /*")
        route = public[0]
        if route.get("labels", {}).get("ouf-file-stem") != open_data["fileStem"]:
            raise Refused("openData.fileStem — allineare ouf-file-stem nel bundle")
        if not any(isinstance(v, list) and len(v) == 3 and v[:2] == ["uri", "~~"]
                   and isinstance(v[2], str) and v[2].startswith("^" + open_data["path"] + "/")
                   for v in route.get("vars", [])):
            raise Refused("openData.path — allineare il prefisso del filtro URI nel bundle")
