"""Check a private preparation in memory. Return no deployable grants."""

import hmac
import os
import re
import stat
from pathlib import Path

from tools.analysis_mandate_deploy import profile as mandate
from . import H, ROOT, digest, fields, identifier, load, require
from .selection import UNITS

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
    require(H(profile) == "sha256:98c709314c24b4ea8dd1abb0f4ad910d0fbb26c21d7916ed9a860b79a0ec6e9c",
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
    require(values.keys() == required, "PARAMETERS")
    for name, value in values.items():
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
            and values["OUF_UDP_INGESTION_WORKLOAD"] == values["OUF_ONB_ROW_MODEL_INGESTION_CLIENT"]
            and len({values["OUF_UDP_" + k + "_WORKLOAD"] for k in
                     ("ONBOARDING", "AUTHORIZATION", "INGESTION")}) == 3, "WORKLOAD")
    require(values["OUF_SEM_ROW_MODEL_TENANT"] == values["ouf.ingestion.activation.tenant-id"]
            == values["OUF_UDP_TENANT_ID"] == values["OUF_ONB_ROW_MODEL_WORKLOAD_TENANT"]
            and values["OUF_SEM_ROW_MODEL_CLIENT_ID"] == values["OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT"]
            and len({values[f"OUF_ONB_ROW_MODEL_{owner}_CLIENT"]
                     for owner in ("SEMANTIC", "INGESTION", "UDP")}) == 3, "IAM_BINDING")
    require(values["OUF_SEM_ROW_MODEL_CATALOG_HASH"] ==
            values["OUF_ANALYSIS_TABLE_CATALOG_HASH"] == digest(catalog_pin)
            and all(values[k] == selection[k] for k in (UNITS, UNITS + "_HASH")), "PIN")
    require(checksums and len(checksums) == len(set(checksums))
            and all(digest(s) for s in checksums)
            and values["ouf.ingestion.mapping-bundle.publication-checksums"].split(",") == checksums,
            "PUBLICATION_CHECKSUM")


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


def control(routes, identities, values, tenant, source, origin):
    """RowControlGateway route file plus independently pinned IAM/TLS observations."""
    fields(routes, "routes")
    mandate.origin(origin, "privateGateway")
    owners = {"WITHDRAW": "ONBOARDING", "PUBLISH": "ONBOARDING", "MAPPING_READ": "AUTHORIZATION"}
    targets = {"INGESTION_RUNTIME": "ingestion", "UDP": "udp"}
    expected = {(recipient, op) for recipient in targets for op in owners}
    require(len(routes["routes"]) == len(expected) == len(identities), "CONTROL_COVERAGE")
    unique = {}
    for route in routes["routes"]:
        fields(route, "tenant sourceId producer recipient operation url lookupUrl sslBundle tokenFile scope")
        recipient, op = route["recipient"], route["operation"]
        require((recipient, op) in expected, "CONTROL_ROUTE")
        expected.remove((recipient, op))
        producer = owners[op]
        target = targets[recipient]
        kind = "withdrawals" if op == "WITHDRAW" else "decisions"
        url = f"{origin}/api/internal/v1/{target}/row-model/{producer.lower()}/{kind}"
        scope = f"ouf.{target}.{producer.lower()}.{kind}.write"
        token = route["tokenFile"]
        require(route["producer"] == producer and route["tenant"] == tenant and route["sourceId"] == source
                and route["url"] == url and route["lookupUrl"] == url + "/lookup" and route["scope"] == scope
                and re.fullmatch(mandate.FILE_BINDING, token) and all(x not in ("", ".", "..")
                    for x in token[1:].split("/")), "CONTROL_BINDING")
        identity = identities[scope]
        fields(identity, "client certificate boundCertificate sslBundle tokenFile issuer audience tenant sourceId scope")
        prefix = "OUF_UDP_" if target == "udp" else "OUF_ING_"
        require(identity["client"] == values["OUF_UDP_" + producer + "_WORKLOAD"]
                and digest(identity["certificate"]) == identity["boundCertificate"]
                and identity["issuer"] == values[prefix + "IAM_ISSUER"]
                and identity["audience"] == values[prefix + "IAM_AUDIENCE"]
                and all(identity[k] == route[k] for k in ("sslBundle", "tokenFile", "tenant", "sourceId", "scope")),
                "CERTIFICATE_CLIENT")
        for k in ("sslBundle", "certificate", "tokenFile"):
            key = (k, identifier(identity[k]))
            owner = scope if k == "tokenFile" else (producer, recipient)
            require(unique.setdefault(key, owner) == owner, "CONTROL_REUSE")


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


def packaged(bundle, channels):
    routes = [r["body"] for r in bundle["resources"] if r["kind"] == "routes"]
    require(len(channels) >= 16, "CHANNELS")
    for row in channels[:16]:
        matched = [r for r in routes if r.get("uri") == row["uri"]]
        require(len(matched) == 1, "MISSING_EXCHANGE_ROUTE")
        route = matched[0]
        require(route["methods"] == ["POST"] and route["labels"]["ouf-exposure"] == "internal"
                and route["upstream"]["scheme"] == "https" and route["upstream"]["retries"] == 0
                and route["plugins"]["openid-connect"]["required_scopes"] == [row["scope"]], "EXCHANGE_ROUTE")


def _check_signing_references(export, refs, listener):
    from . import csv_v2 as csv

    # M8 already separates its own files and reference names. Reserve the
    # other delivered paths and environment names before adding signing roles.
    reserved = {ref for key, ref in refs.items() if key not in mandate.signing.SIGNING_ENV}
    rules = csv.load(csv.PROFILE)["modules"]
    for module, fields in export["properties"].items():
        # Disabled switches retained from the preimage remain in the environment.
        names = fields.keys() | export["before"][module].keys()
        reserved.update(key if module == "gateway" else csv.environment(key) for key in names
                        if module != "gateway" or key.isupper())
        # The contract tells paths from opaque values. LOCAL adds its own files by name.
        reserved.update(value for key, value in fields.items()
                        if (rules[module][key][1] in ("file", "dirRo", "rw") if key in rules[module]
                            else key.endswith("-file")))
    for mounts in export["directories"].values():
        for mount in mounts:
            reserved.update((mount["root"], mount["source"], mount["target"]))
    for account in export["credentials"].values():
        reserved.update((account["apiDirectory"], account["csvDirectory"]))
        reserved.update(token["file"] for token in account["tokens"])
    reserved.update(row["tokenFile"] for row in export["rowControlRoutes"]["document"]["routes"])

    # A shared Env is one reference expressed by both compilers.
    bundle = export["properties"]["gateway"]
    shared = {"startKeyEnv": "gateway.analysisStartKeyEnv",
              "semanticReadKeyEnv": "gateway.semanticReadOwnerKeyEnv",
              "semanticDiscoveryKeyEnv": "gateway.semanticDiscoveryOwnerKeyEnv"}
    for key, prop in shared.items():
        if key in listener:
            csv.check(listener[key] == bundle[prop], prop)
    signing = [value for key, value in bundle.items() if key.endswith("KeyEnv")]
    signing.extend(listener[key] for key in mandate.signing.signing_fields(listener) if key not in shared)
    csv.check(len(set(signing)) == len(signing) and reserved.isdisjoint(signing), "gateway.signing")


def csv_gateway_preview(export, phase, proposed, references, bindings, *, now=None):
    """Prepare a single private LOCAL candidate. No grant or executable A2 fragment.

    Pass all six direct or activate proposals and the two inputs to
    mandate.resolve. Only listener goes into the M8 JSON. Bundle switches
    stay textual and pending applies to the whole candidate.
    """
    from . import csv_v2 as csv

    csv.check(phase in ("direct", "activate"), "phase")
    plan = csv.compare(export, phase, proposed, now=now)
    csv.check(export.get("mandateMode") == "LOCAL", "mandateMode")
    try:
        values, links = mandate.resolve(references, bindings)
    except ValueError:
        raise csv.Mismatch("gateway.references") from None
    csv.check(mandate.local.selected(values), "mandateMode")
    listener = mandate.gateway(values, links["gateway"])
    bundle = export["properties"]["gateway"].copy()
    for key in ("installationId", "issuer", "audience", "workload"):
        csv.check(listener.get(key) == bundle.pop(key), key)
    for key in ("mcpCertSha256", "humanRelayCertSha256"):
        csv.check(listener["listen"].get(key) == bundle.pop("listen." + key), "listen." + key)

    # Compare both sides of the start signature. File custody is checked by
    # reference only. Neither compiler reads the signing material.
    csv.check(bundle["--include-analysis-batch-start"] == "true", "--include-analysis-batch-start")
    csv.check(listener.get("contract") == bundle.pop("contract") == bundle["--analysis-batch-contract"]
              == mandate.local.V3 and "rights" not in listener, "contract")
    signing = mandate.signing
    csv.check({k: listener[k] for k in signing.signing_fields(listener)}
              == {k: values[k] for k in signing.signing_fields(values)}, "gateway.signing")
    _check_signing_references(export, references["references"], listener)

    native = {row["name"]: row["after"] for row in csv.gateway_delivery(plan["modules"]["gateway"][phase])}
    clock = listener.get("localClock")
    skew = listener.get("clockSkewMs")
    limit = native["localClock.maxErrorMs"]
    csv.check(clock == {"mode": bundle.pop("localClock.mode"), "maxErrorMs": limit}
              and type(clock["maxErrorMs"]) is int and type(skew) is int
              and 100 <= skew <= 10000 and limit <= skew, "localClock")
    del bundle["localClock.maxErrorMs"]
    for key in sorted(csv.LISTENER):
        del bundle[key]
        listener[key] = native[key]

    # Compare the intended active peers without changing the M8 opt-in.
    for key, value in mandate.mcp(values, True).items():
        csv.check(export["properties"]["mcp"][key] == value, key)
    auth = export["properties"]["onboarding"]
    target = mandate.authorization(values, links["authorization"], True)
    for key, value in target.items():
        if key in auth:
            csv.check(auth[key] == (str(value).lower() if type(value) is bool else str(value)), key)
    for key in mandate.local.OPTIONAL:
        name = mandate.AUTH_PREFIX + key
        csv.check((name in target) == (name in auth), name)
    return {"bundle": bundle, "listener": listener, "pending": plan["pending"]}


def csv_delivery(export, phase, proposed, *, now=None):
    """Compile the approved property delta into private A2 fragments and owner inputs."""
    from . import csv_v2
    from tools.module_release.contract import digest as release_digest

    checked = csv_v2.pre_apply(export, phase, proposed, now=now)
    result = {"semantic": checked["semantic"], "gateway": csv_v2.gateway_delivery(checked["gateway"])}
    plans = csv_v2.prepare(export, now=now)["modules"]
    for module in ("onboarding", "ingestion", "udp", "mcp"):
        rows = [dict(row, name=csv_v2.environment(row["name"])) for row in checked[module]]
        directories = export["directories"].get(module, [])
        delta = {"env": rows, "directories": directories}
        # Freeze the entire projected ENV subset, including inherited switches
        # and absent M8 settings. A2 compares this again against the real CREATE.
        projected = {csv_v2.environment(k): v for k, v in export["properties"][module].items()}
        if phase not in ("activate", "direct"):
            inverse = "restore" if phase == "restore" else "rollback"
            for row in plans[module][inverse]:
                projected[csv_v2.environment(row["name"])] = row["after"]
        if module == "mcp":
            for key in csv_v2.PRIVATE:
                projected.setdefault(key, None)
        if module == "onboarding" and export.get("mandateMode") == "LOCAL":
            for key in sorted(csv_v2.local.EXTERNAL | csv_v2.local.OPTIONAL):
                projected.setdefault(csv_v2.environment(csv_v2.AUTH_PREFIX + key), None)
        proof = {"phase": phase, "export": H(export), "module": module, "expected": projected,
                 "delta": release_digest(delta), "retained": [] if rows else directories}
        # A repeat from the off baseline is a proof only. No configuration
        # release is requested. An image update must preserve the same mounts.
        result[module] = {"csvV2": proof}
        if rows:
            result[module]["configDelta"] = delta
    return result
