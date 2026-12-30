#!/usr/bin/python3 -I
"""Read-only VPS preflight and offline comparison for the R-050 Gateway routes."""

import argparse
from contextlib import contextmanager, closing
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools/privileged_executor"), str(ROOT / "tools"), str(ROOT / "scripts"), str(ROOT)]

import gateway_admin
import gateway_bundle
from gateway_operation import GatewayRelease, conforms
from gateway_policy import KINDS, valid_profile
from mandate import digest, hex64
import module_receipt
from module_release.operation import Docker, ready_status
import read_installation_active as installation
from store import read, save, trusted


EXPORT = "ouf.r050.apisix-readback.v1"
EXECUTE = "/internal/capabilities/v1/execute/"
ROUTES = {
    "mcp-related-search": (
        "urban.object.related_search", "/api/udp/v1/objects/related-search",
        "urban.object.related_search", "ouf-udp-object-resolution",
    ),
    "mcp-operations-explain": (
        "ouf.operations.explain", "/api/internal/v1/ingestion/operations/incidents/explain",
        "operations.incident.explain", "ouf-ingestion-runtime",
    ),
}
OBSOLETE = {"ouf-5708b3900d0f-001", "ouf-6f5155e48422-001"}
CONTRACTS = {"udp": "C-RS", "ingestion": "C-EX", "mcp": "DEDICATED_DISPATCH"}
POLICY_PATH = "/api/trusted-human/v1/authorization/policies/active"


class CheckFailed(Exception):
    """Only fixed diagnostic codes are emitted by this script."""


def require(condition, code):
    if not condition:
        raise CheckFailed(code)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CheckFailed("ARGUMENTS")


@contextmanager
def locked(a2):
    import fcntl

    with trusted(a2 / "lock", private=True).open("rb") as lock:
        # Match the installer's lock order, without waiting or creating a lock file.
        fd = os.open(a2.parent, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)


def output_path(path):
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "OUTPUT_PATH")
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "OUTPUT_CUSTODY")
    require(stat.S_IMODE(path.parent.stat().st_mode) == 0o700, "OUTPUT_DIRECTORY_MODE")
    require(not os.path.lexists(path), "OUTPUT_EXISTS")


def export(gateway):
    with gateway_admin.connect(gateway) as (admin, identity):
        resources = {kind: admin.list_resources(kind) for kind in KINDS}
    return {"schema": EXPORT, "generation": identity, "resources": resources}


def journal_read(path, code):
    try:
        return read(path)
    except Exception:
        raise CheckFailed(code) from None


def verify_applied(state, run, stamp, gateway, bundle_file):
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run) and hex64(stamp), "RECEIPT_ARGUMENTS")
    head = {"status": "APPLIED", "run": run, "digest": stamp}
    current = journal_read(state / "gateway-head", "GATEWAY_HEAD_UNAVAILABLE")
    require(current == head, "GATEWAY_HEAD_NOT_APPLIED")
    journal = state / run
    receipt = journal_read(journal / "gateway.apply.result", "APPLIED_RECEIPT_UNAVAILABLE")
    require(receipt == head, "APPLIED_RECEIPT_MISMATCH")
    snapshot = journal_read(journal / "gateway.snapshot", "APPLIED_SNAPSHOT_UNAVAILABLE")
    require(GatewayRelease.return_stamp(snapshot) == stamp, "SNAPSHOT_DIGEST_MISMATCH")
    require(snapshot["profile"] == digest(gateway), "GATEWAY_PROFILE_DRIFT")
    ci = snapshot["ci"]
    require(hex64(ci["zipSha256"]), "ZIP_DIGEST_MISSING")
    try:
        with trusted(bundle_file).open("rb") as archive:
            raw = archive.read(gateway_bundle.LIMIT + 1)
    except Exception:
        raise CheckFailed("BUNDLE_ZIP_UNAVAILABLE") from None
    require(len(raw) <= gateway_bundle.LIMIT and gateway_bundle.sha(raw) == ci["zipSha256"],
            "ZIP_DIGEST_MISMATCH")
    try:
        verified = gateway_bundle.verify(raw, ci, gateway["values"])
    except Exception:
        raise CheckFailed("BUNDLE_INVALID") from None
    expected = [[row["kind"], row["id"], row["body"]] for row in verified["resources"]]
    expected.extend([row["kind"], row["id"], None] for row in verified.get("retired", []))
    actual = [[row["kind"], row["id"], row["after"]] for row in snapshot["rows"]]
    require(digest(actual) == digest(expected), "SNAPSHOT_BUNDLE_MISMATCH")
    return head, snapshot, verified


def route_matches(expected, live, capability, backend, service, values):
    plugins = expected.get("plugins", {})
    required = {"openid-connect", "proxy-rewrite", "request-validation", "serverless-post-function"}
    upstream = expected.get("upstream", {})
    if (type(live) is not dict or type(expected.get("status")) is not int
            or expected["status"] != 1 or expected.get("methods") != ["POST"]
            or expected.get("uri") != EXECUTE + capability
            or not required <= plugins.keys() or plugins["proxy-rewrite"].get("uri") != backend
            or type(live.get("plugins")) is not dict or live["plugins"].keys() != plugins.keys()):
        return False
    nodes = upstream.get("nodes")
    if (type(nodes) is not list or len(nodes) != 1
            or nodes[0].get("host") != values["services.bindings." + service]
            or nodes[0].get("port") != values["services.ports." + service]):
        return False
    # An additional selector, binding or route script can change dispatch even if the
    # fields sent by the publisher still match. APISIX may add benign empty defaults.
    selectors = (
        "uris", "hosts", "host", "vars", "remote_addr", "remote_addrs", "filter_func",
        "service_id", "upstream_id", "plugin_config_id", "script", "enable_websocket",
    )
    return not any(live.get(key) for key in selectors if key not in expected)


def compare(state, args, gateway, readback):
    head, snapshot, verified = verify_applied(
        state, args.release_run, args.receipt, gateway, args.bundle,
    )
    require(readback["schema"] == EXPORT and readback["generation"] == snapshot["generation"],
            "APISIX_GENERATION_MISMATCH")
    collections = readback["resources"]
    require(set(collections) == set(KINDS) and all(type(v) is dict for v in collections.values()),
            "APISIX_EXPORT_INCOMPLETE")
    wanted = {row["id"]: row["body"] for row in verified["resources"] if row["kind"] == "routes"}
    live = collections["routes"]
    require(not OBSOLETE.intersection(wanted.keys() | live.keys()), "OBSOLETE_ROUTE_PRESENT")
    for ident in ROUTES:
        require(ident in wanted, "BUNDLE_ROUTE_MISSING:" + ident)
        require(ident in live, "APISIX_ROUTE_MISSING:" + ident)
    require(live.keys() <= wanted.keys(), "APISIX_ROUTE_UNCOVERED")
    global_rules = {row["id"] for row in verified["resources"] if row["kind"] == "global_rules"}
    require(collections["global_rules"].keys() <= global_rules, "APISIX_GLOBAL_RULE_UNCOVERED")
    route_digests = {}
    for row in verified["resources"]:
        kind, ident, expected = row["kind"], row["id"], row["body"]
        actual = collections[kind].get(ident)
        if kind == "routes" and ident in ROUTES:
            capability, backend, _, service = ROUTES[ident]
            matches = route_matches(
                expected, actual, capability, backend, service, gateway["values"],
            )
            require(matches, "ROUTE_CONTRACT:" + ident)
            route_digests[ident] = {
                "bundleBodySha256": digest(expected), "readbackBodySha256": digest({
                    k: v for k, v in actual.items() if k not in ("id", "create_time", "update_time")
                }),
            }
        require(conforms(actual, expected), "RESOURCE_DIFFERS:" + kind + "/" + ident)
    for row in verified.get("retired", []):
        require(row["id"] not in live, "RETIRED_ROUTE_PRESENT")
    require(read(state / "gateway-head") == head, "GATEWAY_HEAD_CHANGED")
    return {
        "applied": head, "sourceCommit": snapshot["ci"]["sourceCommit"],
        "zipSha256": snapshot["ci"]["zipSha256"], "routes": route_digests,
        "routeCount": len(live), "exportSha256": digest(readback),
    }


def module_ready(state, profiles, name):
    require(name in profiles, "MODULE_PROFILE_MISSING")
    profile = profiles[name]
    tip = journal_read(state / ("module-" + name + ".ready"), "READY_POINTER_UNAVAILABLE")
    run, phase, stamp = tip["run"], tip["phase"], tip["planSha256"]
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run) and phase in ("apply", "migrate")
            and hex64(stamp), "READY_POINTER")
    directory = Path(profile["journal"]) / stamp
    require(not os.path.lexists(directory / "return-intent.json"), "READY_RETURNED")
    if "receiptSigning" in profile:
        module_receipt.attest(profile["receiptSigning"], directory)
    plan, receipt = read(directory / "plan.json"), read(directory / "receipt.json")
    require(digest(plan) == stamp == receipt["planSha256"] and plan["module"] == name
            and plan["operation"] == receipt["operation"] == "module-release"
            and receipt == read(state / run / (phase + ".result"))
            and receipt["status"] == "READY" and receipt["readiness"] == "UP",
            "READY_RECEIPT")
    image = plan["ci"]["imageId"]
    engine = Docker(profile)
    live = engine.inspect(profile["container"])
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) and live["Image"] == image
            and live["Id"] == receipt["successorCid"], "READY_GENERATION_DRIFT")
    status = ready_status(engine, live, profile["readiness"])
    require(status is not None, "LIVE_READINESS")
    return {"run": run, "imageId": image, "sourceCommit": plan["ci"]["sourceCommit"],
            "cid": live["Id"], "http": status, "status": "READY"}


def active(args):
    ident, address = installation.target(args, {})
    token = trusted(args.token_file, private=True).read_text(encoding="ascii").strip()
    require(re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token), "HUMAN_TOKEN_FILE")

    def connection():
        return http.client.HTTPSConnection(address.hostname, address.port, timeout=5)

    def policy():
        with closing(connection()) as client:
            client.request("GET", POLICY_PATH, headers={"Authorization": "Bearer " + token})
            with client.getresponse() as response:
                require(response.status == 200, "ACTIVE_POLICY_HTTP")
                raw = response.read(gateway_bundle.LIMIT + 1)
                require(len(raw) <= gateway_bundle.LIMIT and not response.length,
                        "ACTIVE_POLICY_SIZE")
        value = json.loads(raw)
        require(value["policyRef"] and hex64(value["contentHash"].removeprefix("sha256:")),
                "ACTIVE_POLICY_IDENTITY")
        return value

    before = policy()
    try:
        projection = installation.read_active(ident, connection, token)
    except installation.ReadError:
        raise CheckFailed("ACTIVE_PROJECTION_UNPROVEN") from None
    after = policy()
    require(before == after, "ACTIVE_POLICY_CHANGED")
    return projection, after


def operation_evidence(args):
    require(args.evidence is not None and hex64(args.evidence_sha256), "EVIDENCE_REQUIRED")
    raw = trusted(args.evidence, private=True).read_bytes()
    require(gateway_bundle.sha(raw) == args.evidence_sha256, "EVIDENCE_DIGEST_MISMATCH")
    value = json.loads(raw)
    require(value["schema"] == "ouf.r050.reviewed-evidence.v2", "EVIDENCE_SCHEMA")
    return value


def decision_receipt(args):
    require(args.decision_receipt is not None, "DECISION_RECEIPT_REQUIRED")
    # The authorization owner pins the receipt independently of the smoke inputs.
    anchor = journal_read(args.a2 / "r050-decision-anchor.json", "DECISION_ANCHOR_UNAVAILABLE")
    stamp = anchor.get("sha256")
    require(hex64(stamp), "DECISION_ANCHOR_INVALID")
    with trusted(args.decision_receipt, private=True).open("rb") as stream:
        raw = stream.read(gateway_bundle.LIMIT + 1)
    require(len(raw) <= gateway_bundle.LIMIT and gateway_bundle.sha(raw) == stamp,
            "DECISION_RECEIPT_DIGEST")
    receipt = json.loads(raw)
    require(receipt["schema"] == "ouf.r050.human-allow-receipt.v1"
            and receipt["installationId"] == args.installation_id, "DECISION_RECEIPT_IDENTITY")
    decisions = receipt["decisions"]
    require(decisions.keys() == {scope for _, _, scope, _ in ROUTES.values()},
            "DECISION_RECEIPT_COVERAGE")
    attempts = [item["attemptId"] for item in decisions.values()]
    require(len(set(attempts)) == len(attempts)
            and all(str(UUID(item)) == item and UUID(item).int for item in attempts),
            "DECISION_RECEIPT_ATTEMPTS")
    return decisions


def verify_contract(evidence, name, live):
    qualification = evidence["modules"][name]
    require(qualification["contract"] == CONTRACTS[name]
            and qualification["imageId"] == live["imageId"] and qualification["ref"],
            "QUALIFICATION_IMAGE_OR_REF")
    if name == "mcp":
        dispatch = {cap: EXECUTE + cap for cap, _, _, _ in ROUTES.values()}
        require(qualification["dispatch"] == dispatch, "MCP_DISPATCH")
    return qualification["ref"]


def grant_context_matches(grant, proof, now):
    resource = proof["resource"]
    attributes = resource["attributes"]
    claims = proof.get("claims") or {}
    constraints = grant.get("constraints") or {}
    selectors = {
        "resourceType": resource["resourceType"], "resourceId": resource.get("resourceId"),
        "requiredAcr": claims.get("acr"),
    }
    known = {*selectors, "effect", "resourceAttributes", "allowedDataLabels",
             "allowedDetailLevels", "externalRoleRef", "requiredAmr", "maxAuthenticationAgeSeconds"}
    if (constraints.keys() - known or constraints.get("effect") not in (None, "ALLOW")
            or grant.get("organizationId") not in (None, "", resource.get("organizationId"))
            or grant.get("servicePrincipalId")
            or any(constraints.get(key) not in (None, value) for key, value in selectors.items())):
        return False
    if any(key not in attributes or attributes[key] != value for key, value in
           (constraints.get("resourceAttributes") or {}).items()):
        return False
    labels = constraints.get("allowedDataLabels") or []
    levels = constraints.get("allowedDetailLevels") or []
    label, detail = attributes.get("dataAccessLabel"), attributes.get("detailLevel")
    if ((labels or label not in (None, "OPEN", "ANONYMOUS")) and label not in labels
            or (levels or detail not in (None, "PUBLIC_OPERATIONAL")) and detail not in levels):
        return False
    role, amr = constraints.get("externalRoleRef"), constraints.get("requiredAmr") or []
    roles, methods = claims.get("externalRoleRefs", []), claims.get("amr", [])
    if (role and (type(roles) is not list or role not in roles)
            or amr and (type(methods) is not list or not set(amr) <= set(methods))):
        return False
    max_age = constraints.get("maxAuthenticationAgeSeconds")
    if max_age is None:
        return True
    authenticated_at = claims.get("authenticatedAt")
    return bool(authenticated_at and 0 <= (now - timestamp(authenticated_at)).total_seconds()
                < max_age)


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def verify_grant(evidence, decisions, policy, scope):
    proof, smoke = decisions[scope], evidence["smoke"][scope]
    explain = scope == "operations.incident.explain"
    fixture = smoke["arguments"]["incidentId" if explain else "anchorObjectId"]
    require(isinstance(fixture, str) and fixture.strip()
            and proof["fixtureRef"] == fixture
            and digest(proof["arguments"]) == digest(smoke["arguments"])
            and all(isinstance(smoke[key], str) and smoke[key].strip() and proof[key] == smoke[key]
                    for key in ("sessionRef", "tenantId", "subjectId"))
            and proof["actorType"] == "HUMAN" and proof["decision"] == "ALLOW"
            and proof["capabilityId"] == scope
            and proof["policyRef"] == policy["policyRef"]
            and proof["contentHash"] == policy["contentHash"], "GRANT_DECISION")
    resource = proof["resource"]
    resource_type, resource_id = resource["resourceType"], resource.get("resourceId")
    attributes = resource["attributes"]
    require(resource["tenantId"] == proof["tenantId"] and resource_type
            and type(attributes) is dict, "GRANT_RESOURCE")
    if explain:
        require(resource_type == "operational" and resource_id == fixture
                and attributes.get("module") == "INGESTION"
                and attributes.get("detailLevel") == "TENANT_OPERATIONAL", "GRANT_RESOURCE")
    else:
        require(resource_type == "capability" and resource_id is None and not attributes
                and resource.get("organizationId") in (None, ""),
                "GRANT_RESOURCE")
    capabilities, grants = (policy["policy"][key] for key in ("capabilities", "grants"))
    require(any(cap["capabilityId"] == scope and "HUMAN" in cap["allowedActors"]
                for cap in capabilities), "ACTIVE_HUMAN_DESCRIPTOR")
    now = datetime.now(timezone.utc)
    decided_at = timestamp(proof["decidedAt"])
    require(decided_at <= now < timestamp(proof["validUntil"]), "GRANT_DECISION_EXPIRED")
    require(any(grant["grantId"] == proof["grantId"] and grant["capabilityId"] == scope
                and grant["tenantId"] == proof["tenantId"]
                and grant.get("subjectId") in (None, "", proof["subjectId"])
                and timestamp(grant["validFrom"]) <= decided_at
                and now < timestamp(grant["validUntil"])
                and grant_context_matches(grant, proof, now)
                for grant in grants), "ACTIVE_GRANT")
    return {key: proof[key] for key in ("attemptId", "fixtureRef", "grantId", "validUntil")}


def check(report, name, function, *args):
    try:
        return function(*args)
    except CheckFailed as error:
        report["held"][name] = str(error)
    except Exception:
        # JSON, HTTP, input paths and child diagnostics may contain sensitive values.
        report["held"][name] = "INPUT_OR_READ_UNPROVEN"
    return None


def run(args, report):
    with locked(args.a2):
        cfg = read(args.a2 / "profile.json")
        gateway, state = cfg["gateway"], args.a2 / "state"
        require(valid_profile(gateway), "GATEWAY_PROFILE")
        if args.mode == "preflight":
            output_path(args.readback)
            readback = check(report, "apisixExport", export, gateway)
            if readback is not None:
                save(args.readback, readback)
        else:
            readback = check(report, "apisixExport", read, args.readback)
        if readback is not None:
            report["gateway"] = check(report, "gateway", compare, state, args, gateway, readback)
        if args.mode == "compare":
            return
        report["modules"] = {}
        proof = check(report, "reviewedEvidence", operation_evidence, args)
        decisions = check(report, "decisionReceipt", decision_receipt, args)
        for name in CONTRACTS:
            live = check(report, name + ".ready", module_ready, state, cfg.get("modules", {}), name)
            if live is not None:
                report["modules"][name] = live
                if proof is not None:
                    live["qualificationRef"] = check(
                        report, name + ".qualification", verify_contract, proof, name, live,
                    )
        current = check(report, "activeProjectionAndPolicy", active, args)
        if current is not None:
            report["projection"], policy = current
            report["policy"] = {key: policy[key] for key in ("policyRef", "contentHash")}
            if proof is not None and decisions is not None:
                report["grants"] = {
                    scope: check(
                        report, scope + ".grant", verify_grant, proof, decisions, policy, scope,
                    )
                    for _, _, scope, _ in ROUTES.values()
                }


def parse(argv):
    parser = Parser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="mode", required=True, parser_class=Parser)
    for mode in ("preflight", "compare"):
        command = commands.add_parser(mode, allow_abbrev=False)
        command.add_argument("--a2", type=Path, default=Path("/opt/ouf-a2"))
        for name in ("bundle", "readback", "report"):
            command.add_argument("--" + name, type=Path, required=True)
        command.add_argument("--release-run", required=True)
        command.add_argument("--receipt", required=True)
    command = commands.choices["preflight"]
    command.add_argument("--installation-id", required=True)
    command.add_argument("--origin", required=True)
    command.add_argument("--token-file", type=Path, required=True)
    command.add_argument("--evidence", type=Path)
    command.add_argument("--evidence-sha256")
    command.add_argument("--decision-receipt", type=Path)
    return parser.parse_args(argv)


def main(argv=None):
    report = {"schema": "ouf.r050.preflight.v1", "held": {}}
    try:
        args = parse(argv)
        require(os.geteuid() == 0, "ROOT_REQUIRED")
        if args.mode == "preflight":
            require(args.readback != args.report, "OUTPUT_PATHS_COLLIDE")
        os.umask(0o077)
        output_path(args.report)
        check(report, "preflight", run, args, report)
        report["status"] = "HELD" if report["held"] else "PASS"
        save(args.report, report)
    except (Exception, KeyboardInterrupt):
        print("HELD")
        return 1
    print(report["status"])
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
