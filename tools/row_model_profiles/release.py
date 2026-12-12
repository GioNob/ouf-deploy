"""Offline reconciliation of externally approved pins and observed receipts."""

import hashlib
import re
import zipfile

from tools.analysis_mandate_deploy import activation_check, authority_absence
from . import H, ROOT, digest, fields, identifier, load, require

PLAN = ROOT / "releases/row-model-plan.json"
PLAN_HASH = "sha256:e0fccfe47edb6bfa7d751c2361c2bd2f358d74816e1ebcc319f8fe3fe5eb2259"
SQL_TESTS = ["populated-v1", "expand", "candidate-write", "stop-starts", "drain-or-isolate",
             "restart-predecessor", "read", "write", "retry", "denial-persists"]
FAILURES = ["timeout", "crash-before-commit", "crash-after-commit", "replay", "revocation"]


def plan():
    value = load(PLAN)
    require(H(value) == PLAN_HASH, "PLAN_DRIFT")
    return value


def protected(approved, events, archive):
    fields(approved, "finalRef launcher zipHash")
    for key in ("finalRef", "launcher"):
        require(re.fullmatch("[a-f0-9]{40}", approved[key]), "REVISION")
    require(events == [316, 317, "task-37", dict(approved, action="human-A2", result="verified")],
            "A2_DRIFT_OR_INTERMEDIATE_APPLY")
    with archive.open("rb") as stream:
        require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
                == digest(approved["zipHash"]), "ZIP_DRIFT")
        with zipfile.ZipFile(stream) as z:
            require(z.namelist() and len(set(z.namelist())) == len(z.namelist())
                    and z.testzip() is None, "ZIP_CONTENT")


def jump(module, approved, proof):
    """Single exact edge. An operator boolean alone never makes it compatible."""
    states = plan()["states"][module]
    fields(approved, "previous candidate previousConfig candidateConfig sql migrations database "
           "states ciHash")
    for key in ("previous", "candidate", "previousConfig", "candidateConfig", "ciHash"):
        digest(approved[key])
    require(approved["previous"] != approved["candidate"] and approved["states"] == states
            and H(proof) == approved["ciHash"], "UNSUPPORTED_JUMP")
    sql, migrations = approved["sql"], approved["migrations"]
    require(type(sql) is list and type(migrations) is list and all(identifier(s) for s in sql), "SQL")
    for migration in migrations:
        fields(migration, "digest mode version" if module == "udp" else "digest mode")
        require(digest(migration["digest"]) and migration["mode"] == "additive", "EXPAND_ONLY")
    if module == "udp":
        require(migrations == plan()["udpTrain"]
                and {"ouf_udp.lot_control_ready", "ouf_udp.lot_install_request",
                     "ouf_udp.lot_control"} <= set(sql), "UDP_MIGRATION")
    if module == "gateway":
        require(approved["database"] is None and not sql and not migrations, "GATEWAY_SQL")
        checks = ["v1", "candidate", "previous-routes", "retry", "denial-persists"]
    else:
        require(sql and digest(approved["database"]), "DATABASE_REQUIRED")
        checks = SQL_TESTS
    expected = {k: v for k, v in approved.items() if k != "ciHash"}
    require(proof == dict(expected, module=module, restartImage=approved["previous"],
                          restartConfig=approved["previousConfig"], restartDb=approved["database"],
                          preservedSql=sql, passed=checks, faultsPassed=FAILURES, v1=True)
            and proof["v1"] is True, "PREDECESSOR_NOT_PROVEN")


def rollback(applied):
    order = plan()
    require(applied == order["forward"][:len(applied)], "ORDER")
    return order["beforeReturn"] + list(reversed(applied)) + order["return"][-2:]


def replicas(live, retained, expected):
    require(set(live) == set(expected) and live and not set(live).intersection(retained), "COVERAGE")
    for name, row in retained.items():
        identifier(name)
        require(row == {"state": "exited", "networks": [], "restart": "no"}, "CUSTODY")
    for capture in live.values():
        require(activation_check.mcp_disabled(capture)
                and activation_check.mcp_batch_env_absent(capture), "MCP_ENV")


def m8(line, completed, preflight, reread, t2, absence=None):
    """Validate a proposed next round. No grant, lock, topology scan or listener change."""
    require(line in ("D129", "porting", "V") and type(completed) is int and completed in (0, 1),
            "CLOSE_PAIR")
    fields(preflight, "plan image topology identities checks mandates batchOptIn")
    require(H(preflight) == H(reread) and preflight["batchOptIn"] is False
            and type(preflight["mandates"]) is int and preflight["mandates"] == 1, "CLOSE_DRIFT")
    for key in ("plan", "image", "topology"):
        digest(preflight[key])
    ids = preflight["identities"]
    require(type(ids) is list and len(ids) == len(set(ids)) == 2 and all(digest(x) for x in ids), "MTLS")
    required = ["human", "image-governed", "iam", "active-reader", "ths-diff", "mtls",
                "nft-live", "nft-boot", "sql-writer", "audit", "D080", "listener", "apisix"]
    if line == "V":
        required += plan()["V"]
    require(preflight["checks"] == required, "CLOSE_GATE")
    if absence is not None:
        require(line == "D129" and t2 == {}, "D131_SCOPE")
        receipt, approved, rows, now = absence
        require(preflight["plan"] == "sha256:" + receipt["planSha256"]
                and preflight["topology"] == H(rows), "ABSENCE_SCOPE")
        authority_absence.verify(receipt, approved, rows, now)
        authority_absence.check_live_mcp(rows, enabled=False)
    else:
        require(t2 and H(t2) == preflight["topology"]
                and all(activation_check.authority_disabled(row) for row in t2.values()), "T2")


def rotation(previous, candidate, steps):
    require(identifier(previous) != identifier(candidate) and steps == [
        "stop-sessions", "drain-or-isolate", "retain-previous", "switch-all",
        "reauthorize", "resume-on-peer", "stop-sessions", "drain-or-isolate",
        "return-all", "reauthorize", "resume-on-peer", "verify-drain"], "ROTATION")
