"""D-131 node coordination and owner receipt for absence of the D-091 authority."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import subprocess
import sys
import time

from . import approval
from .authority_inventory import (
    MAX_BYTES, NAME, PIN, ROLES, Denied, collect_node, command, decode, digest, read, require, sha,
)
from .pki import private_path
from .profile import CONTRACT as PROFILE_CONTRACT, NAMES
from .local import validate_references


PLAN = "ouf.deploy.analysis-mandate.activation-plan.v1"
RECEIPT = "ouf.deploy.analysis-mandate.authority-absence.v1"
OPERATION = "d104-activation"
TTL = 120
SCANS = ["docker-all", "systemd", "persistent-starts", "a2-profiles", "apisix"]
ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError, AttributeError,
          IndexError, ImportError, subprocess.SubprocessError)
NODE_FIELDS = {"machineSha256", "bootSha256", "dockerSha256", "startupSha256", "routingSha256", "bundleSha256",
               "mcp", "mcpBatch", "authority", "startupAuthority"}
SHA_FIELDS = NODE_FIELDS - {"mcp", "mcpBatch", "authority", "startupAuthority"}


def pin(value):
    return isinstance(value, str) and PIN.fullmatch(value) is not None


def named(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def posix(value):
    return (isinstance(value, str) and value.startswith("/") and value != "/"
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts
            and not any(ord(ch) < 32 for ch in value))


def paths(values):
    return isinstance(values, list) and all(posix(value) for value in values) and len(values) == len(set(values))


def fields(document, expected):
    return isinstance(document, dict) and set(document) == expected


def proxy_spec(spec):
    common = {"mode", "configPath", "routingSha256", "localRoutes", "externalTargets"}
    specific = {"routesPath"} if spec.get("mode") == "standalone" else {"adminKeyFile", "adminPort"}
    require(fields(spec, common | specific) and spec["configPath"] == "/usr/local/apisix/conf/config.yaml"
            and pin(spec["routingSha256"]),
            "APISIX_PLAN")
    if spec["mode"] == "standalone":
        require(spec["routesPath"] == "/usr/local/apisix/conf/apisix.yaml", "APISIX_PLAN")
    else:
        require(spec["mode"] == "admin" and posix(spec["adminKeyFile"])
                and type(spec["adminPort"]) is int and 0 < spec["adminPort"] <= 65535, "APISIX_PLAN")
    local = spec["localRoutes"]
    require(isinstance(local, list) and all(
        isinstance(item, str) and item.partition("/")[0] in {"routes", "stream_routes"}
        and named(item.partition("/")[2]) for item in local) and len(local) == len(set(local)), "APISIX_PLAN")
    require(isinstance(spec["externalTargets"], dict), "APISIX_PLAN")
    for host, target in spec["externalTargets"].items():
        require(fields(target, {"addresses", "ports"}) and isinstance(host, str) and host == host.lower(),
                "APISIX_EXTERNAL_PLAN")
        addresses, ports = target["addresses"], target["ports"]
        require(isinstance(addresses, list) and addresses
                and all(str(ipaddress.ip_address(address)) == address for address in addresses)
                and isinstance(ports, list) and ports
                and all(type(port) is int and 0 < port <= 65535 for port in ports), "APISIX_EXTERNAL_PLAN")


def validate_node(node):
    require(isinstance(node, dict) and node.keys() - {"retainedPredecessors"} ==
            {"machineSha256", "transport", "containers", "apisix", "a2Profiles",
             "startupPaths", "startupSha256", "bundlePaths", "bundleSha256"}, "NODE_PLAN")
    require(pin(node["machineSha256"]) and pin(node["startupSha256"])
            and pin(node["bundleSha256"]) and paths(node["bundlePaths"])
            and paths(node["startupPaths"]) and paths(node["a2Profiles"]), "NODE_PLAN")
    transport = node["transport"]
    if transport is not None:
        require(fields(transport, {"sshConfig", "host", "python", "checkout"})
                and posix(transport["sshConfig"]) and named(transport["host"])
                and posix(transport["python"]) and posix(transport["checkout"]), "NODE_TRANSPORT")
    containers = node["containers"]
    require(isinstance(containers, dict) and isinstance(node["apisix"], dict), "NODE_CONTAINERS")
    for name, spec in containers.items():
        require(named(name) and fields(spec, {"role", "imageId", "commandSha256"})
                and spec["role"] in ROLES and spec["imageId"].startswith("sha256:")
                and pin(spec["imageId"][7:]) and pin(spec["commandSha256"]), "NODE_CONTAINERS")
    retained = node.get("retainedPredecessors", {})
    require(isinstance(retained, dict) and all(
        pin(cid) and named(name) and name in containers and containers[name]["role"] in {"mcp", "other"}
        for cid, name in retained.items()) and len(set(retained.values())) == len(retained), "RETAINED_PREDECESSORS")
    require(set(node["apisix"]) == {name for name, spec in containers.items() if spec["role"] == "apisix"},
            "APISIX_COVERAGE")
    require(not node["apisix"] or node["bundlePaths"], "APISIX_BUNDLE_COVERAGE")
    for spec in node["apisix"].values():
        proxy_spec(spec)


def service_roles(node):
    retained = set(node.get("retainedPredecessors", {}).values())
    return {name: spec["role"] for name, spec in node["containers"].items() if name not in retained}


def validate_plan(plan):
    require(isinstance(plan, dict)
            and plan.keys() - {"publication"} == {"contract", "profileSha256", "lockFile", "nodes"}
            and plan["contract"] == PLAN and posix(plan["lockFile"]) and pin(plan["profileSha256"]),
            "ACTIVATION_PLAN")
    nodes = plan["nodes"]
    require(isinstance(nodes, dict) and nodes and all(named(name) for name in nodes), "TOPOLOGY_EMPTY")
    for node in nodes.values():
        validate_node(node)
    require(sum(node["transport"] is None for node in nodes.values()) == 1
            and len({node["machineSha256"] for node in nodes.values()}) == len(nodes), "TOPOLOGY_IDENTITIES")
    roles = {role for node in nodes.values() for role in service_roles(node).values()}
    require({"mcp", "apisix", "analysis-batch"} <= roles and any(node["a2Profiles"] for node in nodes.values()),
            "TOPOLOGY_INCOMPLETE")
    if "publication" in plan:
        from .activation_window import validate
        validate(plan["publication"], nodes)
    return plan


@contextmanager
def locked_window(plan):
    """Require the caller to hold the approved lock across checks and the site change."""
    import fcntl

    fd = int(os.environ["D104_WINDOW_LOCK_FD"])
    require(fd >= 3, "WINDOW_LOCK_FD")
    path = private_path(plan["lockFile"])
    with path.open("rb") as probe:
        require(os.path.samestat(os.fstat(fd), os.fstat(probe.fileno())), "WINDOW_LOCK_FILE")
        try:
            fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise ValueError("WINDOW_LOCK_NOT_HELD")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def context(plan_path, approval_path, profile_path, *, closing=False):
    require(sys.platform == "linux" and os.geteuid() == 0, "ROOT_LINUX_REQUIRED")
    plan = validate_plan(decode(read(private_path(plan_path))))
    profile_raw = read(private_path(profile_path))
    require(sha(profile_raw) == plan["profileSha256"], "PROFILE_DRIFT")
    validate_references(decode(profile_raw), PROFILE_CONTRACT, NAMES)
    if not closing:
        approval.remaining(approval_path, plan_path, plan, OPERATION)
    return plan


def source_pin():
    root = Path(__file__).parent
    files = ("authority_absence.py", "authority_inventory.py", "authority_routes.py", "startup_references.py", "approval.py",
             "pki.py", "profile.py", "signing.py", "local.py")
    return digest([sha(read(root / filename)) for filename in files])


def observe_node(node, reader_pin):
    if node["transport"] is None:
        return collect_node(node)[0]
    hop = node["transport"]
    remote = "cd " + shlex.quote(hop["checkout"]) + " && exec " + shlex.join([
        hop["python"], "-E", "-s", "-B", "-m", "tools.analysis_mandate_deploy.authority_absence", "--node",
    ])
    payload = json.dumps({"node": node, "readerSha256": reader_pin}).encode("ascii")
    response = decode(command(
        "ssh", "-F", str(private_path(hop["sshConfig"])), "-T",
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
        "-o", "ConnectTimeout=5", hop["host"], remote, data=payload, timeout=85, statuses=(0, 2),
    ))
    if fields(response, {"status", "reason"}) and response["status"] == "HELD":
        reason = response["reason"]
        require(named(reason) and reason.isupper(), "REMOTE_NODE_UNPROVEN")
        raise Denied(reason)
    require(fields(response, {"readerSha256", "observation"}) and response["readerSha256"] == reader_pin,
            "REMOTE_NODE_UNPROVEN")
    return response["observation"]


def observations(plan):
    reader_pin = source_pin()
    result = {}
    for name, node in sorted(plan["nodes"].items()):
        row = observe_node(node, reader_pin)
        require(fields(row, NODE_FIELDS) and all(pin(row[key]) for key in SHA_FIELDS)
                and type(row["startupAuthority"]) is bool and row["machineSha256"] == node["machineSha256"]
                and row["startupSha256"] == node["startupSha256"]
                and row["bundleSha256"] == node["bundleSha256"], "NODE_COVERAGE")
        roles = service_roles(node)
        retained = node.get("retainedPredecessors", {})
        for role in ("mcp", "authority"):
            expected = sum(value == role for value in roles.values())
            found = row[role]
            require(isinstance(found, dict) and len(found) == expected
                    and not (found.keys() & retained.keys())
                    and all(pin(cid) and pin(value) for cid, value in found.items()), "REPLICA_COVERAGE")
        require(isinstance(row["mcpBatch"], dict) and row["mcpBatch"].keys() == row["mcp"].keys()
                and all(pin(value) for value in row["mcpBatch"].values()), "MCP_BATCH_ENV_COVERAGE")
        result[name] = row
    require(source_pin() == reader_pin, "READER_DRIFT")
    return result


def replica_pins(rows, role):
    result = {}
    for row in rows.values():
        require(not (result.keys() & row[role].keys()), "DUPLICATE_REPLICA")
        result.update(row[role])
    return result


def check_live_mcp(rows, expected=(), *, enabled):
    want = digest(sorted(f"{key}={value}" for key, value in expected.items()) if enabled else [])
    found = replica_pins(rows, "mcpBatch")
    require(bool(found) and all(value == want for value in found.values()),
            "MCP_BATCH_ENV_DRIFT" if enabled else "MCP_BATCH_ENV_PRESENT")


def absence_rows(rows):
    require(not replica_pins(rows, "authority") and not any(row["startupAuthority"] for row in rows.values()),
            "D091_PRESENT_OR_RESTARTABLE")
    return {name: {key: row[key] for key in sorted(SHA_FIELDS)} for name, row in rows.items()}


def issue(plan, rows, observed_at):
    receipt = {"contract": RECEIPT, "status": "ABSENT", "scope": "D129_TWO_CSV", "observedAt": observed_at,
               "expiresAt": observed_at + TTL, "planSha256": approval.plan_pin(plan),
               "profileSha256": plan["profileSha256"], "readerSha256": source_pin(), "coverage": SCANS,
               "nodes": absence_rows(rows)}
    return {**receipt, "receiptSha256": digest(receipt)}


def freshness(receipt, now):
    require(isinstance(receipt, dict) and type(receipt.get("observedAt")) is int, "ABSENCE_EVIDENCE")
    observed_at = receipt["observedAt"]
    require(observed_at <= now < observed_at + TTL and type(receipt.get("expiresAt")) is int
            and receipt["expiresAt"] == observed_at + TTL, "ABSENCE_EVIDENCE_EXPIRED")
    return observed_at


def validate_receipt(receipt, plan, now):
    freshness(receipt, now)
    unsigned = {key: value for key, value in receipt.items() if key != "receiptSha256"}
    require(receipt.get("receiptSha256") == digest(unsigned)
            and receipt.get("contract") == RECEIPT and receipt.get("status") == "ABSENT"
            and receipt.get("scope") == "D129_TWO_CSV" and receipt.get("coverage") == SCANS
            and receipt.get("planSha256") == approval.plan_pin(plan)
            and receipt.get("profileSha256") == plan["profileSha256"]
            and receipt.get("readerSha256") == source_pin()
            and isinstance(receipt.get("nodes"), dict)
            and set(receipt["nodes"]) == set(plan["nodes"]), "ABSENCE_EVIDENCE_DRIFT")


def verify(receipt, plan, rows, now):
    observed_at = freshness(receipt, now)
    require(receipt == issue(plan, rows, observed_at), "ABSENCE_EVIDENCE_DRIFT")


def unchanged(plan, plan_path, approval_path, profile_path):
    require(context(plan_path, approval_path, profile_path) == plan, "PLAN_DRIFT")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, '{"status":"HELD","reason":"INVENTORY_ARGUMENTS_INVALID"}\n')


def main(argv=None):
    parser = Parser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--node", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--review-node", type=Path, help="review plan pins locally; never issues an absence receipt")
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args(argv)
    try:
        require(sys.platform == "linux" and os.geteuid() == 0, "ROOT_LINUX_REQUIRED")
        if args.node:
            request = decode(sys.stdin.buffer.read(MAX_BYTES + 1))
            reader_pin = source_pin()
            require(fields(request, {"node", "readerSha256"}) and request["readerSha256"] == reader_pin,
                    "READER_DRIFT")
            validate_node(request["node"])
            row, _ = collect_node(request["node"])
            result = {"readerSha256": reader_pin, "observation": row}
        elif args.review_node is not None:
            node = decode(read(private_path(args.review_node)))
            validate_node(node)
            row, routing = collect_node(node, review=True)
            result = {"status": "REVIEW_ONLY", "startupSha256": row["startupSha256"],
                      "routingSha256": routing, "bundleSha256": row["bundleSha256"],
                      "authorityDetected": bool(row["authority"] or row["startupAuthority"])}
        else:
            plan = context(args.plan, args.approval, args.profile)
            with locked_window(plan):
                started = int(time.time())
                result = issue(plan, observations(plan), started)
                require(time.time() < result["expiresAt"], "COLLECTION_EXPIRED")
                unchanged(plan, args.plan, args.approval, args.profile)
        print(json.dumps(result, sort_keys=True))
    except Denied as failure:
        print(json.dumps({"status": "HELD", "reason": str(failure)}))
        return 2
    except ERRORS:
        print('{"status":"HELD","reason":"D091_INVENTORY_UNPROVEN"}')
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
