"""Verify D-116 or D-131 under the approved laboratory activation lock."""

import argparse
from collections import Counter
from pathlib import Path
import sys
import time

from . import authority_absence as evidence
from .authority_inventory import Denied, decode, digest, read, require, sha
from .pki import private_path
from .profile import mcp


RUN_ENV = "OUF_ANALYSIS_RUN_ENABLED"


def authority_disabled(document):
    return isinstance(document, dict) and document.get("dispatchEnabled") is False


def mcp_disabled(document):
    if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
        return False
    config = document[0].get("Config")
    env = config.get("Env") if isinstance(config, dict) else None
    if not isinstance(env, list) or any(not isinstance(entry, str) for entry in env):
        return False
    return [entry for entry in env if entry.partition("=")[0] == RUN_ENV] == [RUN_ENV + "=false"]


def mcp_batch_env_absent(document):
    env = document[0]["Config"]["Env"]
    names = mcp({}, enabled=False).keys()
    return not any(entry.partition("=")[0] in names for entry in env)


def captures(paths):
    require(bool(paths), "REPLICA_INPUT_EMPTY")
    used = set()
    for path in paths:
        path = private_path(path)
        identity = path.stat()
        key = (identity.st_dev, identity.st_ino)
        require(key not in used, "REPLICA_INPUT_DUPLICATE")
        used.add(key)
        raw = read(path)
        yield decode(raw), raw


def check_authorities(paths, rows):
    found = evidence.replica_pins(rows, "authority")
    require(bool(found), "AUTHORITY_REPLICA_EMPTY")
    pins = []
    for document, raw in captures(paths):
        require(authority_disabled(document), "AUTHORITY_DISPATCH_NOT_DISABLED")
        pins.append(sha(raw))
    require(Counter(pins) == Counter(found.values()), "AUTHORITY_REPLICA_COVERAGE")


def check_mcp(paths, rows, require_absent):
    found = evidence.replica_pins(rows, "mcp")
    supplied = {}
    for document, _ in captures(paths):
        require(mcp_disabled(document), "MCP_RUN_NOT_DISABLED")
        if require_absent:
            require(mcp_batch_env_absent(document), "MCP_BATCH_ENV_PRESENT")
        cid = document[0].get("Id")
        require(evidence.pin(cid) and cid not in supplied, "MCP_REPLICA_ID")
        supplied[cid] = digest(document[0]["Config"]["Env"])
    require(bool(found) and supplied == found, "MCP_REPLICA_COVERAGE")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "HELD ACTIVATION_ARGUMENTS_INVALID\n")


def main(argv=None):
    parser = Parser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--authority-config", type=Path, action="append")
    mode.add_argument("--authority-absence-evidence", type=Path, action="append")
    parser.add_argument("--mcp-inspect", type=Path, action="append", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--before-open", action="store_true", help="final live check under the site's activation lock")
    parser.add_argument("--require-mcp-batch-env-absent", action="store_true",
                        help="also check that the nine batch ENV names are absent during the final check")
    args = parser.parse_args(argv)

    try:
        plan = evidence.context(args.plan, args.approval, args.profile)
        with evidence.locked_window(plan):
            receipt = None
            if args.authority_absence_evidence is not None:
                require(len(args.authority_absence_evidence) == 1, "ABSENCE_EVIDENCE_COUNT")
                receipt = decode(read(private_path(args.authority_absence_evidence[0])))
                evidence.validate_receipt(receipt, plan, time.time())
            rows = evidence.observations(plan)
            check_mcp(args.mcp_inspect, rows, not args.before_open or args.require_mcp_batch_env_absent)
            evidence.unchanged(plan, args.plan, args.approval, args.profile)
            if args.authority_config is not None:
                check_authorities(args.authority_config, rows)
            else:
                evidence.verify(receipt, plan, rows, time.time())
    except Denied as failure:
        print(f"HELD {failure}", file=sys.stderr)
        return 2
    except evidence.ERRORS:
        print("HELD ACTIVATION_INPUT_UNPROVEN", file=sys.stderr)
        return 2
    print("D104_FINAL_LIVE_CHECK_OK" if args.before_open else "D104_ACTIVATION_PRECHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
