"""Verify D-116 or D-131 under the approved laboratory activation lock."""

import argparse
from collections import Counter
from pathlib import Path
import sys
import time

from . import activation_window, authority_absence as evidence
from .authority_inventory import Denied, decode, digest, read, require, sha
from .pki import private_path
from .profile import MCP_PREFIX, mcp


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
    return not any(entry.partition("=")[0].startswith(MCP_PREFIX) for entry in env)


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


def absence_receipt(paths, plan):
    require(len(paths) == 1, "ABSENCE_EVIDENCE_COUNT")
    receipt = decode(read(private_path(paths[0])))
    evidence.validate_receipt(receipt, plan, time.time())
    return receipt


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "HELD ACTIVATION_ARGUMENTS_INVALID\n")


def main(argv=None):
    parser = Parser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--authority-config", type=Path, action="append")
    mode.add_argument("--authority-absence-evidence", type=Path, action="append")
    parser.add_argument("--mcp-inspect", type=Path, action="append")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--before-open", action="store_true", help="verify and publish MCP to Gateway under the site lock")
    action.add_argument("--next-csv", action="store_true", help="run the next D-129 gate under the site lock")
    action.add_argument("--close", action="store_true", help="recover closure of a recorded D-131 attempt")
    args = parser.parse_args(argv)
    if args.next_csv or args.close:
        if args.authority_config or args.authority_absence_evidence or args.mcp_inspect:
            parser.error("unexpected captures")
    elif not (args.authority_config or args.authority_absence_evidence) or not args.mcp_inspect:
        parser.error("captures and authority mode required")

    exit_code = 0
    try:
        lifecycle = args.before_open or args.close or args.next_csv
        plan = evidence.context(args.plan, args.approval, args.profile, closing=lifecycle)
        with evidence.locked_window(plan):
            if args.next_csv or args.close:
                window = activation_window.Window(plan, args)
                window.load()
                if args.next_csv:
                    window.next_csv()
                elif window.state["status"] != "CLOSED":
                    window.close("RECOVERY")
                closed = window.state["status"] == "CLOSED"
                if closed and args.next_csv and window.state["closure"]["reason"] == "BINDINGS_MISSING":
                    result = "D104_WINDOW_CLOSED_INCOMPLETE"
                    exit_code = 2
                else:
                    result = "D104_WINDOW_CLOSED" if closed else "D129_FIRST_CSV_VERIFIED"
            elif args.before_open:
                require(args.authority_absence_evidence, "PUBLICATION_REQUIRES_D131")
                window = activation_window.Window(plan, args)
                window.begin()
                try:
                    window.current()
                    require(window.document["batchOptIn"] is True, "BATCH_OPT_IN_NOT_ACTIVE")
                    receipt = absence_receipt(args.authority_absence_evidence, plan)

                    def reread():
                        rows = evidence.observations(plan)
                        check_mcp(args.mcp_inspect, rows, False)
                        evidence.check_live_mcp(rows, mcp(window.values, enabled=True), enabled=True)
                        evidence.unchanged(plan, args.plan, args.approval, args.profile)
                        return rows

                    rows = reread()
                    evidence.verify(receipt, plan, rows, time.time())
                    window.publish(receipt, rows, reread)
                except BaseException:
                    window.close("GATE_FAILED")
                    raise
                result = "D104_FINAL_LIVE_CHECK_OK"
            else:
                receipt = None
                if args.authority_absence_evidence is not None:
                    receipt = absence_receipt(args.authority_absence_evidence, plan)
                rows = evidence.observations(plan)
                check_mcp(args.mcp_inspect, rows, True)
                evidence.unchanged(plan, args.plan, args.approval, args.profile)
                if args.authority_config is not None:
                    check_authorities(args.authority_config, rows)
                else:
                    evidence.verify(receipt, plan, rows, time.time())
                result = "D104_ACTIVATION_PRECHECK_OK"
    except Denied as failure:
        print(f"HELD {failure}", file=sys.stderr)
        return 2
    except evidence.ERRORS:
        print("HELD ACTIVATION_INPUT_UNPROVEN", file=sys.stderr)
        return 2
    print(result)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
