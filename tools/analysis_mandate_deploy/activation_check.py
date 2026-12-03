"""Verify captured D-091 settings before enabling the D-104 laboratory mandate."""

import argparse
from pathlib import Path
import sys

from .profile import CONTRACT, NAMES, load, mcp
from .signing import validate_references


RUN_ENV = "OUF_ANALYSIS_RUN_ENABLED"


def authority_disabled(document):
    return isinstance(document, dict) and document.get("dispatchEnabled") is False


def mcp_disabled(document):
    # One unfiltered Docker inspect result per replica and input file.
    if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
        return False
    config = document[0].get("Config")
    env = config.get("Env") if isinstance(config, dict) else None
    if not isinstance(env, list) or any(not isinstance(entry, str) for entry in env):
        return False
    return [entry for entry in env if entry.partition("=")[0] == RUN_ENV] == [RUN_ENV + "=false"]


def mcp_batch_env_absent(document):
    """Check the environment of an inspect document accepted by mcp_disabled."""
    env = document[0]["Config"]["Env"]
    batch_names = mcp({}, enabled=False).keys()
    return not any(entry.partition("=")[0] in batch_names for entry in env)


def check_file(path, label, *checks):
    try:
        document = load(path)
    except (OSError, ValueError, RecursionError):
        print(f"{label} INPUT_JSON_INVALID", file=sys.stderr)
        return False
    for check, failure in checks:
        try:
            if check(document):
                continue
        except ValueError:
            pass
        print(f"{label} {failure}", file=sys.stderr)
        return False
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authority-config", type=Path, action="append", required=True)
    parser.add_argument("--mcp-inspect", type=Path, action="append", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--require-mcp-batch-env-absent", action="store_true",
                        help="require the nine batch ENV names to be absent on all MCP replicas")
    args = parser.parse_args(argv)

    profile_check = (lambda document: validate_references(document, CONTRACT, NAMES), "D104_REFERENCE_PROFILE_INVALID")
    valid = check_file(args.profile, "profile", profile_check)
    mcp_checks = [(mcp_disabled, "MCP_RUN_NOT_DISABLED")]
    if args.require_mcp_batch_env_absent:
        mcp_checks.append((mcp_batch_env_absent, "MCP_BATCH_ENV_PRESENT"))
    for files, label, checks in (
        (args.authority_config, "authority-config", [(authority_disabled, "AUTHORITY_DISPATCH_NOT_DISABLED")]),
        (args.mcp_inspect, "mcp-inspect", mcp_checks),
    ):
        for index, path in enumerate(files, start=1):
            if not check_file(path, f"{label}[{index}]", *checks):
                valid = False
    if not valid:
        return 2
    print("D104_ACTIVATION_PRECHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
