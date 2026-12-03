"""Verify captured D-091 settings before enabling the D-104 laboratory mandate."""

import argparse
from pathlib import Path
import sys

from .profile import load, validate_references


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


def check_file(path, label, check, failure):
    try:
        document = load(path)
    except (OSError, ValueError, RecursionError):
        print(f"{label} INPUT_JSON_INVALID", file=sys.stderr)
        return False
    try:
        if check(document):
            return True
    except ValueError:
        pass
    print(f"{label} {failure}", file=sys.stderr)
    return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authority-config", type=Path, action="append", required=True)
    parser.add_argument("--mcp-inspect", type=Path, action="append", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    args = parser.parse_args(argv)

    valid = check_file(args.profile, "profile", validate_references, "D104_REFERENCE_PROFILE_INVALID")
    for files, label, check, failure in (
        (args.authority_config, "authority-config", authority_disabled, "AUTHORITY_DISPATCH_NOT_DISABLED"),
        (args.mcp_inspect, "mcp-inspect", mcp_disabled, "MCP_RUN_NOT_DISABLED"),
    ):
        for index, path in enumerate(files, start=1):
            if not check_file(path, f"{label}[{index}]", check, failure):
                valid = False
    if not valid:
        return 2
    print("D104_ACTIVATION_PRECHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
