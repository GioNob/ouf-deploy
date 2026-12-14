"""Offline only. No imports from the privileged executor."""
import argparse
import json
from pathlib import Path

from .contract import VERSION, digest, from_profile
from .engine import State


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m tools.change_frame", allow_abbrev=False,
        description="Plan or verify a qualified change of frame offline. No site actions.",
        epilog="Example: python -m tools.change_frame --module semantic --target next "
               "--profile tools/change_frame/example.json --plan")
    parser.add_argument("--module", required=True)
    parser.add_argument("--target", required=True, help="release key in the profile")
    parser.add_argument("--profile", required=True, type=Path, help="trusted local JSON profile")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="show the sequence and exact release pins")
    mode.add_argument("--verify", action="store_true", help="check the profile and return binding offline")
    args = parser.parse_args(argv)
    try:
        profile = json.loads(args.profile.read_text(encoding="utf-8"), object_pairs_hook=unique)
        change = from_profile(profile, args.module, args.target)
    except (OSError, ValueError, RecursionError):
        parser.error("invalid local profile or unqualified destination")
    result = {"contract": VERSION, "offline": True, "module": change.module, "role": change.role,
              "changeSha256": digest(vars(change)), "target": args.target, "targetSha256": change.target,
              "status": "PLANNED" if args.plan else "PROFILE_VERIFIED"}
    if args.plan:
        result.update(sourceSha256=change.source, qualificationSha256=change.qualification,
                      maxSeconds=change.max_seconds, states=[s.name for s in State
                      if s not in (State.DRAIN_FAILED, State.URGENT)],
                      onDrainFailure=["DRAIN_FAILED", "HOLD"] + (
                          ["URGENT", "STOPPED"] if change.returning else []))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
