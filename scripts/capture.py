#!/usr/bin/env python3
"""OUF capture CLI. Only stable reason codes and projected metadata go to stdout."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from capture.apply import apply
from capture.contract import Held, profile, registry, require, digest_file, read_json
from capture.host import Host
from capture.plan import make_plan
from capture.verify import verify


def run(args):
    entries = registry()
    if args.mode == "pull":
        from capture.transfer import pull
        return pull(args.profile, args.action, args.plan_sha256), 0
    if args.mode == "verify":
        if getattr(args, "lab_profile", None):
            from capture.lab import replay
            from capture.verify import open_verified
            require(args.identity and args.plan_sha256 and
                    read_json(args.folder / "manifest.json")["planSha256"] == args.plan_sha256,
                    "LAB_IDENTITY_AND_PLAN_REQUIRED")
            with open_verified(args.folder, entries, args.identity, args.age) as opened:
                replay(opened, read_json(args.lab_profile))
            return dict(status="REPLAY_VERIFIED"), 0
        status = "VERIFIED" if args.identity else "CIPHERTEXT_CHECKED"
        return dict(status=status, archives=verify(args.folder, entries, args.identity, args.age)), 0
    require(sys.platform == "linux" and os.geteuid() == 0 and sys.flags.isolated, "ROOT_ISOLATED_REQUIRED")
    os.umask(0o077)
    os.setpriority(os.PRIO_PROCESS, 0, 19)
    cfg = profile(args.profile, entries)
    host = Host(cfg)
    commit = os.environ.get("OUF_CAPTURE_COMMIT") or subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True).strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "INVALID_COMMIT")
    manifest = Path(cfg["outputDir"]) / "manifest.json"
    if args.mode == "retire":
        from capture.transfer import cleanup
        require(cfg["survey"]["destination"]["mode"] == "pull", "NOT_PULL")
        cleanup(host, cfg, args.plan_sha256, args.manifest_sha256)
        return dict(status="RETIRED"), 0
    if args.mode == "status" and manifest.exists():
        doc = read_json(manifest)
        require(doc["planSha256"] == args.plan_sha256 and doc["run"] == cfg["survey"]["run"], "OTHER_RUN")
        verify(manifest.parent, entries)
        return dict(status="COMPLETE", planSha256=args.plan_sha256, manifestSha256=digest_file(manifest)), 0
    if args.mode == "apply":
        require(re.fullmatch(r"[0-9a-f]{64}", args.plan_sha256), "INVALID_PLAN_DIGEST")
        result = apply(host, cfg, entries, args.profile, commit, args.plan_sha256)
        if "survey" in cfg:
            from capture.transfer import push, cleanup
            verify(manifest.parent, entries)
            checksum = digest_file(manifest)
            if cfg["survey"]["destination"]["mode"] == "ssh":
                cleanup(host, cfg, args.plan_sha256, push(cfg, result))
            return dict(status="COMPLETE", planSha256=args.plan_sha256, manifestSha256=checksum), 0
        return dict(status="COMPLETE", planSha256=result["planSha256"], archives=sorted(result["archives"])), 0
    plan, digest = make_plan(host, cfg, entries, args.profile, commit)
    if args.mode == "status":
        require(not plan["reasons"] and digest == args.plan_sha256, "PLAN_CHANGED")
        return dict(status="PLANNED", estimatedBytes=plan["estimatedBytes"]), 0
    if "survey" in cfg and not args.measure:
        report = plan["inventory"]["report"]
        text = report + "\nStima byte " + str(plan["estimatedBytes"]) + "\n"
        if plan["reasons"]:
            return text + "BLOCCATO " + ", ".join(plan["reasons"]), 1
        return text + "Piano SHA256 " + digest, 0
    sizes = {k: v["estimate"] for k, v in plan["families"].items()}
    measures = dict(estimatedBytes=plan["estimatedBytes"], familyBytes=sizes,
                    excludedItems=len(plan["excluded"]))
    if args.measure:
        return measures, int(bool(plan["reasons"]))
    return dict(status="HELD" if plan["reasons"] else "PLANNED", reasons=plan["reasons"],
                planSha256=digest, **measures, families=plan["families"], excluded=plan["excluded"],
                unclassified=plan["unclassified"]), int(bool(plan["reasons"]))


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    command = sub.add_parser("pull")
    command.add_argument("profile", type=Path)
    command.add_argument("action", choices=("plan", "apply", "verify"))
    command.add_argument("--plan-sha256")
    for mode in ("plan", "apply", "status", "retire"):
        command = sub.add_parser(mode)
        command.add_argument("profile", type=Path)
        if mode == "plan":
            command.add_argument("--measure", action="store_true")
        else:
            command.add_argument("--plan-sha256", required=True)
        if mode == "retire":
            command.add_argument("--manifest-sha256", required=True)
    command = sub.add_parser("verify")
    command.add_argument("folder", type=Path)
    command.add_argument("--identity", type=Path)
    command.add_argument("--age", default="age")
    command.add_argument("--lab-profile", type=Path)
    command.add_argument("--plan-sha256")
    args = parser.parse_args(argv)
    try:
        result, code = run(args)
    except Held as exc:
        result = str(exc) if str(exc).startswith("Solo sul server") else dict(status="HELD", reason=str(exc))
        code = 1
    except (OSError, ValueError, TypeError, KeyError, IndexError, StopIteration,
            subprocess.SubprocessError, tarfile.TarError, RecursionError, ImportError, AttributeError):
        result, code = dict(status="HELD", reason="CAPTURE_IO_OR_FORMAT"), 1
    print(result if isinstance(result, str) else json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
