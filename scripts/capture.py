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
from capture.contract import Held, custody, profile, registry, require, digest_file, read_json
from capture.host import Host
from capture.transfer import SERVER, DOWNLOADED, open_copy
from capture.plan import make_plan
from capture.survey import check_decision, approval_digest
from capture.verify import verify
from platform_restart.profile import save


def approved(path):
    custody(path)
    return approval_digest(path.read_text(encoding="utf-8"))


def reference_path(cfg, digest):
    require(re.fullmatch("[0-9a-f]{64}", digest or ""), "INVALID_PLAN_DIGEST")
    return Path(cfg["outputDir"]).parent / (".capture-decision-" + digest)


def run(args):
    entries = registry()
    if args.mode == "pull":
        from capture.transfer import pull
        return pull(args.profile, args.action, args.plan_sha256), 0
    if args.mode == "restore-iam":
        from capture.lab import restore_iam
        from capture.verify import open_verified
        require(digest_file(args.folder / "manifest.json") == args.manifest_sha256, "SCP_MANIFEST")
        with open_verified(args.folder, entries, args.identity, args.age) as opened:
            restore_iam(read_json(opened["docker-inventory"]), args.target)
        return dict(status="IAM ripristinato e riletto"), 0
    if args.mode == "open":
        return open_copy(args.folder, args.identity, args.age, args.manifest_sha256), 0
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
        status = "struttura verificata localmente" if args.identity else "cifrati verificati localmente"
        return dict(status=status, archives=verify(args.folder, entries, args.identity, args.age)), 0
    require(sys.platform == "linux" and os.geteuid() == 0 and sys.flags.isolated, "ROOT_ISOLATED_REQUIRED")
    os.umask(0o077)
    os.setpriority(os.PRIO_PROCESS, 0, 19)
    if args.mode == "propone":
        from capture.proposal import propose
        seed = {}
        if args.seed:
            custody(args.seed)
            require(not args.seed.stat().st_mode & 0o077, "PRIVATE_PROFILE_REQUIRED")
            seed = read_json(args.seed)
        return json.dumps(propose(seed), indent=2, sort_keys=True), 0
    cfg = profile(args.profile, entries)
    host = Host(cfg)
    commit = os.environ.get("OUF_CAPTURE_COMMIT") or subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True).strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "INVALID_COMMIT")
    manifest = Path(cfg["outputDir"]) / "manifest.json"
    if args.mode == "published":
        require(cfg["survey"]["destination"]["mode"] == "pull", "NOT_PULL")
        doc = read_json(manifest)
        require(doc["run"] == cfg["survey"]["run"] and doc.get("sealed"), "OTHER_RUN")
        verify(manifest.parent, entries)
        return dict(status=SERVER, planSha256=doc["planSha256"], run=doc["run"],
                    outputDir=cfg["outputDir"], manifestSha256=digest_file(manifest)), 0
    if args.mode == "changes":
        from capture.apply import changes
        with host.lock(manifest.parent):
            verify(manifest.parent, entries)
            doc = read_json(manifest)
            require(doc.get("sealed") and doc["run"] == cfg["survey"]["run"], "OTHER_RUN")
            delta = changes(host, cfg, entries, args.profile, commit, doc)
            return dict(status="novità" if delta else "nulla di nuovo", changes=delta,
                        manifestSha256=digest_file(manifest)), int(bool(delta))
    if args.mode == "status" and manifest.exists():
        doc = read_json(manifest)
        require(doc["planSha256"] == args.plan_sha256 and doc["run"] == cfg["survey"]["run"], "OTHER_RUN")
        verify(manifest.parent, entries)
        return dict(status=SERVER, planSha256=args.plan_sha256, manifestSha256=digest_file(manifest)), 0
    if args.mode == "apply":
        if getattr(args, "approved", None):
            require("survey" in cfg and not args.plan_sha256, "APPROVED_PLAN_REQUIRED")
            args.plan_sha256 = approved(args.approved)
        require(re.fullmatch(r"[0-9a-f]{64}", args.plan_sha256 or ""), "INVALID_PLAN_DIGEST")
    if "survey" in cfg and args.mode in ("apply", "status"):
        ref = reference_path(cfg, args.plan_sha256)
        if ref.exists():
            custody(ref)
            host.reviewed_decisions[args.plan_sha256] = read_json(ref)
    if args.mode == "apply":
        result = apply(host, cfg, entries, args.profile, commit, args.plan_sha256,
                       approval=getattr(args, "approved", None))
        if "survey" in cfg:
            from capture.transfer import push
            verify(manifest.parent, entries)
            checksum = digest_file(manifest)
            if cfg["survey"]["destination"]["mode"] == "ssh":
                require(push(cfg, result) == checksum, "DESTINATION_MISMATCH")
                return dict(status=DOWNLOADED, manifestSha256=checksum), 0
            return dict(status=SERVER, planSha256=args.plan_sha256, manifestSha256=checksum), 0
        return dict(status=SERVER, planSha256=result["planSha256"], archives=sorted(result["archives"])), 0
    plan, digest = make_plan(host, cfg, entries, args.profile, commit, remember=False)
    if args.mode == "status":
        if "survey" in cfg:
            check_decision(plan, digest, args.plan_sha256, host.reviewed_decisions.get(args.plan_sha256))
        else:
            require(not plan["reasons"] and digest == args.plan_sha256, "PLAN_CHANGED")
        return dict(status="PLANNED", estimatedBytes=plan["estimatedBytes"]), 0
    if "survey" in cfg and not args.measure:
        report = plan["inventory"]["report"]
        text = report + "\nStima byte " + str(plan["estimatedBytes"]) + "\n"
        if plan["reasons"]:
            return text + "BLOCCATO " + ", ".join(plan["reasons"]), 1
        # A digest alone cannot explain drift across CLI processes. This private
        # index is for diagnostics only, never for deciding whether to proceed.
        save(reference_path(cfg, digest), plan["decision"])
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
    command = sub.add_parser("propone")
    command.add_argument("--seed", type=Path)
    command = sub.add_parser("changes")
    command.add_argument("profile", type=Path)
    command = sub.add_parser("published")
    command.add_argument("profile", type=Path)
    command = sub.add_parser("pull")
    command.add_argument("profile", type=Path)
    command.add_argument("action", choices=("plan", "apply", "fetch", "verify"))
    command.add_argument("--plan-sha256")
    for mode in ("plan", "apply", "status"):
        command = sub.add_parser(mode)
        command.add_argument("profile", type=Path)
        if mode == "plan":
            command.add_argument("--measure", action="store_true")
        elif mode == "apply":
            source = command.add_mutually_exclusive_group(required=True)
            source.add_argument("--approved", type=Path)
            source.add_argument("--plan-sha256")
        else:
            command.add_argument("--plan-sha256", required=True)
    for mode in ("open", "restore-iam"):
        command = sub.add_parser(mode)
        command.add_argument("folder", type=Path)
        command.add_argument("--age", default="age")
        command.add_argument("--identity", type=Path, required=True)
        command.add_argument("--manifest-sha256", required=True)
        if mode == "restore-iam":
            command.add_argument("--target", type=Path, required=True)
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
