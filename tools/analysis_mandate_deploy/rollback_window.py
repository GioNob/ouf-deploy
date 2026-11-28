"""Run the D-080 predecessor rehearsal through approved installation commands."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from .pki import private_path
from .profile import PIN, load, matches, unique_object


CONTRACT = "ouf.deploy.analysis-mandate.rollback-window.v1"
COMPONENTS = {"gateway", "mcp", "authorization"}
STAGES = (
    "baseline", "candidate", "multi-host",
    "close-network", "drain", "fence-mcp", "read-fences", "rollback", "predecessor",
)
RESUME_STAGES = ("resume-baseline", "resume-candidate-fenced", "resume-authority")
LEGACY = {"legacyDelegationMaxSeconds": 60, "legacyReadWriteRetryPassed": True}
FENCED = {
    "bootNetworkFence": True, "liveNetworkFence": True, "mcpWriterFence": True,
    "batchStartDisabled": True, "inFlightDispatches": 0, "interactiveFallbacks": 0,
}
EXPECTATIONS = {
    "baseline": {**LEGACY, "populated": True},
    "candidate": {
        **LEGACY, "existingAnalysesKeepMode": True, "implicitBatchStarts": 0, "existingAnalysesEnrolled": 0,
        "explicitNewBatchPassed": True, "inFlightEffectObserved": True,
    },
    "multi-host": {
        "mcpToGateway": True, "gatewayToAuthorization": True,
        "otherToGatewayDenied": True, "otherToAuthorizationDenied": True,
        "mcpToAuthorizationDenied": True, "publicRoutesDenied": True,
        "wrongLeafDenied": True, "distinctHostsAndGatewayStores": True,
        "laterAdmissionsAfterRevocation": 0, "laterSemanticDispatchesAfterRevocation": 0,
    },
    "close-network": {"bootNetworkFence": True, "liveNetworkFence": True},
    "drain": {"batchStartDisabled": True, "inFlightDispatches": 0, "inFlightEffectReconciled": True},
    "fence-mcp": {"mcpWriterFence": True, "batchCheckpointsPreserved": True},
    "read-fences": {**FENCED, "oldWorkerAndLegacyClaimDenied": True},
    "rollback": {},
    "predecessor": {
        **LEGACY, **FENCED, "legacyDataPreserved": True, "batchCheckpointsPreserved": True,
        "additiveMigrationsRetained": True, "oldWorkerAndLegacyClaimDenied": True,
    },
    "resume-baseline": {**FENCED, "batchCheckpointsPreserved": True},
    "resume-candidate-fenced": {**FENCED, "batchCheckpointsPreserved": True},
    "resume-authority": {
        "resumedFromCheckpoint": True, "dispatchWithoutFreshAdmission": 0,
        "freshAuthorizedDispatch": True, "interactiveFallbacks": 0,
    },
}
IMAGE_PHASES = {
    "baseline": "predecessor", "candidate": "candidate", "read-fences": "candidate",
    "predecessor": "predecessor", "resume-baseline": "predecessor",
    "resume-candidate-fenced": "candidate", "resume-authority": "candidate",
}


def validate(plan):
    if not isinstance(plan, dict) or set(plan) != {
        "contract", "installation", "databaseFixtureSha256", "runnerSha256", "predecessor", "candidate",
    } or plan["contract"] != CONTRACT:
        raise ValueError("invalid rollback window plan")
    matches(plan["installation"], r"[!-~]{1,512}", "installation")
    for name in ("databaseFixtureSha256", "runnerSha256"):
        matches(plan[name], PIN, name)
    for phase in ("predecessor", "candidate"):
        images = plan[phase]
        if not isinstance(images, dict) or set(images) != COMPONENTS:
            raise ValueError("pin all three images for each phase")
        for component, image in images.items():
            matches(image, "sha256:" + PIN, component)
    if plan["predecessor"] == plan["candidate"]:
        raise ValueError("candidate and predecessor image sets must differ")


def require_observations(stage, result, plan):
    expected = {
        "stage": stage, "installation": plan["installation"],
        "databaseFixtureSha256": plan["databaseFixtureSha256"],
        **EXPECTATIONS[stage],
    }
    if stage in IMAGE_PHASES:
        expected["images"] = plan[IMAGE_PHASES[stage]]
    if (not isinstance(result, dict) or set(result) != set(expected)
            or any(type(result[key]) is not type(value) or result[key] != value
                   for key, value in expected.items())):
        raise ValueError(f"{stage}: required observations did not match")


def run_stage(runner, plan_path, stage, pin):
    if hashlib.sha256(runner.read_bytes()).hexdigest() != pin:
        raise ValueError("private window runner differs from its approved SHA-256")
    result = subprocess.run([runner, stage, plan_path], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=False, timeout=900)
    if result.returncode or len(result.stdout) > 65536:
        raise ValueError(f"{stage}: window runner failed")
    return json.loads(result.stdout, object_pairs_hook=unique_object)


def mark(handle, stage, state):
    handle.write(f"{stage} {state}\n")
    handle.flush()
    os.fsync(handle.fileno())


def plan_pin(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode("ascii")).hexdigest()


def require_completed_rollback(plan, journal):
    records = [f"PLAN {plan_pin(plan)}"]
    records.extend(f"{stage} {state}" for stage in STAGES for state in ("STARTED", "VERIFIED"))
    if journal.read_text(encoding="ascii").splitlines() != records:
        raise ValueError("resume requires the completed rollback journal for this exact plan")


def execute(plan, runner, plan_path, journal, stages):
    directory = private_path(journal.parent, directory=True)
    with (directory / journal.name).open("x", encoding="ascii") as handle:
        parent = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        mark(handle, "PLAN", plan_pin(plan))
        run_window(handle, plan, runner, plan_path, run_stage, stages)


def run_window(handle, plan, runner, plan_path, invoke, stages=STAGES):
    for stage in stages:
        mark(handle, stage, "STARTED")
        require_observations(stage, invoke(runner, plan_path, stage, plan["runnerSha256"]), plan)
        mark(handle, stage, "VERIFIED")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--runner", type=Path)
    parser.add_argument("--journal", type=Path)
    parser.add_argument("--resume-from", type=Path, help="completed rollback journal for a separate resume proof")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.execute and not (args.runner and args.journal):
            raise ValueError("execution requires the private runner and a new journal")
        path = private_path(args.plan) if args.execute else args.plan
        plan = load(path)
        validate(plan)
        stages = RESUME_STAGES if args.resume_from else STAGES
        if args.execute:
            if args.resume_from:
                require_completed_rollback(plan, private_path(args.resume_from))
            execute(plan, private_path(args.runner), path, args.journal, stages)
        else:
            print("\n".join(stages))
    except (OSError, ValueError, subprocess.TimeoutExpired, KeyError):
        print("D080_WINDOW_HELD", file=sys.stderr)
        return 2
    if args.execute:
        print("D080_RESUME_WITH_FRESH_AUTHORITY_VERIFIED" if args.resume_from
              else "D080_PREDECESSOR_VERIFIED_BATCH_FENCED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
