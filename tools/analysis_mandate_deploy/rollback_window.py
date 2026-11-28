"""Run the D-080 predecessor rehearsal through approved installation commands."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from .approval import plan_pin, remaining
from .pki import private_path
from .profile import LINKS, PIN, load, matches, unique_object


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
INSTALL_STAGES = {"candidate": "install-candidate", "resume-candidate-fenced": "install-candidate-fenced"}
FENCE_READ_STAGES = {
    "fence-mcp", "read-fences", "rollback", "predecessor", "resume-baseline", "resume-candidate-fenced",
}
NETWORK_FENCE = {"bootNetworkFence": True, "liveNetworkFence": True}
SQL = Path(__file__).resolve().parents[2] / "ops" / "d104"
WRITER_IDENTITY = """\
SELECT 1 / (NOT pg_catalog.pg_is_in_recovery()
    AND system_identifier::text = :'system_identifier'
    AND (SELECT oid::text FROM pg_catalog.pg_database
         WHERE datname = pg_catalog.current_database()) = :'database_oid')::int
FROM pg_catalog.pg_control_system();
"""


def validate(plan, *, require_bindings=False):
    if not isinstance(plan, dict) or plan.get("contract") != CONTRACT:
        raise ValueError("invalid rollback window plan")
    base_fields = {
        "contract", "installation", "databaseFixtureSha256", "runnerSha256", "predecessor", "candidate",
    }
    legacy = set(plan) == base_fields
    if set(plan) != base_fields | {"writer", "containers", "receivers"} and (require_bindings or not legacy):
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
    if legacy:
        return
    writer = plan["writer"]
    if not isinstance(writer, dict) or set(writer) != {"service", "systemIdentifier", "databaseOid"}:
        raise ValueError("pin the fixture writer")
    matches(writer["service"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", "libpq service")
    matches(writer["systemIdentifier"], r"[1-9][0-9]{0,19}", "PostgreSQL system identifier")
    matches(writer["databaseOid"], r"[1-9][0-9]{0,9}", "PostgreSQL database OID")

    containers = plan["containers"]
    if not isinstance(containers, dict) or set(containers) != COMPONENTS:
        raise ValueError("list running containers for every component")
    targets = set()
    for replicas in containers.values():
        if not isinstance(replicas, list) or not replicas:
            raise ValueError("each component requires at least one container")
        for replica in replicas:
            if not isinstance(replica, dict) or set(replica) != {"context", "name"}:
                raise ValueError("invalid container reference")
            target = tuple(matches(replica[field], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", field)
                           for field in ("context", "name"))
            if target in targets:
                raise ValueError("duplicate container target")
            targets.add(target)

    receivers = plan["receivers"]
    if not isinstance(receivers, list):
        raise ValueError("list all firewall receivers")
    roles = set()
    for receiver in receivers:
        if not isinstance(receiver, dict) or set(receiver) != {
            "role", "transport", "profile", "fragment", "bootRuleset",
        } or receiver["role"] not in LINKS:
            raise ValueError("invalid firewall receiver")
        roles.add(receiver["role"])
        for field in ("profile", "fragment", "bootRuleset"):
            matches(receiver[field], r"/[^\x00-\x1f\x7f]+", field)
        transport = receiver["transport"]
        if not isinstance(transport, list):
            raise ValueError("invalid firewall transport argv")
        for arg in transport:
            matches(arg, r"[^\x00\r\n]{1,4096}", "transport argument")
        if transport:
            matches(transport[0], r"/[^\x00-\x1f\x7f]+", "transport executable")
    if roles != set(LINKS):
        raise ValueError("both network fences are required")


def require_observations(stage, result, plan):
    expected = {
        "stage": stage, "installation": plan["installation"],
        "databaseFixtureSha256": plan["databaseFixtureSha256"],
        **EXPECTATIONS[stage],
    }
    if stage in IMAGE_PHASES:
        expected["images"] = plan[IMAGE_PHASES[stage]]
    if (not isinstance(result, dict) or set(result) != set(expected)
            or any(type(result[key]) is not type(value)
                   or (not 0 < result[key] <= value if key == "legacyDelegationMaxSeconds" else result[key] != value)
                   for key, value in expected.items())):
        raise ValueError(f"{stage}: required observations did not match")


class Rehearsal:
    def __init__(self, plan, plan_path, runner, approval_path, operation):
        self.plan = plan
        self.plan_path = plan_path
        self.runner = runner
        self.approval_path = approval_path
        self.operation = operation

    def command(self, argv, *, data=None):
        timeout = min(900, remaining(self.approval_path, self.plan_path, self.plan, self.operation))
        result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=False, timeout=timeout, stdin=subprocess.DEVNULL if data is None else None)
        if result.returncode or len(result.stdout) > 65536:
            raise ValueError("window command failed")
        return result.stdout

    def writer(self, *, apply=False, read=False):
        writer = self.plan["writer"]
        script = WRITER_IDENTITY
        if apply:
            script += (SQL / "fence-mcp.sql").read_text(encoding="ascii") + WRITER_IDENTITY
        if read:
            script += (SQL / "read-mcp-fence.sql").read_text(encoding="ascii")
        result = self.command([
            "psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-v",
            f"system_identifier={writer['systemIdentifier']}", "-v", f"database_oid={writer['databaseOid']}",
            "--dbname", f"service={writer['service']}", "--file", "-",
        ], data=script.encode("ascii"))
        expected = [b"1"] * (2 if apply else 1) + ([b"t"] if read else [])
        if result.splitlines() != expected:
            raise ValueError("fixture writer or committed MCP fence differs from the approved plan")

    def network(self, operation):
        for receiver in self.plan["receivers"]:
            transport = receiver["transport"]
            argv = [*transport, "python3" if transport else sys.executable, "-m",
                    "tools.analysis_mandate_deploy.firewall", operation, receiver["role"],
                    "--profile", receiver["profile"], "--fragment", receiver["fragment"],
                    "--boot-ruleset", receiver["bootRuleset"]]
            if operation == "close":
                argv.extend(["--plan", str(self.plan_path), "--approval", str(self.approval_path)])
            if self.command(argv).splitlines() != [b"D104_NETWORK_FENCED"]:
                raise ValueError("receiver did not verify the boot and live fence")

    def images(self, phase):
        pins = self.plan[phase]
        for component, replicas in self.plan["containers"].items():
            expected = pins[component].encode("ascii")
            for replica in replicas:
                observed = self.command([
                    "docker", "--context", replica["context"], "inspect", "--type", "container", "--format",
                    "{{if .State.Running}}{{.Image}}{{end}}", replica["name"],
                ])
                if observed.splitlines() != [expected]:
                    raise ValueError(f"{component}: running image differs from the {phase} pin")
        return pins

    def owner(self, stage):
        if hashlib.sha256(private_path(self.runner).read_bytes()).hexdigest() != self.plan["runnerSha256"]:
            raise ValueError("private window runner differs from its approved SHA-256")
        result = json.loads(self.command([self.runner, stage, self.plan_path]), object_pairs_hook=unique_object)
        if not isinstance(result, dict):
            raise ValueError("private window runner must return an object")
        return result

    def __call__(self, stage):
        result = {"stage": stage, "installation": self.plan["installation"],
                  "databaseFixtureSha256": self.plan["databaseFixtureSha256"]}
        self.writer()
        if stage == "close-network":
            self.network("close")
            return result | NETWORK_FENCE
        if stage in FENCE_READ_STAGES:
            self.network("verify")
            self.writer(apply=stage == "fence-mcp", read=True)
        if stage in INSTALL_STAGES and self.owner(INSTALL_STAGES[stage]) != {}:
            raise ValueError("unexpected response from governed installation command")
        if stage == "rollback":
            self.images("candidate")
        if stage in IMAGE_PHASES:
            self.images(IMAGE_PHASES[stage])
        observed = self.owner(stage)
        if stage in FENCE_READ_STAGES:
            self.network("verify")
            self.writer(read=True)
            for key, value in (NETWORK_FENCE | {"mcpWriterFence": True}).items():
                if key in EXPECTATIONS[stage]:
                    result[key] = value
        else:
            self.writer()
        if stage in IMAGE_PHASES:
            result["images"] = self.images(IMAGE_PHASES[stage])
            writer = {key: value for key, value in self.plan["writer"].items() if key != "service"}
            expected_writers = {f"{replica['context']}/{replica['name']}": writer
                                for replica in self.plan["containers"]["mcp"]}
            if observed.pop("runtimeWriters", None) != expected_writers:
                raise ValueError("MCP runtime did not use the approved fixture writer")
        if "legacyDelegationMaxSeconds" in EXPECTATIONS[stage]:
            lifetimes = observed.pop("legacyDelegationLifetimesSeconds", None)
            if (not isinstance(lifetimes, dict) or set(lifetimes) != {"iam", "gateway"}
                    or any(type(value) is not int or value <= 0 for value in lifetimes.values())):
                raise ValueError("legacy probe requires separately measured IAM and Gateway lifetimes")
            result["legacyDelegationMaxSeconds"] = max(lifetimes.values())
        if "oldWorkerAndLegacyClaimDenied" in EXPECTATIONS[stage]:
            trials = observed.pop("batchClaimTrials", None)
            if not isinstance(trials, dict) or set(trials) != {"worker", "legacy", "interactiveDispatches"}:
                raise ValueError("both batch claim probes and their dispatch count are required")
            analysis_ids = []
            for claim in (trials["worker"], trials["legacy"]):
                if not isinstance(claim, dict) or set(claim) != {"analysisId", "outcome"} or claim["outcome"] != "DENIED":
                    raise ValueError("batch claim was not denied")
                analysis_ids.append(matches(claim["analysisId"], r"[!-~]{1,512}", "batch analysis ID"))
            if analysis_ids[0] != analysis_ids[1]:
                raise ValueError("batch claims did not target the same analysis")
            result["oldWorkerAndLegacyClaimDenied"] = True
            result["interactiveFallbacks"] = trials["interactiveDispatches"]
        if stage == "rollback":
            self.images("predecessor")
        if result.keys() & observed.keys():
            raise ValueError("private runner returned observations owned by the rehearsal")
        return result | observed


def mark(handle, stage, state):
    handle.write(f"{stage} {state}\n")
    handle.flush()
    os.fsync(handle.fileno())


def require_completed_rollback(plan, journal):
    records = [f"PLAN {plan_pin(plan)}"]
    records.extend(f"{stage} {state}" for stage in STAGES for state in ("STARTED", "VERIFIED"))
    if journal.read_text(encoding="ascii").splitlines() != records:
        raise ValueError("resume requires the completed rollback journal for this exact plan")


def execute(plan, journal, stages, invoke):
    directory = private_path(journal.parent, directory=True)
    with (directory / journal.name).open("x", encoding="ascii") as handle:
        parent = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        mark(handle, "PLAN", plan_pin(plan))
        run_window(handle, plan, invoke, stages)


def run_window(handle, plan, invoke, stages=STAGES):
    for stage in stages:
        mark(handle, stage, "STARTED")
        require_observations(stage, invoke(stage), plan)
        mark(handle, stage, "VERIFIED")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--runner", type=Path)
    parser.add_argument("--journal", type=Path)
    parser.add_argument("--approval", type=Path)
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
            operation = "resume" if args.resume_from else "rollback"
            remaining(args.approval, path, plan, operation)
            if args.resume_from:
                require_completed_rollback(plan, private_path(args.resume_from))
            runner = private_path(args.runner)
            if hashlib.sha256(runner.read_bytes()).hexdigest() != plan["runnerSha256"]:
                raise ValueError("private window runner differs from its approved SHA-256")
            rehearsal = Rehearsal(plan, path, runner, args.approval, operation)
            invoke = rehearsal if "writer" in plan else rehearsal.owner
            execute(plan, args.journal, stages, invoke)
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
