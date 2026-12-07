"""Run the signed D-107 fixture in a disposable Linux guest."""
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import ROOT, boot_id, command, versions

FIXTURE = ROOT / "d107-fixture"
sys.path[:0] = [str(FIXTURE / "tests"), str(FIXTURE)]
import d107_quota_chain_ci as chain
import test_semantic_provider_r3_v27 as seed


def fixture_files(folder):
    root = FIXTURE / "fixture-inputs" / folder
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def main(phase):
    if command("hostname") != "vmtest" or (os.geteuid(), os.getegid()) != (0, 0):
        raise ValueError("VM_D107_DISPOSABLE_GUEST_REQUIRED")
    spec = json.loads(Path("scenario.json").read_bytes())["caseReceipts"]["adapter-switch-quota"]
    checks = dict.fromkeys(spec[phase], False)
    details = {"services": "SIMULATED", **chain.grammar_adapter_fixture(FIXTURE)}
    record = {"phase": phase, "scenario": "g3/adapter-switch-quota", "bootId": boot_id(),
              "versions": versions(), "checks": checks, "details": details}
    try:
        if phase == "pre":
            checks["D107-GRAMMAR-INPUTS"] = spec["origin"] == chain.M.V40_PREDECESSOR
        else:
            inputs = {key: fixture_files(key) for key in ("files", "sources")}
            case = chain.QuotaChain("test_quota_forward_and_d080_return_through_v42")
            result = unittest.TestResult()
            with patch.object(chain, "r3_inputs", return_value=(inputs, None)), \
                    patch.object(seed, "fixture", return_value=(None, fixture_files("seed"))):
                case.run(result)
            if not result.wasSuccessful():
                details["fixtureFailures"] = [failure for _, failure in result.errors + result.failures]
                return 1
            heads = (case.origin_head, case.forward_head, case.return_head)
            details["heads"] = [{"sequence": head["sequence"], "roles": head["roles"],
                                 "acceptanceSha256": head["acceptanceSha256"]} for head in heads]
            for head, expected, check in zip(heads, (42, 43, 44),
                                            ("D107-42-SIGNED", "D107-SWITCH-43", "D107-SWITCH-44")):
                checks[check] = head["sequence"] == expected
            checks["D107-ADAPTER-RETAINED"] = len({
                (head["roles"]["adapter"]["containerId"], head["roles"]["adapter"]["imageManifestDigest"])
                for head in heads}) == 1
    finally:
        print(json.dumps(record, sort_keys=True), flush=True)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
