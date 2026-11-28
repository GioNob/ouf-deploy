"""Check the owner-approved interval for an exact D-080 plan and operation."""

import hashlib
import json
import time

from .pki import private_path
from .profile import load


CONTRACT = "ouf.deploy.analysis-mandate.window-approval.v1"


def plan_pin(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode("ascii")).hexdigest()


def remaining(approval_path, plan_path, plan, operation):
    if approval_path is None or load(private_path(plan_path)) != plan:
        raise ValueError("execution requires the unchanged approved plan and window")
    receipt = load(private_path(approval_path))
    if not isinstance(receipt, dict) or set(receipt) != {
        "contract", "planSha256", "operation", "opensAt", "closesAt",
    }:
        raise ValueError("invalid window approval")
    opens, closes = receipt["opensAt"], receipt["closesAt"]
    now = time.time()
    if (receipt["contract"] != CONTRACT or receipt["planSha256"] != plan_pin(plan)
            or receipt["operation"] != operation or type(opens) is not int or type(closes) is not int
            or not 0 <= opens <= now < closes <= 253402300799):
        raise ValueError("the approved window is not open for this exact operation")
    return closes - now
