"""Private A2 tick. Never requests GitHub permissions or credentials from the runner."""
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    import fcntl
    root = Path(__file__).resolve().parents[1]
    fd = os.open(root.parent, os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_SH)
    sys.path.insert(0, str(root / "lib"))

if __package__:
    from .core import digest, due, now, request, require
else:
    from update_core import digest, due, now, request, require


def source_reader(config):
    from store import trusted
    token = trusted(config["sourceTokenFile"], private=True).read_text().strip()
    return lambda path: request(config["githubApi"], token, "/repos/" + config["repository"] + path)


def owner_client(config):
    from store import trusted
    token = trusted(config["ownerTokenFile"], private=True).read_text().strip()
    return lambda path, data=None: request(config["owner"], token, path, data)


def outcome(plan, receipt, active, ready):
    stamp = digest(plan)
    require(receipt["planSha256"] == stamp and ready, "RECEIPT_DRIFT")
    if receipt["status"] == "READY":
        require(active["Id"] == receipt["successorCid"] and active["Image"] == plan["ci"]["imageId"],
                "SUCCESSOR_DRIFT")
        return "INSTALLED"
    require(receipt["rollback"] == "ROLLED_BACK" and active["Id"] == receipt["restoredCid"] == plan["oldCid"]
            and active["Image"] == plan["oldImage"], "RECOVERY_DRIFT")
    return "RECOVERED"


def recover(root, cfg, binding):
    from module_release import operation, recovery
    from store import read, save
    import module_receipt

    state = root / "state"
    run, stamp = binding["releaseRunRef"], binding["releasePlanHash"]
    require(binding["deployCommit"] == cfg["commit"], "COMMIT_DRIFT")
    plan = read(state / run / "plan")["plan"]
    require(digest(plan) == stamp and plan["migrationMode"] == "none", "PLAN_DRIFT")
    p = cfg["modules"]["mcp"]
    parent = Path(p["journal"])
    directory = parent / stamp
    rt = operation.Docker(p)
    with operation.public_output.scope(p, run, key_path=cfg.get("fingerprintKeyFile")):
        operation.public_output.use_plan(plan)
        if (parent / "mcp.lock").exists():
            proposal = recovery.proposal(p, rt)
            require(proposal["sourcePlan"] == stamp, "RECOVERY_DRIFT")
            recovery.resume(p, rt, proposal)
        doc = rt.inspect(p["container"])
        ready = operation.ready(rt, doc, p["readiness"])
        if not (directory / "receipt.json").exists():
            # Interrupted after authorization, before first effect. Never re-apply.
            require(doc["Id"] == plan["oldCid"] and doc["Image"] == plan["oldImage"] and ready,
                    "RECEIPT_MISSING")
            return dict(binding, state="RELEASE_FAILED")
        result = read(directory / "receipt.json")
        status = outcome(plan, result, doc, ready)
        if status == "INSTALLED":
            tip = state / "module-mcp.ready"
            if "receiptSigning" in p:
                module_receipt.attest(p["receiptSigning"], directory, issue=True)
            if not tip.exists() or read(tip)["planSha256"] != stamp:
                save(tip, dict(run=run, phase="apply", planSha256=stamp), replace=True)
        return dict(binding, state=status, receiptRef=digest(result), activeImageId=doc["Image"], ready=True)


def tick(root):
    import fcntl
    from store import trusted, read, save
    from pipeline import complete_policy, prepare_entry_environment
    prepare_entry_environment()
    cfg = complete_policy(root)
    config = read(root / "updates.json")
    state = root / "state"
    failed = False
    for claim in state.glob("update-" + "[0-9a-f]" * 64):
        ack, receipt = claim.with_suffix(".ack"), claim.with_suffix(".receipt")
        if ack.exists():
            continue
        try:
            if not receipt.exists():
                with trusted(root / "lock", private=True).open("rb") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    save(receipt, recover(root, cfg, read(claim)))
            payload = read(receipt)
            result = owner_client(config)("/release/receipt", payload)
            require(result["key"] == payload["key"] and result["state"] == payload["state"], "ACK_DRIFT")
            save(ack, result)
        except Exception:
            failed = True
    if config.get("UPDATE_SCAN_ENABLED") is True:
        owner = owner_client(config)
        schedule = owner("/scan/schedule")
        if due(schedule, now()):
            owner("/scan/tick", {"expectedRevision": schedule["revision"],
                                 "reservationRef": schedule.get("reservationRef")})
    require(not failed, "RECOVERY_PENDING")


if __name__ == "__main__":
    try:
        tick(Path(__file__).resolve().parents[1])
    except Exception:
        sys.exit("UPDATE_TICK_INCOMPLETE")
