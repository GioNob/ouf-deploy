"""Two reviews under the A2 lock. Only the installed batch selects resources."""
import json

from mandate import digest, intent, need
from module_release import bootstrap, instance
from module_release.operation import confirm
from store import bound, read

MODULES = ("onboarding", "udp", "ingestion", "semantic", "mcp")


class Waiting(Exception):
    pass


def checked(row, status, expected):
    if row["status"] == "RETRY":
        raise Waiting
    need(row["status"] == status and row["planSha256"] == digest(expected), "DATABASE_PLAN_DRIFT")
    if status == "PLANNED":
        need(row["plan"] == expected, "DATABASE_PLAN_DRIFT")
    else:
        need(all(row[k] == v for k, v in expected.items()), "DATABASE_RECEIPT_DRIFT")
    return row


def execute(cfg, state, req, review):
    batch = json.loads(bound(cfg["d213"]).read_bytes())
    directory = state / req["run"]
    phase = req["phase"]
    stamp = digest(batch)
    pg, plan, db = batch["instance"], batch["instancePlan"], batch["databases"]
    need(batch["strategy"] == "D-213" and batch["status"] == "DRAFT"
         and not batch["instanceReceipt"] and not batch["receipts"] and set(db) == set(MODULES)
         and all(db[m]["module"] == m and db[m]["journal"] == pg["journal"]
                 and db[m]["instanceSha256"] == digest(plan) for m in MODULES), "DATABASE_SCOPE")
    request = dict(req, phase="plan", digest=intent(req))
    proposal = dict(batchSha256=stamp, request=request, instanceSha256=digest(plan))
    confirm(directory, phase + ".review", dict(request=req, review=review))
    try:
        if phase == "plan":
            checked(instance.plan(pg), "PLANNED", plan)
            confirm(directory, "plan", proposal)
            return dict(status="PLANNED", digest=digest(proposal), batchSha256=stamp,
                        instanceSha256=digest(plan))
        need(read(directory / "plan") == proposal, "DATABASE_PARENT_DRIFT")
        if phase == "apply":
            need(req["digest"] == digest(proposal), "DATABASE_PARENT_DRIFT")
            peer = checked(instance.apply(pg, digest(plan)), "READY", plan)
            plans = {m: checked(bootstrap.plan(db[m]), "PLANNED", bootstrap.proposal(db[m], peer))["plan"]
                     for m in MODULES}
            group = dict(parent=digest(proposal), instanceReceipt=peer, plans=plans)
            confirm(directory, "apply.result", group)
            return dict(status="READY", digest=digest(group), plans={m: digest(p) for m, p in plans.items()})
        group = read(directory / "apply.result")
        need(req["digest"] == digest(group) and group["parent"] == digest(proposal)
             and instance.approved(db["mcp"]) == group["instanceReceipt"], "DATABASE_GROUP_DRIFT")
        receipts = {}
        for module in MODULES:
            body = group["plans"][module]
            need(body == bootstrap.proposal(db[module], group["instanceReceipt"]), "DATABASE_GROUP_DRIFT")
            receipts[module] = checked(bootstrap.apply(db[module], digest(body)), "CREATED", body)
        result = dict(batchSha256=stamp, instanceReceipt=group["instanceReceipt"], bootstrapReceipts=receipts)
        confirm(directory, "bootstrap.result", result)
        return dict(status="CREATED", digest=digest(result), receipts={m: digest(r) for m, r in receipts.items()})
    except (Waiting, OSError):
        pending = dict(status="RETRY", digest=req["digest"], reason="DATABASE_UNAVAILABLE")
        confirm(directory, phase + ".retry", pending)
        return pending
