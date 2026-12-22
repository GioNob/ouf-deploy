"""One reviewed, read-only A2 capability at a time. No service owners in 09."""
from datetime import datetime, timezone
from pathlib import Path
import re
import stat
import time
from types import SimpleNamespace

# The isolated installer and entry inject their commit-pinned bootstrap module.
if __name__ != "a2_promotion":
    from . import bootstrap

canonical, require = bootstrap.canonical, bootstrap.require
RECONCILE = "PROMOTION_RECONCILIATION_REQUIRED"
REVIEW = "PROMOTION_REVIEW_REQUIRED"
FACT = "PROMOTION_FACT_UNPROVEN"
MANDATE = "PROMOTION_MANDATE_DENIED"
SCOPE = "PROMOTION_SCOPE"
REVIEW_CONTRACT = "ouf.a2-promotion-review.v1"
ACTIVE = ("host-inventory", "database-check", "gateway-check")

# Registration slots, deliberately separate from ACTIVE. Step, owner, inputs
# and phases. A creator proves its inputs, never the READY of its own output.
# Future owners must supply native validators, dispatch and protected jobs.
RESERVED = {
    "site-networks": ("10", "host", ("inventory",), ("plan", "apply")),
    "site-pki": ("11", "certificate", ("networks",), ("plan", "apply", "sign")),
    "site-postgresql": ("12", "database", ("networks", "pki"), ("plan", "apply")),
    "site-seaweedfs": ("13", "s3", ("networks", "pki"), ("plan", "apply")),
    "iam-create": ("14", "keycloak-ouf", ("pki", "database"), ("plan", "apply")),
    "iam-check": ("14", "existing-iam", ("pki",), ("proof",)),
    "site-ingress": ("15", "gateway", ("pki", "database", "iam"), ("plan", "apply")),
    "module-install": ("22", "instance", ("install-profile", "ci", "networks"), ("plan", "apply")),
    "flyway-migrate": ("23", "instance", ("gated-install", "database"), ("plan", "migrate")),
    "mcp-migrate": ("24", "mcp", ("publisher", "gated-install", "database"), ("plan", "migrate")),
    "site-authority": ("25", "authority", ("pki", "gateway"), ("plan", "apply", "sign")),
    "r3-create": ("26", "semantic", ("r3-enabled", "semantic", "authority"), ("plan", "apply")),
    "t2-enable": ("27", "instance", ("t2-enabled", "iam", "gateway", "modules"), ("plan", "apply")),
    "vertical-enable": ("27", "instance", ("vertical-enabled", "iam", "modules"), ("plan", "apply")),
}


def digest(value):
    return bootstrap.sha(canonical(value))


def record(path, code):
    return bootstrap.private_record(path, code)


def matches(document, expected, code):
    # JSON equality would accept True in place of revision 1.
    require(canonical(document) == canonical(expected), code)


def identity(cfg, site, owner):
    host = site["hosts"][owner]
    return {**{k: cfg[k] for k in ("installationId", "revision", "deployCommit",
                                    "profileSha256", "manifestSha256")},
            "hostId": owner, "a2Ref": host["a2Ref"], "runnerName": host["runnerName"],
            "runnerRepository": host["runnerRepository"]}


def current(doc, start, code, now):
    try:
        require(bootstrap.utc_timestamp(doc.get(start)) <= now
                < bootstrap.utc_timestamp(doc.get("validUntil")), code)
    except bootstrap.Invalid:
        raise bootstrap.Invalid(code, "$." + start) from None


def resource(site, host_id, operation, target):
    require(operation in ACTIVE and isinstance(target, str), SCOPE)
    if operation == "host-inventory":
        require(target == host_id, SCOPE)
        return None
    module = site["modules"].get(target)
    require(module and module["enabled"] is True and module["hostId"] == host_id, SCOPE)
    if operation == "database-check":
        database = site["storage"]["databases"].get(module.get("databaseId"))
        require(database, SCOPE)
        endpoint = database["endpointId"]
        kind, key = "database", module["databaseId"]
    else:
        endpoint = module["endpointIds"].get("gateway")
        require(endpoint and any(m["enabled"] and m["module"] == "gateway"
                                 and m["endpointIds"]["listen"] == endpoint
                                 for m in site["modules"].values()), SCOPE)
        kind, key = "gateway", endpoint
    owner = site["endpoints"][endpoint].get("hostId")
    require(owner in site["hosts"], SCOPE)
    return {"kind": kind, "resourceId": key, "hostId": owner}


def observation(journal, cfg, site, subject):
    # The custodian exports the owner's verified, current readback. The
    # consumer cannot substitute its local runner or choose the source file.
    fact = record(journal / f"a2-fact-{digest(subject)}.json", FACT)
    pins = ("cid", "frameSha256", "receiptSha256")
    jobs = ("runId", "runAttempt", "jobId")
    fields = (*pins, *jobs, "observedAt", "validUntil")
    expected = {"contract": "ouf.a2-observation.v1", **identity(cfg, site, subject["hostId"]),
                **subject, "status": "READY", **{k: fact.get(k) for k in fields}}
    matches(fact, expected, FACT)
    require(all(type(fact[k]) is int and fact[k] > 0 for k in jobs)
            and all(isinstance(fact[k], str) and re.fullmatch("[0-9a-f]{64}", fact[k])
                    for k in pins), FACT)
    return fact


def verify_readback(journal, operation, subject, fact):
    # Only the producing A2's read-only checks are supported in 09. Hash
    # the original bytes and decode that same read, without re-serialization.
    proof = journal / ("a2-proof-" + fact["receiptSha256"])
    try:
        info = proof.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size > 0, FACT)
        raw = proof.read_bytes()
        require(bootstrap.sha(raw) == fact["receiptSha256"], FACT)
        require(bootstrap.decode(raw) == {
            "contract": "ouf.a2-readback.v1", "operation": operation, "native": subject,
            "status": fact["status"], "cid": fact["cid"], "frameSha256": fact["frameSha256"],
        }, FACT)
    except (OSError, ValueError, RecursionError):
        raise bootstrap.Invalid(FACT, "$.receiptSha256") from None


def capability(cfg, journal, seed, operation, target):
    site = record(journal / "a2-site.json", SCOPE)
    require(digest(site) == cfg["profileSha256"] and site["contract"] == "ouf.site-profile.v1"
            and site["site"]["installationId"] == cfg["installationId"]
            and site["site"]["revision"] == cfg["revision"]
            and all(site["release"][k] == cfg[k] for k in ("manifestSha256", "deployCommit")), SCOPE)
    local = site["hosts"][cfg["hostId"]]
    require(all(local[k] == cfg[k] for k in (*bootstrap.RUNNER, "a2Ref", "seedRef")), SCOPE)
    subject = resource(site, cfg["hostId"], operation, target)
    fact = observation(journal, cfg, site, subject) if subject else None
    facts = digest(fact) if fact is not None else seed
    scope = {"operation": operation, "targetId": target}
    mandate = record(journal / f"a2-mandate-{digest(scope)}.json", MANDATE)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity(cfg, site, cfg["hostId"]), **scope, "phase": "proof",
                "factsSha256": facts, "seedReceiptSha256": seed,
                "validFrom": mandate.get("validFrom"), "validUntil": mandate.get("validUntil")}
    matches(mandate, expected, MANDATE)
    if fact is not None:
        verify_readback(journal, operation, subject, fact)
    grant = {**scope, "phase": "proof", "factsSha256": facts, "mandateSha256": digest(mandate)}
    # No evidence I/O between this single admission instant and the decision.
    now = datetime.now(timezone.utc)
    if fact is not None:
        current(fact, "observedAt", FACT, now)
    current(mandate, "validFrom", MANDATE, now)
    return grant


def base(root, entry, rule, cfg, source):
    def existing(path):
        bootstrap.root_tree(path)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, RECONCILE)
        return True

    # Replay 06 against the exact four installed files, seals and private job
    # reviews. No installation methods are exposed to the request path.
    target = SimpleNamespace(ROOT=root, ENTRY=entry, RULE=rule, REPO=Path(cfg["paths"]["rootClone"]),
                             promoting=True, seed_reviews=[], existing=existing,
                             fingerprint=lambda data, mode: {"sha256": bootstrap.sha(data), "mode": oct(mode)})
    _, plan, journal = bootstrap.plan(target, root / "profile.json", source, canonical(cfg))
    require(plan["attempt"] > 1, RECONCILE)
    return journal, plan["previousReceiptSha256"], target.seed_reviews


def delta(cfg, manifest, grant):
    proposal = {"contract": "ouf.a2-promotion.v1", "step": "09", "phase": "plan",
                "status": "PLANNED", **{k: cfg[k] for k in (*bootstrap.IDENTITY, "deployCommit",
                                                          "runnerName", "profileSha256", "manifestSha256")},
                "configSha256": digest(cfg), "beforeSha256": digest(manifest), "add": grant}
    return bootstrap.bind_attempt(proposal, manifest["attempt"] + 1, manifest["receiptSha256"])


def names(root, journal, attempt):
    stem = f"a2-promotion-{attempt:08d}"
    return (journal / (stem + ".intent.json"), journal / (stem + ".result.json"),
            root / f"a2-capabilities-{attempt:08d}.json")


def receipt(intent, finished, duration):
    plan = intent["plan"]
    return {**{k: v for k, v in plan.items() if k != "add"}, **intent["review"],
            "contract": "ouf.a2-promotion-result.v1", "phase": "apply", "status": "VERIFIED",
            **{k: plan["add"][k] for k in ("operation", "targetId", "factsSha256", "mandateSha256")},
            "intentSha256": digest(intent), "startedAt": intent["startedAt"],
            "finishedAt": finished, "durationMs": duration}


def extend(manifest, plan, result):
    return {**manifest, "attempt": plan["attempt"], "receiptSha256": digest(result),
            "grants": [*manifest["grants"], {**plan["add"], "planSha256": plan["planSha256"]}]}


def review_keys(approval):
    return {approval["reviewRef"], (approval["runId"], approval["runAttempt"], approval["jobId"])}


def unconsumed(journal, approved, denial):
    """One protected job approves one plan, whichever step consumed it first.

    A step replays only its predecessors. The shared journal also holds the
    intents of later steps, so check them all before entering the owner.
    """
    path = journal / ("a2-review-" + approved + ".json")
    if not path.exists():
        return  # The owner alone decides whether this plan needs a review.
    approval = record(path, denial)
    require({"reviewRef", "runId", "runAttempt", "jobId"} <= set(approval), denial)
    keys = review_keys(approval)
    for intent in sorted(journal.glob("*.intent.json")):
        consumed = record(intent, RECONCILE)
        if consumed["plan"]["planSha256"] != approved:
            require(keys.isdisjoint(review_keys(consumed["review"])), denial)


def history(root, journal, cfg, seed, seed_reviews):
    manifest = {"contract": "ouf.a2-capabilities.v1", "attempt": 0, "grants": [],
                "seedReceiptSha256": seed, "receiptSha256": seed}
    pending = set(journal.glob("a2-promotion-*")) | set(root.glob("a2-capabilities-*"))
    reviews = set().union(*(review_keys(r) for r in seed_reviews))
    while pending:
        paths = names(root, journal, manifest["attempt"] + 1)
        require(set(paths) <= pending, RECONCILE)
        pending.difference_update(paths)
        intent, result, closed = (record(p, RECONCILE) for p in paths)
        require(set(intent) == {"plan", "review", "startedAt"}, RECONCILE)
        proposal = delta(cfg, manifest, intent["plan"]["add"])
        matches(intent["plan"], proposal, RECONCILE)
        approval = intent["review"]
        bootstrap.verify_review(approval, proposal, RECONCILE, contract=REVIEW_CONTRACT)
        require(reviews.isdisjoint(review_keys(approval)), RECONCILE)
        reviews.update(review_keys(approval))
        require(bootstrap.utc_timestamp(intent["startedAt"]) <= bootstrap.utc_timestamp(result["finishedAt"])
                and type(result["durationMs"]) is int and result["durationMs"] >= 0, RECONCILE)
        matches(result, receipt(intent, result["finishedAt"], result["durationMs"]), RECONCILE)
        manifest = extend(manifest, proposal, result)
        matches(closed, manifest, RECONCILE)
    return manifest, reviews


def review(journal, plan):
    approval = record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(approval, plan, REVIEW, contract=REVIEW_CONTRACT)
    return approval


def admitted(root, journal, cfg, manifest, operation, target, approved):
    # Only the last generation of a given scope can ever be used.
    for index in range(manifest["attempt"], 0, -1):
        grant = manifest["grants"][index - 1]
        if (grant["operation"], grant["targetId"]) != (operation, target):
            continue
        require(grant["planSha256"] == approved, SCOPE)
        intent = record(names(root, journal, index)[0], RECONCILE)
        matches(review(journal, intent["plan"]), intent["review"], REVIEW)
        live = capability(cfg, journal, manifest["seedReceiptSha256"], operation, target)
        matches(grant, {**live, "planSha256": approved}, "PROMOTION_DRIFT")
        return
    raise bootstrap.Invalid(SCOPE, "$.operation")


def dispatch(request, cfg, root, entry, rule):
    operation, target = request["operation"], request["targetId"]
    require(operation in ACTIVE, SCOPE)
    journal, seed, initial = base(root, entry, rule, cfg, bootstrap.pinned_blob(cfg, "bootstrap"))
    manifest, _ = history(root, journal, cfg, seed, initial)
    admitted(root, journal, cfg, manifest, operation, target, request["planSha256"])
    return {"operation": operation, "status": "VERIFIED", "planSha256": request["planSha256"]}


def run(inst, args, source, cfg):
    """Called only under both installer locks. No writes on plan or exact retry."""
    root = inst.ROOT
    operation, target = args.operation, args.target_id
    journal, seed, initial = base(root, inst.ENTRY, inst.RULE, cfg, source)
    manifest, reviews = history(root, journal, cfg, seed, initial)
    grant = capability(cfg, journal, seed, operation, target)
    for previous in reversed(manifest["grants"]):
        if (previous["operation"], previous["targetId"]) == (operation, target):
            approved = previous["planSha256"]
            if previous == {**grant, "planSha256": approved}:
                require(args.mode == "plan" or args.plan_sha256 == approved, "INSTALL_PLAN_DRIFT")
                admitted(root, journal, cfg, manifest, operation, target, approved)
                print(canonical({"status": "UNCHANGED", "planSha256": approved}).decode())
                return
            break
    proposal = delta(cfg, manifest, grant)
    if args.mode == "plan":
        print(canonical(proposal).decode())
        return
    require(args.mode == "apply" and args.plan_sha256 == proposal["planSha256"], "INSTALL_PLAN_DRIFT")
    approval = review(journal, proposal)
    require(reviews.isdisjoint(review_keys(approval)), REVIEW)
    intent_path, result_path, closure = names(root, journal, proposal["attempt"])
    start = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": proposal, "review": approval, "startedAt": started.isoformat()}
    bootstrap.append_record(inst, intent_path, intent)
    # Every partial prefix blocks further use. Never overwrite an earlier
    # generation or repair an ambiguous attempt by repeating the command.
    matches(review(journal, proposal), approval, REVIEW)
    matches(capability(cfg, journal, seed, operation, target), grant, "PROMOTION_DRIFT")
    finished = datetime.now(timezone.utc)
    require(finished >= started, RECONCILE)
    result = receipt(intent, finished.isoformat(), (time.monotonic_ns() - start) // 1_000_000)
    bootstrap.append_record(inst, closure, extend(manifest, proposal, result))
    # A generation is unusable until the exact result pinned in it exists.
    require(inst.inspect(args.profile, initial=True) == (source, canonical(cfg))
            and base(root, inst.ENTRY, inst.RULE, cfg, source) == (journal, seed, initial), RECONCILE)
    matches(review(journal, proposal), approval, REVIEW)
    matches(capability(cfg, journal, seed, operation, target), grant, "PROMOTION_DRIFT")
    bootstrap.append_record(inst, result_path, result)
    checked, _ = history(root, journal, cfg, seed, initial)
    admitted(root, journal, cfg, checked, operation, target, args.plan_sha256)
    print(canonical(result).decode())
