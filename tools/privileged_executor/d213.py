"""One window review under the A2 lock. Only the installed batch selects resources."""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time

from mandate import Held, digest, hex64, intent, need
from module_release import bootstrap, instance, operation
from module_release.operation import confirm
from store import bound, read, save

MODULES = ("onboarding", "udp", "ingestion", "semantic", "mcp")
ORDER = ("apply", "bootstrap", "onboarding", "gateway-AVVIO", "semantic-R3", "udp", "ingestion", "mcp")
ORDINARY = tuple(name for name in ORDER if name in MODULES)
# These rules are part of the reviewed digest. The protected commit fixes the calculators.
RULES = {
    "semantic": "next forward empty, separate CREATED database, full Flyway inventory before independent sign",
    "postgresCid": "instance.apply READY, exact instancePlan",
    "system": "READY, distinct sourceSystem",
    "databaseOid": "bootstrap CREATED, unique per instance",
    "roleOid": "bootstrap CREATED, unique per instance",
    "bootstrapSha256": "bootstrap.proposal(database, READY)",
    "catalogHash": "MCP only, live Semantic publication and ACK on approved mirror and destination",
    "run": "same actor, protected workflow, first run per ordered module",
    "bootstrapReceiptSha256": "exact CREATED row from this run",
    "fingerprintRun": "native CI repository, run and attempt from approved profile",
    "profileSha256": "native binding of reconstructed profile",
    "requestSha256": "native binding of reconstructed install request",
    "bindCustody": "native approved_custody, fresh",
    "cid": "native install claim and verified frame",
    "frameSha256": "native signal and READY for that cid",
}


def check_deadline(req):
    try:
        end = datetime.strptime(req["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        need(False, "WINDOW_DEADLINE_INVALID")
    need(time.time() < end.timestamp(), "WINDOW_EXPIRED")


def guarded(proposal, action, *args):
    # The executor lock protects the active pointer, but time advances during native checks.
    def guard():
        try:
            check_deadline(proposal["request"])
        except Held as error:
            raise operation.EffectDenied(str(error)) from None

    token = operation.effect_guard.set(guard)
    try:
        result = action(*args)
        if result.get("reason") in ("WINDOW_EXPIRED", "WINDOW_DEADLINE_INVALID"):
            raise Held(result["reason"])
        return result
    except operation.EffectDenied as error:
        raise Held(str(error)) from None
    finally:
        operation.effect_guard.reset(token)


def target(cfg):
    return {k: cfg.get(k) for k in ("commit", "repositoryId", "branch", "runnerName", "runner",
                                     "environment", "environmentId", "reviewerIds", "socket")}


def proposal_for(cfg, req, batch, gateway=None):
    proposal = dict(batchSha256=digest(batch), request=dict(req, phase="plan", digest=intent(req)),
                instanceSha256=digest(batch["instancePlan"]), target=target(cfg), draft=cfg["d213"],
                subjects=digest(cfg.get("queue", {}).get("subjectTenants")), order=list(ORDER), bootstrapOrder=list(MODULES), rules=RULES)
    if gateway is not None:
        proposal["gateway"] = gateway
    return proposal


def verify_profile(batch, cfg, module, receipt):
    expected = copy.deepcopy(batch["modules"][module])
    expected["generation"]["bootstrapSha256"] = receipt["planSha256"]
    migration = expected["migration"]
    migration["database" if module == "mcp" else "flyway"]["postgresCid"] = receipt["postgresCid"]
    need(expected.pop("fingerprintKeyFile") == cfg.get("fingerprintKeyFile"), "WINDOW_PROFILE_DRIFT")
    if module == "mcp" and "ontopia" in batch:
        delivery = batch["ontopia"]
        policy = delivery["policy"]
        pin = dict(template=digest(expected), tenant=delivery["tenant"], mirror=policy["manifestSha256"],
                   search=policy["search"], commit=policy["commit"], base=delivery["catalogHash"],
                   destination=delivery["destinationSha256"], policy=digest(policy))
        need(cfg["d213Gateway"].get("catalogue") == pin, "WINDOW_CATALOGUE_DRIFT")
        def entry(profile):
            rows = [r for r in profile["install"]["env"] if r["name"] == "OUF_ANALYSIS_TABLE_CATALOG_HASH"]
            need(len(rows) == 1, "WINDOW_CATALOGUE_DRIFT")
            return rows[0]
        entry(expected)["value"] = entry(cfg["modules"][module])["value"]
    need(digest(expected) == digest(cfg["modules"][module]), "WINDOW_PROFILE_DRIFT")


def verify_install(parent, profile, body):
    """The native planner and apply independently compute custody and request bindings."""
    from module_release import install_operation as install, public_output
    module = profile["module"]
    proposal = read(parent / "plan")
    batch = json.loads(bound(proposal["draft"]).read_bytes())
    receipt = read(parent / "bootstrap.result")["bootstrapReceipts"][module]
    destination = {k: receipt[k] for k in ("postgresCid", "system", "database", "databaseOid", "role", "roleOid")}
    destination["bootstrapReceiptSha256"] = digest(receipt)
    migration = profile["migration"]
    pair = dict(mode="new", origin=None, destination=destination, migrationMode=migration["mode"])
    if module == "mcp":
        pair.update(migrationsSha256=digest(migration["migrations"]), targetSchemaSha256=migration["targetSchemaSha256"])
    public_output.begin(profile, {}, {})
    need(digest(body["artifact"]) == digest(batch["inventories"][module]["artifact"]), "WINDOW_ARTIFACT_DRIFT")
    need(digest(body["generation"]) == digest(pair), "WINDOW_DESTINATION_DRIFT")
    preconditions = dict(absent=[profile["container"], profile["install"]["failedName"]], pending=False,
                         bindingsFree=True, bindCustody=body["preconditions"]["bindCustody"], previousIsolations=[],
                         networks={k: {"NetworkID": receipt["networkId"]} for k in profile["networks"]})
    expected = dict(public_output.run_fields(), operation="module-install", module=module,
                    profileSha256=public_output.binding("profile", profile), ci=install.public_ci(profile["ci"]),
                    artifact=body["artifact"], review=install.summary(profile), preconditions=preconditions,
                    requestSha256=body["requestSha256"], generation=pair)
    need(digest(expected) == digest(body), "WINDOW_PLAN_DRIFT")


def previous_steps(state, parent, module, cfg):
    for name in ORDER[:ORDER.index("semantic-R3" if module == "semantic" else module)]:
        if name not in ORDINARY:
            continue
        slot = parent / (name + ".run")
        need(slot.is_file(), "WINDOW_ORDER")
        run = read(slot)["run"]
        path = state / run
        need((path / "apply.result").is_file(), "WINDOW_ORDER")
        receipt = read(path / "apply.result")
        stamp = receipt["planSha256"]
        journal = Path(cfg["modules"][name]["journal"]) / stamp
        need(read(parent / (name + ".plan")) == dict(run=run, digest=stamp)
             and read(path / "approvals") == [] and digest(read(path / "plan")["plan"]) == stamp
             and receipt["status"] == "READY" and read(journal / "receipt.json") == receipt
             and read(state / ("module-" + name + ".installed")) == dict(run=run, phase="apply", planSha256=stamp)
             and not any((journal / f).exists() for f in ("park-intent.json", "parked.json", "install-return.json")),
             "WINDOW_RETURNED")


def active(state, parent, proposal):
    check_deadline(proposal["request"])
    need((state / "d213-active").is_file() and read(state / "d213-active") == dict(run=parent.name, digest=digest(proposal)), "WINDOW_CLOSED")


def verify_transport(batch):
    transport = batch["transport"]
    need(set(transport["modules"]) == set(MODULES), "WINDOW_TRANSPORT_DRIFT")
    for module, row in transport["modules"].items():
        profile = batch["modules"][module]
        need(row["destination"] == profile["container"] and transport["inbox"] == profile["inbox"]
             and all(row["ci"].get(k) == v for k, v in profile["ci"].items()), "WINDOW_TRANSPORT_DRIFT")


def gateway_onboarding(state, cfg, *, recovery=False):
    window = read(state / "d213-active")
    parent = state / window["run"]
    proposal = read(parent / "plan")
    if not recovery:
        active(state, parent, proposal)
    previous_steps(state, parent, "semantic", cfg)
    return digest([window, read(state / "module-onboarding.installed")])


def gateway_descendant(state, cfg, head, original):
    if head == original:
        return
    from gateway_operation import private_gateway
    first = private_gateway(state, cfg, original)
    binding = gateway_onboarding(state, cfg)
    seen = set()
    while head != original:
        current = private_gateway(state, cfg, head)
        run = head["run"]
        directory = state / run
        need(run not in seen and read(directory / "approvals") == ["apply"]
             and current.get("onboarding") == first.get("onboarding") == binding
             and all(current[k] == first[k] for k in ("generation", "profile", "ci")),
             "WINDOW_GATEWAY_DRIFT")
        review = read(directory / "gateway.apply.review")
        request = review["request"]
        need(hex64(review["review"]) and request["run"] == run and request["phase"] == "apply"
             and request["commit"] == cfg["commit"] and request["operation"] == "gateway-release"
             and "windowRun" not in request and "opening" not in request
             and request["digest"] == digest(current) and current["scope"] == intent(request),
             "WINDOW_GATEWAY_DRIFT")
        seen.add(run)
        head = current["parent"]


def semantic_inputs(cfg, batch, receipt):
    inventory = batch["inventories"]["semantic"]
    r3 = inventory["artifact"]["r3"]
    site = copy.deepcopy(r3["site"])
    profile = cfg["modules"]["semantic"]
    site["generation"].update(profileSha256=digest(profile), receiptSha256=digest(receipt))
    releases = cfg["semanticT2Base"]["releases"]
    actual = json.loads(bound(releases[max(releases, key=int)]["site"]).read_bytes())
    need(actual == site and profile["generation"]["mode"] == "new"
         and all(cfg[k] == r3[k] for k in ("nextSuccessorImage", "semanticDatabase", "retainedName",
                                           "failedName", "readinessPort"))
         and cfg["queue"] == dict(r3["queue"], subjectTenants=cfg["queue"]["subjectTenants"])
         and cfg["queue"]["subjectTenants"], "WINDOW_SEMANTIC_DRIFT")
    return site


def semantic_plan(plan, batch, receipt, site):
    pair = plan.get("semanticGeneration", {})
    image = plan.get("successorImage", {})
    inventory = batch["inventories"]["semantic"]
    destination = {k: receipt[k] for k in ("postgresCid", "system", "database", "databaseOid", "role", "roleOid")}
    destination["bootstrapReceiptSha256"] = digest(receipt)
    need(plan.get("queue") == [] and plan.get("old") == site["originalCid"]
         and not plan.get("archivedFailure")
         and not {"resume", "beforeCreate", "createdFrom", "committedFrom", "migrationRecovery", "rowModel"}.intersection(plan)
         and pair.get("mode") == "new" and pair.get("migrationMode") == "spring-flyway"
         and pair.get("targetFrame") == batch["modules"]["semantic"]["semanticFrameSha256"]
         and pair.get("site") == site["generation"] and pair.get("destination") == destination
         and pair["origin"]["system"] != receipt["system"] and pair["origin"]["postgresCid"] != receipt["postgresCid"]
         and image.get("ci") == batch["modules"]["semantic"]["ci"]
         and image.get("migrations") == inventory["artifact"]["migrations"], "WINDOW_SEMANTIC_DRIFT")


def derive(cfg, state, req, run, get):
    need(req["phase"] in ("plan", "apply", "migrate"), "EXACT_HUMAN_REVIEW_REQUIRED")
    return window_parent(cfg, state, req, run, get)


def window_parent(cfg, state, req, run, get):
    parent = state / req["windowRun"]
    gateway_step = req.get("operation") == "gateway-release"
    module = "gateway-AVVIO" if gateway_step else "semantic" if "direction" in req else req["module"]
    need((parent / "bootstrap.result").is_file(), "WINDOW_ORDER")
    proposal = read(parent / "plan")
    active(state, parent, proposal)
    request = proposal["request"]
    batch = json.loads(bound(proposal["draft"]).read_bytes())
    verify_transport(batch)
    need(request["run"] == parent.name and request["commit"] == req["commit"]
         and proposal == proposal_for(dict(cfg, d213=proposal["draft"]), request, batch, proposal.get("gateway"))
         and read(parent / "approvals") == ["apply"]
         and read(parent / "apply.review")["request"] == dict(request, phase="apply", digest=digest(proposal)),
         "WINDOW_PARENT_DRIFT")
    source = get("/actions/runs/" + parent.name)
    need(str(source["id"]) == parent.name and source["conclusion"] == "success"
         and source["path"] == ".github/workflows/d213-databases.yml"
         and source["head_sha"] == req["commit"] and source["actor"]["id"] == run["actor"]["id"]
         and source["updated_at"] <= run["created_at"], "WINDOW_RUN_DRIFT")
    records = read(parent / "bootstrap.result")
    group = read(parent / "apply.result")
    peer = group["instanceReceipt"]
    need(group["parent"] == digest(proposal) and records["batchSha256"] == digest(batch)
         and records["instanceReceipt"] == peer and read(parent / "bootstrap.review")["request"] ==
         dict(request, phase="bootstrap", digest=digest(group)), "WINDOW_DATABASE_DRIFT")
    need(set(records["bootstrapReceipts"]) == set(MODULES) and set(group["plans"]) == set(MODULES),
         "WINDOW_DATABASE_DRIFT")
    for name in MODULES:
        receipt = records["bootstrapReceipts"][name]
        body = bootstrap.proposal(batch["databases"][name], peer)
        need(body == group["plans"][name] and receipt == dict(body, status="CREATED", planSha256=digest(body),
             roleOid=receipt["roleOid"], databaseOid=receipt["databaseOid"]), "WINDOW_DATABASE_DRIFT")
        if name == "semantic":
            expected = copy.deepcopy(batch["modules"][name])
            expected["generation"]["bootstrapSha256"] = receipt["planSha256"]
            need(digest(cfg["modules"][name]) == digest(expected), "WINDOW_PROFILE_DRIFT")
        elif name != "mcp" or module == "mcp":
            verify_profile(batch, cfg, name, receipt)
    if module != "semantic":
        previous_steps(state, parent, module, cfg)
    if gateway_step:
        ci = batch["access"]["gatewayCI"]
        pin = cfg["d213Gateway"]
        need("gateway" in proposal and "opening" not in req and req["phase"] in ("plan", "apply")
             and not (parent / "semantic.run").exists()
             and pin["sha256"] == proposal["gateway"]["projection"] == batch["access"]["files"]["gateway.json"]
             and pin["zipSha256"] == ci["zipSha256"]
             and all(req[k] == str(ci[v]) for k, v in (("sourceRun", "runId"), ("sourcePr", "pullRequest"),
                     ("sourceCommit", "sourceCommit"), ("artifact", "artifactId"))), "WINDOW_GATEWAY_SCOPE")
    elif module == "semantic":
        from gateway_operation import private_gateway
        need((state / "gateway-head").is_file(), "WINDOW_ORDER")
        gateway = read(state / "gateway-head")
        snapshot = private_gateway(state, cfg, gateway)
        approvals = read(state / gateway["run"] / "approvals")
        if approvals == []:
            link = read(parent / "gateway-AVVIO.run")
            need(link["run"] == gateway["run"] and link["window"] == digest(proposal)
                 and snapshot["windowSnapshot"] == digest(proposal["gateway"])
                 and snapshot["scope"] == link["intent"], "WINDOW_GATEWAY_DRIFT")
        need(snapshot.get("onboarding") == gateway_onboarding(state, cfg)
             and approvals in ([], ["apply"])
             and cfg["d213Gateway"]["sha256"] == batch["access"]["files"]["gateway.json"], "WINDOW_ORDER")
        receipt = records["bootstrapReceipts"]["semantic"]
        site = semantic_inputs(cfg, batch, receipt)
        if req["phase"] != "plan":
            path = state / req["run"]
            need((path / "plan").is_file(), "WINDOW_ORDER")
            plan = read(path / "plan")
            need(plan["intent"] == intent(req) and plan["profileSha256"] == digest(cfg), "WINDOW_PLAN_DRIFT")
            semantic_plan(plan, batch, receipt, site)
            if req["phase"] in ("migrate", "sign"):
                from semantic_database import full_inventory
                need((path / "stage").is_file(), "WINDOW_ORDER")
                stage = read(path / "stage")
                need(stage["parent"] == digest(plan) and stage["issue"] and "databaseMigration" not in stage
                     and stage["profile"]["image"] == plan["successorImage"]["ci"]["imageId"]
                     and stage.get("generationReview") == full_inventory(batch["inventories"]["semantic"]["history"]),
                     "WINDOW_SQL_DRIFT")
    elif module != "onboarding":
        need((state / "gateway-head").is_file() and (state / "completed-forward").is_file(), "WINDOW_ORDER")
        from gateway_operation import semantic_parent
        head = read(state / "gateway-head")
        plan = semantic_parent(state, cfg, head)
        need((parent / "semantic.run").is_file(), "WINDOW_ORDER")
        sem = read(parent / "semantic.run")
        directory = state / sem["run"]
        gateway_descendant(state, cfg, head, sem["gateway"])
        need(sem["window"] == digest(proposal)
             and read(state / "completed-forward")["run"] == sem["run"]
             and read(directory / "sign.retry")["status"] == "COMPLETE"
             and read(directory / "approvals") == ["sign"] and read(directory / "plan") == plan
             and read(directory / "sign.review")["request"]["windowRun"] == parent.name
             and plan["semanticGeneration"]["destination"]["bootstrapReceiptSha256"] ==
             digest(records["bootstrapReceipts"]["semantic"]), "WINDOW_SEMANTIC_DRIFT")
    slot = parent / (module + ".run")
    claim = dict(run=req["run"], window=digest(proposal), databases=digest(records), intent=intent(req))
    if module == "semantic":
        claim["gateway"] = gateway
    if slot.exists():
        need(read(slot) == claim, "WINDOW_RUN_DRIFT")
    else:
        need(req["phase"] == "plan" and not (state / req["run"]).exists(), "WINDOW_ORDER")
        save(slot, claim)
    if req["phase"] != "sign":
        return digest(dict(claim=claim, request=req))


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
    if "modules" in batch:
        verify_transport(batch)
    pg, plan, db = batch["instance"], batch["instancePlan"], batch["databases"]
    need(batch["strategy"] == "D-213" and batch["status"] == "DRAFT"
         and not batch["instanceReceipt"] and not batch["receipts"] and set(db) == set(MODULES)
         and all(db[m]["module"] == m and db[m]["journal"] == pg["journal"]
                 and db[m]["instanceSha256"] == digest(plan) for m in MODULES), "DATABASE_SCOPE")
    check_deadline(req)
    confirm(directory, phase + ".review", dict(request=req, review=review))
    try:
        photo = None
        if "gateway-return.json" in batch.get("access", {}).get("files", {}):
            if phase == "plan":
                from gateway_operation import window_snapshot, unavailable
                try:
                    photo = window_snapshot(cfg, state, batch["access"]["files"])
                except Exception as exc:
                    if unavailable(exc, window=True):
                        raise Waiting from exc
                    raise
            else:
                photo = read(directory / "plan")["gateway"]
        proposal = proposal_for(cfg, req, batch, photo)
        if phase == "plan":
            checked(instance.plan(pg), "PLANNED", plan)
            confirm(directory, "plan", proposal)
            return dict(status="PLANNED", digest=digest(proposal), batchSha256=stamp,
                        instanceSha256=digest(plan), until=req["until"],
                        transportSha256=digest(batch.get("transport")), gatewaySha256=digest(photo) if photo else None)
        need(read(directory / "plan") == proposal, "DATABASE_PARENT_DRIFT")
        if phase == "apply":
            need(req["digest"] == digest(proposal), "DATABASE_PARENT_DRIFT")
            current = state / "d213-active"
            token = dict(run=req["run"], digest=digest(proposal))
            if not (directory / "activated").exists():
                save(current, token, replace=True)
                save(directory / "activated", token)
            active(state, directory, proposal)
            replay = (directory / "apply.result").is_file()
            peer = checked(instance.approved(db["mcp"]) if replay else
                           guarded(proposal, instance.apply, pg, digest(plan)), "READY", plan)
            need(peer == dict(plan, status="READY", planSha256=digest(plan),
                              postgresCid=peer["postgresCid"], system=peer["system"])
                 and peer["system"] != plan["sourceSystem"] and peer["postgresCid"] != plan.get("sourceCid"),
                 "DATABASE_RECEIPT_DRIFT")
            plans = {m: bootstrap.proposal(db[m], peer) for m in MODULES}
            if not replay:
                for m in MODULES:
                    checked(bootstrap.plan(db[m]), "PLANNED", plans[m])
            group = dict(parent=digest(proposal), instanceReceipt=peer, plans=plans)
            confirm(directory, "apply.result", group)
            return dict(status="READY", digest=digest(group), plans={m: digest(p) for m, p in plans.items()})
        group = read(directory / "apply.result")
        need(req["digest"] == digest(group) and group["parent"] == digest(proposal)
             and instance.approved(db["mcp"]) == group["instanceReceipt"], "DATABASE_GROUP_DRIFT")
        need(group["plans"] == {m: bootstrap.proposal(db[m], group["instanceReceipt"]) for m in MODULES},
             "DATABASE_GROUP_DRIFT")
        saved = directory / "bootstrap.result"
        replay = saved.is_file()
        receipts = read(saved)["bootstrapReceipts"] if replay else {}
        need(not replay or set(receipts) == set(MODULES), "DATABASE_RECEIPT_DRIFT")
        for module in MODULES:
            body = group["plans"][module]
            active(state, directory, proposal)
            if replay:
                row = receipts[module]
                need(row == dict(body, status="CREATED", planSha256=digest(body),
                                 roleOid=row["roleOid"], databaseOid=row["databaseOid"]), "DATABASE_RECEIPT_DRIFT")
            else:
                receipts[module] = checked(guarded(proposal, bootstrap.apply, db[module], digest(body)),
                                           "CREATED", body)
        for key in ("databaseOid", "roleOid"):
            values = {row[key] for row in receipts.values()}
            need(len(values) == len(MODULES) and all(re.fullmatch("[1-9][0-9]*", v) for v in values),
                 "DATABASE_OID_DRIFT")
        result = dict(batchSha256=stamp, instanceReceipt=group["instanceReceipt"], bootstrapReceipts=receipts)
        confirm(directory, "bootstrap.result", result)
        return dict(status="CREATED", digest=digest(result), receipts={m: digest(r) for m, r in receipts.items()})
    except (Waiting, OSError):
        pending = dict(status="RETRY", digest=req["digest"], reason="DATABASE_UNAVAILABLE")
        confirm(directory, phase + ".retry", pending)
        return pending
