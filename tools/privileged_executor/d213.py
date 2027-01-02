"""One window review under the A2 lock. Only the installed batch selects resources."""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time

STATE = Path("/opt/ouf-a2/state")

if __name__ == "__main__":
    import fcntl
    import os
    import sys
    if not sys.flags.isolated or os.geteuid() != 0:
        sys.exit("Usare Python isolato come root sul server A2.")
    installation = os.open(STATE.parent.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(installation, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Installazione A2 in corso. Riprovare con gli stessi parametri.")
        sys.exit(75)
    sys.path.insert(0, str(STATE.parent / "lib"))

from mandate import Held, digest, hex64, intent, need
from module_release import bootstrap, contract, instance, operation
from module_release.operation import confirm
from store import bound, read, save

MODULES = ("onboarding", "udp", "ingestion", "semantic", "mcp")
ORDER = ("apply", "bootstrap", "onboarding", "gateway-AVVIO", "semantic", "udp", "ingestion", "mcp")
ORDINARY = tuple(name for name in ORDER if name in MODULES)
# These rules are part of the reviewed digest. The protected commit fixes the calculators.
RULES = {
    "install": "module-install, separate CREATED database, verified backup, complete migration inventory and READY",
    "predecessor": "existing site only, verified detachment in this window before the first module",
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


class WindowExpired(Held, TimeoutError):
    # A2 refuses dispatch. An in-flight Gateway transaction must remain resumable.
    public_context = "Finestra scaduta. Riaprire sullo stesso piano A2 e riprendere il run originale."


def deadline(req):
    try:
        end = datetime.strptime(req["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        need(False, "WINDOW_DEADLINE_INVALID")
    return end.timestamp()


def check_deadline(req):
    if time.time() < deadline(req):
        return
    run = req["run"]
    need(re.fullmatch("[1-9][0-9]{0,19}", run), "WINDOW_RUN_DRIFT")
    parent = STATE / run
    renewal = parent / "next-window"
    if not renewal.is_file():
        raise WindowExpired("WINDOW_EXPIRED")
    plan = read(parent / "plan")
    record = read(renewal)
    need(plan["request"] == dict(req, phase="plan", digest=intent(req))
         and record["plan"] == digest(plan), "WINDOW_PARENT_DRIFT")
    if time.time() >= deadline(record):
        raise WindowExpired("WINDOW_EXPIRED")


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
                order=list(ORDER), bootstrapOrder=list(MODULES), rules=RULES,
                detachPredecessor="modules" in batch["origin"])
    if proposal["detachPredecessor"]:
        proposal["sourceIds"] = instance.source_ids(batch)
    if gateway is not None:
        proposal["gateway"] = gateway
    return proposal


def verify_profile(batch, cfg, module, receipt):
    expected = copy.deepcopy(batch["modules"][module])
    expected["generation"]["bootstrapSha256"] = receipt["planSha256"]
    migration = expected["migration"]
    migration["database" if module == "mcp" else "flyway"]["postgresCid"] = receipt["postgresCid"]
    need(expected.pop("fingerprintKeyFile") == cfg.get("fingerprintKeyFile"), "WINDOW_PROFILE_DRIFT")
    if "ontopia" in batch and module == "semantic":
        need(cfg["d213Gateway"]["catalogue"]["frame"] == batch["ontopia"]["frame"], "WINDOW_CATALOGUE_DRIFT")
    if module == "mcp" and "ontopia" in batch:
        delivery = batch["ontopia"]
        policy = delivery["policy"]
        pin = dict(template=digest(expected), tenant=delivery["tenant"], mirror=policy["manifestSha256"],
                   search=policy["search"], commit=policy["commit"], base=delivery["catalogHash"],
                   frame=delivery["frame"], destination=delivery["destinationSha256"], policy=digest(policy))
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
                         networks=contract.install_networks(batch, profile, receipt))
    expected = dict(public_output.run_fields(), operation="module-install", module=module,
                    profileSha256=public_output.binding("profile", profile), ci=install.public_ci(profile["ci"]),
                    artifact=body["artifact"], review=install.summary(profile), preconditions=preconditions,
                    requestSha256=body["requestSha256"], generation=pair)
    need(digest(expected) == digest(body), "WINDOW_PLAN_DRIFT")


def previous_steps(state, parent, module, cfg):
    for name in ORDER[:ORDER.index(module)]:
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
    need((state / "d213-active").is_file() and read(state / "d213-active") == dict(run=parent.name, digest=digest(proposal)), "WINDOW_CLOSED")
    check_deadline(proposal["request"])


def verify_transport(batch):
    need(contract.ordinary_batch(batch), "OBSOLETE_R3_BATCH_REGENERATE")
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


def derive(cfg, state, req, run, get):
    need(req["phase"] in ("plan", "apply") and "direction" not in req, "EXACT_HUMAN_REVIEW_REQUIRED")
    return window_parent(cfg, state, req, run, get)


def verify_retirement(parent, proposal):
    if not proposal["detachPredecessor"]:
        return
    work = parent / "guard-retirement"
    need((work/"detached.json").is_file() and (work/"backup.json").is_file()
         and not (work/"returning.json").exists() and not (work/"restoring.json").exists() and not (work/"restored.json").exists(), "PREDECESSOR_NOT_DETACHED")
    saved = read(work/"backup.json")
    batch = json.loads(bound(proposal["draft"]).read_bytes())
    proof = saved["evidence"]["source"]
    need({k:v["cid"] for k,v in proof.items() if k != "postgres"} == proposal["sourceIds"],
         "PREDECESSOR_CHANGED")
    instance.verify_stopped(batch, proof)
    need(saved["evidence"]["window"] == digest(proposal)
         and read(work/"detached.json") == dict(plan=digest(saved)), "DETACH_RECEIPT_DRIFT")


def window_parent(cfg, state, req, run, get):
    def origin(parent, request):
        source = get("/actions/runs/" + parent.name)
        need(str(source["id"]) == parent.name and source["conclusion"] == "success"
             and source["path"] == ".github/workflows/d213-databases.yml"
             and source["head_sha"] == req["commit"] and source["actor"]["id"] == run["actor"]["id"]
             and source["updated_at"] <= run["created_at"], "WINDOW_RUN_DRIFT")
    return bind_window(cfg, state, req, origin)


def database_receipts(parent, proposal, batch, cfg, module):
    request = proposal["request"]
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
        if cfg is not None and (name != "mcp" or module == "mcp"):
            verify_profile(batch, cfg, name, receipt)
    return records


def reopen(cfg, state, run, pin, until):
    """The custodian changes only the time limit. Keep every native claim and review."""
    need(re.fullmatch("[1-9][0-9]{0,19}", run) and hex64(pin), "WINDOW_RUN_DRIFT")
    parent = state / run
    proposal = read(parent / "plan")
    request = proposal["request"]
    need(request["run"] == run and pin == digest(proposal), "WINDOW_PARENT_DRIFT")
    batch = json.loads(bound(proposal["draft"]).read_bytes())
    verify_transport(batch)
    need(proposal == proposal_for(dict(cfg, d213=proposal["draft"]), request, batch, proposal.get("gateway"))
         and read(parent / "plan.review")["request"] == request, "WINDOW_PARENT_DRIFT")
    token = dict(run=run, digest=pin)
    approvals = read(parent / "approvals")
    if approvals:
        need(approvals == ["apply"] and read(parent / "apply.review")["request"] ==
             dict(request, phase="apply", digest=pin), "WINDOW_PARENT_DRIFT")
    if (parent / "activated").exists() or (parent / "apply.result").exists():
        need(approvals and read(parent / "activated") == token
             and read(state / "d213-active") == token, "WINDOW_CLOSED")
    else:
        need(cfg.get("d213") == proposal["draft"], "WINDOW_PARENT_DRIFT")
    if (parent / "apply.result").exists():
        group = read(parent / "apply.result")
        peer = instance.approved(batch["databases"]["mcp"])
        need(group["parent"] == pin and group["instanceReceipt"] == peer and group["plans"] ==
             {m:bootstrap.proposal(batch["databases"][m], peer) for m in MODULES}, "WINDOW_DATABASE_DRIFT")
    if (parent / "bootstrap.result").exists():
        profiles = cfg if "d213" not in cfg else None
        records = database_receipts(parent, proposal, batch, profiles, None)
        if (parent / "guard-retirement/detached.json").exists():
            verify_retirement(parent, proposal)
        for name in ORDER[2:]:
            slot = parent / (name + ".run")
            if not slot.exists():
                continue
            claim = read(slot)
            need(claim["window"] == pin and claim["databases"] == digest(records), "WINDOW_RUN_DRIFT")
            previous_steps(state, parent, name, cfg)
            # A READY result can precede its installed pointer. The original
            # apply owns the live recheck and publication of a missing pointer.
            if name in ORDINARY and (state / ("module-" + name + ".installed")).exists():
                need(name != "mcp", "WINDOW_ALREADY_USED")
                previous_steps(state, parent, ORDER[ORDER.index(name)+1], cfg)
    path = parent / "next-window"
    before = read(path) if path.exists() else dict(plan=pin, until=request["until"])
    need(before["plan"] == pin and deadline(dict(until=until)) > time.time(), "WINDOW_DEADLINE_INVALID")
    if before["until"] == until:
        return
    need(deadline(before) <= time.time(), "WINDOW_STILL_OPEN")
    save(path, dict(plan=pin, until=until, previous=before["until"]), replace=True)


def next_step(state, run):
    """A job which expired before its claim has no authorised rerun. It needs one new dispatch."""
    parent = state / run
    if not (parent / "bootstrap.result").exists():
        return f"Riprendere i job falliti del run {run}."
    for name in ORDER[2:]:
        if name in ORDINARY and (state / ("module-" + name + ".installed")).exists():
            continue
        slot = parent / (name + ".run")
        if slot.exists() and name == "gateway-AVVIO" and any(
                (parent / (later + ".run")).exists() for later in ORDER[ORDER.index(name)+1:]):
            continue
        if slot.exists():
            return f"Passo {name}, riprendere i job falliti del run {read(slot)['run']}."
        return f"Passo {name}, avviare un run nuovo con window_run {run}. Il run fallito non aveva effetti."
    return "Tutti i passi hanno una ricevuta."


def bind_window(cfg, state, req, origin):
    parent = state / req["windowRun"]
    gateway_step = req.get("operation") == "gateway-release"
    module = "gateway-AVVIO" if gateway_step else req["module"]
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
    origin(parent, request)
    records = database_receipts(parent, proposal, batch, cfg, module)
    verify_retirement(parent, proposal)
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
    elif module == ORDER[ORDER.index("gateway-AVVIO") + 1]:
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
        # Pin the private gateway independently of the ordinary module claim.
        confirm(parent, "gateway.binding", dict(head=gateway, profile=digest(cfg)))
    elif module != "onboarding":
        need((state / "gateway-head").is_file(), "WINDOW_ORDER")
        gateway_descendant(state, cfg, read(state / "gateway-head"), read(parent / "gateway.binding")["head"])
    slot = parent / (module + ".run")
    claim = dict(run=req["run"], window=digest(proposal), databases=digest(records), intent=intent(req))
    if slot.exists():
        need(read(slot) == claim, "WINDOW_RUN_DRIFT")
    else:
        need(req["phase"] == "plan" and not (state / req["run"]).exists(), "WINDOW_ORDER")
        save(slot, claim)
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
                        instanceSha256=digest(plan), until=req["until"], detachPredecessor=proposal["detachPredecessor"],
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
    except WindowExpired:
        raise
    except (Waiting, OSError):
        pending = dict(status="RETRY", digest=req["digest"], reason="DATABASE_UNAVAILABLE")
        confirm(directory, phase + ".retry", pending)
        return pending


if __name__ == "__main__":
    import argparse
    from store import complete_policy, prepare_entry_environment, trusted
    parser = argparse.ArgumentParser(description="Aprire la finestra successiva sullo stesso piano A2.")
    parser.add_argument("run")
    parser.add_argument("digest")
    parser.add_argument("until")
    args = parser.parse_args()
    prepare_entry_environment()
    try:
        with trusted(STATE.parent / "lock", private=True).open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            reopen(complete_policy(STATE.parent), STATE, args.run, args.digest, args.until)
            following = next_step(STATE, args.run)
    except (BlockingIOError, TimeoutError, Waiting):
        print("A2 occupato o verifica rinviata. Ripetere lo stesso comando.")
        sys.exit(75)
    except (Held, contract.Held, OSError, KeyError, ValueError, TypeError) as error:
        print("Finestra non aperta.", str(error) if isinstance(error, Held) else type(error).__name__,
              "Verificare piano, ricevute, run attivo e scadenza UTC. Conservare i giornali.")
        sys.exit(2)
    print("Finestra aperta fino a", args.until, "per il piano", args.digest,
          following)
