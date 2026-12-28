"""Read the D-213 batch and the executor receipts. Never call the engine."""
import argparse
import copy
import os
import json
from pathlib import Path
import re
import sys

from tools.module_release.contract import digest, matches, SHA, ENTRY
from tools.module_release import supervised_gate
from tools.platform_restart import profile as restart
from tools.row_model_profiles import load, require
from tools.platform_restart.profile import GATED as MODULES


def run_path(state, name):
    require(isinstance(name, str) and re.fullmatch("[1-9][0-9]{0,19}", name), "Run non valido")
    return state / name


def install_receipt(batch, state, module):
    pointer = state / ("module-" + module + ".installed")
    if not pointer.is_file():
        return None
    tip = load(pointer)
    run = run_path(state, tip["run"])
    plan = load(run / "plan")["plan"]
    result = load(run / "apply.result")
    stamp = digest(plan)
    ledger = load(run / "approvals")
    if ledger == []:
        request = load(run / "apply.review")["request"]
        parent = run_path(state, request["windowRun"])
        require(request["run"] == run.name and request["module"] == module and request["digest"] == stamp
                and load(parent / (module + ".plan")) == dict(run=run.name, digest=stamp)
                and load(parent / "approvals") == ["apply"]
                and load(parent / "bootstrap.result")["bootstrapReceipts"] == batch["receipts"],
                "Discendenza del modulo discordante")
    require(tip["phase"] == "apply" and stamp == tip["planSha256"] == result["planSha256"]
            and plan["module"] == module and ledger in ([], ["apply"])
            and plan["generation"]["destination"]["bootstrapReceiptSha256"] == digest(batch["receipts"][module])
            and result["status"] == "READY" and matches(SHA, result["cid"])
            and result["imageId"] == batch["modules"][module]["ci"]["imageId"], "Installazione discordante")
    journal = Path(batch["modules"][module]["journal"]) / stamp
    if any((journal / name).exists() for name in ("park-intent.json", "parked.json", "install-return.json")):
        return None
    if module == "mcp":
        require(result["readyHttp"] == 204 and load(run / "maintenance.proof") ==
                dict(cid=result["cid"], planSha256=stamp, frameSha256=result["frameSha256"], status="SUCCEEDED"),
                "Prova maintenance-worker discordante")
    return result


def semantic_receipt(batch, state, window_run=None):
    path = state / "completed-forward"
    if not path.is_file() or any((state / key).exists() for key in ("forward", "forward-stage", "return", "return-stage")):
        return None
    tip = load(path)
    if tip.get("restored"):
        return None
    run = run_path(state, tip["run"])
    archive = load(run / "closed-forward")
    result = load(run / "result")
    require(digest(archive) == tip["archive"] and digest(result) == archive["result"]
            and result["readiness"] == "UP" and result["worker"] == "on"
            and result["probe"] == "C_PROBE_PASSED" and result["ingress"] == "VERIFIED", "Chiusura R3 discordante")
    origin = archive["pointers"]["forward"]
    plan = load(run_path(state, origin["run"]) / "plan")
    if "semanticGeneration" not in plan:
        return None
    require(digest(plan) == origin["plan"] and plan["semanticGeneration"]["destination"]["bootstrapReceiptSha256"]
            == digest(batch["receipts"]["semantic"]), "Banca R3 discordante")
    if window_run:
        parent = run_path(state, window_run)
        request = load(run / "sign.review")["request"]
        migration = load(run / "migrate.complete")["migration"]
        require(origin["run"] == run.name == load(parent / "semantic.run")["run"]
                and load(run / "approvals") == ["sign"] and request["windowRun"] == window_run
                and request["phase"] == "sign" and request["digest"] == load(run / "stage")["issue"]["planSha256"]
                and matches(SHA, migration) and load(run / "migrate.review")["request"] ==
                dict(request, phase="migrate", digest=migration), "Discendenza Semantic discordante")
    return run


def window(batch, state, *, returning=False, routes=None):
    require(batch["strategy"] == "D-213" and set(batch["modules"]) == set(MODULES), "Distinta D-213 richiesta")
    steps = []
    reverse = []
    def add(step, owner, workflow, approvals, done, inputs=None):
        steps.append(dict(step=step, owner=owner, workflow=workflow, approvals=approvals, done=done, inputs=inputs))
    def back(step, owner, workflow, inputs):
        reverse.insert(0, dict(step=step, owner=owner, workflow=workflow, inputs=inputs))
    ready = batch["status"] == "CREATED"
    db = "d213-databases.yml"
    instance = bool(batch["instanceReceipt"])
    created = ready
    batch_pin = digest(batch)
    resume = None
    window_run = None
    if ready:
        for path in state.glob("*/bootstrap.result"):
            if not path.parent.name.isdigit():
                continue
            records = load(path)
            if records["instanceReceipt"] == batch["instanceReceipt"]:
                require(window_run is None and records["bootstrapReceipts"] == batch["receipts"]
                        and load(path.parent / "approvals") == ["apply"], "Giornale DB discordante")
                window_run = run_path(state, path.parent.name).name
    if not ready:
        for path in state.glob("*/plan.review"):
            run = path.parent
            if not run.name.isdigit():
                continue
            request = load(path).get("request", {})
            if request.get("operation") != "d213-databases" or not (run / "plan").is_file():
                continue
            if load(run / "plan")["batchSha256"] != batch_pin:
                continue
            instance = (run / "apply.result").is_file()
            if (run / "bootstrap.result").is_file():
                records = load(run / "bootstrap.result")
                require(instance and records["batchSha256"] == batch_pin and
                        load(run / "approvals") == ["apply"] and
                        set(records["bootstrapReceipts"]) == set(MODULES), "Ricevute A2 discordanti")
                created = True
                break
            resume = run.name
    add("PostgreSQL separato", "DBA", db, 1, instance, dict(until=os.environ.get("END", "$END")))
    add("Cinque bootstrap", "DBA", db, 0, created)
    add("Rigenerare le schede e installare A2", "gestore", "tools.site_profile.d213 --database-state", 0, ready)
    sem = semantic_receipt(batch, state, window_run) if ready else None
    for module in ("onboarding", "semantic", "udp", "ingestion", "mcp"):
        if module == "mcp" and "ontopia" in batch:
            add("Leggere il catalogo vivo, rigenerare e reinstallare A2", "gestore",
                "tools.site_profile.d213 --semantic-service", 0, ready and batch["ontopia"]["phase"] == "ACKED")
        if module == "semantic":
            semantic = "semantic-a2-cutover.yml"
            add("Semantic R3, migrazione e firma", "custode R3", semantic, 1, sem is not None,
                dict(release="next", direction="forward", queue="empty", window_run=window_run or "$WINDOW_RUN"))
            if window_run and not sem and (state / window_run / "semantic.run").is_file():
                steps[-1]["run"] = run_path(state, load(state / window_run / "semantic.run")["run"]).name
            if sem:
                back("Ritorno Semantic R3", "custode R3", semantic, dict(release="next", direction="return", queue="empty"))
        else:
            row = install_receipt(batch, state, module) if ready else None
            logical = module
            if routes:
                keys = [k for host in routes["hosts"] for k, v in host["instances"].items() if v == module]
                require(len(keys) == 1, "ID logico del modulo ambiguo")
                logical = keys[0]
            votes = 0
            if row:
                installed = run_path(state, load(state / ("module-" + module + ".installed"))["run"])
                votes = len(load(installed / "approvals"))
            add(module, "gestore modulo", "module-install.yml", votes, row is not None,
                dict(module=logical, window_run=window_run or "$WINDOW_RUN"))
            if window_run and not row and (state / window_run / (module + ".run")).is_file():
                steps[-1]["run"] = run_path(state, load(state / window_run / (module + ".run"))["run"]).name
            if row:
                back("Isolare " + module, "gestore modulo", "module-install.yml",
                     dict(module=logical, return_plan=row["planSha256"]))
    head = state / "gateway-head"
    applied = opened = False
    gateway_pending = None
    gateway_phase = "plan"
    if ready and head.is_file() and "gateway.json" in batch.get("access", {}).get("files", {}):
        gateway = load(head)
        if gateway and gateway["status"] == "PENDING":
            gateway_pending = run_path(state, gateway["run"]).name
            gateway_phase = gateway["phase"]
        elif gateway and gateway["status"] == "APPLIED":
            run = run_path(state, gateway["run"])
            plan = load(run / "gateway.plan")
            applied = (load(run / "gateway.apply.result") == gateway and
                       gateway["digest"] == digest(dict(phase="return", snapshot=digest(plan))) and
                       plan.get("projectionSha256") == batch["access"]["files"]["gateway.json"])
            require(applied and plan.get("stage") in ("AVVIO", "APERTO")
                    and (plan["stage"] == "APERTO") == bool(plan.get("opening"))
                    and load(run / "gateway.snapshot") == plan, "Stato Gateway D-213 discordante")
            opened = plan["stage"] == "APERTO"
    ci = batch.get("access", {}).get("gatewayCI")
    release = dict(sourceRun=str(ci["runId"]), sourcePr=str(ci["pullRequest"]),
                   sourceCommit=ci["sourceCommit"], artifact=str(ci["artifactId"])) if ci else None
    if applied:
        back("Tornare ad AVVIO con THS permessi" if opened else "Ripristinare Gateway", "gestore Gateway",
             "gateway-release.yml", dict(action="return", releaseRun=gateway["run"], receipt=gateway["digest"]))
    if returning:
        require(not any((state / k).exists() for k in ("return", "return-stage", "forward", "forward-stage"))
                and (not head.exists() or (load(head) or {}).get("status") != "PENDING"), "Transazione aperta")
        return dict(next=reverse[0] if reverse else None, openingAuthorized=False,
                    prerequisite="Bloccare ingressi e isolare i writer. Rileggere dopo ogni ritorno.")
    gateway_votes = 0
    inputs = dict(release, action="release", window_run=window_run or "$WINDOW_RUN") if release else None
    if applied:
        private = plan["parent"] if opened else gateway
        gateway_votes = len(load(run_path(state, private["run"]) / "approvals"))
    elif gateway_pending and gateway_phase == "apply" and release:
        attempt = state / gateway_pending
        if (attempt / "gateway.apply.held").is_file() and (
                {"windowSnapshot", "returnBaseline"} & load(attempt / "gateway.snapshot").keys()):
            gateway_pending = None
            gateway_votes = 1
            inputs.pop("window_run")
    elif not gateway_pending and release and window_run and (slot := state / window_run / "gateway-AVVIO.run").is_file():
        attempt = run_path(state, load(slot)["run"])
        if any(attempt.glob("gateway.*.held")):
            gateway_votes = 1
            inputs.pop("window_run")
        else:
            gateway_pending = attempt.name
            if (attempt / "gateway.plan").is_file():
                gateway_phase = "apply"
    add("Gateway AVVIO", "gestore Gateway", "gateway-release.yml", gateway_votes, applied,
        None if gateway_pending else inputs)
    if gateway_pending:
        steps[-1]["run"] = gateway_pending
    steps.insert(4, steps.pop())  # Private Gateway precedes policy publication and R3.
    ready_to_open = sem and all(row["done"] for row in steps)
    if opened:
        maintenance = run_path(state, load(state / "module-mcp.installed")["run"])
        proof = plan["opening"]
        require(ready_to_open and proof["semantic"] == load(state / "completed-forward")
                and proof["maintenance"] == digest(load(maintenance / "maintenance.proof"))
                and proof["frame"]["digest"] == batch["modules"]["semantic"]["semanticFrameSha256"]
                and type(proof["frame"]["generation"]) is int and proof["frame"]["generation"] >= 0
                and matches(SHA, proof["profileSha256"]) and matches(SHA, proof["discoverySha256"])
                and load(run / "approvals") == ["apply"], "Prova interna Semantic discordante")
    add("Verificare M8, policy, catalogo e ritorno. Aprire chatbot e THS", "responsabile HUMAN",
        "gateway-release.yml", 1, applied and opened, dict(release, action="open-chatbot") if release and ready_to_open and not opened else None)
    add("Collaudo CSV e decisione separata Internet", "responsabile HUMAN", None, 0, False)
    upcoming = next(row for row in steps if not row["done"])
    if gateway_pending:
        upcoming = dict(steps[4], step="Riprendere transazione Gateway", phase=gateway_phase)
    if upcoming["workflow"] == db and resume:
        upcoming["run"] = resume
    if "run" in upcoming:
        upcoming["resume"] = "Re-run failed jobs se RETRY. Conservare il run e le approvazioni"
        if gateway_pending and gateway_phase == "apply":
            upcoming["resume"] += ". Se la finestra è scaduta, avviare release senza window_run con approvazione propria"
    votes = sum(row["approvals"] for row in steps)
    absorbed = ("transport", "semantic.apply", "semantic.migrate") + (() if gateway_votes else ("gateway.AVVIO",))
    return dict(steps=steps, next=upcoming, a2Approvals=votes, previousApprovals=votes + len(absorbed),
                transportWorkflow="mcp-release-artifact-transport.yml", transportApprovals=0, githubApprovals=votes,
                openingAuthorized=False)


def boot_profile(batch, state, template):
    """Fill the existing platform profile from the closed A2 runs, never from aliases."""
    cfg = copy.deepcopy(template)
    require(batch["status"] == "CREATED" and cfg["dockerSocket"] == batch["instance"]["dockerSocket"],
            "Istanza non pronta")
    g = cfg["generation"]
    roles = g["roles"]
    roles["postgres"] = batch["instance"]["container"]
    require(batch["origin"]["sourceCid"] in g["retained"].values(), "PostgreSQL precedente non recintato")
    active = g["active"]
    active[roles["postgres"]] = batch["instanceReceipt"]["postgresCid"]
    levels = {item["containerName"]: item for level in cfg["levels"] for item in level["containers"]}
    for module, p in batch["modules"].items():
        name = roles[module] = p["container"]
        member = levels[name]
        old = batch["origin"]["modules"][module]["container"]
        identity = dict(executorRoot=state.parent.as_posix())
        if module == "semantic":
            run = semantic_receipt(batch, state)
            require(run and window(batch, state)["steps"][-3]["done"], "Sonda R3 mancante")
            active[name] = load(run / "stage")["cid"]
            old = load(run / "plan").get("retainedName", p["retainedName"])
            identity.update(source="semantic-a2")
            entry = load(run / "plan")["request"]["Entrypoint"]
        else:
            row = install_receipt(batch, state, module)
            require(row, "Ricevuta modulo mancante")
            active[name] = row["cid"]
            identity.update(source="module-install", module=module, journalRoot=p["journal"])
            entry = supervised_gate.ENTRY if p.get("resilience", {}).get("restart") else ENTRY
        if p.get("resilience", {}).get("restart"):
            require(entry == supervised_gate.ENTRY, "Guardiano assente")
        require(old in g["retained"], "Predecessore non recintato")
        member["gate"] = dict(identity=identity, entrypoint=entry)
        ready = p["readiness"]
        timing = {k: member["readiness"][k] for k in ("timeoutSeconds", "budgetSeconds")}
        member["readiness"] = dict(type="actuator", address="127.0.0.1", **timing,
                                   **{k: ready[k] for k in ("port", "path", "acceptStatus", "jsonStatus", "tls")
                                      if k in ready})
    raw = restart.canonical(cfg)
    return restart.load_profile(raw, restart.sha(raw))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--routes", type=Path)
    parser.add_argument("--return", action="store_true", dest="returning")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--boot-template", type=Path)
    mode.add_argument("--inputs", action="store_true", help="Solo gli input JSON del prossimo workflow")
    args = parser.parse_args(argv)
    try:
        batch = load(args.batch / "d213.json")
        result = (boot_profile(batch, args.state, load(args.boot_template)) if args.boot_template
                  else window(batch, args.state, returning=args.returning,
                              routes=load(args.routes) if args.routes else None))
        if args.inputs:
            step = result["next"]
            require(step and step.get("inputs") is not None and not step.get("resume"), "Nessun nuovo dispatch")
            result = step["inputs"]
            require("$END" not in result.values() and "$WINDOW_RUN" not in result.values(), "Coordinate mancanti")
    except OSError:
        print("RETRY", file=sys.stderr)
        return 75
    except (ValueError, KeyError, TypeError, AttributeError, restart.Held):
        print("Ricevute o distinta discordanti", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
