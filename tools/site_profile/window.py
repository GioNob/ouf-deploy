"""Read the D-213 batch and the executor receipts. Never call the engine."""
import argparse
import copy
import json
from pathlib import Path
import re
import sys

from tools.module_release.contract import digest, matches, SHA, ENTRY
from tools.platform_restart import profile as restart
from tools.row_model_profiles import load, require
from .d213 import MODULES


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
    require(tip["phase"] == "apply" and stamp == tip["planSha256"] == result["planSha256"]
            and plan["module"] == module and load(run / "approvals") == ["apply"]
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


def semantic_receipt(batch, state):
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
                        load(run / "approvals") == ["apply", "bootstrap"] and
                        set(records["bootstrapReceipts"]) == set(MODULES), "Ricevute A2 discordanti")
                created = True
                break
            resume = run.name
    add("PostgreSQL separato", "DBA", db, 1, instance, {})
    add("Cinque bootstrap", "DBA", db, 1, created)
    add("Rigenerare le schede e installare A2", "gestore", "tools.site_profile.d213 --database-state", 0, ready)
    sem = semantic_receipt(batch, state) if ready else None
    for module in ("onboarding", "semantic", "udp", "ingestion", "mcp"):
        if module == "mcp" and "ontopia" in batch:
            add("Leggere il catalogo vivo, rigenerare e reinstallare A2", "gestore",
                "tools.site_profile.d213 --semantic-service", 0, ready and batch["ontopia"]["phase"] == "ACKED")
        if module == "semantic":
            semantic = "semantic-a2-cutover.yml"
            add("Semantic R3, migrazione e firma", "custode R3", semantic, 3, sem is not None,
                dict(release="next", direction="forward", queue="empty", worker_proof=False))
            if sem:
                back("Ritorno Semantic R3", "custode R3", semantic, dict(release="next", direction="return", queue="empty"))
        else:
            row = install_receipt(batch, state, module) if ready else None
            logical = module
            if routes:
                keys = [k for host in routes["hosts"] for k, v in host["instances"].items() if v == module]
                require(len(keys) == 1, "ID logico del modulo ambiguo")
                logical = keys[0]
            add(module, "gestore modulo", "module-install.yml", 1, row is not None, dict(module=logical))
            if row:
                back("Isolare " + module, "gestore modulo", "module-install.yml",
                     dict(module=logical, return_plan=row["planSha256"]))
    head = state / "gateway-head"
    applied = opened = False
    gateway_pending = None
    if ready and head.is_file() and "gateway.json" in batch.get("access", {}).get("files", {}):
        gateway = load(head)
        if gateway and gateway["status"] == "PENDING":
            gateway_pending = run_path(state, gateway["run"]).name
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
    add("Gateway AVVIO", "gestore Gateway", "gateway-release.yml", 1, applied,
        dict(release, action="release") if release and not gateway_pending else None)
    if gateway_pending:
        steps[-1]["run"] = gateway_pending
    steps.insert(4, steps.pop())  # Private Gateway precedes policy publication and R3.
    probe = pending = None
    proof_done = False
    if sem and all(row["done"] for row in steps):
        tip = load(state / "completed-forward")
        probe = dict(release="next", direction="forward", queue="empty", worker_proof=True, archive=tip["archive"])
        if (sem / "worker-proof").is_file():
            proof = load(sem / "worker-proof")
            run = run_path(state, proof["run"])
            armed = load(run / "proof-since")
            maintenance = run_path(state, load(state / "module-mcp.installed")["run"])
            req = load(run / "proof.review")["request"]
            require(proof == dict(armed, run=run.name, state="SUCCEEDED", requestId=proof["requestId"])
                    and proof["requestId"] and armed["scope"]["semantic"] == tip
                    and armed["scope"]["maintenance"] == digest(load(maintenance / "maintenance.proof"))
                    and armed["since"] >= load(sem / "result")["proofSince"]
                    and load(run / "approvals") == ["proof"]
                    and req["run"] == run.name and req["phase"] == "proof" and req["digest"] == tip["archive"]
                    and armed["scope"]["gateway"] == (plan["parent"] if opened else gateway)
                    and (not opened or plan["opening"]["discoverySha256"] == digest(proof)), "Sonda R3 discordante")
            proof_done = True
        else:
            for path in state.glob("*/proof.review"):
                if path.parent.name.isdigit() and load(path)["request"]["digest"] == tip["archive"]:
                    require(pending is None, "Sonde R3 ambigue")
                    pending = path.parent.name
    add("Sonda discovery via chatbot", "gestore R3", "semantic-a2-cutover.yml", 1,
        proof_done, probe)
    if pending:
        steps[-1]["run"] = pending
        steps[-1]["requestReady"] = (state / pending / "proof-since").is_file()
    add("Verificare M8, policy, catalogo e ritorno. Aprire chatbot e THS", "responsabile HUMAN",
        "gateway-release.yml", 1, applied and opened, dict(release, action="open-chatbot") if release and proof_done else None)
    add("Collaudo CSV e decisione separata Internet", "responsabile HUMAN", None, 0, False)
    upcoming = next(row for row in steps if not row["done"])
    if gateway_pending:
        upcoming = dict(steps[4], step="Riprendere transazione Gateway", phase=gateway["phase"])
    if upcoming["workflow"] == db and resume:
        upcoming["run"] = resume
    if "run" in upcoming:
        upcoming["resume"] = "Re-run failed jobs se RETRY. Conservare il run e le approvazioni"
    return dict(steps=steps, next=upcoming, a2Approvals=sum(row["approvals"] for row in steps),
                transportWorkflow="mcp-release-artifact-transport.yml", transportApprovals=1, githubApprovals=1 + sum(row["approvals"] for row in steps),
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
        identity = dict(executorRoot=str(state.parent))
        if module == "semantic":
            run = semantic_receipt(batch, state)
            require(run and window(batch, state)["steps"][-3]["done"], "Sonda R3 mancante")
            active[name] = load(run / "stage")["cid"]
            old = p["retainedName"]
            identity.update(source="semantic-a2")
            entry = member["gate"]["entrypoint"]
        else:
            row = install_receipt(batch, state, module)
            require(row, "Ricevuta modulo mancante")
            active[name] = row["cid"]
            identity.update(source="module-install", module=module, journalRoot=p["journal"])
            entry = ENTRY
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
