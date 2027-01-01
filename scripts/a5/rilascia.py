"""Rilascio ordinario di un modulo sul sito A5 senza runner."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import zipfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.a5 import local_a2, machine, services
from tools.module_release import aggiorna, messages
from tools.module_release.contract import digest


def root():
    return sys.flags.isolated and os.geteuid() == 0


def site(cfg, module):
    import store
    from mandate import need
    home = Path(cfg["modules"][module]["inbox"]).parent
    host = services.Host(services.private(str(Path("/opt")/(home.name+"-media")/"servizi.json")))
    need(host.local and not host.errors and host.root == home and host.r["ambiente"] == "produzione"
         and host.c["custodian"] == host.r["custode"] != "laboratorio", "LOCAL_RELEASE_SITE")
    if host.waits:
        raise TimeoutError
    done = services.journal_state(host)["done"]
    base = store.read(host.live/"a2.json")
    need(set(done) == set(services.steps(host)) and done["runner"] == "locale"
         and digest(base) == done["catalogo"]
         and cfg == dict(base, commit=cfg["commit"], moduleReleases=cfg["moduleReleases"]),
         "LOCAL_RELEASE_SITE")
    host.installed_routes()
    host.routing()
    return dict(installation=host.plan, custode=host.r["custode"], commit=cfg["commit"])


def materials(cfg, folder):
    import module_receipt
    import store
    from mandate import need
    from module_release import contract

    machine.private_directory(folder)
    candidate = store.read(folder/"candidato.json")
    module = candidate["module"]
    need(module in aggiorna.MODULES and module in cfg.get("moduleReleases", {}), "LOCAL_RELEASE_MATERIAL")
    binding = site(cfg, module)
    profile = contract.ordinary_release(cfg, module)
    ci = profile["ci"]
    active = module_receipt.local_binding(profile["receiptSigning"])
    request = aggiorna.signature_request(module, ci, active, cfg)
    path = store.trusted(folder/"richiesta-firma.json", private=True)
    need(path.read_bytes() == aggiorna.encode(request) and candidate == dict(module=module, ci=ci)
         and store.trusted(folder/"candidato.json", private=True).read_bytes() == aggiorna.encode(candidate)
         and store.trusted(folder/"aggiornamento.json", private=True).read_bytes() == aggiorna.encode(cfg),
         "LOCAL_RELEASE_MATERIAL")
    try:
        module_receipt.verify(module_receipt.public_key(active), path, folder/"richiesta-firma.ed25519")
    except contract.Held:
        raise contract.Held("LOCAL_RELEASE_MATERIAL") from None
    contract.package(profile)
    return module, profile, dict(binding, materials=digest(request))


def release(cfg, state, folder):
    import mandate
    import module_operation as executor
    import store
    from mandate import need
    from module_release import operation as op

    module, profile, binding = materials(cfg, folder)
    run = local_a2.number(binding, module)
    directory = state/run
    req = dict(operation="module-release", module=module, run=run, phase="plan",
               attempt="1", commit=cfg["commit"])
    req["digest"] = mandate.intent(req)
    mandate.validate(req, cfg)
    if not directory.exists():
        store.begin_plan(directory)
    elif not (directory/"approvals").exists():
        need(all(p.name.startswith("tmp") for p in directory.iterdir()), "LOCAL_RELEASE_REVIEW")
        store.save(directory/"approvals", [])
    op.confirm(directory, "custode", binding)

    def dispatch(request, review, *, resume=False):
        owner = executor.ModuleRelease(cfg, state, request)
        result = owner.execute(review, local_resume=resume)
        if result["status"] == "RETRY":
            need(result.get("automatic") is True and result["digest"] == request["digest"], "MODULE_RETRY_DRIFT")
            raise TimeoutError

    plan = directory/"plan"
    review = digest([binding, req])
    if not plan.exists():
        need(store.read(directory/"approvals") == [] and not (directory/"plan.held").exists(),
             "LOCAL_RELEASE_REVIEW")
        dispatch(req, review)
    proposal = store.read(plan)
    need(proposal["status"] == "PLANNED" and not (directory/"plan.held").exists(),
         proposal.get("reason", "MODULE_PLAN_HELD"))
    body = proposal["plan"]
    pin = digest(body)
    need(store.read(directory/"plan.review") == dict(request=req, review=review)
         and proposal["planSha256"] == pin
         and body["operation"] == "module-release" and body["module"] == module
         and body["ci"]["imageId"] == profile["ci"]["imageId"]
         and body["ci"]["zipSha256"] == profile["ci"]["zipSha256"]
         and body["migrationMode"] == profile["migration"]["mode"], "APPROVED_PLAN_DRIFT")
    tx = Path(profile["journal"])/pin
    print("Modulo", module, "· run", run, "· piano", pin)
    print("Attuale", body["oldImage"], "· nuova", body["ci"]["imageId"])
    print("Migrazione", body["migrationMode"], "· schema invariato · ritorno", body["rollback"])

    def step(phase, stamp, document):
        # Even after a crash, consume only a missing ledger entry for this exact claim.
        local_a2.vote(folder, phase, stamp, document)
        request = dict(req, phase=phase, digest=stamp)
        mandate.validate(request, cfg)
        review = digest([binding, request])
        phases = ["apply"] if phase == "apply" else ["apply", "migrate"]
        ledger = store.read(directory/"approvals")
        target = directory/(phase+".result")
        previous = directory/(phase+".review")
        if ledger == phases[:-1]:
            need(not previous.exists() and not target.exists(), "LOCAL_RELEASE_REVIEW")
            mandate.consume_module_approval(request, cfg, state, len(phases), review, store.consume_approval)
        else:
            need(ledger == phases or phase == "apply" and ledger == ["apply","migrate"] and target.exists(),
                 "LOCAL_RELEASE_REVIEW")
        claim = dict(request=request, review=review)
        need(store.read(state/("module-"+phase+"-"+stamp)) == claim, "MODULE_APPROVAL_DRIFT")
        if previous.exists() or target.exists():
            need(store.read(previous) == claim, "MODULE_APPROVAL_DRIFT")
        if not target.exists():
            need(not (directory/(phase+".held")).exists(), "LOCAL_RELEASE_REVIEW")
            # A native receipt can precede both A2 projections. Never replay the switch.
            native = tx/"receipt.json"
            if previous.exists() and native.exists():
                receipt = store.read(native)
                need(store.read(tx/"plan.json") == body and receipt["planSha256"] == pin,
                     "MODULE_RECEIPT_DRIFT")
                lock = op.reviewed.lock_path(profile)
                if receipt["status"] == "READY":
                    owner = executor.ModuleRelease(cfg, state, request)
                    if lock.exists():
                        op.reviewed.resume(profile, owner.runtime, pin)
                    executor.reconcile_history(state, profile, module, runtime=owner.runtime, issue=owner.issue_receipt)
                else:
                    need(receipt.get("rollback") == "ROLLED_BACK" and receipt["restoredCid"] == body["oldCid"]
                         and receipt["predecessorReadiness"] == "UP", "MODULE_RELEASE_HELD")
                    if lock.exists():
                        op.reviewed.unlock(lock, pin)
                    store.save(target, receipt)
            else:
                try:
                    dispatch(request, review, resume=previous.exists())
                except mandate.Held:
                    if target.is_file() and store.read(target).get("rollback") == "ROLLED_BACK":
                        print("Ritorno automatico ROLLED_BACK", module, pin)
                    raise
        result = store.read(target)
        if result.get("rollback") == "ROLLED_BACK":
            need(result == store.read(tx/"receipt.json"), "MODULE_RECEIPT_DRIFT")
            print("Ritorno automatico ROLLED_BACK", module, pin)
        need(result["status"] in ("READY","GATED") and result["planSha256"] == pin
             and not (directory/(phase+".held")).exists(), "MODULE_RELEASE_HELD")
        return result

    with op.public_output.scope(profile, run, key_path=cfg.get("fingerprintKeyFile")):
        need(body["profileSha256"] == op.public_output.profile_binding(profile, body), "MODULE_PROFILE_DRIFT")
        result = step("apply", pin, plan)
        phase = "apply"
        if result["status"] == "GATED":
            path = tx/"migration-plan.json"
            stage = store.read(path)
            stamp = op.public_output.migration_binding(stage)
            need(result == store.read(tx/"stage.json") and result["migrationSha256"] == stamp
                 and stage["planSha256"] == pin and stage["profileSha256"] == body["profileSha256"]
                 and stage["cid"] == result["successorCid"], "APPROVED_MIGRATION_DRIFT")
            proof = stage["flywayReview"]
            need(not proof["pending"] and proof["before"] == proof["after"], "FLYWAY_BASELINE_CHANGED")
            print("Flyway", proof["before"], "→", proof["after"], "· pendenti", proof["pending"])
            phase = "migrate"
            result = step(phase, stamp, path)
        need(result["status"] == "READY" and result == store.read(tx/"receipt.json"), "MODULE_RECEIPT_DRIFT")
        owner = executor.ModuleRelease(cfg, state, req)
        executor.publication_approval(state, directory, phase, body, pin, True)
        tip = dict(run=run, phase=phase, planSha256=pin)
        pointer = state/("module-"+module+".ready")
        if not pointer.exists() or store.read(pointer) != tip:
            executor.reconcile_history(state, profile, module, runtime=owner.runtime, issue=owner.issue_receipt)
        need(store.read(pointer) == tip and owner.previous_release()["planSha256"] == pin, "MODULE_RECEIPT_DRIFT")
        executor.close_history(state, profile, module, pin, result["successorCid"])
    print("Ricevuta A2 locale", module, "READY", pin)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cartella", type=Path)
    folder = parser.parse_args(argv).cartella
    code = "LOCAL_RELEASE_SITE"
    try:
        machine.require(root() and folder.is_absolute(), "Usare root, python3 -I e un percorso assoluto")
        with local_a2.locked() as (cfg, state):
            import mandate
            from module_release import contract
            try:
                code = "LOCAL_RELEASE_MATERIAL"
                release(cfg, state, folder)
                return 0
            except (mandate.Held, contract.Held) as exc:
                code = str(exc).split(" ")[0].partition("/")[0]
    except (TimeoutError, BlockingIOError, subprocess.TimeoutExpired):
        print("Attesa. Ripetere lo stesso comando.", file=sys.stderr)
        return 75
    except machine.Stop:
        code = "LOCAL_RELEASE_REVIEW" if code != "LOCAL_RELEASE_SITE" else code
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile):
        pass
    if code not in messages.CATALOG:
        code = "LOCAL_RELEASE_REVIEW"
    print(code, messages.describe(code), file=sys.stderr)
    return 2


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
