"""Public cutover facts shared by plan, apply, migrate and sign."""
import json
import runpy
from pathlib import Path

approval = runpy.run_path(str(Path(__file__).with_name("release_review.py")))["approval"]
IMAGE = {"imageId": "Immagine Semantic", "zipSha256": "SHA-256 ZIP",
         "inventorySha256": "SHA-256 inventario Flyway", "migrationMode": "Modalità di migrazione",
         "migrationCount": "Migrazioni nuove", "migrationsSha256": "SHA-256 elenco migrazioni"}
QUEUE_FIELDS = ("ref", "state", "recoveryState", "attempts", "claimGeneration", "leaseUntil",
                "nextAttemptAt", "budgetStartedAt", "budgetDeadline")


def cutover(summary, request, result, next_phase, previous):
    context = {key: result.get(key, previous.get(key)) for key in IMAGE if key in result or key in previous}
    details = compensation_details(result) + probe_retry_details(result) + sql_queue_details(result, request)
    if result.get("returnAfterIssue") == "available":
        details.append(f"Ritorno al CID predecessore dopo la firma con emissione {result['returnSequence']}")
    details.extend(f"{label}: {result[key]}" for key, label in IMAGE.items() if key in result)
    if "appliedMigrations" in result:
        details.append(f"Migrazioni applicate verificate: {len(result['appliedMigrations'])}")
        for row in result["appliedMigrations"]:
            details.append(f"{row['script']} · CRC32 Flyway {row['checksum']}")
        if request["direction"] == "return":
            details.append("Verificare la compatibilità dello schema con il predecessore prima di approvare il ritorno")
    for row in result.get("pending", []):
        details.append(f"{row['script']} · CRC32 Flyway {row['checksum']}")
    if "ingress" in result:
        details.append(f"Ingresso {result['ingress']} · readiness {result['readiness']} · worker {result['worker']}")
    if "queueCount" in result:
        details.append(f"Job in coda: {result['queueCount']} · SHA-256 {result['queueDigest']}")
        for row in result["queue"]:
            details.append(json.dumps({k: row[k] for k in QUEUE_FIELDS if k in row}, sort_keys=True))
    if next_phase:
        facts = cutover_facts(request, result)
        facts.extend(f"{label}: {context[key]}" for key, label in IMAGE.items() if key in context and key not in result)
        approval(summary, next_phase, result["digest"], facts + details)
    for line in details:
        print(line, file=summary)
    if next_phase:
        print(f"Job `{next_phase} {result['digest']}`", file=summary)
        print("Approvare il job (nessun commento richiesto)", file=summary)
    elif "proof" in result:
        print("Prova chatbot", result["proof"], file=summary)
    return context


def compensation_details(result):
    compensation = result.get("compensation", {})
    if "taskCleanup" in compensation:
        details = stale_task_details(result)
    elif "namespaceCleanup" in compensation:
        details = namespace_recovery_details(result)
    elif "zeroEffects" in compensation:
        details = [f"Run {compensation['run']} · SHA-256 di start.claim {compensation['claimSha256']}",
                   f"Testa OPERATE {compensation['head']} · zero effetti verificati"]
    elif compensation:
        scope = compensation
        epochs = ", ".join(f"{r} {n}" for r, n in sorted(scope["epochs"].items()))
        details = [f"Run {scope['run']} · SHA-256 di {scope['claim']}.claim {scope['claimSha256']}",
                   f"Testa OPERATE {scope['head']} · epoche {epochs}"]
        details.extend(f"CID {role} {cid}" for role, cid in sorted(scope["cids"].items()))
        if scope["stopRoles"]:
            details.append(f"Stop R3 dei ruoli {', '.join(scope['stopRoles'])} con lease QUIESCED/false")
        else:
            details.append("Verifica della coppia ferma e registrazione della ricevuta")
    else:
        details = []
    if result.get("status") == "RECONCILED" and "namespaceCleanup" not in compensation:
        details.append(f"Ricevuta RECONCILED · SHA-256 {result['digest']}")
    return details + failed_role_details(result)


def cutover_facts(request, result):
    if "compensation" in result:
        return [compensation_title(result["compensation"])]
    return [f"Cutover Semantic · direzione {request['direction']} · coda {request['queue']}"]


def failed_role_details(result):
    proof = result.get("compensation", {}).get("failedRoleTables")
    if proof is None:
        return []
    return [f"Rollback R3 delle tabelle inet e bridge del ruolo {proof['role']} · SHA-256 struttura {proof['structureSha256']}"]


def namespace_recovery_details(result):
    scope = result["compensation"]
    proof = scope["namespaceCleanup"]
    mount = proof["mount"]
    action = "Registrazione dello smontaggio osservato" if "namespaceRecovery" in scope else "Smontaggio"
    details = [f"Run {scope['run']} · SHA-256 di start.claim {scope['claimSha256']}",
               f"Testa OPERATE {scope['head']} · epoca {proof['role']} {proof['epoch']} · boot {proof['bootId']}",
               f"{action} del namespace {proof['role']} {proof['cid']} · inode {mount['namespaceInode']} · mount ID {mount['mountId']}"]
    if "rollbackRun" in scope:
        details.append(f"Rollback del run {scope['rollbackRun']} · SHA-256 {scope['rollbackSha256']}")
    if result.get("status") == "RECONCILED":
        details.append(f"Ricevuta RECONCILED · SHA-256 {result['digest']}")
    return details


def stale_task_details(result):
    scope = result["compensation"]
    proof = scope["namespaceCleanup"]
    task = scope["taskCleanup"]
    recovery = scope.get("taskRecovery")
    details = [f"Run {scope['run']} · SHA-256 di start.claim {scope['claimSha256']}",
               f"Testa OPERATE {scope['head']} · boot {proof['bootId']}",
               f"Riconciliazione del namespace verificata · SHA-256 {scope['namespaceReconciliationSha256']}",
               f"Cancellazione del task containerd STOPPED del southbound {proof['cid']} · PID {task['pid']['pid'] if isinstance(task['pid'], dict) else task['pid']} · shim {task['shim']['pid']}",
               "Fase 2 · ctr tasks delete senza --force, tramite lo shim containerd"]
    if recovery is not None:
        if recovery["taskDeleted"]:
            details[-1] = "Registrazione della cancellazione osservata"
        elif recovery["runtimeCleanup"] is None:
            details.insert(-1, f"Fase 1 · {task['wrapper']['path']} --root {proof['runtimeRoot']} "
                               f"delete --force {proof['cid']} e verifica di runtime-cleanup.json")
        else:
            details.insert(-1, "Fase 1 acquisita · SHA-256 di runtime-cleanup.json "
                               + recovery["runtimeCleanup"]["runtimeCleanupSha256"])
        if recovery["previous"] is not None:
            previous = recovery["previous"]
            details.append(f"Tentativo precedente {previous['run']} · SHA-256 del claim {previous['claimSha256']}")
    if result.get("status") == "RECONCILED":
        details.append(f"Ricevuta RECONCILED · SHA-256 {result['digest']}")
    return details


def compensation_title(scope):
    if "taskCleanup" in scope:
        return f"Riconciliazione del task containerd sulla testa {scope['head']}"
    if "namespaceCleanup" in scope or "zeroEffects" in scope:
        return f"Riconciliazione dello start R3 sulla testa {scope['head']}"
    return "Compensazione dello stop parziale R3 del cutover Semantic T2"


def probe_retry_details(result):
    scope = result.get("probeRetry")
    if scope is None:
        return []
    epochs = scope["epochs"]
    stop = scope["stopReconciliation"]
    details = [
        f"Run {scope['run']} · SHA-256 di probe.claim {scope['claimSha256']}",
        f"Testa OPERATE {scope['head']} · epoche southbound {epochs['southbound']} e adapter {epochs['adapter']}",
        "Semantic nella stessa generazione, readiness UP, supervisore ACTIVE, lease LEASE_READY",
        f"SHA-256 book C {scope['bookSha256']} · piano C {scope['bookPlanSha256']}",
        f"Claim del tentativo {scope['effect']}",
    ]
    if scope["action"] == "record-observed":
        details.append("Registrazione del risultato C già osservato")
    else:
        details.append("Esecuzione della sonda C approvata")
    if stop is not None:
        details.append(f"Stop compensativo con zero richieste Docker · SHA-256 failure-stop.claim {stop['claimSha256']}")
    if result["status"].endswith("_COMPLETED"):
        details.append(f"Cutover completato · ricevuta {result['digest']}")
    return details


def sql_queue_details(result, request):
    queue = result.get("sqlQueue")
    if not queue:
        return []
    applied, total = queue["applied"], queue["total"]
    details = [f"Coda SQL approvata · {applied} di {total} migrazioni applicate"]
    if request["direction"] == "forward" and 0 < applied < total:
        details.append("Per tornare ad A completare migrate, rifiutare sign e aprire un nuovo run return.")
    return details
