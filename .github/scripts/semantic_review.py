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
    details = compensation_details(result) + probe_retry_details(result)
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
    else:
        details = []
    if "compensation" in result and "namespaceCleanup" not in result["compensation"]:
        scope = result["compensation"]
        details.extend([f"Run originale {scope['run']}", f"SHA-256 di failure-stop.claim {scope['claimSha256']}",
                        f"Testa OPERATE {scope['head']} · epoca {scope['epoch']}"])
        details.extend(f"CID {role} {cid}" for role, cid in sorted(scope["cids"].items()))
        if scope["stopRoles"]:
            details.append(f"Lo stop R3 del solo {scope['stopRoles'][0]} preserva il lease QUIESCED/false")
        else:
            details.append("Verifica della coppia ferma e registrazione della ricevuta")
        if result.get("status") == "RECONCILED":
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
    details = [f"Run {scope['run']} · SHA-256 di start.claim {scope['claimSha256']}",
               f"Testa OPERATE {scope['head']} · epoche adapter 42 e southbound 41 · boot {proof['bootId']}",
               f"Rollback verificato del run {scope['rollbackRun']} · SHA-256 {scope['rollbackSha256']}",
               f"Umount southbound {proof['cid']} · inode {mount['namespaceInode']} · device {mount['namespaceDevice']} · mount ID {mount['mountId']}"]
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
        if recovery["runtimeCleanup"] is None:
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
        return "Pulizia del task containerd stantio del southbound sulla testa 39"
    if "namespaceCleanup" in scope:
        return "Riconciliazione dello start R3 fallito sulla testa 39"
    return "Compensazione dello stop parziale R3 del cutover Semantic T2"


def probe_retry_details(result):
    scope = result.get("probeRetry")
    if scope is None:
        return []
    epochs = scope["epochs"]
    stop = scope["stopReconciliation"]
    return [
        f"Run originale {scope['run']} · SHA-256 di probe.claim {scope['claimSha256']}",
        f"Testa OPERATE {scope['head']} · epoche southbound {epochs['southbound']} e adapter {epochs['adapter']}",
        "Semantic #75 nella stessa generazione, readiness UP, supervisore ACTIVE, lease LEASE_READY",
        f"Solo sonda C v39 con stato nuovo · SHA-256 book {scope['bookSha256']} · piano C {scope['bookPlanSha256']}",
        f"Stop compensativo non eseguito · zero richieste Docker · SHA-256 failure-stop.claim {stop['claimSha256']}",
        f"Claim del tentativo {scope['effect']}",
        ("Return completato · ricevuta " + result["digest"] if result["status"] == "RETURN_COMPLETED"
         else "P2 502 PROVIDER_UNAVAILABLE lascia il return in HELD e consente un nuovo tentativo approvato."),
    ]
