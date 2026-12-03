"""Unprivileged client for the four governed module releases."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_review import approval, delta_lines


MIGRATION_FIELDS = ("version", "script", "type", "checksum", "success")
RETENTION_ADMIN = "mcp-retention-admin-032"
MCP_RETENTION_SCHEMA_VERSION = 31


def retention_facts(review):
    lines = []
    for key in ("imageDigest", "databaseRef", "sqlSha256", "ownerAclSha256"):
        pattern = r"sha256:[0-9a-f]{64}" if key == "imageDigest" else r"[0-9a-f]{64}"
        value = review.get(key) if isinstance(review, dict) else None
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise SystemExit("Revisione retention 032 mancante o non valida")
        lines.append(f"{key} = {value}")
    return lines


def public_fields(source, fields):
    return {key: source[key] for key in fields if key in source}


def image_facts(result):
    labels = (("candidateImageId", "Immagine candidata"),
              ("predecessorImageId", "Immagine in esercizio da sostituire"))
    if not any(key in result for key, _ in labels):
        return ["ID immagine candidata e predecessore: non esposti dall’esecutore"]
    lines = []
    for key, label in labels:
        value = result.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
            raise SystemExit(f"Risposta esecutore non valida ({key})")
        lines.append(f"{label}: {value}")
    return lines


def mcp_return_receipt(summary, receipt):
    fields = (("restoredCid", "CID ripristinato", r"[0-9a-f]{64}"),
              ("predecessorImageId", "ID immagine predecessore", r"sha256:[0-9a-f]{64}"),
              ("targetSchemaSha256", "SHA-256 schema post-027", r"[0-9a-f]{64}"),
              ("receiptSha256", "SHA-256 ricevuta", r"[0-9a-f]{64}"))
    checks = ("batchAdmissionsClosed", "batchQueueDrained", "batchWriterFenced")
    if (not isinstance(receipt, dict) or type(receipt.get("predecessorReadyHttp")) is not int
            or receipt["predecessorReadyHttp"] != 204 or not all(receipt.get(key) is True for key in checks)
            or not all(isinstance(receipt.get(key), str) and re.fullmatch(pattern, receipt[key])
                       for key, _, pattern in fields)):
        raise SystemExit("Ricevuta ritorno MCP non valida")
    for key, label, _ in fields:
        print(f"- {label} {receipt[key]}", file=summary)
    print("- Avvii batch chiusi, coda drenata e fence sul writer verificato", file=summary)
    print("- Readiness HTTP 204", file=summary)


def module_review(summary, module, phase, result, next_phase, plan_migrations):
    status = result["status"]
    candidate = public_fields(result.get("candidateReview", {}),
                              ("candidateCmdSha256", "predecessorCmdSha256", "removedArgs", "envOperations"))
    if "envOperations" in candidate:
        candidate["envOperations"] = public_fields(candidate["envOperations"], ("SPRING_FLYWAY_ENABLED",))
    database = public_fields(result.get("databaseReview", {}),
                             ("migrations", "pending", "migrationsSha256", "databaseSha256", "schemaSha256",
                              "targetSchemaSha256", "before", "after"))
    for key in ("migrations", "pending"):
        if key in database:
            database[key] = [public_fields(row, MIGRATION_FIELDS) for row in database[key]]
    images = image_facts(result) if phase in ("plan", "apply") else []
    facts = [f"Modulo {module} · stato {status}", *images, *(delta_lines(result) if phase == "plan" else ())]
    if next_phase == RETENTION_ADMIN:
        facts.append("Installazione o verifica delle due funzioni di retention 032 e del proprietario. Revoca e verifica di DELETE e TRUNCATE per il ruolo applicativo.")
        facts.extend(retention_facts(result["retentionReview"]))
    algorithm = "HMAC-SHA-256" if result.get("candidateReview", {}).get("commandMac") == "hmac-sha256" else "SHA-256"
    for key, role in (("predecessorCmdSha256", "predecessore"), ("candidateCmdSha256", "candidato")):
        if key in candidate:
            facts.append(f"{algorithm} comando {role}: {candidate[key]}")
    if "removedArgs" in candidate:
        facts.append("Argomenti rimossi: " + (", ".join(candidate["removedArgs"]) or "nessuno"))
    if "envOperations" in candidate:
        ops = candidate["envOperations"]
        facts.append("Operazioni ambiente: " + (f"SPRING_FLYWAY_ENABLED={ops['SPRING_FLYWAY_ENABLED']}"
                                                if "SPRING_FLYWAY_ENABLED" in ops else "nessuna"))
    for key, label in (("migrationsSha256", "SHA-256 elenco migrazioni"), ("databaseSha256", "SHA-256 database"),
                       ("schemaSha256", "SHA-256 schema"), ("targetSchemaSha256", "SHA-256 schema atteso"),
                       ("before", "SHA-256 storia iniziale"), ("after", "SHA-256 storia attesa")):
        if key in database:
            facts.append(f"{label}: {database[key]}")
    rows = database.get("pending", database.get("migrations", plan_migrations))
    if rows is not None:
        facts.append(f"Migrazioni nuove: {len(rows)}")
        for row in rows:
            facts.append(" · ".join(f"{k}={v}" for k, v in row.items()))
    elif next_phase == "migrate":
        facts.append("Elenco delle migrazioni non esposto dall’esecutore")
    if next_phase:
        approval(summary, next_phase, result["digest"], facts)
    print(module, status, file=summary)
    if status == "HELD":
        receipt = result["receipt"]
        print(f"{receipt.get('reason', 'MODULE_RELEASE_HELD')} rollback={receipt['rollback']} cid={receipt['restoredCid']} "
              f"HTTP={receipt['predecessorReadyHttp']}", file=summary)
    if module == "mcp" and phase == "rollback" and "returnReceipt" in result:
        mcp_return_receipt(summary, result["returnReceipt"])
    if not next_phase:
        for line in images:
            print(f"- {line}", file=summary)
    for review in (candidate, database):
        if review:
            print("```json", json.dumps(review, indent=2), "```", sep="\n", file=summary)
    if next_phase:
        print(f"Job `{next_phase} {result['digest']}`", file=summary)
        print("Approvare il job (nessun commento richiesto)", file=summary)


def main():
    e = os.environ
    req = dict(run=e["GITHUB_RUN_ID"], attempt=e["GITHUB_RUN_ATTEMPT"], commit=e["GITHUB_SHA"],
               operation="module-release", module=e["MODULE"], phase=e["PHASE"], digest=e["DIGEST"])
    wire = json.dumps({"request": req, "token": e.pop("REVIEW_TOKEN")}).encode()
    out = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/local/sbin/ouf-a2"],
                         input=wire, stdout=subprocess.PIPE)
    if out.returncode:
        raise SystemExit(out.returncode)
    result = json.loads(out.stdout)
    stamp = result["digest"]
    if not re.fullmatch("[0-9a-f]{64}", stamp):
        raise SystemExit("Risposta esecutore non valida")
    status = result["status"]
    following = {"plan": {"PLANNED": "apply"},
                 "apply": {"GATED": "migrate", "READY": None, "HELD": None, "ROLLED_BACK": None},
                 "migrate": {"READY": None, "HELD": None, "ROLLED_BACK": None}, "rollback": {"ROLLED_BACK": None}}
    next_phase = following[req["phase"]][status]
    if req["module"] == "mcp" and req["phase"] in ("apply", "migrate") and status == "READY" and "retentionReview" in result:
        next_phase = RETENTION_ADMIN
    previous = json.loads(e.get("PLAN_MIGRATIONS") or "null")
    with open(e["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
        module_review(f, e["MODULE"], req["phase"], result, next_phase, previous)
    with open(e["GITHUB_OUTPUT"], "a") as f:
        print("digest=" + stamp, "status=" + status, sep=chr(10), file=f)
        if req["phase"] == "plan":
            rows = result.get("databaseReview", {}).get("migrations")
            if rows is not None:
                public = [{k: row[k] for k in ("version", "checksum")} for row in rows]
                print("migrations=" + json.dumps(public), file=f)
    if req["phase"] in ("apply", "migrate") and status not in ("READY", "GATED"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
