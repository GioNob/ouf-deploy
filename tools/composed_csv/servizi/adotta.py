"""Adotta un termine trovato dalla scoperta e lo ritrova nel catalogo pubblicato, con i comandi veri di Semantic.

adotta.py <classe> <iri> <testo>
Il titolare sintetico cerca, adotta, prepara la revisione e chiede l'approvazione dagli strumenti MCP. Un revisore sintetico
diverso approva e pubblica dalle rotte THS. Le conferme provano il meccanismo, non sono decisioni umane.
"""
import json
import sys
import time
import uuid

from catalogo import Responsabile
from persona import P, Persona
from prova import Mcp

classe, iri, testo = sys.argv[1:]
mcp = Mcp(Persona("titolare"))


def chiama(nome, argomenti, ripeti=1):
    """Ogni passo deve riuscire. Si ripete, con la stessa chiave, solo ciò che chi risponde dichiara rimandabile."""
    for resto in range(ripeti, 0, -1):
        bene, corpo = mcp.chiama(nome, argomenti)
        if bene:
            return corpo
        if resto > 1:
            time.sleep(5)
    raise SystemExit(f"FAIL {nome}: {json.dumps(corpo, ensure_ascii=False)[:600]}")


def trova(corpo, chiave, valore):
    if isinstance(corpo, dict):
        if corpo.get(chiave) == valore:
            return corpo
        corpo = list(corpo.values())
    if isinstance(corpo, list):
        return next((v for v in (trova(x, chiave, valore) for x in corpo) if v), None)
    return None


def nel_catalogo():
    corpo = chiama("semantic.search", {"q": testo, "type": "PROPERTY", "domain": classe, "limit": 20}, 4)
    return any(v.get("namespace", "") + v.get("local_name", "") == iri
               for k, e in corpo.items() if k != "next" and isinstance(e, list) for v in e if isinstance(v, dict))


prima = nel_catalogo()
print("nel catalogo prima:", prima, flush=True)
corpo = chiama("semantic.discovery.request", {
    "requestedArtifactType": "PROPERTY", "intent": testo, "rowClass": classe, "preferredLanguages": ["it"],
    "idempotencyKey": "banco:" + str(uuid.uuid4())}, 4)
richiesta = corpo["requestId"]
for _ in range(60):
    if corpo.get("state") in ("SUCCEEDED", "FAILED", "CANCELLED"):
        break
    time.sleep(1)
    corpo = chiama("semantic.discovery.status", {"requestId": richiesta}, 4)
candidata = trova(chiama("semantic.discovery.candidates", {"requestId": richiesta}, 4), "canonical_uri", iri)
if not candidata:
    raise SystemExit(f"FAIL la scoperta ({corpo.get('state')}) non propone {iri}")
bozza = chiama("semantic.discovery.adopt", {
    "requestId": richiesta, "candidateId": candidata.get("candidateId") or candidata.get("candidate_id"), "commandKey": str(uuid.uuid4())})
print("adottata:", bozza["status"], bozza["provenance"]["providerId"], flush=True)
esame = chiama("semantic.review.prepare", {
    "revisionId": bozza["revisionId"], "expectedRowVersion": bozza["expectedRowVersion"], "commandKey": str(uuid.uuid4())})
print("verifica:", json.dumps({k: v for k, v in esame.items() if k != "next"}, ensure_ascii=False)[:700], flush=True)
sfida = chiama("semantic.approval.request", {
    "revisionId": bozza["revisionId"], "expectedRowVersion": esame["validated_row_version"],
    "validationRunId": esame.get("validationRunId") or esame.get("validation_run_id"), "commandKey": str(uuid.uuid4())})
revisore = Responsabile("revisore", "ouf.semantic.approve", "ouf.semantic.publish")
revisore.rinnova()
base = f"{P['pubblica']}/api/trusted-human/v1/semantic-approval-challenges/{sfida.get('challengeId') or sfida.get('challenge_id')}"
codice, scheda = revisore.invia(base + "/decision", {"decision": "APPROVED"})
if codice != 200:
    raise SystemExit(f"FAIL decisione: {codice} {str(scheda)[:600]}")
impronta = esame.get("validated_content_hash") or esame.get("contentHash")
codice, esito = revisore.invia(base + "/publish", {"approvalDecisionId": scheda["decisionId"], "contentHash": impronta})
if codice != 200:
    raise SystemExit(f"FAIL pubblicazione: {codice} {str(esito)[:600]}")
inizio = time.monotonic()
while not (dopo := nel_catalogo()) and time.monotonic() - inizio < 120:
    time.sleep(2)
print(json.dumps({"termine": iri, "nelCatalogoPrima": prima, "nelCatalogoDopo": dopo, "secondi": round(time.monotonic() - inizio, 1),
                  "esito": "PASS" if dopo and not prima else "FAIL"}, ensure_ascii=False, indent=1))
raise SystemExit(0 if dopo and not prima else 1)
