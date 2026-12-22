"""Adotta termini trovati dalla scoperta e li ritrova nel catalogo pubblicato, con i comandi veri di Semantic.

adotta.py <classe> <iri> <testo> [CLASS]   un termine; «-» se la classe della riga non serve
adotta.py sito                             i sette termini pubblicati sul sito, se non ci sono già
Il titolare sintetico cerca, adotta, prepara la revisione e chiede l'approvazione dagli strumenti MCP. Un revisore sintetico
diverso approva e pubblica dalle rotte THS. Le conferme provano il meccanismo, non sono decisioni umane.
"""
import json
import sys
import time
import uuid

from catalogo import CLASSE_DEL_SITO, Responsabile
from persona import P, Persona
from prova import Mcp

ONTOPIA = "https://w3id.org/italia/onto/"
SITO = [("-", CLASSE_DEL_SITO, "punto di interesse", "CLASS"), *((CLASSE_DEL_SITO, ONTOPIA + t, testo, "PROPERTY") for t, testo in (
    ("POI/POIID", "identificativo punto di interesse"),
    ("CLV/fullAddress", "indirizzo completo"), ("CLV/lat", "latitudine"), ("CLV/long", "longitudine"),
    ("CLV/hasIdentifier", "ha identificativo"))),
    ("-", ONTOPIA + "POI/POIofficialName", "nome ufficiale", "PROPERTY")]  # senza dominio: cercata per la classe non si trova


_mcp, _preso = None, 0


def client():
    global _mcp, _preso
    if _mcp is None or time.monotonic() - _preso > 120:
        _mcp, _preso = Mcp(Persona("titolare")), time.monotonic()
    return _mcp


def chiama(nome, argomenti, ripeti=4):
    """Si ripete, con la stessa chiave, solo una chiamata non riuscita; i comandi portano la chiave con sé."""
    for resto in range(ripeti, 0, -1):
        bene, corpo = client().chiama(nome, argomenti)
        if bene:
            return corpo
        codice = str(corpo.get("code"))
        pieno = codice == "TOOL_SELECTION_STALL" or codice.endswith("_WINDOW_BUDGET_EXHAUSTED")
        # MCP al replay di un tentativo fallito restituisce solo ATTEMPT_FAILED.
        if (corpo.get("attemptState") == "FAILED" or corpo.get("retryable") is False
                or (corpo.get("next") or {}).get("action") == "BLOCKED"):
            break
        if nome == "semantic.discovery.request" and not (pieno or corpo.get("retryWithSameKey")):
            break
        if resto > 1:
            time.sleep(61 - time.time() % 60 if pieno else 5)
    raise SystemExit(f"FAIL {nome}: {json.dumps(corpo, ensure_ascii=False)[:600]}")


def trova(corpo, chiave, valore):
    if isinstance(corpo, dict):
        if corpo.get(chiave) == valore:
            return corpo
        corpo = list(corpo.values())
    if isinstance(corpo, list):
        return next((v for v in (trova(x, chiave, valore) for x in corpo) if v), None)
    return None


def nel_catalogo(iri, tipo):
    """Cercato per indirizzo: con il solo testo un termine comune resta oltre i primi venti risultati."""
    corpo = chiama("semantic.search", {"q": iri, "type": tipo, "limit": 20})
    return any(v.get("namespace", "") + v.get("local_name", "") == iri
               for k, e in corpo.items() if k != "next" and isinstance(e, list) for v in e if isinstance(v, dict))


def adotta(classe, iri, testo, tipo="PROPERTY", *, iniziale=False):
    inizio = time.monotonic()
    if not iniziale and nel_catalogo(iri, tipo):
        print("già nel catalogo:", iri, flush=True)
        return
    corpo = chiama("semantic.discovery.request", {
        "requestedArtifactType": tipo, "intent": testo, "preferredLanguages": ["it"], "idempotencyKey": "banco:" + str(uuid.uuid4()),
        **({} if classe == "-" else {"rowClass": classe})})
    richiesta = corpo["requestId"]
    for _ in range(60):
        if corpo.get("state") in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        time.sleep(5)
        corpo = chiama("semantic.discovery.status", {"requestId": richiesta})
    if corpo.get("state") != "SUCCEEDED":
        raise SystemExit(f"scoperta {iri}: {corpo.get('state')}")
    risultati = chiama("semantic.discovery.candidates", {"requestId": richiesta})
    candidata = trova(risultati, "canonical_uri", iri) or trova(risultati, "canonicalUri", iri)
    if not candidata:
        raise SystemExit(f"FAIL la scoperta ({corpo.get('state')}) non propone {iri}")
    bozza = chiama("semantic.discovery.adopt", {"requestId": richiesta, "commandKey": str(uuid.uuid4()),
                                                "candidateId": candidata.get("candidateId") or candidata.get("candidate_id")})
    esame = chiama("semantic.review.prepare", {
        "revisionId": bozza["revisionId"], "expectedRowVersion": bozza["expectedRowVersion"], "commandKey": str(uuid.uuid4())})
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
    if iniziale:  # Il banco configura e verifica il rilascio dopo l'ultima pubblicazione.
        return esito["publicationSetId"]
    limite = time.monotonic() + 120
    while not nel_catalogo(iri, tipo):
        if time.monotonic() > limite:
            raise SystemExit(f"FAIL {iri} pubblicato ma non trovato nel catalogo")
        time.sleep(10)
    print(f"PASS adottato e ritrovato in {time.monotonic() - inizio:.0f} s: {iri}", flush=True)


if __name__ == "__main__":
    for voce in SITO if sys.argv[1:] == ["sito"] else [sys.argv[1:]]:
        adotta(*voce)
