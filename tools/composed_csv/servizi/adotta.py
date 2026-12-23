"""Adotta termini trovati dalla scoperta e li ritrova nel catalogo pubblicato, con i comandi veri di Semantic.

adotta.py <classe> <iri> <testo> [CLASS]   un termine; «-» se la classe della riga non serve
adotta.py sito                             i sette termini pubblicati sul sito, se non ci sono già
adotta.py vocabolari                       la classe Campione e i tre campi del mirror sintetico D-158
Il titolare sintetico cerca, adotta, prepara la revisione e chiede l'approvazione dagli strumenti MCP. Un revisore sintetico
diverso approva e pubblica dalle rotte THS. Le conferme provano il meccanismo, non sono decisioni umane.
"""
import json
import sys
import time
import uuid

from catalogo import CLASSE_DEL_SITO, Responsabile
from persona import P, SESSIONI, Persona
from prova import Mcp

ONTOPIA = "https://w3id.org/italia/onto/"
SITO = [("-", CLASSE_DEL_SITO, "punto di interesse", "CLASS"), *((CLASSE_DEL_SITO, ONTOPIA + t, testo, "PROPERTY") for t, testo in (
    ("POI/POIID", "identificativo punto di interesse"),
    ("CLV/fullAddress", "indirizzo completo"), ("CLV/lat", "latitudine"), ("CLV/long", "longitudine"),
    ("CLV/hasIdentifier", "ha identificativo"))),
    ("-", ONTOPIA + "POI/POIofficialName", "nome ufficiale", "PROPERTY")]  # senza dominio: cercata per la classe non si trova
CAMPIONE = ONTOPIA + "BancoSintetico/"
VOCABOLARI = [("-", CAMPIONE + "Campione", "campione", "CLASS"),
              *((CAMPIONE + "Campione", CAMPIONE + t, t, "PROPERTY") for t in ("identificativo", "denominazione", "finitura"))]
mcp = Mcp(Persona("titolare"))


def chiama(nome, argomenti, ripeti=4):
    """Si ripete, con la stessa chiave, solo una chiamata non riuscita; i comandi portano la chiave con sé."""
    for resto in range(ripeti, 0, -1):
        bene, corpo = mcp.chiama(nome, argomenti)
        if bene:
            return corpo
        if resto > 1:  # MCP ammette un numero di chiamate al minuto, e meno se sono uguali fra loro
            codice = str(corpo.get("code"))
            pieno = codice == "TOOL_SELECTION_STALL" or codice.endswith("_WINDOW_BUDGET_EXHAUSTED")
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


def adotta(classe, iri, testo, tipo="PROPERTY"):
    inizio = time.monotonic()
    if nel_catalogo(iri, tipo):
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
    candidata = trova(chiama("semantic.discovery.candidates", {"requestId": richiesta}), "canonical_uri", iri)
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
    limite = time.monotonic() + 120
    while not nel_catalogo(iri, tipo):
        if time.monotonic() > limite:
            raise SystemExit(f"FAIL {iri} pubblicato ma non trovato nel catalogo")
        time.sleep(10)
    print(f"PASS adottato e ritrovato in {time.monotonic() - inizio:.0f} s: {iri}", flush=True)
    return esito["publicationSetId"]


insiemi = [adotta(*voce) for voce in {"sito": SITO, "vocabolari": VOCABOLARI}.get(sys.argv[1], [sys.argv[1:]])]
if sys.argv[1:] == ["vocabolari"]:
    (SESSIONI / "catalogo.json").write_text(json.dumps(
        {"pubblicati": sum(x is not None for x in insiemi), "publicationSetId": insiemi[-1]}), encoding="utf-8")
