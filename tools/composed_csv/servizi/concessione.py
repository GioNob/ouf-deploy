"""Lettura delle colonne riservate: negata, poi concessa, poi revocata.

concessione.py <cartella della sessione>
La concessione vale per un solo lettore, una sola fonte, l'etichetta RESTRICTED e pochi minuti. Nasce e finisce con la proposta
e la conferma nella THS di un amministratore sintetico diverso dal titolare: prova il meccanismo, non è una decisione umana.
Il nome è legato al giro e la revoca avviene comunque, anche se una verifica fallisce.
"""
import datetime
import json
import sys
import time
from pathlib import Path

from persona import P, Persona, carico
from prova import Mcp, proponi

MINUTI, ATTESA = 15, 120
ASSENTE = "CSV_GENERATION_NOT_VISIBLE"

cartella = Path(sys.argv[1])
mappa = json.loads((cartella / "archivio.json").read_text(encoding="utf-8"))["mapping"]
if any(f["dataAccessLabel"] == "OPEN" for f in mappa["include"]):
    raise SystemExit("la prova richiede un giro con tutte le colonne riservate")
righe = json.loads((cartella / "dati.oracle.json").read_bytes())["represented"]
scope = mappa["scope"]
admin, titolare = Persona("admin"), Persona("titolare")
chatbot = Mcp(titolare)
lettore = carico(chatbot.token)["sub"]
if lettore == carico(admin.token())["sub"]:
    raise SystemExit("amministratore e titolare coincidono")


def leggi():
    bene, corpo = chatbot.chiama("urban.object.search", {
        "sourceId": scope["sourceId"], "canonicalType": scope["typeCode"], "publicationRef": scope["bundleRef"],
        "practiceRef": mappa["onboardingVersionId"], "limit": 1})
    return corpo.get("count") if bene else corpo.get("code")


def attendi(atteso):
    """La regola nuova arriva a UDP con il suo aggiornamento periodico."""
    inizio = time.monotonic()
    while (ottenuto := leggi()) != atteso and time.monotonic() - inizio < ATTESA:
        time.sleep(3)
    return ottenuto, round(time.monotonic() - inizio)


esiti = []


def annota(passo, atteso, ottenuto, secondi=0):
    esiti.append(atteso == ottenuto)
    print(f"{'ok' if esiti[-1] else 'FALLITO'}  {passo}: atteso {atteso}, ottenuto {ottenuto} dopo {secondi} s", flush=True)


annota("prima della concessione", ASSENTE, leggi())
nome = "banco-riservate-" + cartella.name.lower()
ora = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
forma = "%Y-%m-%dT%H:%M:%SZ"
proponi(admin, nome, {"operation": "UPSERT", "grantId": nome, "reason": "Banco: lettura riservata di una fonte sintetica", "grant": {
    "grantId": nome, "capabilityId": "urban.object.search", "tenantId": P["tenant"], "subjectId": lettore,
    "validFrom": ora.strftime(forma), "validUntil": (ora + datetime.timedelta(minutes=MINUTI)).strftime(forma),
    "constraints": {"effect": "ALLOW", "resourceType": "object", "resourceAttributes": {"sourceRef": scope["sourceId"]},
                    "allowedDataLabels": ["RESTRICTED"]}}})
try:
    annota("con la concessione", righe, *attendi(righe))
finally:
    proponi(admin, nome, {"operation": "REVOKE", "grantId": nome, "reason": "Banco: fine della prova"})
annota("dopo la revoca", ASSENTE, *attendi(ASSENTE))
raise SystemExit(not all(esiti))
