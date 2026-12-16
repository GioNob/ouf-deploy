"""Quali proprietà trova un testo con le ricerche vere di Semantic, dagli strumenti MCP e con il titolare sintetico.

cerca.py <classe> <colonna=testo> [<colonna=testo> ...]
Per ogni testo: il catalogo pubblicato (semantic.search, con la classe come dominio) e la scoperta nell'ontologia
(semantic.discovery.request). Quest'ultima registra soltanto la richiesta di ricerca: nessuna scelta, adozione o pubblicazione.
LIMITE: lo strumento pubblico di scoperta non accetta la classe della riga (Gateway), quindi l'ordine delle candidate
può essere diverso da quello del lavoratore di MCP.
"""
import sys
import time
import uuid

from persona import Persona
from prova import Mcp

mcp = Mcp(Persona("titolare"))
classe, *testi = sys.argv[1:]


def leggi(nome, argomenti):
    """Ripete solo le letture e solo quando il servizio chiede di aspettare."""
    for _ in range(4):
        bene, corpo = mcp.chiama(nome, argomenti)
        if bene:
            break
        time.sleep(5)
    return bene, corpo


def elenco(corpo):
    if isinstance(corpo, list):
        return corpo
    return next((v for k, v in corpo.items() if k != "next" and isinstance(v, list)), [])


def riga(voce):
    nome = (voce.get("namespace", "") + voce.get("local_name", "")) or voce.get("canonical_uri")
    forma = voce.get("definition", {})
    return " | ".join(filter(None, (nome, voce.get("label", {}).get("it"), forma.get("datatype"), " ".join(forma.get("domainRefs", [])),
                                    " ".join(voce.get("gaps") or []), str(voce.get("score") or ""))))


for voce in testi:
    colonna, _, testo = voce.partition("=")
    print(f"== {colonna} | {testo}", flush=True)
    bene, corpo = leggi("semantic.search", {"q": testo, "type": "PROPERTY", "domain": classe, "limit": 5})
    print("   catalogo:", *(map(riga, elenco(corpo)) if bene else [str(corpo)[:300]]), sep="\n      ")
    bene, corpo = leggi("semantic.discovery.request", {
        "requestedArtifactType": "PROPERTY", "intent": testo, "preferredLanguages": ["it"],
        "idempotencyKey": "banco:" + str(uuid.uuid4())})
    richiesta = corpo.get("requestId")
    if not richiesta:
        print("   scoperta non accettata:", str(corpo)[:300])
        continue
    for _ in range(40):
        if corpo.get("state") in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        time.sleep(1)
        _, corpo = leggi("semantic.discovery.status", {"requestId": richiesta})
    _, trovate = leggi("semantic.discovery.candidates", {"requestId": richiesta})
    print(f"   scoperta {corpo.get('state')}:", *map(riga, elenco(trovate)[:5]), sep="\n      ", flush=True)
