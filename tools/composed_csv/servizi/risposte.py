"""Raccoglie risposte vere di Semantic, così come arrivano dall'ingresso pubblico, per provarle con il lettore di MCP.

risposte.py <cartella>. Le parole cercate sono generiche: una trova termini nel mirror, l'altra nessuno.
"""
import json
import sys
import time
import uuid
from pathlib import Path

from persona import Persona
from prova import Mcp

CERCA = {"con-candidate": "identificativo", "senza-candidate": "zzqxv"}

cartella = Path(sys.argv[1])
cartella.mkdir(parents=True, exist_ok=True)
mcp = Mcp(Persona("titolare"))


def chiama(nome, argomenti):
    limite = time.monotonic() + 90
    while True:
        ammesso, corpo = mcp.chiama(nome, argomenti)
        if ammesso or corpo.get("code") != "OBSERVATION_INTERVAL" or time.monotonic() > limite:
            break
        time.sleep(3)  # MCP distanzia le riletture della stessa ricerca
    if not ammesso:
        raise SystemExit(f"{nome}: {json.dumps(corpo, ensure_ascii=False)[:600]}")
    return corpo


for nome, parole in CERCA.items():
    richiesta = chiama("semantic.discovery.request", {
        "idempotencyKey": str(uuid.uuid4()), "intent": parole, "requestedArtifactType": "PROPERTY", "preferredLanguages": ["it"]})
    limite = time.monotonic() + 90
    while True:
        risposta = chiama("semantic.discovery.candidates", {"requestId": richiesta["requestId"], "includeState": True})
        if risposta["state"] not in ("PENDING", "RUNNING"):
            break
        if time.monotonic() > limite:
            raise SystemExit(f"ricerca non conclusa: {risposta['state']}")
        time.sleep(1)
    (cartella / f"{nome}.json").write_text(json.dumps(risposta, ensure_ascii=False), encoding="utf-8")
    print(f"{nome}: {risposta['state']}, {len(risposta['candidates'])} candidate")
