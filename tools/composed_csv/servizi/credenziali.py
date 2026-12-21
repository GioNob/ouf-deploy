"""Rinnova i token di servizio che i moduli leggono da file.

Un file, un client, uno scope: il token viene chiesto a Keycloak e sostituito in
modo atomico a metà della sua durata. Nessun token è costruito dal banco.
"""
import json
import os
import sys
import time
from pathlib import Path

from comune import token_servizio

profilo = json.loads(Path(sys.argv[1]).read_text())
cartella = Path(profilo["cartella"])
# Ingestion pretende la cartella dei token delle fonti API anche quando non ne esistono: resta vuota.
for nome in ("verifiche", "ingestion/api"):
    (cartella / nome).mkdir(parents=True, exist_ok=True)
scadenze = {}
offset = time.time() - time.monotonic()
while True:
    attuale = time.time() - time.monotonic()
    if abs(attuale-offset) > 60:
        scadenze.clear()
        offset = attuale
    for voce in profilo["voci"]:
        if time.monotonic() < scadenze.get(voce["file"], 0):
            continue
        try:
            token, durata = token_servizio(profilo["token"], voce["client"], voce["scope"])
            finale = cartella / voce["file"]
            finale.parent.mkdir(parents=True, exist_ok=True)
            provvisorio = finale.with_name("." + finale.name)
            provvisorio.write_text(token)
            os.chmod(provvisorio, 0o644)
            provvisorio.replace(finale)
            scadenze[voce["file"]] = time.monotonic() + durata / 2
            print("rinnovato", voce["file"], flush=True)
        except OSError as errore:
            print("rinnovo non riuscito", voce["file"], errore, flush=True)
            scadenze[voce["file"]] = time.monotonic() + 3
    if all((cartella / v["file"]).exists() for v in profilo["voci"]):
        (cartella / "pronto").touch()
    time.sleep(1)
