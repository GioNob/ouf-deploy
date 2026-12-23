"""Solo identificativi dall'archivio. I valori devono arrivare dalla GET HUMAN."""
from collections import Counter
import csv
import json
from pathlib import Path
import sys
import uuid


def verifica(righe, richiesta, leggi):
    attese = Counter((r["denominazione"].strip(), richiesta["labels"][r["finitura"]]) for r in righe)
    lette = Counter()
    for identita in richiesta["ids"]:
        oggetto = leggi(str(uuid.UUID(identita)))
        if oggetto["urbanObjectId"] != identita or oggetto.get("conceptStatus", {}).get(richiesta["property"]) != "resolved":
            return False
        valori = oggetto["properties"]
        etichetta = valori[richiesta["property"]]
        if not isinstance(etichetta, str) or etichetta not in richiesta["labels"].values():
            return False
        lette[valori[richiesta["name"]], etichetta] += 1
    return len(righe) == len(set(richiesta["ids"])) == 24 and attese == lette


def main():
    from persona import P, Persona
    persona = Persona("titolare")
    token = persona.token("urban.object.read")

    def leggi(identita):
        risposta = persona.apri(P["pubblica"] + "/api/udp/v1/objects/" + identita, None,
                                {"Authorization": "Bearer " + token, "Accept": "application/json"})
        if risposta.status != 200:
            raise SystemExit(f"Lettura HUMAN UDP HTTP {risposta.status}")
        return json.load(risposta)

    with (Path(sys.argv[1]) / "dati.csv").open(newline="", encoding="utf-8") as file:
        ok = verifica(list(csv.DictReader(file, delimiter=";")), json.load(sys.stdin), leggi)
    print("V, 24 etichette italiane da UDP con identità HUMAN", "PASS" if ok else "FAIL")
    return int(not ok)


if __name__ == "__main__":
    sys.exit(main())
