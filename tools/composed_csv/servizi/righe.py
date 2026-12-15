"""Ogni oggetto pubblicato corrisponde per intero a una riga del CSV, e ogni riga attesa a un oggetto.

righe.py <cartella della sessione> <classe pubblicata>. Legge gli oggetti come li legge il chatbot, con urban.object.search.
Non usa il piano: deduce quale colonna ha alimentato ogni proprietà e pretende la stessa associazione su tutti gli oggetti.
Due colonne scambiate fra righe hanno le stesse distribuzioni, ma nessuna associazione le spiega: la prova fallisce.
"""
import csv
import io
import itertools
import json
import sys
from collections import Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path

from persona import Persona
from prova import Mcp


def canonico(valore):
    """Testo confrontabile fra CSV e proprietà tipizzata, senza accettare troncamenti né zeri persi."""
    if isinstance(valore, dict):
        valore = valore.get("value", valore.get("@value", valore))
    if isinstance(valore, (list, dict)):
        return json.dumps(valore, sort_keys=True, ensure_ascii=False)
    if isinstance(valore, bool) or valore in ("SI", "NO", "true", "false"):
        return "vero" if valore in (True, "SI", "true") else "falso"
    if isinstance(valore, (int, float)):
        return str(valore)
    return "" if valore is None else str(valore)


def oggetti(classe):
    mcp, argomenti, trovati = Mcp(Persona("titolare")), {"type": classe, "pageSize": 100}, []
    while True:
        _, corpo = mcp.chiama("urban.object.search", argomenti)
        pagina = corpo.get("objects", corpo.get("items"))
        if pagina is None:
            raise SystemExit("risposta senza oggetti: " + json.dumps(corpo, ensure_ascii=False)[:600])
        trovati += pagina
        if not corpo.get("nextCursor"):
            return trovati
        argomenti = {**argomenti, "cursor": corpo["nextCursor"]}


def associa(righe, pubblicati):
    """Righe: elenco di dizionari colonna -> valore. Pubblicati: proprietà -> valore. Restituisce associazione e problemi."""
    proprieta = sorted({p for o in pubblicati for p in o})
    colonne = list(righe[0])
    conta = lambda insieme, campo: Counter(canonico(r.get(campo)) for r in insieme)
    sorgenti = {c: conta(righe, c) for c in colonne}
    candidate = {p: [c for c in colonne if sorgenti[c] == conta(pubblicati, p)] for p in proprieta}
    ignote = [p for p in proprieta if not candidate[p]]
    note = [p for p in proprieta if candidate[p]]
    for scelta in itertools.product(*(candidate[p] for p in note)):
        if len(set(scelta)) < len(scelta):
            continue
        attese = Counter(tuple(canonico(r[c]) for c in scelta) for r in righe)
        if attese == Counter(tuple(canonico(o.get(p)) for p in note) for o in pubblicati):
            return dict(zip(note, scelta)), ignote, True
    return candidate, ignote, False


def main():
    cartella = Path(sys.argv[1])
    grezzo = (cartella / "dati.csv").read_bytes()
    oracolo = json.loads((cartella / "dati.oracle.json").read_bytes())
    tutte = list(csv.DictReader(io.StringIO(grezzo.decode("utf-8-sig"), newline=""), delimiter=oracolo["delimiter"]))
    righe = [r for n, r in enumerate(tutte, 1) if n not in set(oracolo["excluded"])]
    trovati = oggetti(sys.argv[2])
    pubblicati = [o.get("properties", o) for o in trovati]
    associazione, ignote, intere = associa(righe, pubblicati)
    assenti = sorted(set(righe[0]) - set(associazione.values())) if intere else []
    esito = intere and len(pubblicati) == len(righe) and not ignote and not assenti
    print(json.dumps({"righeAttese": len(righe), "oggetti": len(pubblicati), "righeIntere": intere, "associazione": associazione,
                      "proprietaSenzaColonna": ignote, "colonneNonPubblicate": assenti, "esito": "PASS" if esito else "FAIL"},
                     ensure_ascii=False, indent=1))
    if not esito and trovati:
        print("primo oggetto:", json.dumps(trovati[0], ensure_ascii=False)[:1500])
    raise SystemExit(not esito)


if __name__ == "__main__":
    main()
