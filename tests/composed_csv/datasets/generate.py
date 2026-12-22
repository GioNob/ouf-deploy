"""CSV sintetici. Nessuna dipendenza dai moduli della piattaforma o dal driver."""
import argparse
import csv
import hashlib
import io
import json
import random
from pathlib import Path

HEADERS = {
    "A": "codice_plesso denominazione comune indirizzo cap ordine".split(),
    "B": "codice_struttura nome tipologia comune posti_letto data_apertura".split(),
    "C": "codice_luogo denominazione categoria comune indirizzo accesso_gratuito".split(),
}
# Posizione fisica -> posizione logica, nome esposto
PERMUTED = [(3, "localita"), (5, "ingresso_libero"), (0, "id_sede"),
            (4, "recapito"), (2, "specie"), (1, "intitolazione")]
GRAINS = {"A": "plesso scolastico", "B": "struttura ricettiva", "C": "luogo culturale"}


# Nomi locali del mirror OntoPiA pubblicato da catalogo.py.
ROW_CLASSES = {
    "A": ["PuntoDiErogazioneDelServizio"],  # School, etichetta italiana Plesso
    "B": ["Accommodation"],
    "C": ["PointOfInterest"],
}


CLASS_SEARCH = {
    "A": ["plesso scolastico", "plesso", "scuola"],
    "B": ["struttura ricettiva", "alloggio", "albergo"],
    "C": ["luogo culturale", "museo", "punto di interesse", "luogo della cultura"],
}


def records(domain, n):
    for i in range(n):
        town = ("Trieste", "Muggia")[i % 2]
        address = f"Via dell'Olmo {i + 1}"
        if domain == "A":
            # Ogni singola componente della chiave R1 si ripete.
            yield [f"P{i+1:03}", f"Plesso Aurora {i//2+1}", town, address,
                   "34100" if i % 2 == 0 else "34015", ("Primaria", "Infanzia", "Secondaria")[i % 3]]
        if domain == "B":
            yield [f"R{i+1:03}", f"Casa del Vento {i+1}", ("Albergo", "B&B", "Foresteria")[i % 3],
                   town, 8 + i % 50, f"202{i % 5}-{i % 12 + 1:02}-10"]
        if domain == "C":
            yield [f"C{i+101:03}", f"Spazio delle Arti {i+1}", ("Museo", "Galleria", "Biblioteca")[i % 3],
                   town, address, i % 3 != 1]


def encode(rows, layout, delimiter, edge, bom):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, delimiter=delimiter, lineterminator="\r\n" if edge else "\n")
    writer.writerow([name for _, name in layout])
    for row in rows:
        writer.writerow([("SI" if row[i] else "NO") if type(row[i]) is bool else row[i]
                         for i, _ in layout])
    return stream.getvalue().encode("utf-8-sig" if bom else "utf-8")


# Vocabolario dei campi logici, indipendente dalle intestazioni fisiche.
MEANINGS = {
    "codice_plesso": "codice meccanografico del plesso",
    "denominazione": "denominazione",
    "comune": "denominazione del comune",
    "indirizzo": "indirizzo completo",
    "ordine": "grado di istruzione",
    "cap": "codice di avviamento postale",
    "codice_struttura": "codice della struttura ricettiva",
    "nome": "nome della struttura ricettiva",
    "tipologia": "tipologia di struttura ricettiva",
    "posti_letto": "numero di posti letto",
    "data_apertura": "data di apertura",
    "codice_luogo": "codice del luogo culturale",
    "categoria": "categoria del luogo culturale",
    "accesso_gratuito": "accesso gratuito",
}
# Nomi diversi per lo stesso significato. Servono a riconoscere il termine giusto, non a cercarlo.
SAME_MEANING = {
    "codice_plesso": ["codice meccanografico", "codice del plesso", "codice identificativo", "identificativo"],
    "denominazione": ["nome", "nome ufficiale", "denominazione ufficiale", "nome ufficiale del punto di interesse"],
    "nome": ["nome", "denominazione", "nome ufficiale", "nome ufficiale del punto di interesse"],
    "comune": ["comune", "nome del comune"],
    "indirizzo": ["indirizzo"],
    "cap": ["CAP", "codice postale"],
    "ordine": ["ordine di scuola", "tipologia di scuola"],
    "codice_struttura": ["codice struttura ricettiva", "codice struttura"],
    "tipologia": ["tipologia struttura ricettiva", "ha tipologia struttura ricettiva"],
    "posti_letto": ["posti letto", "numero di letti", "numero totale di letti"],
    "data_apertura": ["data apertura", "data inizio attività"],
    "codice_luogo": ["identificativo punto di interesse", "codice identificativo", "identificativo"],
    "categoria": ["categoria del punto di interesse", "nome della categoria del punto di interesse"],
    "accesso_gratuito": ["ingresso gratuito", "ingresso libero"],
}
SYNONYMS = {
    "codice_plesso": ("codice meccanografico", "identificativo"),
    "comune": ("comune", "denominazione del comune"),
    "indirizzo": ("indirizzo", "indirizzo completo"),
    "cap": ("codice di avviamento postale", "CAP"),
    "ordine": ("ordine di scuola",),
    "denominazione": ("denominazione", "nome"),
    "nome": ("nome", "nome ufficiale"),
    "codice_struttura": ("codice struttura ricettiva", "codice struttura"),
    "tipologia": ("tipologia struttura", "tipologia"),
    "posti_letto": ("posti letto", "numero di letti", "letti"),
    "data_apertura": ("data apertura", "data inizio"),
    "codice_luogo": ("identificativo", "codice identificativo"),
    "categoria": ("categoria",),
    "accesso_gratuito": ("accesso gratuito", "ingresso gratuito"),
}


def logical_fields(domain, layout):
    return {name: HEADERS[domain][i] for i, name in layout}


def oracle(domain, rows, layout, edge):
    # Derivato dai fatti tipizzati prima di serializzare. Nessuna lettura del CSV prodotto.
    fields = HEADERS[domain]
    key = [fields[0]]
    expected = dict(grain=GRAINS[domain], logical=logical_fields(domain, layout),
                    keys=[key, key], records=[dict(zip(fields, row)) for row in rows])
    if domain == "A":
        expected.update(keys=[key if edge else ["denominazione", "ordine"], key],
                        types={"cap": "string"}, dependencies={"indirizzo": ["comune"]})
    elif domain == "B":
        expected.update(types={"posti_letto": "integer", "data_apertura": "date"},
                        groups={"alberghi": ["Albergo"], "bb": ["B&B"], "residuo": ["Foresteria"]},
                        unclassified=["Foresteria"])
    else:
        expected.update(types={"accesso_gratuito": "boolean"}, encoding={"SI": True, "NO": False},
                        abstainIfAmbiguous=["categoria", "indirizzo"])
    return expected


def choices(domain, edge, layout):
    """Esempio sostituibile, senza identificatori di sessione o pubblicazione."""
    yield {"event": "class", "intent": GRAINS[domain], "acceptable": ROW_CLASSES[domain],
           "search": CLASS_SEARCH[domain],
           "reason": f"Oggetto della riga: {GRAINS[domain]}."}
    for revision in (1, 2):
        plan = {"grain": "Una riga identifica un " + GRAINS[domain],
                "reason": "Il codice distingue la sede nel lotto."}
        if domain == "A":
            compound = revision == 1 and not edge
            plan["key"] = ["denominazione", "ordine"] if compound else ["codice_plesso"]
            if compound:
                plan["reason"] = "La denominazione si ripete per ordini di scuola diversi. La coppia distingue le sedi nel lotto."
            plan["fields"] = {"indirizzo": {"dependsOn": ["comune"], "reason": "La via è locale al comune."}}
        elif domain == "B":
            plan["groups"] = [
                dict(id=name, action="INCLUDE", scope="LOT", key=["codice_struttura"],
                     when=[{"field": "tipologia", "in": [value]}] if value else [],
                     reason="Tipo osservato." if value else "Altre strutture senza tipo pubblicato certo.")
                for name, value in (("alberghi", "Albergo"), ("bb", "B&B"), ("residuo", None))]
        else:
            plan["key"] = ["id_sede"]
            plan["fields"] = {"specie": {"reason": "Astenersi se la categoria non è verificabile."}}
        if revision == 2:
            if domain == "A" and not edge:
                plan["answer"] = "Uso il codice stabile al posto della coppia mutabile e riesamino tutti i collegamenti."
            else:
                plan["answer"] = "La denominazione può cambiare. Mantengo il codice e riesamino la dipendenza segnalata."
                field = {"A": "cap", "B": "nome", "C": "recapito"}[domain]
                if domain == "C":
                    # localita non ha una proprietà pubblicabile: una colonna inclusa non può dipendere da una esclusa.
                    plan["answer"] = "Mantengo il codice. Tolgo gli spazi superflui dall'indirizzo, come richiesto."
                    correction = {"reader": "TEXT_NFC_TRIM_V1",
                                  "reason": "Togliere gli spazi ai bordi e uniformare i caratteri accentati."}
                else:
                    dep = {"A": "comune", "B": "codice_struttura"}[domain]
                    correction = {"dependsOn": [dep], "reason": "Verificare il legame nel lotto."}
                plan.setdefault("fields", {})[field] = correction
        if domain == "B":
            residual = plan["groups"][-1]
            residual["action"] = "EXCLUDE"
            del residual["scope"], residual["key"]
        if edge:
            names = {HEADERS[domain][i]: name for i, name in layout}
            plan["fields"] = {names[k]: v for k, v in plan["fields"].items()}
        # localKey vale solo se MCP non trova una proprietà pubblicata per la chiave.
        choice = {"event": "plan", "revision": revision, "csvPlan": plan,
                  "localKey": "Il codice serve solo a distinguere le righe, senza pubblicarlo."}
        logical = logical_fields(domain, layout)
        choice["meaning"] = {name: MEANINGS[field] for name, field in logical.items()}
        choice["sameMeaning"] = {name: SAME_MEANING[field] for name, field in logical.items()}
        choice["search"] = {
            name: list(dict.fromkeys([*SYNONYMS.get(field, (field.replace("_", " "),)),
                                      choice["meaning"][name]]))
            for name, field in logical.items()}
        if domain == "A":
            # MCP decide quali percorsi sono verificabili per lo stesso oggetto.
            address = dict(action="link", description="sede indirizzo del plesso",
                           reason="Collegamento alla sede non verificato. Conservo il dato nel file.")
            choice["noFit"] = {name: address
                               for i, name in layout if i in (2, 3, 4) and name not in plan.get("key", [])}
            if compound:
                plan["fields"]["ordine"] = dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))
                choice["noFit"]["codice_plesso"] = dict(action="exclude", reason="Codice interno, non pubblicato")
                choice["localKey"] = "Uso l'ordine di scuola con la denominazione per distinguere i plessi, senza pubblicare l'ordine."
            else:
                choice["noFit"]["ordine"] = dict(action="exclude", reason=(
                    "Nessuna proprietà verificata per l'ordine di scuola. Conservo il dato nel file."))
        yield choice


def generate(root, seed, count=12):
    if not 4 <= count <= 10000:
        raise ValueError("Servono 4–10000 righe")
    root.mkdir(parents=True, exist_ok=False)
    manifest = {"seed": seed, "files": {}}
    expected = {}
    variants = [(d, d, count, ";", False, False) for d in HEADERS]
    for sep, name in ((";", "semi"), (",", "comma")):
        for bom in (False, True):
            variants.append(("A-" + name + ("-bom" if bom else ""), "A", 7, sep, True, bom))
    variants.append(("B-lotto-bom", "B", 240, ";", False, True))
    for stem, domain, n, sep, edge, bom in variants:
        rows = list(records(domain, n))
        if edge:
            rows[0][3] = 'Via "Unità", piazza;\r\nscala B'
            rows[1][-1] = None
        random.Random(f"{seed}/{domain}").shuffle(rows)
        layout = PERMUTED if domain == "C" else list(enumerate(HEADERS[domain]))
        if edge:
            layout[4] = (4, "cap" + sep + "zona")
        if stem == "B-lotto-bom":
            # Nome nuovo anche a ogni cambio del seed.
            suffix = hashlib.sha256(f"extra/{seed}".encode()).hexdigest()[:12]
            layout[-1] = (5, "inizio_esercizio_" + suffix)
        expected[stem] = oracle(domain, rows, layout, edge)
        # Indici dei record dati, a partire da 1. La riga di intestazione non conta.
        excluded = [i for i, row in enumerate(rows, 1) if domain == "B" and row[2] == "Foresteria"]
        expected[stem]["execution"] = dict(rows=n, represented=n-len(excluded), excluded=excluded,
                                           count=n-len(excluded), delimiter=sep)
        raw = encode(rows, layout, sep, edge, bom)
        (root / f"{stem}.csv").write_bytes(raw)
        manifest["files"][stem] = dict(rows=n, delimiter=sep, bom=bom,
                                      fileHash="sha256:" + hashlib.sha256(raw).hexdigest())
        proof = dict(expected[stem]["execution"], fileHash=manifest["files"][stem]["fileHash"])
        if domain == "B":
            proof["singleUnit"] = dict(represented=n, count=n, excluded=[])
        (root / f"{stem}.oracle.json").write_bytes(json.dumps(proof).encode())
        (root / f"{stem}.jsonl").write_bytes(b"".join(
            (json.dumps(d, ensure_ascii=False) + "\n").encode() for d in choices(domain, edge, layout)))
        if domain == "A" and not edge:
            note = dict(section="IDENTITY", target="all",
                        comment="Usa il codice stabile del plesso e riesamina i collegamenti della vecchia chiave.")
        else:
            field = {"A": "cap", "B": "nome", "C": "recapito"}[domain]
            if edge:
                field = dict(layout)[4]
            comment = ("Togli gli spazi superflui dall'indirizzo." if domain == "C"
                       else "Esplicita la dipendenza e confronta le identità.")
            note = dict(section="FIELD", target=field, comment=comment)
        (root / f"{stem}.human.json").write_bytes(json.dumps([note]).encode())
    for name, doc in (("manifest", manifest), ("expected", expected)):
        (root / f"{name}.json").write_bytes(json.dumps(doc, ensure_ascii=False, indent=2).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--rows", type=int, default=12)
    args = parser.parse_args()
    generate(args.directory, args.seed, args.rows)
