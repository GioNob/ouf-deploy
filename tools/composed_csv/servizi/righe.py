"""Ogni riga del CSV è in UDP con tutti i suoi valori, e il chatbot non ne vede nessuno oltre il conteggio autorizzato.

righe.py <cartella della sessione>. Due confronti indipendenti:

archivio  i valori della generazione visibile, copiati da banco.py con una SELECT nel database sintetico del banco
          (archivio.json), contro le righe del CSV. L'associazione fra colonna e proprietà è quella del mapping installato.
          Prova che cosa UDP conserva. NON prova la lettura di una persona autorizzata: per le colonne RESTRICTED serve una
          concessione esplicita (contratto 129, §4) che nel banco non esiste e che questa prova non crea.
chatbot   le due ricerche disponibili al titolare: ricevuta aggregata e ricerca per tipo. Nessun oggetto, valore o
          proprietà; il conteggio è quello delle righe con almeno una proprietà aperta, e senza proprietà aperte non c'è.

Uscita 0 se tutto è provato, 4 se manca soltanto la lettura autorizzata, 1 se un confronto fallisce.
"""
import csv
import io
import json
import sys
import unicodedata
from collections import Counter
from pathlib import Path

from persona import P, Persona
from prova import Mcp

RICEVUTA = {"publicationRef", "lotId", "sequenceNo", "visibleHash", "count", "state", "next"}
ASSENTE = "CSV_GENERATION_NOT_VISIBLE"


def canonico(valore):
    """Testo confrontabile fra CSV e proprietà tipizzata, senza accettare troncamenti né zeri persi."""
    if isinstance(valore, dict):
        valore = valore.get("value", valore.get("@value", valore))
    if isinstance(valore, (list, dict)):
        return json.dumps(valore, sort_keys=True, ensure_ascii=False)
    if isinstance(valore, bool) or valore in ("SI", "NO", "true", "false"):
        return "vero" if valore in (True, "SI", "true") else "falso"
    return "" if valore is None else str(valore).strip()


def traduci(attese, pubblicate, locali):
    """Di un termine di lista locale UDP conserva l'impronta: deve stare in corrispondenza uno a uno con i valori del CSV.

    La corrispondenza si ricava dalle righe riconoscibili dalle altre proprietà; restituisce None se si contraddice.
    """
    resto = lambda riga: tuple(sorted((k, v) for k, v in riga.items() if k not in locali))
    per_resto = {}
    for riga in attese:
        per_resto.setdefault(resto(riga), []).append(riga)
    termini = {iri: {"": ""} for iri in locali}
    for riga in pubblicate:
        gemelle = per_resto.get(resto(riga), [])
        for iri in locali:
            if len(valori := {g[iri] for g in gemelle}) == 1 and termini[iri].setdefault(riga[iri], *valori) not in valori:
                return None
    if any(len(set(t.values())) != len(t) for t in termini.values()):
        return None
    return [{k: termini[k].get(v, "termine sconosciuto") if k in locali else v for k, v in riga.items()} for riga in pubblicate]


def archivio(righe, dati):
    mappa, tipo = dati["mapping"], dati["mapping"]["scope"]["typeCode"]
    incluse = [f for f in mappa["include"]]
    chiave = [f for f in incluse if f["target"]["role"] == "LOCAL_KEY"]
    del_record = {f["target"]["propertyIri"]: f["field"] for f in incluse
                  if f["target"]["node"] == "record" and f["target"].get("propertyIri")}
    altre = sorted(f["field"] for f in incluse if f not in chiave and f["field"] not in del_record.values())
    oggetti = [o["body"]["properties"] for o in dati["oggetti"] if o["body"]["typeCode"] == tipo]
    locali = {iri for o in oggetti for iri, v in o.items() if isinstance(v, dict) and "localConcept" in v}
    testo = lambda v: v["localConcept"] if isinstance(v, dict) and "localConcept" in v else canonico(v)
    # Una proprietà in più rispetto al mapping resta nella riga e fa fallire il confronto.
    pubblicate = [{iri: testo(o.get(iri)) for iri in {*del_record, *o}} for o in oggetti]
    # Il lettore scelto dalla persona normalizza il testo: si attende lo stesso risultato, e solo per quelle colonne.
    composte = {f["field"] for f in incluse if f.get("reader") == "TEXT_NFC_TRIM_V1"}
    attese = [{iri: canonico(unicodedata.normalize("NFC", r[campo]) if campo in composte else r[campo])
               for iri, campo in del_record.items()} for r in righe]
    tradotte = traduci(attese, pubblicate, locali)
    conta = lambda insieme: Counter(tuple(sorted(r.items())) for r in insieme)
    mancanti = conta(attese) - conta(tradotte) if tradotte is not None else None
    segrete = {f["field"] for f in chiave}
    return {
        "righeAttese": len(righe), "oggetti": len(oggetti), "proprieta": del_record, "listeLocali": sorted(locali),
        "chiaveNonPubblicata": sorted(segrete), "colonneNonIncluse": sorted(set(righe[0]) - {f["field"] for f in incluse}),
        "colonneDiAltriNodiNonConfrontate": altre, "colonneNormalizzate": sorted(composte),
        "righeNonTrovate": None if mancanti is None else mancanti.total(),
        "esito": "PASS" if mancanti is not None and not mancanti and len(oggetti) == len(righe) and del_record and not altre
                 and not segrete & set(del_record.values()) else "FAIL"}


def chatbot(righe, dati):
    mappa = dati["mapping"]
    scope, incluse = mappa["scope"], mappa["include"]
    aperte = {f["target"]["propertyIri"] for f in incluse
              if f["dataAccessLabel"] == "OPEN" and f["target"].get("propertyIri")}
    atteso = sum(o["body"]["typeCode"] == scope["typeCode"] and bool(aperte & o["body"]["properties"].keys())
                 for o in dati["oggetti"])
    mcp = Mcp(Persona("titolare"))
    letta, ricevuta = mcp.chiama("urban.object.search", {
        "sourceId": scope["sourceId"], "canonicalType": scope["typeCode"], "publicationRef": scope["bundleRef"],
        "practiceRef": mappa["onboardingVersionId"], "limit": 1})
    _, per_tipo = mcp.chiama("urban.object.search", {"type": mappa["roots"]["record"], "pageSize": 100})
    if atteso:
        conteggio = letta and ricevuta.get("state") == "VISIBLE" and ricevuta.get("count") == atteso \
            and ricevuta.keys() <= RICEVUTA
    else:
        conteggio = not letta and ricevuta.get("code") == ASSENTE and "count" not in ricevuta
    oggetti = per_tipo.get("items", per_tipo.get("objects")) if isinstance(per_tipo, dict) else None
    risposte = json.dumps([ricevuta, per_tipo], ensure_ascii=False)
    # I valori brevi (SI, NO, sigle) comparirebbero per caso: le due forme chiuse qui sopra li escludono già.
    celle = {v for r in righe for v in r.values() if len(v) > 4}
    usciti = [v for v in celle | {f["target"]["propertyIri"] for f in incluse if f["target"].get("propertyIri")}
              if json.dumps(v, ensure_ascii=False)[1:-1] in risposte]
    return {"proprietaAperte": len(aperte), "conteggioAtteso": atteso or None, "conteggio": ricevuta.get("count"),
            "codice": ricevuta.get("code"), "oggettiPerTipo": None if oggetti is None else len(oggetti),
            "valoriOProprietaUsciti": len(usciti), "esito": "PASS" if conteggio and oggetti == [] and not usciti else "FAIL"}


def concessioni_riservate():
    """Solo lettura: quante concessioni attive ammettono l'etichetta RESTRICTED sugli oggetti di UDP."""
    admin = Persona("admin")
    attiva = admin.apri(P["pubblica"] + "/api/trusted-human/v1/authorization/policies/active", None, {
        "Authorization": "Bearer " + admin.token("authorization.policy.admin")})
    return sum("RESTRICTED" in ((g.get("constraints") or {}).get("allowedDataLabels") or [])
               and g["capabilityId"].startswith("urban.") for g in json.loads(attiva.read())["policy"]["grants"])


def main():
    cartella = Path(sys.argv[1])
    oracolo = json.loads((cartella / "dati.oracle.json").read_bytes())
    testo = (cartella / "dati.csv").read_bytes().decode("utf-8-sig")
    tutte = list(csv.DictReader(io.StringIO(testo, newline=""), delimiter=oracolo["delimiter"]))
    righe = [r for n, r in enumerate(tutte, 1) if n not in set(oracolo["excluded"])]
    dati = json.loads((cartella / "archivio.json").read_text(encoding="utf-8"))
    rapporto = {"archivio": archivio(righe, dati), "chatbot": chatbot(righe, dati), "lettoreAutorizzato": {
        "concessioniRiservate": concessioni_riservate(), "esito": "NON PROVATO"}}
    print(json.dumps(rapporto, ensure_ascii=False, indent=1))
    raise SystemExit(1 if "FAIL" in (rapporto["archivio"]["esito"], rapporto["chatbot"]["esito"]) else 4)


if __name__ == "__main__":
    main()
