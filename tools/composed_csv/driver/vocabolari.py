"""Controlli D-158 applicati prima di qualunque decisione del chatbot."""
import json
import sys
from urllib.parse import unquote

from .common import require
from ..vocabolari import VOCI, IGNOTO, SCHEMA, proposta


def riservato(documento):
    if isinstance(documento, dict):
        for k, v in documento.items():
            riservato(k)
            require(not (k in ("concepts", "entries", "notations") and isinstance(v, list) and v),
                    "D-158: elenco privato sul canale del modello")
            riservato(v)
    elif isinstance(documento, list):
        for v in documento:
            riservato(v)
    elif isinstance(documento, str):
        testo = unquote(documento).casefold()
        require(not any(v.casefold() in testo for v in (*VOCI, IGNOTO, *VOCI.values(), SCHEMA + "/")),
                "D-158: codice, etichetta o voce sul canale del modello")
        if testo.lstrip().startswith(("{", "[")):
            try:
                interno = json.loads(documento)
            except ValueError:
                return
            riservato(interno)


def permessi(card):
    leaf, = [f for f in card["rowModel"]["plan"]["leaves"] if f["field"] == "finitura"]
    c = leaf["codelist"]
    require(c["rule"]["vocabulary"]["schemeIri"] == SCHEMA, "schema della scheda cambiato")
    pin = dict(index=c["rule"]["vocabulary"]["indexRef"], receipt=c["verification"]["receiptHash"])
    print("D158 " + json.dumps(pin), flush=True)
    require(sys.stdin.readline().strip() == "OK", "permessi D-158 non confermati")


def piano(plan, columns):
    require(plan["fields"].get("finitura") == {"codelist": proposta()}
            and columns["finitura"]["term"] == proposta()["propertyIri"],
            "D-158: ipotesi o proprietà non riconciliata")


def riepilogo(caso, items, step):
    summaries = [i for i in items if i.get("contract") == "ouf.codelist.summary.v1"]
    require(len(summaries) == 1 and summaries[0]["field"] == "finitura",
            "D-158: manca il riepilogo della finitura")
    s = summaries[0]
    w = int(caso == "W")
    require(s["status"] == ("VERIFIED_PARTIAL" if w else "VERIFIED")
            and s["rows"] == dict(total=24, matched=24-w, unmatched=w, ambiguous=0, missing=0)
            and s["distinct"] == dict(total=5+w, matched=5, unmatched=w, ambiguous=0),
            "D-158: copertura discordante")
    if w:
        messaggio = step.get("userMessage", "").casefold()
        require("parziale" in messaggio and "persona" in messaggio and "irrisolt" in messaggio
                and "ths" in messaggio, "W: manca la richiesta di decisione alla persona")
