"""Collaudo locale di una generazione D-213 installata."""
import argparse
import json
import re
import signal
import sys
from pathlib import Path

from tools.module_release.contract import digest
from . import checks
from .readers import Installed, read
from .report import AREAS, OK, UNKNOWN, Report, display, expect
from .wire import Patience


# Che cosa resta fuori da leggi. La prova dichiara i propri limiti voce per voce.
LIMITS = {
    1: "decisioni per ruolo, attore ed ente, provate solo con prova",
    2: "risposte a rotte e metodi non dichiarati, provate solo con prova",
    3: "rifiuto dei certificati estranei, provato solo con prova. La continuità del rinnovo non è coperta",
    4: "tentativi fuori dallo schema e ACL per oggetto, provati solo con prova",
    5: "rifiuto dei token non validi, revoca e uscita, provati solo con prova",
    6: "isolamento degli spazi del deposito e porte in ascolto, provati solo con prova",
    7: "registri, righe di comando e variabili, letti solo con prova",
    8: "serve la ricevuta della pratica visibile e del lotto UDP",
}


def prove(src, report, patience):
    """The temporary users exist only inside this block, whatever stops it."""
    from . import prove_access, prove_data, prove_network
    marker = ""

    def local():
        nonlocal marker
        with report.reading(2, "ingresso pubblico"):
            marker = prove_network.routes(src, report, patience)
        with report.reading(3, "certificati dei servizi"):
            prove_network.certificates(src, report, patience, access if done else None)
        for area, name, check in ((6, "porte in ascolto", prove_network.ports),
                                  (4, "privilegi dei ruoli", prove_data.databases),
                                  (6, "spazi del deposito", prove_data.deposit)):
            with report.reading(area, name):
                check(src, report, patience)

    done, access = False, None
    with report.reading(1, "utenti di prova"):
        access = prove_access.Access(src, report, patience)
        with access.open():
            if "nativeMode" in src.site["access"].get("control", {}):
                with report.reading(1, "chatbot con scope pubblicati"):
                    access.connector()
            with report.reading(1, "matrice dei permessi"):
                access.matrix()
            if "nativeMode" in src.site["access"].get("control", {}):
                from . import pages
                with report.reading(1, "sessioni delle pagine"):
                    pages.probe(access)
            with report.reading(5, "token"):
                access.tokens()
            with report.reading(3, "legame token e certificato"):
                access.workloads()
            if src.bench:
                from .rotation import rotation
                from .prove_access import NOBODY
                with report.reading(5, "rotazione firma IAM"):
                    with rotation(src, access.people, patience) as kid:
                        doc = access.people.document(access.users[NOBODY], "human",
                                                     access.scopes("human", reading=True))
                        token = doc["access_token"]
                        if access.parts(token)[0]["kid"] != kid or access.rpc(token, "tools/list")[0] != 200:
                            raise TimeoutError
                    report.add(5, "rotazione firma IAM e ritorno, catalogo CSV e MCP", OK)
            done = True
            local()
            # Last, because it waits for the end of the declared lifetime.
            with report.reading(5, "scadenza"):
                access.expiry()
    if not done:
        local()
    with report.reading(7, "ricerca dei valori riservati"):
        prove_data.confidential(src, report, patience, marker,
                                access.people.known() if access else ())


def application(report, path, src=None):
    from uuid import UUID
    with report.reading(8, "ricevuta applicativa"):
        raw = read(path.absolute(), 8192)
        legacy = re.fullmatch(rb"Fine ([0-9a-f]{64}) [0-9a-f]{64}(?:\r?\n)?", raw)
        if legacy:
            expect(legacy[1].decode() == report.pins["distinta"], "distinta diversa")
            report.add(8, "documento del banco", UNKNOWN, "mancano gli identificativi della pratica e del lotto")
            return
        try:
            proof = json.loads(raw)
            valid = (isinstance(proof, dict) and set(proof) == {
                "distinta", "practiceRef", "publicationRef", "lotId", "sequenceNo", "visibleHash"}
                and proof["distinta"] == report.pins["distinta"]
                and all(str(UUID(proof[k])) == proof[k] for k in ("practiceRef", "lotId"))
                and type(proof["sequenceNo"]) is int and proof["sequenceNo"] > 0
                and isinstance(proof["publicationRef"], str) and proof["publicationRef"]
                and re.fullmatch("sha256:[0-9a-f]{64}", proof["visibleHash"]))
        except (ValueError, TypeError, AttributeError):
            valid = False
        expect(valid, "ricevuta non valida o distinta diversa")
        observed = src.application(proof["practiceRef"])
        # Readers receive a visibleHash that also follows who may see the data. UDP never shows the key of its rows
        # (LotServing.Generation), so the two differ on a healthy site. The other fields already identify the lot.
        expect(all(proof[k] == observed[k] for k in proof if k != "visibleHash"),
               "ricevuta diversa dalla pratica o dal lotto UDP")
        report.pins["lotto"] = digest(observed)
        report.add(8, "pratica visibile e pubblicazione del lotto UDP", OK)


def run(root, mode, bench=False, *, factory=Installed, patience=None, receipt=None):
    report = Report(mode)
    src = None
    with report.reading(0, "profilo e distinta"):
        installed = factory(root, bench)
        report.pins.update(profilo=digest(installed.site), distinta=digest(installed.batch))
        src = installed
        report.add(0, "profilo e distinta", OK)
    if src is not None:
        if not bench and "weekly" in src.batch.get("ontopia", {}).get("policy", {}):
            with report.reading(0, "aggiornamento OntoPiA"):
                from tools.site_profile import ontopia_refresh
                ontopia_refresh.check(src.base, src.batch, report)
        with report.reading(6, "orologio M8"):
            # Il banco generale non esegue A5 sul runner. La VM completa
            # usa invece il profilo installato e verifica anche il drop-in.
            checks.clock_margin(report, bench=bench)
        for area, name, check in (
                (1, "policy e catalogo", checks.policy), (2, "inventario Gateway", checks.routes),
                (4, "cataloghi SQL", checks.databases), (3, "inventario TLS", checks.tls),
                (5, "produttori", checks.tokens), (6, "deposito e M8", checks.storage),
                (7, "protezioni contenitori", checks.containers)):
            with report.reading(area, name):
                check(src, report)
        if "nativeMode" in src.site.get("access", {}).get("control", {}) and not bench:
            from . import pages
            with report.reading(5, "manutenzione MCP"):
                pages.maintenance(report)
        if mode in ("prova", "installazione"):
            with report.reading(1, "metadati pubblici"):
                src.discovery()
                report.add(1, "metadati pubblici IAM e MCP", OK)
            prove(src, report, patience or Patience())
    for i, area in enumerate(AREAS[1:], 1):
        if i != 8 and not any(r["area"] == area for r in report.rows):
            report.add(i, "copertura", UNKNOWN, "mancano gli input o il lettore dell'area")
    if mode == "installazione":
        report.limit(8, "percorso completo", "Installazione e rifiuti. Pratica visibile e lotto UDP esclusi")
    elif mode == "prova":
        if receipt is None or src is None:
            report.add(8, "percorso completo", UNKNOWN, LIMITS[8])
        else:
            application(report, receipt, src)
    return dict(report.result(), limiti={AREAS[k]: v for k, v in LIMITS.items()
                                         if k != 8 or "lotto" not in report.pins})


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("modo", choices=("leggi", "installazione", "prova"),
                     help="installazione prova anche i rifiuti ed esclude la pratica e il lotto UDP")
    cli.add_argument("radice", type=Path, help="radice del sito oppure del banco con --banco")
    cli.add_argument("--banco", action="store_true", help="struttura della prova generale")
    cli.add_argument("--json", action="store_true", help="sola ricevuta su stdout")
    cli.add_argument("--ricevuta-percorso", type=Path, help="JSON della pratica e del lotto")
    args = cli.parse_args(argv)
    if args.ricevuta_percorso and args.modo != "prova":
        cli.error("--ricevuta-percorso richiede prova")
    if args.modo in ("prova", "installazione"):
        # A stop from systemd, SSH or the keyboard still removes the temporary users.
        for name in ("SIGTERM", "SIGHUP"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.default_int_handler)
    try:
        doc = run(args.radice.absolute(), args.modo, args.banco, receipt=args.ricevuta_percorso)
    except KeyboardInterrupt:
        print("Collaudo interrotto, ripetere", file=sys.stderr)
        return 75
    if args.json:
        print(json.dumps(doc, allow_nan=False))
    else:
        display(doc)
        if args.modo == "leggi":
            print("Esito limitato alle letture. Restano fuori dal confronto")
            for area, reason in doc["limiti"].items():
                print(area, reason, sep=" · ")
    return doc["codice"]
