"""Collaudo locale di una generazione D-213 installata."""
import argparse
import json
from pathlib import Path

from tools.module_release.contract import digest
from . import checks
from .readers import Installed
from .report import AREAS, OK, UNKNOWN, Report, display


# Questi requisiti non hanno un osservatore completo nella distinta attuale.
LIMITS = {
    1: "effetti IAM, revoca, separazione HUMAN e tenant richiedono identità dedicate",
    2: "manca la verifica applicativa per metodo, percorso e identità su ciascuna rotta",
    3: "mancano prove di rifiuto TLS e continuità del rinnovo",
    4: "mancano ACL attese per oggetto SQL e verifica delle connessioni applicative",
    5: "mancano esiti dei consumatori, rotazione, refresh e logout",
    6: "mancano autorizzazioni effettive S3, isolamento etcd e inventario completo degli ascolti",
    7: "controllo limitato ai file dichiarati, log e processi non coperti",
    8: "la prova con effetti persistenti è separata nel passo percorso del banco",
}


def run(root, mode, bench=False, *, factory=Installed):
    report = Report(mode)
    src = None
    with report.reading(0, "profilo e distinta"):
        installed = factory(root, bench)
        report.pins.update(profilo=digest(installed.site), distinta=digest(installed.batch))
        src = installed
        report.add(0, "profilo e distinta", OK)
    if src is not None:
        for area, name, check in (
                (1, "policy e catalogo", checks.policy), (2, "inventario Gateway", checks.routes),
                (4, "cataloghi SQL", checks.databases), (3, "inventario TLS", checks.tls),
                (5, "produttori", checks.tokens), (6, "deposito e M8", checks.storage)):
            with report.reading(area, name):
                check(src, report)
        if mode == "prova":
            with report.reading(1, "metadati pubblici"):
                src.discovery()
                report.add(1, "metadati pubblici IAM e MCP", OK)
    for i, area in enumerate(AREAS[1:], 1):
        if i != 8 and not any(r["area"] == area for r in report.rows):
            report.add(i, "copertura", UNKNOWN, "mancano gli input o il lettore dell'area")
        if mode == "prova":
            report.add(i, "D-241", UNKNOWN, LIMITS[i])
    return dict(report.result(), limiti={AREAS[k]: v for k, v in LIMITS.items()})


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("modo", choices=("leggi", "prova"))
    cli.add_argument("radice", type=Path, help="radice del sito oppure del banco con --banco")
    cli.add_argument("--banco", action="store_true", help="struttura della prova generale")
    cli.add_argument("--json", action="store_true", help="sola ricevuta su stdout")
    args = cli.parse_args(argv)
    doc = run(args.radice.absolute(), args.modo, args.banco)
    if args.json:
        print(json.dumps(doc, allow_nan=False))
    else:
        display(doc)
        if args.modo == "leggi":
            print("Esito limitato alle letture. Restano fuori dal confronto")
            for area, reason in doc["limiti"].items():
                print(area, reason, sep=" · ")
    return doc["codice"]
