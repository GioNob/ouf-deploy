"""Un processo per CSV. stdout è riservato al canale JSONL."""
import argparse
import json
import sys
from contextlib import nullcontext
from pathlib import Path

from .common import Divergence, config, parse, require
from .decisions import Decisions
from .evidence import Report
from .review_flow import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("csv", type=Path)
    parser.add_argument("feedback", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--session-log", type=Path, help="registro della copia di sessione del banco")
    parser.add_argument("--oracle", type=Path, help="default <csv>.oracle.json")
    parser.add_argument("--outcome", type=Path, help="outcome del lotto per la verifica indipendente")
    parser.add_argument("--open", type=int, default=0, metavar="N",
                        help="colonne senza avvisi che la persona apre nella scheda di R2")
    parser.add_argument("--declare", action="append", default=[], metavar="COLONNA",
                        help="colonna con avviso che la persona sintetica dichiara senza dati personali; nessuna per difetto")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--registry", type=Path)
    group.add_argument("--external", action="store_true")
    args = parser.parse_args()
    with args.report.open("x", encoding="utf-8") as output:
        report = Report()
        result = {"mode": "external" if args.external else "registry"}
        try:
            cfg = config(args.config)
            result["model"] = cfg["model"]
            require(args.csv.suffix.lower() == ".csv", "estensione non valida")
            with args.csv.open("rb") as stream:
                raw = stream.read(cfg["limits"]["csvBytes"] + 1)
            notes = parse(args.feedback.read_bytes())
            with (args.registry.open("rb") if args.registry else nullcontext(sys.stdin.buffer.raw)) as reader:
                decisions = Decisions(reader, sys.stdout.buffer if args.external else None)
                oracle = parse((args.oracle or args.csv.with_suffix(".oracle.json")).read_bytes())
                if isinstance(oracle, dict) and type(oracle.get("rows")) is int:
                    result["rows"] = oracle["rows"]
                steps = run(cfg, args.csv.name, raw, decisions, notes, oracle=oracle, outcome_file=args.outcome,
                            report=report, opening=args.open, declared=tuple(args.declare))
        except KeyboardInterrupt:
            report.finish("ERROR", "prova interrotta")
            steps = report.steps
        except (OSError, ValueError, KeyError, TypeError, RecursionError, Divergence):
            report.finish("ERROR", "input o configurazione non validi")
            steps = report.steps
        result.update(report.summary(), steps=steps)
        json.dump(result, output, ensure_ascii=False, indent=2)
        # Solo la copia di sessione, a lettura del copione conclusa.
        for step in steps:
            if args.session_log and "columnMismatch" in step:
                with args.session_log.open("a+b") as log:
                    if log.tell():
                        log.seek(-1, 2)
                        if log.read(1) != b"\n":
                            log.write(b"\n")
                    log.write(json.dumps(step["columnMismatch"], ensure_ascii=False).encode() + b"\n")
        with args.report.with_suffix(".mcp.jsonl").open("x", encoding="utf-8") as journal:
            for step in steps:
                for entry in step["exchanges"]:
                    if "rpcId" in entry:
                        print(json.dumps({k: v for k, v in entry.items() if k != "observations"},
                                         ensure_ascii=False), file=journal)
    if any(s["outcome"] == "BLOCKED" for s in steps):
        return 2
    return 0 if all(s["outcome"] == "PASS" for s in steps) else 1


if __name__ == "__main__":
    sys.exit(main())
