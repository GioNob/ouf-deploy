#!/usr/bin/env python3
"""OUF kit per versione."""
import argparse
import json
import os
from pathlib import Path
import sys
import traceback
import zipfile

if not getattr(sys, "frozen", False) and not hasattr(__loader__, "archive"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.release_kit import collect, replay, store


def validate(manifest):
    replay.complete(manifest)
    if hasattr(__loader__, "archive"):
        with zipfile.ZipFile(__loader__.archive) as app:
            lock = json.loads(app.read(collect.LOCK))
            seaweed = json.loads(app.read(lock["seaweed"]))
    else:
        lock = json.loads((collect.ROOT / collect.LOCK).read_bytes())
        seaweed = json.loads((collect.ROOT / lock["seaweed"]).read_bytes())
    store.require(manifest["plan"]["lock"] == lock and manifest["plan"]["seaweed"] == seaweed, "Prova generale diversa")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("registra", "chiudi", "verifica"):
        cmd = sub.add_parser(name)
        if name == "registra":
            cmd.add_argument("--ripeti-modulo", help="Raccogli di nuovo solo il modulo fermo invece di ricontrollarlo")
        if name != "verifica":
            cmd.add_argument("--lavoro", type=Path, required=True)
        if name != "registra":
            cmd.add_argument("--kit", type=Path, required=True)
        if name == "verifica":
            cmd.add_argument("--prepara", type=Path, help="Nuova directory per l'installazione D-213")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "registra":
        collect.register(args.lavoro.resolve(), replay.specs, args.ripeti_modulo)
    elif args.action == "chiudi":
        work = args.lavoro.resolve()
        plan = collect.plan()
        store.require((work / "plan.json").read_bytes() == store.encode(plan), "Versione diversa")
        store.close(work, args.kit.resolve(), replay.specs(plan), validate)
        print("Byte", sum(p.stat().st_size for p in store.files(args.kit)))
        print("SHA256SUMS", store.sha(args.kit / "SHA256SUMS"))
    else:
        replay.verify(args.kit.resolve(), validate, args.prepara.resolve() if args.prepara else None)


if __name__ == "__main__":
    try:
        main()
    except store.Wait as error:
        print("Attesa", error, file=sys.stderr)
        sys.exit(75)
    except Exception as error:
        if isinstance(error, store.Invalid):
            reason = str(error)
        else:
            # Where, never what: an unexpected message may carry a value.
            frames = traceback.extract_tb(error.__traceback__)
            own = [f for f in frames if collect.ROOT in Path(f.filename).resolve().parents] or frames
            places = [Path(f.filename).parent.name + "/" + Path(f.filename).name + ":" + str(f.lineno) for f in own[-4:]]
            reason = type(error).__name__ + " in " + " < ".join(reversed(places))
        print("Arresto", reason, file=sys.stderr)
        sys.exit(2)
