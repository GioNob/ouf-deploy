"""Proiezione A5 offline della versione chiusa. Nessun recupero dai produttori."""
import os
from pathlib import Path
import shutil

from scripts.a5 import consegna as kit
from scripts.a5.diagnostics import DeliveryError
from scripts.a5.machine import require
from tools.release_kit import collect, replay, store


def selection(source, pin):
    if source.is_symlink() or store.sha(source/kit.SUMS) != pin:
        raise DeliveryError("A5_VERSION_PIN", kit.SUMS,
                                "confrontare l’impronta con quella della versione verificata")
    try:
        version = store.read(source, replay.complete)
        plan = version["plan"]
        require(plan["schema"] == "ouf.release-kit.v2" and plan == collect.plan(),
                "versione — usare il clone della revisione approvata e un kit con consegna server")
        require(store.sha(source/kit.SUMS) == pin, "versione cambiata — ripristinare il kit verificato")
        index = {row["name"]:row for row in version["files"]}
        row = index["server/"+kit.RAW]
        raw = kit.read(source/store.location(row))
        gateway = raw["gateway"]["ci"]
        require(row["gateway"]=={k:gateway[k] for k in ("artifactId","runId","zipSha256")},
                "versione — riallineare la pubblicazione Gateway alla distinta")
        require(raw["commit"] == plan["deploy"], "codice.bundle — verificare la revisione del kit")
        files = {name.removeprefix("server/"):row for name,row in index.items()
                 if name.startswith("server/") and name != "server/"+kit.RAW}
        require(raw["files"] == {name:row["sha256"] for name,row in files.items()},
                "raccolta.json — ripristinare tutti i prodotti del server")
        return raw, files
    except store.Invalid:
        raise DeliveryError("A5_VERSION", "manifest.json", "ripristinare il kit verificato") from None


def project(p, raw):
    if not p["runner"]:
        raw["runner"] = False
        raw["files"].pop("pacchetti/runner.tgz", None)
    if kit.tls.options(p)["profilo"] == "interno":
        raw["images"].pop("caddy", None)
        raw.pop("caddyDigest", None)
        raw["files"].pop("immagini/caddy.tar", None)


def importa(param, source, dest, pin):
    p = kit.parameters(param)
    source = source.absolute()
    require(not dest.is_symlink() and not dest.resolve().is_relative_to(source.resolve())
            and not source.resolve().is_relative_to(dest.resolve()),
            "destinazione — separare versione e consegna senza collegamenti")
    raw, files = selection(source, pin)
    project(p, raw)
    dest = dest.resolve()
    if (dest/kit.SUMS).exists():
        require(kit.read(dest/kit.RAW) == raw and kit.read(dest/kit.PARAM) == p,
                "consegna diversa — scegliere un'altra destinazione")
        kit.build(dest)
        return
    require(not dest.exists() or dest.is_dir() and not any(dest.iterdir()),
            "consegna incompleta estranea — usare una destinazione libera")
    work = dest.with_name("."+dest.name+".importa")
    require(not work.is_symlink(), "ripresa — verificare la directory privata di importazione")
    work.mkdir(parents=True, mode=0o700, exist_ok=True)
    state = work/"stato.json"
    job = kit.encode(dict(pin=pin, parameters=kit.contract.digest(p)))
    if not state.exists():
        kit.save(state,job)
    require(not state.is_symlink() and state.read_bytes()==job, "ripresa — riusare versione e parametri iniziali")
    stage = work/"consegna"
    stage.mkdir(mode=0o700, exist_ok=True)
    require(not stage.is_symlink() and not (stage/kit.SUMS).is_symlink(),
            "ripresa — verificare la cartella intermedia")
    if not (stage/kit.SUMS).exists():
        existing = kit.hashes(stage)
        for name, digest in raw["files"].items():
            target = stage/store.relative(name)
            if name in existing:
                require(existing[name]==digest, "ripresa — verificare il prodotto già importato")
                continue
            target.parent.mkdir(parents=True,exist_ok=True)
            partial = work/"prodotto.part"
            require(not partial.is_symlink() and (not partial.exists() or
                    partial.is_file() and partial.stat().st_nlink==1), "ripresa — verificare il file parziale")
            shutil.copyfile(source/store.location(files[name]), partial)
            require(store.sha(partial)==digest, "copia — ripristinare il prodotto della versione")
            os.replace(partial,target)
        if not (stage/kit.RAW).exists():
            kit.save(stage/kit.RAW,kit.encode(raw),temporary=work)
        require(kit.read(stage/kit.RAW)==raw, "ripresa — verificare la distinta server")
        kit.build(stage,param,temporary=work)
    require(kit.read(stage/kit.PARAM)==p and kit.read(stage/kit.RAW)==raw,
            "composizione — riprendere con gli ingressi iniziali")
    kit.build(stage)
    if os.name == "posix":
        for folder, _, names in os.walk(stage,topdown=False):
            for name in names:
                with (Path(folder)/name).open("rb") as stream:
                    os.fsync(stream.fileno())
            kit.m.seed.sync_directory(Path(folder))
    if dest.exists():
        dest.rmdir()
    stage.rename(dest)
    if os.name == "posix":
        kit.m.seed.sync_directory(dest.parent)
