"""Replay uses only the standard library, local Docker and verified kit bytes."""
import json
from pathlib import Path
import re
import shutil
import socket
import tempfile
import zipfile

from . import build, proof
from .store import encode, identity, location, read, require, restore


def specs(plan):
    deploy = plan["deploy"], "ouf-deploy"
    return {"images": deploy, "installation": deploy,
            **{name: (rev, repo) for name, (repo, rev, *_) in plan["lock"]["runs"].items()}}


def server_files(plan, rows):
    index = {r["name"]:r for r in rows}
    publication = index.get("server/raccolta.json",{}).get("gateway",{})
    digest = publication.get("zipSha256","")
    require(re.fullmatch("[a-f0-9]{64}",digest)
            and type(publication.get("artifactId")) is int and publication["artifactId"]>0
            and publication.get("runId")==plan["lock"]["runs"]["gateway"][2]
            and all(index.get(prefix+digest+".zip",{}).get("sha256")==digest
                    for prefix in ("server/inbox/","installation/d213/new/inbox/")),
            "Gateway — ripristinare il bundle pubblicato della versione")
    require(all(r["module"] == "installation" and r["commit"] == plan["deploy"]
                for r in rows if r["name"].startswith("server/")), "Versione server diversa")


def complete(manifest):
    plan = manifest["plan"]
    require(plan["schema"] in ("ouf.release-kit.v1","ouf.release-kit.v2") and plan["differences"] == [],
            "Formato o deroghe sconosciuti")
    lock = plan["lock"]
    require(lock["runs"].keys() == build.RECIPES.keys(), "Servono i sei moduli")
    rows = manifest["files"]
    require({r["module"] for r in rows} == specs(plan).keys(), "Moduli incompleti")
    names = {r["name"] for r in rows}
    deploy = "deploy-sources/" if any(n.startswith("deploy-sources/") for n in names) else "installation/deploy/"
    required = {"ouf-kit.pyz", "OUF_KIT_VERSIONE.md", "data/ontopia/manifest.json", "data/ontopia/LICENSE",
                "installation/d213/lock.json", "installation/d213/policy.json", "installation/m8.zip",
                "installation/seaweed.zip", deploy + "scripts/a5/machine.py",
                deploy + "tools/site_profile/d213.py", deploy + lock["seaweed"],
                "images/postgres.tar", "images/apisix.tar", "images/keycloak.tar"}
    if plan["schema"] == "ouf.release-kit.v2":
        required.add("INSTALLARE_OUF.md")
        required.update("server/"+item for item in (
            "raccolta.json","codice.bundle","sorgenti/avvio.tar","pacchetti/runner.tgz",
            "pacchetti/docker.tgz","pacchetti/containerd.tgz","ontopia/manifest.json",
            *("immagini/"+role+".tar" for role in ("postgres","apisix","keycloak","m8","weed","etcd","control","caddy"))))
        if "--verified-meaning-terms" in lock.get("gatewayOptions", ()):
            # The Gateway expects this service: a kit without it cannot be installed.
            required.update(("server/immagini/catalog-egress.tar", "server/sorgenti/catalog-egress.json"))
        server_files(plan,rows)
    require(required <= names, "Installazione incompleta")
    delivery = {r["name"]: r for r in rows if r["module"] == "installation"}
    for path, (repo, rev, pin) in proof.deliveries(plan):
        require(path in delivery, "Pacchetto mancante " + path)
        if plan["schema"]=="ouf.release-kit.v2" and path!="installation/seaweed.zip":
            name = "server/inbox/"+pin+".zip"
            require(name in delivery, "Pacchetto mancante " + name)
            identity(delivery[name]["sha256"] == pin, delivery[name])
        row = delivery[path]
        identity((row["origin"], row["commit"], row["sha256"]) == (repo, rev, pin), row)
        if pin != lock["sha256"]["evidence"]:
            require(row.get("imageId"), "Immagine mancante " + path)
    for name in build.RECIPES:
        own = [r for r in rows if r["module"] == name]
        require(all(r["commit"] == lock["runs"][name][1] for r in own), "Commit incoerente " + name)
        require(any(r["name"].startswith(f"sources/{name}/") for r in own)
                and len([r for r in own if r["name"].startswith(f"verification/{name}/")]) == 1,
                "Sorgenti o prodotto mancanti " + name)
        for _, kind, _ in build.RECIPES[name]:
            require(any(r["name"].startswith(f"dependencies/{name}/{kind}/") for r in own),
                    "Dipendenze mancanti " + name + "/" + kind)
        require(any(name in r.get("users", []) and "pinned" in r for r in rows), "Base mancante " + name)


def empty_engine():
    require(all(name == "lo" for _, name in socket.if_nameindex()), "Isolare la rete della macchina di verifica")
    require(not build.docker("image", "ls", "-aq") and not build.docker("ps", "-aq")
            and not build.docker("volume", "ls", "-q"), "Serve un motore vuoto")


def load_image(path, row):
    ident = row["imageId"]
    require(re.fullmatch("sha256:[0-9a-f]{64}", ident), "ID immagine non valido")
    if row["name"].endswith(".zip"):
        with zipfile.ZipFile(path) as archive, tempfile.TemporaryFile() as tmp:
            member = "image.tar.gz"
            if row["name"] == "installation/seaweed.zip":
                member, = [n for n in archive.namelist() if Path(n).name == "runtime.docker.tar"]
            with archive.open(member) as src:
                shutil.copyfileobj(src, tmp)
            tmp.seek(0)
            build.docker("image", "load", stdin=tmp)
    else:
        require(re.search("@sha256:[a-f0-9]{64}$", row["pinned"]), "Base non fissata")
        build.docker("image", "load", "-i", path)
    require(build.docker("image", "inspect", "-f", "{{.Id}} {{.Os}}/{{.Architecture}}", ident)
            == ident + " linux/amd64", "Identità immagine diversa " + ident)


def prepare(root, rows, dest):
    require(not dest.exists(), "Destinazione installazione già presente")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / "tree"
        restore(root, rows, stage, "installation/d213")
        restore(root, rows, stage / "deploy", "installation/deploy")
        restore(root, rows, stage / "deploy", "deploy-sources")
        restore(root, rows, stage / "sources", "sources")
        restore(root, rows, stage / "snapshot", "data/ontopia")
        lock = stage / "lock.json"
        cfg = json.loads(lock.read_bytes())
        cfg.update(snapshot=str(dest / "snapshot"), sources={n: str(dest / "sources" / n) for n in build.RECIPES})
        lock.write_bytes(encode(cfg))
        stage.chmod(0o700)
        stage.rename(dest)


def verify(root, completeness, dest=None):
    rows = read(root, completeness)["files"]
    empty_engine()
    images = {}
    for row in rows:
        if "imageId" in row:
            load_image(root / location(row), row)
            if "pinned" in row:
                images[row["origin"]] = row
    for name in build.RECIPES:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            restore(root, rows, folder / "src", "sources/" + name)
            restore(root, rows, folder / "cache", "dependencies/" + name)
            expected, = [r for r in rows if r["name"].startswith("verification/" + name + "/")]
            actual = build.compile_module(name, folder, images, True)
            require(actual.name == Path(expected["name"]).name, "Nome prodotto diverso " + name)
            build.compare(root / location(expected), actual)
            print("Verificato", name, flush=True)
    if dest is not None:
        prepare(root, rows, dest)
