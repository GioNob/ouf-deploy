"""Connected side only. Reuse the rehearsal, D-213 and the image family of A5."""
import base64
import email
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
import zipfile

from . import build
from .store import files, require, sha, record

ROOT = Path(__file__).resolve().parents[2]
CI = Path("/lab/ci")
LOCK = "tests/integration/prova-generale.json"


def git(root, *args):
    # The hosted runner checks Deploy out before the root-only /lab collection.
    safe = ["-c", "safe.directory=" + str(ROOT)] if root == ROOT else []
    return build.run("git", *safe, "-C", root, *args).stdout.decode().strip()


def bootstrap(dest):
    with zipfile.ZipFile(dest, "x") as app:
        modules = ("__init__", "build", "collect", "replay", "safety", "store")
        for path in [ROOT / "scripts/ouf-kit.py", ROOT / LOCK,
                     *(ROOT / "tools/release_kit" / (n + ".py") for n in modules)]:
            name = "__main__.py" if path.name == "ouf-kit.py" else path.relative_to(ROOT).as_posix()
            app.writestr(zipfile.ZipInfo(name), path.read_bytes())
        app.writestr(zipfile.ZipInfo("tools/__init__.py"), b"")


def plan():
    return dict(schema="ouf.release-kit.v1", deploy=git(ROOT, "rev-parse", "HEAD"),
                lock=json.loads((ROOT / LOCK).read_bytes()), differences=[])


def checkout(cfg, name, rev):
    src = Path(cfg["sources"][name])
    require(git(src, "rev-parse", "HEAD") == rev and not git(src, "status", "--porcelain", "--untracked-files=no"),
            "Sorgenti diverse " + name)
    return src


class ImageStream:
    @staticmethod
    def stream(args, sink):
        build.run("docker", *args, stdout=sink)


def archive(entry, tmp, role, image, origin, users, phase, **extra):
    from capture.apply import produce
    path = tmp / (role + ".tar")
    with path.open("xb") as out:
        produce(ImageStream(), {}, {"localImages": [image]}, "images-1", out, None, None)
    entry.add(path, "images/" + path.name, phase, imageId=image, origin=origin, users=sorted(users), **extra)
    path.unlink()


def images(entry, tmp, cfg, lock):
    refs = {}
    for module, (_, rev, *_) in lock["runs"].items():
        src = checkout(cfg, module, rev)
        for ref, _, _ in build.steps(module, src):
            refs.setdefault(ref, set()).add(module)
        for path in (["deploy/authority/Dockerfile", "operational-owner/Dockerfile"]
                     if module == "gateway" else ["Dockerfile"]):
            for ref in build.bases(src / path):
                refs.setdefault(ref, set()).add(module)
    for i, (ref, users) in enumerate(sorted(refs.items())):
        build.docker("pull", "--platform=linux/amd64", ref)
        fmt = "{{json .RepoDigests}}"
        repo = ref.split("@")[0].split(":")[0]
        if "@" in ref:
            pinned = ref
        else:
            digests = json.loads(build.docker("image", "inspect", "-f", fmt, ref))
            digest, = {item.split("@")[1] for item in digests if item.split("@")[0].removeprefix(
                "docker.io/").removeprefix("library/") == repo}
            pinned = ref + "@" + digest
        ident = build.docker("image", "inspect", "-f", "{{.Id}}", pinned)
        archive(entry, tmp, "base-" + str(i), ident, ref, users, "costruzione", pinned=pinned,
                version=ref.split("@")[0].partition(":")[2] or None)
    for name, ref in {**lock["images"], "postgres": "postgis/postgis@sha256:" + lock["sha256"]["postgres"]}.items():
        require(build.docker("image", "inspect", "-f", "{{.Id}}", ref) == cfg[name], "Immagine diversa " + name)
        archive(entry, tmp, name, cfg[name], ref, ["d213"], "esercizio", pinned=ref)


def installation(entry, tmp, cfg, lock):
    from capture.contract import registry
    import prova_generale as lab
    require({"capture.images", "deploy.module-install.store"} <= registry().keys(), "Registro configurazione")
    stage = tmp / "d213"
    lab.collect(stage, CI, cfg)
    entry.tree(stage, "installation/d213", "installazione")
    for module, (_, rev, *_) in lock["runs"].items():
        row = cfg["gateway"] if module == "gateway" else cfg["modules"][module]
        require(row["ci"]["sourceCommit"] == rev, "Commit D-213 " + module)
        key = "m8" if module == "gateway" else module
        pin = sha(CI / (key + ".zip"))
        require(pin == lock["sha256"][key], "Pacchetto qualificato diverso " + key)
        if key == "m8":
            entry.add(CI / "m8.zip", "installation/m8.zip", "esercizio", imageId=cfg["m8"], commit=rev,
                      origin=lock["runs"][module][0])
        else:
            package, = [r for r in entry.rows if r["name"].endswith("/" + pin + ".zip")]
            package.update(imageId=row["ci"]["imageId"], origin=lock["runs"][module][0], commit=rev, users=[module])
    sea = lab.load(ROOT / lock["seaweed"])
    require("sha256:" + sha(CI / "seaweed.zip") == sea["producerArtifact"]["digest"], "Archivio SeaweedFS")
    entry.add(CI / "seaweed.zip", "installation/seaweed.zip", "esercizio", imageId=cfg["weed"],
              origin=lock["seaweed"], version=sea["version"], commit=sea["producerCommit"])
    repo, rev = lock["ontopia"]
    snapshot = Path(cfg["snapshot"])
    policy = lab.ontopia.inventory(snapshot)
    require(policy["commit"] == rev and policy["manifestSha256"] == lab.load(CI / "policy.json")["manifestSha256"],
            "Snapshot OntoPiA")
    entry.tree(snapshot, "data/ontopia", "esercizio", origin=repo, commit=rev, license="data/ontopia/LICENSE")
    bootstrap(tmp / "ouf-kit.pyz")
    entry.add(tmp / "ouf-kit.pyz", "ouf-kit.pyz", "verifica")
    # Positive selection from Git, never the CI workspace, host profile or .git directory.
    entry.add(ROOT / "docs/OUF_KIT_VERSIONE.md", "OUF_KIT_VERSIONE.md", "verifica")
    paths = ["scripts/a5", "tools", "contracts", "tests/integration", lock["seaweed"], sea["buildManifest"]["path"],
             "profiles/row-model/open-data-settings.example.json"]
    for name in git(ROOT, "ls-files", "-z", "--", *paths).rstrip("\0").split("\0"):
        if "__pycache__" not in name and not name.startswith("tools/release_kit/") and not name.endswith(".pyc"):
            entry.add(ROOT / name, "installation/deploy/" + name, "installazione")


def npm_metadata(lock):
    result = {}
    for package in json.loads(lock.read_bytes())["packages"].values():
        algorithm, _, digest = package.get("integrity", "").partition("-")
        if digest:
            key = base64.b64decode(digest, validate=True).hex()
            result[f"_cacache/content-v2/{algorithm}/{key[:2]}/{key[2:4]}/{key[4:]}"] = dict(
                version=package.get("version"), license=package.get("license"), origin=package["resolved"])
    return result


def dependency(path, kind):
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as wheel:
            meta, = [n for n in wheel.namelist() if n.endswith(".dist-info/METADATA")]
            msg = email.message_from_bytes(wheel.read(meta))
            return dict(version=msg.get("Version"), license=msg.get("License-Expression") or msg.get("License"))
    if kind == "maven" and path.suffix in (".pom", ".jar"):
        pom = path.with_suffix(".pom")
        licenses = []
        if pom.is_file():
            # Published third-party POMs are not always well-formed. The licence is a
            # description: say that it is unreadable and keep the file.
            try:
                licenses = [e.text for e in ET.parse(pom).findall("./{*}licenses/{*}license/{*}name") if e.text]
            except ET.ParseError:
                licenses = ["non leggibile nel POM"]
        metadata = dict(version=path.parent.name, license=licenses or None)
        remotes = path.parent / "_remote.repositories"
        if remotes.is_file():
            for line in remotes.read_text(errors="replace").splitlines():
                if line.startswith(path.name + ">"):
                    metadata["repository"] = line.partition(">")[2].partition("=")[0] or "local"
        return metadata
    if kind == "go" and path.parent.name == "@v":
        return dict(version=path.stem)
    return {}


def module(entry, tmp, cfg, work):
    name = entry.module
    src = checkout(cfg, name, entry.commit)
    build.run("git", "-C", src, "checkout-index", "--all", "--prefix=" + str(tmp / "src") + "/")
    entry.tree(tmp / "src", "sources/" + name)
    refs = {r["origin"]: r for r in json.loads((work / "images.json").read_bytes())}
    product = build.compile_module(name, tmp, refs, False)
    version = None
    if product.suffix == ".jar":
        version = ET.parse(product.parents[1] / "pom.xml").findtext("./{*}version")
    entry.add(product, "verification/" + name + "/" + product.name, "verifica", version=version)
    for _, kind, _ in build.steps(name, tmp / "src"):
        directory = tmp / "cache" / kind
        packages = npm_metadata(tmp / "src/tooling/package-lock.json") if kind == "npm" else {}
        for p in files(directory):
            rel = p.relative_to(directory).as_posix()
            meta = packages.get(rel) or dependency(p, kind)
            meta.setdefault("origin", kind + ":" + rel)
            entry.add(p, f"dependencies/{name}/{kind}/{rel}", **meta)


def register(work, specs):
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests/integration")]
    cfg = json.loads((CI / "ci.json").read_bytes())
    selection = plan()
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "Checkout Deploy modificato")

    def capture(entry, tmp):
        if entry.module in ("images", "installation"):
            action = images if entry.module == "images" else installation
            action(entry, tmp, cfg, selection["lock"])
        else:
            module(entry, tmp, cfg, work)

    record(work, selection, specs(selection), capture)
