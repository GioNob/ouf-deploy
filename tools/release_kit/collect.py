"""Connected side only. Reuse the rehearsal, D-213 and the image family of A5."""
import base64
from functools import cache
import hashlib
import http.client
import json
import shutil
import tempfile
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

from . import build, gitproof, proof, safety
from .store import encode, files, require, record, identity, Invalid, Wait, location

ROOT = Path(__file__).resolve().parents[2]
CI = Path("/lab/ci")
LOCK = "tests/integration/prova-generale.json"


def git(root, *args):
    # The hosted runner checks Deploy out before the root-only /lab collection.
    safe = ["-c", "safe.directory=" + str(ROOT)] if root == ROOT else []
    return build.run("git", *safe, "-C", root, *args).stdout.decode().strip()


def bootstrap(dest):
    with zipfile.ZipFile(dest, "x") as app:
        modules = ("__init__", "build", "collect", "gitproof", "proof", "replay", "safety", "store")
        for path in [ROOT / "scripts/ouf-kit.py", ROOT / LOCK, ROOT / json.loads((ROOT / LOCK).read_bytes())["seaweed"],
                     *(ROOT / "tools/release_kit" / (n + ".py") for n in modules)]:
            name = "__main__.py" if path.name == "ouf-kit.py" else path.relative_to(ROOT).as_posix()
            app.writestr(zipfile.ZipInfo(name), path.read_bytes())
        app.writestr(zipfile.ZipInfo("tools/__init__.py"), b"")


def plan():
    require(not git(ROOT, "status", "--porcelain", "--", "scripts","tools","profiles","config",
                    "tests/integration","docs/INSTALLARE_OUF.md"), "Usare un clone della versione senza modifiche")
    lock = json.loads((ROOT / LOCK).read_bytes())
    return dict(schema="ouf.release-kit.v2", deploy=git(ROOT, "rev-parse", "HEAD"),
                lock=lock, seaweed=json.loads((ROOT / lock["seaweed"]).read_bytes()), differences=[])


def checkout(cfg, name, rev):
    src = Path(cfg["sources"][name])
    require(git(src, "rev-parse", "HEAD") == rev and not git(src, "status", "--porcelain", "--untracked-files=no"),
            "Sorgenti diverse " + name)
    return src


class ImageStream:
    @staticmethod
    def stream(args, sink):
        build.run("docker", *args, stdout=sink)


def evidence(entry, tmp, name, data):
    key = f"proofs/{entry.module}/{name}.json"
    if not any(r["name"] == key for r in entry.rows):
        path = tmp / "evidence.json"
        path.write_bytes(data)
        entry.add(path, key, "verifica")


def github_wait(module):
    return Wait(f"modulo={module} file=git.json regola=origine motivo=GitHub non disponibile, riprendere con registra")


def source_proof(entry, tmp, root):
    try:
        doc = gitproof.capture(root, entry.origin, entry.commit)
    except RuntimeError as error:
        raise github_wait(entry.module) from error
    if doc:
        require(gitproof.verify(doc, entry.origin, entry.commit), "Albero Git discordante")
        evidence(entry, tmp, "git", encode(doc))


def public_image(pin, tmp, name):
    """No client credentials. Verify the raw registry digest, never a layer or a tag."""
    require(re.fullmatch(r"[\w./:-]+@sha256:[0-9a-f]{64}", pin), "Immagine non fissata")
    config = tmp / "anonymous"
    config.mkdir(exist_ok=True)
    try:
        raw = build.run("docker", "buildx", "imagetools", "inspect", "--raw", pin,
                        env={"DOCKER_CONFIG": str(config)}, stderr=subprocess.PIPE).stdout
    except subprocess.CalledProcessError as error:
        if re.search(rb"(?i)unauthorized|access denied|insufficient.scope|401 Unauthorized", error.stderr or b""):
            return False
        raise Wait(f"modulo=images file={name} regola=origine motivo=registro non disponibile, riprendere") from None
    expected = pin.split("@sha256:")[1]
    identity(any(hashlib.sha256(data).hexdigest() == expected for data in (raw, raw.removesuffix(b"\n"))),
             dict(module="images", name=name))
    return True


def archive(entry, tmp, receipts, role, image, origin, users, phase, **extra):
    from capture.apply import produce
    path = tmp / (role + ".tar")
    name = "images/" + path.name
    public = public_image(extra["pinned"], tmp, name)
    with path.open("xb") as out:
        produce(ImageStream(), {}, {"localImages": [image]}, "images-1", out, None, None)
    entry.add(path, name, phase, imageId=image, origin=origin, users=sorted(users), **extra)
    if public:
        # Docker save is a local serialization of the ID resolved from this exact pin.
        row = entry.rows[-1]
        receipts[name] = proof.binding(row, row["sha256"])
    path.unlink()


def images(entry, tmp, cfg, lock):
    from scripts.a5.tls_pubblico import CADDY

    # Resolve the actual A5 etcd image, never pull its floating tag a second time.
    fmt = "{{json .RepoDigests}}"
    digests = json.loads(build.docker("image", "inspect", "-f", fmt, cfg["etcd"]))
    refs = {"caddy@" + CADDY: {"server"}}
    etcd = {pin for pin in digests or () if re.fullmatch(r"quay\.io/coreos/etcd@sha256:[a-f0-9]{64}", pin)}
    if len(etcd) == 1:
        refs[next(iter(etcd))] = {"server"}
    for module, (_, rev, *_) in lock["runs"].items():
        src = checkout(cfg, module, rev)
        for ref, _, _ in build.steps(module, src):
            refs.setdefault(ref, set()).add(module)
        paths = ["Dockerfile"]
        if module == "gateway":
            paths = ["deploy/authority/Dockerfile", "operational-owner/Dockerfile"]
            if cfg.get("meaningVerification"):
                paths.append("deploy/live-catalog/Dockerfile")
        for path in paths:
            for ref in build.bases(src / path):
                refs.setdefault(ref, set()).add(module)
    receipts = {}
    for i, (ref, users) in enumerate(sorted(refs.items())):
        try:
            build.docker("pull", "--platform=linux/amd64", ref, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            if re.search(rb"(?i)timeout|unavailable|connection|lookup|429|5\d\d |unexpected EOF", error.stderr or b""):
                raise Wait(f"modulo=images file=base-{i}.tar regola=origine motivo=registro non disponibile, riprendere") from None
            raise
        repo = ref.split("@")[0].split(":")[0]
        if "@" in ref:
            pinned = ref
        else:
            digests = json.loads(build.docker("image", "inspect", "-f", fmt, ref))
            digest, = {item.split("@")[1] for item in digests if item.split("@")[0].removeprefix(
                "docker.io/").removeprefix("library/") == repo}
            pinned = ref + "@" + digest
        ident = build.docker("image", "inspect", "-f", "{{.Id}}", pinned)
        if ref in etcd:
            require(ident == cfg["etcd"], "Immagine diversa etcd")
        archive(entry, tmp, receipts, "base-" + str(i), ident, ref, users, "costruzione", pinned=pinned,
                version=ref.split("@")[0].partition(":")[2] or None)
    for name, ref in proof.public_images(lock).items():
        require(build.docker("image", "inspect", "-f", "{{.Id}}", ref) == cfg[name], "Immagine diversa " + name)
        archive(entry, tmp, receipts, name, cfg[name], ref, ["d213"], "esercizio", pinned=ref)
    evidence(entry, tmp, "registry", encode(receipts))


def saved_images(entry, cfg, roles):
    # record() validated the images checkpoint before the installation group.
    rows = {r["name"]:r for r in json.loads((entry.work/"images.json").read_bytes())}
    saved = {}
    for role in roles:
        row = rows.get("images/"+role+".tar")
        require(row and row["imageId"]==cfg[role], "Immagine diversa, verificare la versione di "+role)
        saved[role] = entry.work/location(row)
    return saved


def server(entry, cfg, stage, lock):
    """Reuse the checked publisher inputs, histories and images of this very capture."""
    from scripts.a5 import consegna as kit, raccolta
    from tools.module_release import contract
    from datetime import datetime, timezone

    publication = cfg.get("gatewayPublication")
    require(publication and publication == {k:cfg["gateway"]["ci"][k] for k in ("artifactId","runId","zipSha256")},
            "Gateway — raccogliere il bundle pubblicato con prova_ci.py collect --server")
    cache = entry.work/"debian"
    if not (cache/"debian.json").exists():
        # No privileged container or Docker socket is needed for APT.
        with tempfile.TemporaryDirectory(dir=entry.work) as tmp:
            script = (ROOT/"scripts/a5/raccogli.sh").read_text()
            try:
                build.run("docker","run","--rm","--platform=linux/amd64",
                          "--mount",f"type=bind,src={ROOT},dst=/deploy,readonly",
                          "--mount",f"type=bind,src={tmp},dst=/export",
                          "debian:13","/bin/sh","-ec",script,"raccogli","debian",stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as exc:
                if exc.returncode in (75,100,125):
                    raise Wait("Pacchetti Debian o runner indisponibili, riprendere registra") from None
                raise Invalid("Pacchetti server — controllare indici Debian e impronta del runner") from None
            Path(tmp).rename(cache)
    data = kit.read(cache/"debian.json")
    data.update(commit=entry.commit, lock=contract.digest(lock), runner=True,
                created=datetime.now(timezone.utc).isoformat())
    dest = stage.parent/"server"
    dest.mkdir()
    shutil.copytree(cache/"pacchetti", dest/"pacchetti")
    bundle = dest/"codice.bundle"
    require(git(ROOT,"rev-parse","--is-shallow-repository")=="false","Usare il clone completo per il server")
    git(ROOT,"bundle","create",bundle,"HEAD")
    git(ROOT,"bundle","verify",bundle)
    require(git(ROOT,"bundle","list-heads",bundle)==entry.commit+" HEAD", "Revisione server cambiata")
    live = cfg.get("meaningVerification", False)
    try:
        saved = saved_images(entry, cfg, proof.public_images(lock))
        raccolta.export_server(dest, data, cfg, stage, kit.tls.CADDY, saved=saved, live=live)
    except (TimeoutError, subprocess.TimeoutExpired):
        raise Wait("Esportazione server in attesa, riprendere registra") from None
    params = kit.model()
    params.update(runner=True, ambiente="produzione", **({"liveCatalog":{"kit":True}} if live else {}))
    kit.check_raw(params, dest, data, kit.hashes(dest))
    entry.tree(dest, "server", "installazione")
    row, = [r for r in entry.rows if r["name"]=="server/"+kit.RAW]
    row["gateway"] = publication


def installation(entry, tmp, cfg, lock):
    source_proof(entry, tmp, ROOT)
    from capture.contract import registry
    import prova_generale as lab
    require({"capture.images", "deploy.module-install.store"} <= registry().keys(), "Registro configurazione")
    stage = tmp / "d213"
    lab.collect(stage, CI, cfg)
    server(entry, cfg, stage, lock)
    entry.tree(stage, "installation/d213", "installazione")
    inbox = {r["name"]: r for r in entry.rows}
    sea = lab.load(ROOT / lock["seaweed"])
    for name, (repo, rev, pin) in proof.deliveries(dict(lock=lock, seaweed=sea)):
        if name in ("installation/m8.zip", "installation/seaweed.zip"):
            key = "m8" if name.endswith("/m8.zip") else "weed"
            entry.add(CI / Path(name).name, name, "esercizio", imageId=cfg[key],
                      version=sea["version"] if key == "weed" else None)
            package = entry.rows[-1]
        else:
            package = inbox[name]
        package.update(origin=repo, commit=rev)
        identity(package["sha256"] == pin, package)
    for module, (repo, rev, run, *_) in lock["runs"].items():
        ci = (cfg["gateway"] if module == "gateway" else cfg["modules"][module])["ci"]
        require((ci["repository"], ci["sourceCommit"], ci["runId"]) == ("GioNob/" + repo, rev, run),
                "Provenienza D-213 " + module)
        if module != "gateway":
            package = inbox[f'installation/d213/new/inbox/{ci["zipSha256"]}.zip']
            identity(package["sha256"] == lock["sha256"][module], package)
            package.update(imageId=ci["imageId"], users=[module])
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
    entry.add(ROOT / "docs/INSTALLARE_OUF.md", "INSTALLARE_OUF.md", "installazione")
    paths = ["scripts/a5", "tools", "contracts", "tests/integration", lock["seaweed"], sea["buildManifest"]["path"],
             "profiles/row-model/open-data-settings.example.json"]
    for name in git(ROOT, "ls-files", "-z", "--", *paths).rstrip("\0").split("\0"):
        if "__pycache__" not in name and not name.startswith("tools/release_kit/") and not name.endswith(".pyc"):
            entry.add(ROOT / name, "deploy-sources/" + name, "installazione")


@cache
def anonymous(url, *, metadata=False):
    """Independent registry response, without user settings, cookies or credentials."""
    target = urlsplit(url)
    connection = http.client.HTTPSConnection(target.hostname, timeout=30)
    try:
        connection.request("GET", target.path + ("?" + target.query if target.query else ""))
        with connection.getresponse() as response:
            if response.status in (401, 403, 404) and not response.getheader("Retry-After"):
                return None
            if response.status == 302 and target.hostname == "proxy.golang.org":
                location = response.getheader("Location", "")
                if location.startswith("https://storage.googleapis.com/"):
                    return anonymous(location)
            if response.status == 200:
                if metadata:
                    return json.loads(response.read())["urls"]
                digest = hashlib.file_digest(response, "sha256").hexdigest()
                if response.length == 0 or response.chunked:
                    return digest
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        pass
    finally:
        connection.close()
    raise TimeoutError


def npm_metadata(lock):
    packages = {}
    for p in json.loads(lock.read_bytes())["packages"].values():
        url = p.get("resolved", "")
        algo, _, value = p.get("integrity", "").partition("-")
        if algo in ("sha256", "sha384", "sha512") and re.fullmatch(r"https://registry\.npmjs\.org/[\w./@%+-]+", url):
            key = base64.b64decode(value, validate=True).hex()
            packages[f"_cacache/content-v2/{algo}/{key[:2]}/{key[2:4]}/{key[4:]}"] = dict(
                version=p.get("version"), license=p.get("license"), origin=url)
    return packages


def registry_digest(kind, rel, row, lock):
    if kind == "maven" and row.get("repository") == "central" and re.fullmatch(
            r"(?:[\w][\w.+-]*/){3,}[\w][\w.+-]*\.(jar|pom)", rel):
        row["origin"] = "https://repo.maven.apache.org/maven2/" + rel
        if rel in lock.get("maven", {}):
            identity(row["sha256"] == lock["maven"][rel], row)
    elif kind == "go" and re.fullmatch(r"cache/download/(?:[!\w][!\w.+~-]*/)+@v/[!\w.+~-]+\.(zip|mod)", rel):
        row["origin"] = "https://proxy.golang.org/" + rel.removeprefix("cache/download/")
    elif kind == "wheels" and re.fullmatch(r"[\w.]+-[\w.+!]+-[\w.-]+\.whl", rel):
        package, version, _ = rel.split("-", 2)
        row.update(origin=f"https://pypi.org/pypi/{package}/{version}/json", version=version)
        files = anonymous(row["origin"], metadata=True)
        if files is not None:
            return next((f["digests"]["sha256"] for f in files if f["filename"] == rel), None)
        return None
    elif kind != "npm" or not row["origin"].startswith("https://registry.npmjs.org/"):
        return None
    return anonymous(row["origin"])


def dependency(path, kind):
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


def module(entry, tmp, cfg, work, lock):
    name = entry.module
    src = checkout(cfg, name, entry.commit)
    source_proof(entry, tmp, src)
    build.run("git", "-C", src, "checkout-index", "--all", "--prefix=" + str(tmp / "src") + "/")
    entry.tree(tmp / "src", "sources/" + name)
    refs = {r["origin"]: r for r in json.loads((work / "images.json").read_bytes()) if "pinned" in r}
    product = build.compile_module(name, tmp, refs, False)
    version = None
    if product.suffix == ".jar":
        version = ET.parse(product.parents[1] / "pom.xml").findtext("./{*}version")
    entry.add(product, "verification/" + name + "/" + product.name, "verifica", version=version)
    receipts = {}
    for _, kind, _ in build.steps(name, tmp / "src"):
        directory = tmp / "cache" / kind
        packages = npm_metadata(tmp / "src/tooling/package-lock.json") if kind == "npm" else {}
        # Go reconstructs the expanded module tree offline from its download cache.
        for p in files(directory / "cache/download" if kind == "go" else directory):
            rel = p.relative_to(directory).as_posix()
            meta = packages.get(rel) or dependency(p, kind)
            meta.setdefault("origin", kind + ":" + rel)
            entry.add(p, f"dependencies/{name}/{kind}/{rel}", **meta)
            row = entry.rows[-1]
            try:
                expected = registry_digest(kind, rel, row, lock)
            except TimeoutError:
                raise Wait(f"modulo={name} file={safety.label(row['name'])} regola=origine "
                           "motivo=registro non disponibile, riprendere") from None
            if expected:
                identity(row["sha256"] == expected, row)
                receipts[row["name"]] = proof.binding(row, expected)
    if receipts:
        evidence(entry, tmp, "registry", encode(receipts))


def register(work, specs, repeat=None):
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests/integration")]
    cfg = json.loads((CI / "ci.json").read_bytes())
    selection = plan()
    from tools.site_profile import shared_contracts
    try:
        shared_contracts.check(cfg.get("sources", {}), selection["lock"]["runs"])
    except shared_contracts.ContractError as exc:
        raise Invalid(str(exc)) from None
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "Checkout Deploy modificato")

    def capture(entry, tmp):
        if entry.module in ("images", "installation"):
            action = images if entry.module == "images" else installation
            action(entry, tmp, cfg, selection["lock"])
        else:
            module(entry, tmp, cfg, work, selection["lock"])

    groups = specs(selection)
    private = set()
    for name, (_, repo) in groups.items():
        if name != "images" and any((work / (name + suffix)).exists() for suffix in (".json", ".pending.json")):
            try:
                if not gitproof.public(repo):
                    private.add(repo)
            except RuntimeError as error:
                raise github_wait(name) from error
    record(work, selection, groups, capture, repeat, private=private)
