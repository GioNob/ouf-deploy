"""Bootstrap da installa.sh. Il supporto rimane immutato anche durante la ripresa."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.a5 import consegna as kit, diagnostics, machine as m, ripresa
from scripts.a5.machine import require, seed
from tools.module_release import contract
from tools.site_profile import foundation, ontopia


def copy(source, target, mode=0o600):
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    seed.trusted(target.parent)
    if not os.path.lexists(target):
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out, source.open("rb") as stream:
            shutil.copyfileobj(stream, out)
            os.fchmod(out.fileno(), mode)
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, target)
        seed.sync_directory(target.parent)
    require(m.checked_file(target, mode=mode) == ontopia.file_hash(source),
            "Ripristinare la copia approvata "+str(target))


def complete(site, c, receipt):
    require(site["files"] == {} and site["origin"].keys() == {"image"} and
            all(receipt[k] == c[k] for k in ("generation","network","domain","iamHost","iamKind","previous"))
            and receipt["root"] == site["root"] == c["paths"]["root"]
            and receipt["subnet"] == site["postgres"]["subnet"] and receipt["secrets"] == site["secrets"]
            and receipt["files"].keys() == {"ca.pem","truststore"}
            and all(m.matches("[0-9a-f]{64}", v)
                    for v in [receipt["networkId"], *receipt["files"].values()]),
            "Verificare la ricevuta machine.json")
    return dict(site, files=receipt["files"], origin=dict(site["origin"], networkId=receipt["networkId"]))


def normalize_checkout(root, tracked):
    """Only Git files and their ancestors. Never follow links or change another inode's aliases."""
    directories = set()
    for name in tracked:
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts and ".git" not in relative.parts,
                "Verificare i percorsi del checkout")
        path = root/relative
        for parent in reversed(relative.parents):
            directory = root/parent
            if directory not in directories:
                require(not directory.is_symlink() and directory.is_dir(), "Verificare le cartelle del checkout")
                directory.chmod(0o755)
                directories.add(directory)
        if path.is_symlink():
            continue
        info = path.lstat()
        require(path.is_file() and info.st_nlink == 1, "Verificare i file del checkout")
        path.chmod(0o755 if info.st_mode & 0o100 else 0o644)


def checkout(folder, code, commit):
    def git(path, *args):
        return subprocess.check_output(["git","-C",path,*args], env=dict(seed.ENV, GIT_NO_LAZY_FETCH="1",
                                        GIT_NO_REPLACE_OBJECTS="1"), timeout=600).decode().strip()
    if not os.path.lexists(code):
        with tempfile.TemporaryDirectory(dir=code.parent) as tmp:
            stage = Path(tmp)/"deploy"
            stage.mkdir(mode=0o755)
            git(stage, "init", "-q")
            git(stage, "fetch", "-q", "--no-tags", str(folder/"codice.bundle"), "HEAD")
            require(git(stage, "rev-parse","FETCH_HEAD") == commit, "Verificare codice.bundle")
            git(stage, "checkout","-q","--detach",commit)
            normalize_checkout(stage, git(stage, "ls-files", "-z").rstrip("\0").split("\0"))
            # After a power cut the new name can survive without the contents: put them on disk first.
            os.sync()
            stage.rename(code)
            seed.sync_directory(code.parent)
    seed.trusted(code/".git")
    require(git(code,"rev-parse","HEAD") == commit and not git(code,"status","--porcelain","--","scripts","tools"),
            "Ripristinare il clone deploy approvato")


def load_images(folder, site, data):
    def loaded(ident):
        p = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", ident],
                           capture_output=True, timeout=30, env=seed.ENV)
        return p.returncode == 0 and p.stdout.decode().strip() == ident

    def load(ident, archive):
        result = subprocess.run(["docker", "image", "load"], stdin=archive, env=seed.ENV,
                                capture_output=True, timeout=600)
        if result.returncode:
            raise TimeoutError
        require(loaded(ident), "Verificare ID immagine caricata")

    for role, ident in data["images"].items():
        if not loaded(ident):
            with (folder/"immagini"/(role+".tar")).open("rb") as archive:
                load(ident, archive)
    # SeaweedFS uses the actual client JDKs before A2 creates any modules.
    for role, client in site["access"]["storage"]["renewal"]["clients"].items():
        ci = site["modules"][role]["ci"]
        require(client["image"] == ci["imageId"], "Immagine JDK diversa dal modulo")
        if not loaded(client["image"]):
            with tempfile.TemporaryFile(dir="/var/tmp") as archive:
                contract.package(dict(ci=ci, inbox=str(folder/"inbox")), archive)
                archive.seek(0)
                load(client["image"], archive)


def issue_site(site, path, now):
    """The kit is timeless. A resume must reproduce the exact installed bytes."""
    require(site["access"]["eligibleFrom"] is None and "policyUntil" not in site["access"],
            "La consegna contiene permessi già datati")
    if os.path.lexists(path):
        m.checked_file(path, mode=0o600)
        now = datetime.fromisoformat(kit.read(path)["access"]["eligibleFrom"])
    elif (path.parent.parent/"journal/servizi.json").exists():
        raise m.Stop("Ripristinare la concessione originale prima di riprendere")
    foundation.put(path, kit.encode(kit.first_site.issue(site, now)))


def postgres_plan(site, path, pins):
    from tools.module_release.pg_capacity import FIELDS
    from tools.site_profile import postgres
    if os.path.lexists(path):
        m.checked_file(path, mode=0o600)
        installed = kit.read(path)["postgres"]
        values = {key: installed.get(key) for key in FIELDS}
        require(pins.items() <= values.items(), "Piano PostgreSQL diverso dalla consegna")
        pins = values
    try:
        return postgres.target(site, pins)
    except ValueError as exc:
        raise m.Stop(str(exc)) from None


def install_backup(c, cfg):
    # Il lanciatore non deve dichiarare riuscita una consegna con copie spente.
    from scripts.a5 import ripristina
    key = cfg.get("backupRecipient")
    if key:
        subprocess.run(["/usr/bin/age", "-r", key], input=b"", check=True,
                       capture_output=True, timeout=10)
        ripristina.schedule(ripristina.automatic(c["generation"], key))


def install(folder, *, plan_only=False):
    kit.build(folder)
    c = kit.read(folder/"macchina.json")
    cfg = kit.read(folder/"servizi.json")
    site = kit.read(folder/"ingressi/sito.json")
    plan = postgres_plan(site, Path(cfg["site"]), kit.read(folder/kit.PARAM).get("postgres", {}))
    print("Piano PostgreSQL", json.dumps(plan, ensure_ascii=False, indent=2), flush=True)
    if plan_only:
        return 0
    site["postgres"].update(plan["values"])
    data = kit.read(folder/kit.RAW)
    root = Path(site["root"])
    code = Path(site["access"]["codeRoot"])
    media = Path(cfg["machine"]).parent
    seed.trusted(media.parent)
    marker = media/"macchina.pronta"
    pin = ontopia.file_hash(folder/kit.SUMS).encode()
    ripresa.arm("INSTALL", folder, pin.decode(), data["commit"],
                launcher=ripresa.digest(folder/"installa.sh"))
    if not os.path.lexists(media):
        m.publish_directory(media, lambda target: foundation.put(target/"consegna", pin))
    seed.trusted(media)
    m.checked_file(media/"consegna", mode=0o600)
    require((media/"consegna").read_bytes() == pin, "Riprendere con la stessa consegna")
    # Only the public runner archive is reachable by its unprivileged account.
    media.chmod(0o711)
    for name in ("macchina.json", "servizi.json"):
        copy(folder/name, media/name)
    for name in ("pacchetti", "ingressi", "sorgenti", "ontopia"):
        for path in (folder/name).rglob("*"):
            if path.is_file() and path.name != "avvio.tar":
                copy(path, media/path.relative_to(folder))
    if "archive" in cfg["runner"]:
        copy(folder/"pacchetti/runner.tgz", Path(cfg["runner"]["archive"]), 0o644)
    if not os.path.lexists(marker):
        subprocess.run([sys.executable,"-I","-B",m.HERE/"machine.py","prepara",cfg["machine"]], check=True, timeout=2700)
        foundation.put(marker, pin)
    m.checked_file(marker, mode=0o600)
    require(marker.read_bytes() == pin, "Verificare la consegna preparata")
    owner = m.Host(c)
    receipt = seed.private_record(root/"machine.json")
    require(owner.state["plan"] == receipt["plan"] == seed.digest(seed.canonical([owner.machine,c]))
            and set(owner.state["done"]) == set(m.STEPS) and owner.state["pending"] is None
            and receipt["networkId"] == owner.state["done"]["reti"][c["network"]],
            "Controllare la preparazione macchina")
    checkout(folder, code, data["commit"])
    for path in (folder/"inbox").iterdir():
        copy(path, root/"inbox"/path.name)
    load_images(folder, site, data)
    kit.tls.install_names(site, cfg)
    storage = site["access"]["storage"]
    storage["networkId"] = owner.state["done"]["reti"][storage["renewal"]["network"]]
    issue_site(complete(site, c, receipt), Path(cfg["site"]), datetime.now(timezone.utc))
    result = subprocess.call([sys.executable,"-I","-B",code/"scripts/a5/services.py","prepara",media/"servizi.json"], timeout=5400)
    if result == 0 and cfg["runner"].get("mode") != "locale":
        install_backup(c, cfg)
    if result == 0:
        ripresa.transition(ripresa.MARKER, "IDLE")
    if result:
        print(f"Fase consegna · controllo preparazione servizi ({result}) · "
              "azione verificare il controllo dei servizi e riprendere la consegna.", file=sys.stderr)
    return result


if __name__ == "__main__":
    import fcntl
    os.umask(0o077)
    try:
        fd = os.open("/srv", os.O_DIRECTORY|os.O_NOFOLLOW)
        fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(sys.argv[1:] in ([], ["--piano-postgres"]), "Opzione A5 sconosciuta")
        sys.exit(install(Path.cwd(), plan_only=bool(sys.argv[1:])))
    except Exception as exc:
        wait = (isinstance(exc, (BlockingIOError, TimeoutError, ConnectionError, subprocess.TimeoutExpired))
                or isinstance(exc, subprocess.CalledProcessError) and exc.returncode == 75)
        print(diagnostics.stop("consegna", exc, wait=wait), file=sys.stderr)
        sys.exit(75 if wait else 2)
