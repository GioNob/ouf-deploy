"""Network boundary. The inner Linux engine never uses the host Docker socket."""
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from scripts.a5 import consegna as kit, machine
from scripts.a5.machine import require
from tools.module_release import contract
from tools.release_kit import github_retry
from tools.site_profile import first_site, ontopia


def gather(p, folder):
    pin = "-"
    if kit.tls.options(p)["profilo"] != "interno":
        pin = os.environ.get("OUF_CADDY_DIGEST", kit.tls.CADDY)
        require(machine.matches(kit.tls.PIN, pin), "OUF_CADDY_DIGEST deve essere un'impronta sha256:… di Caddy 2.11.4")
    folder.mkdir(parents=True, exist_ok=True)
    require(not any(folder.iterdir()), "Usare una cartella vuota per raccogli")
    # A new container and export directory are created on every attempt.
    resolved = folder.resolve()
    deadline = resolved.with_name("." + resolved.name + ".github.deadline")
    require(not deadline.is_symlink(), "File di attesa non valido")
    deadline.touch(mode=0o600, exist_ok=True)
    end = int(os.environ["OUF_COLLECTION_END"]) if "OUF_COLLECTION_END" in os.environ else None
    if github_retry.resume(lambda: _attempt(p, folder, pin, deadline, end), deadline, end) == 75:
        raise TimeoutError


def _attempt(p, folder, pin, deadline, end):
    git = ["git", "-C", kit.REPO]
    def output(*args):
        return subprocess.check_output([*git,*args]).decode().strip()
    require(not output("status","--porcelain","--","scripts","tools","profiles","tests/integration"),
            "Raccogliere da una revisione deploy pulita che includa consegna.py")
    require(output("rev-parse","--is-shallow-repository") == "false", "Usare il clone completo del deploy")
    commit = output("rev-parse","HEAD")
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        stage = Path(tmp)
        bundle = stage/"codice.bundle"
        output("bundle","create",bundle,"HEAD")
        output("bundle","verify",bundle)
        require(output("bundle","list-heads",bundle) == commit+" HEAD", "HEAD cambiata durante la raccolta")
        token = subprocess.check_output(["gh","auth","token","--hostname","github.com"]).strip()
        require(token and b"\n" not in token, "Verificare autenticazione gh")
        # No credentials in argv, bind mounts, image layers or the exported inventory.
        script = (kit.HERE/"raccogli.sh").read_text(encoding="utf-8")
        command = ["docker","run","--rm","--platform=linux/amd64","--privileged","-i",
                   "--mount","type=bind,src="+str(stage)+",dst=/export",
                   "--mount","type=bind,src="+str(deadline)+",dst=/github.deadline",
                   "--env","OUF_GITHUB_DEADLINE=/github.deadline",
                   "--volume","/var/lib/docker","--volume","/var/lib/containerd",
                   "debian:13","/bin/sh","-ec",script,"raccogli",commit,
                   "runner" if p["runner"] else "locale",str(getattr(os,"getuid",lambda:0)()),pin]
        if kit.first_features.live_catalog(p):
            command.append("live")
        timeout = 4200 if end is None else min(4200, end-time.time())
        if timeout <= 0:
            return 75
        result = subprocess.run(command, input=token+b"\n", timeout=timeout)
        if result.returncode == 75:
            return 75
        require(not result.returncode, "Raccolta interrotta — verificare l'ultima fase indicata")
        data = kit.read(stage/kit.RAW)
        require(data.get("caddyDigest", "-") == pin, "Impronta Caddy diversa dalla selezione")
        kit.check_raw(p, stage, data, kit.hashes(stage))
        site = machine.parse(kit.render(p,stage,data)["ingressi/sito.json"])
        kit.authorization.prepare(site, *(stage/"sorgenti"/k for k in ("onboarding","mcp","gateway")))
        for path in stage.iterdir():
            path.rename(folder/path.name)
        deadline.unlink()
        return 0


def packages(target):
    """APT verifies InRelease, indexes and package hashes. Resolve against an empty dpkg status."""
    from scripts.a5.artifacts import run
    cache = Path("/lab/debs")
    cache.mkdir()
    status = Path("/lab/empty-status")
    status.touch()
    run("apt-get", "-o", "Dir::State::status="+str(status), "-o", "Dir::Cache::archives="+str(cache),
        "--download-only", "--no-install-recommends", "-y", "install", *machine.PACKAGES, timeout=1800)
    rows = {}
    for path in cache.glob("*.deb"):
        def field(name):
            return run("dpkg-deb","-f",path,name)
        name = field("Package")
        require(name not in rows and field("Architecture") in ("amd64","all"), "Verificare "+path.name)
        rows[name] = dict(version=field("Version"),sha256=ontopia.file_hash(path))
        shutil.copyfile(path,target/(name+".deb"))
    require(set(machine.PACKAGES) <= rows.keys(), "Distinta Debian incompleta")
    indexes = target/"indici"
    indexes.mkdir()
    for path in Path("/var/lib/apt/lists").iterdir():
        if path.name.endswith(("_InRelease","_Packages")):
            shutil.copyfile(path,indexes/path.name)
    return rows


def archives(target, runner):
    from scripts.a5.artifacts import pages, request, pin
    script = (kit.HERE/"install-docker.sh").read_text()
    docker, runtime = re.search(r"docker_version=([\d.]+); runtime_version=([\d.]+)",script).groups()
    docker_pin = re.search(r"docker_sha=([a-f0-9]{64})",script)[1]
    url = f"https://github.com/containerd/containerd/releases/download/v{runtime}/containerd-static-{runtime}-linux-amd64.tar.gz"
    checksum = Path("/lab/containerd.sha256sum")
    request(url+".sha256sum", checksum)
    def get(name, version, url, expected):
        path = target/(name+".tgz")
        request(url, path)
        return dict(version=version, sha256=pin(name, ontopia.file_hash(path), expected))
    if runner:
        body = (kit.REPO/"scripts/bootstrap-runner.sh").read_text()
        expected = re.search(r"([a-f0-9]{64})  \$archive",body)[1]
        releases = pages("https://api.github.com/repos/actions/runner/releases", public=True)
        asset, = [a for release in releases for a in release["assets"]
                  if a.get("digest") == "sha256:"+expected and a["name"].startswith("actions-runner-linux-x64-")]
        get("runner",None,asset["browser_download_url"],expected)
    return dict(docker=get("docker",docker,f"https://download.docker.com/linux/static/stable/x86_64/docker-{docker}.tgz",docker_pin),
                containerd=get("containerd",runtime,url,checksum.read_text().split()[0]))


def nested_cgroups(root=Path("/sys/fs/cgroup")):
    """A container engine inside a container cannot set a memory limit while our processes sit in the root group."""
    if not (root/"cgroup.controllers").is_file():
        return
    leaf = root/"init"
    leaf.mkdir(exist_ok=True)
    for _ in range(100):
        pids = (root/"cgroup.procs").read_text().split()
        for pid in pids:
            try:
                (leaf/"cgroup.procs").write_text(pid)
            except ProcessLookupError:
                pass    # It ended between the read and the move.
        try:
            (root/"cgroup.subtree_control").write_text(
                " ".join("+"+name for name in (root/"cgroup.controllers").read_text().split()))
            return
        except OSError as exc:
            if exc.errno != errno.EBUSY:
                raise
        time.sleep(.1)
    raise TimeoutError


def collect(commit, use_runner, pin="-", live=False):
    from scripts.a5 import artifacts as ci
    token = sys.stdin.readline().strip()
    export = Path("/export")
    target = export/"pacchetti"
    target.mkdir()
    print("Debian 13, dipendenze e indici firmati", flush=True)
    data = dict(commit=commit, created=datetime.now(timezone.utc).isoformat(), runner=use_runner,
                lock=contract.digest(ci.LOCK), python=sys.version.split()[0], packages=packages(target),
                **archives(target, use_runner))
    for name in ("docker","containerd"):
        ci.run("tar","-xzf",target/(name+".tgz"),"--strip-components=1","-C","/usr/bin")
    # Same engine and runtime as the destination, disposable data volumes.
    nested_cgroups()
    subprocess.Popen(["dockerd"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(90):
        if not subprocess.run(["docker","info"],capture_output=True, timeout=15).returncode:
            break
        time.sleep(1)
    else:
        raise TimeoutError
    cfg = ci.publisher_inputs()
    if live:
        cfg["meaningVerification"] = True
    ci.fetch_publishers(cfg,token, hosted=use_runner)
    del token
    work = Path("/lab/proof")
    ci.collect(work,ci.CI,cfg)
    export_server(export, data, cfg, work, pin, live=live)


def complete_image(path, role):
    """Docker saves and loads an image with missing content without an error. Only creating a container fails."""
    with tarfile.open(path) as tar:
        blobs = {n.rpartition("/")[2] for n in tar.getnames() if n.startswith("blobs/sha256/")}

        def read(name):
            with tar.extractfile(name) as f:
                return json.loads(f.read())

        def usable(row):
            digest = row["digest"].removeprefix("sha256:")
            platform = row.get("platform")
            if digest not in blobs or platform and (platform["os"], platform["architecture"]) != ("linux", "amd64"):
                return False
            doc = read("blobs/sha256/"+digest)
            if "manifests" in doc:
                return any(map(usable, doc["manifests"]))
            return all(part["digest"].removeprefix("sha256:") in blobs for part in (doc["config"], *doc["layers"]))

        require(any(map(usable, read("index.json")["manifests"])), "Immagine incompleta "+role)


def export_images(images, cfg, roles, saved):
    from scripts.a5 import artifacts as ci
    for role in roles:
        require(machine.matches(contract.IMAGE,cfg[role]), "Verificare ID "+role)
        target = images/(role+".tar")
        if saved and role in saved:
            os.link(saved[role],target)
        else:
            ci.docker("image","save","--output",target,cfg[role],timeout=600)
            complete_image(target, role)


def export_server(export, data, cfg, work, pin, *, saved=None, live=False):
    from scripts.a5 import artifacts as ci
    modules, gateway = cfg["modules"], cfg["gateway"]
    print("Prova schema PostgreSQL e inventari JDK", flush=True)
    proof = ci.schema_proof(work,cfg)
    inbox = export/"inbox"
    inbox.mkdir()
    matrix = kit.read(Path(cfg["sources"]["gateway"])/"contracts/ouf.codelist-exchange.v1/routes.json")
    exchange = contract.digest(matrix)
    for path in (work/"new/inbox").iterdir():
        if re.fullmatch(r"[a-f0-9]{64}\.(zip|json)",path.name):
            shutil.copyfile(path,inbox/path.name)
    m8 = ci.LOCK["sha256"]["m8"]+".zip"
    shutil.copyfile(ci.CI/m8,inbox/m8)
    jdk = {}
    for name in ("onboarding","udp"):
        with tempfile.TemporaryDirectory() as tmp:
            jdk[name] = first_site.jdk_profile(modules[name]["ci"]["imageId"],"/opt/java/openjdk",Path(tmp))
    print("Esportazione immagini e sorgenti", flush=True)
    images = export/"immagini"
    images.mkdir()
    roles = kit.IMAGES
    if pin != "-":
        require(machine.matches(kit.tls.PIN, pin), "Impronta Caddy non valida")
        ref = "caddy@"+pin
        ci.docker("pull", "--platform=linux/amd64", ref, timeout=300)
        cfg["caddy"] = ci.docker("image", "inspect", "-f", "{{.Id}}", ref)
        version = ci.docker("run","--rm","--network=none","--pull=never","--entrypoint","/usr/bin/caddy",
                            cfg["caddy"],"version")
        require(version.split()[0] == "v2.11.4", "Verificare la versione di Caddy")
        data["caddyDigest"] = pin
        roles = (*roles, "caddy")
    if live:
        src = Path(cfg["sources"]["gateway"])
        cfg["catalog-egress"] = ci.docker("build", "--quiet", "-f", src/"deploy/live-catalog/Dockerfile",
                                         src, timeout=600).splitlines()[-1]
        roles = (*roles, "catalog-egress")
    export_images(images, cfg, roles, saved)
    sources = export/"sorgenti"
    sources.mkdir()
    ci.run("git","-c","safe.directory="+str(kit.REPO),"-C",kit.REPO,"archive","-o",sources/"avvio.tar",data["commit"],"scripts/a5","scripts/bootstrap-runner.sh",
           "tools","config/site-profile","config/iam-profile","profiles/row-model","tests/integration/prova-generale.json",
           "docs/INSTALLARE_OUF.md")
    if live:
        shutil.copyfile(kit.REPO/"ops/catalog-egress.example.json", sources/"catalog-egress.json")
    for role, parts in kit.sources(live).items():
        for part in parts:
            src = Path(cfg["sources"][role])/part
            dest = sources/role/part
            dest.parent.mkdir(parents=True, exist_ok=True)
            if part == "control-endpoints.json":
                kit.save(dest, kit.encode(ci.control_inventory(cfg)))
                continue
            require(src.is_file() and not src.is_symlink(), "Sorgente mancante "+part)
            shutil.copyfile(src,dest)
    from tools.site_profile import csv_limits
    for module, path in csv_limits.compiled_columns(cfg["sources"]).items():
        target = sources/"csv"/module
        target.mkdir(parents=True)
        shutil.copyfile(path, target/path.name)
    shutil.copytree(cfg["snapshot"],export/"ontopia")
    uid = ci.docker("run","--rm","--pull=never","--network=none","--entrypoint","id",cfg["postgres"],"-u","postgres")
    data.update(pgUid=int(uid), modules=modules, gateway=gateway, schema=proof, exchange=exchange,
                jdk=jdk, images={k:cfg[k] for k in roles}, policy=kit.read(ci.CI/"policy.json"),
                files=kit.hashes(export))
    (export/kit.RAW).write_bytes(kit.encode(data))


def debian():
    """Only Debian inputs depend on the collector OS. Keep the CI workspace outside."""
    output = Path("/export")
    target = output/"pacchetti"
    target.mkdir()
    data = dict(python=sys.version.split()[0], packages=packages(target), **archives(target,True))
    kit.save(output/"debian.json",kit.encode(data))


def report(exc):
    """Same public vocabulary as the general rehearsal, including STOP and RETRY."""
    sys.path.insert(0, str(kit.REPO/"tests/integration"))
    from prova_postgres import reason
    print("Motivo", reason(exc), flush=True)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["debian"]:
            debian()
        else:
            collect(sys.argv[1], sys.argv[2] == "runner", sys.argv[3], sys.argv[4:] == ["live"])
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        report(exc)
        sys.exit(75)
    except Exception as exc:
        import traceback
        for frame in traceback.extract_tb(exc.__traceback__)[-3:]:
            if Path(frame.filename).is_relative_to(kit.REPO):
                print("Posizione", Path(frame.filename).name, frame.lineno, type(exc).__name__)
        report(exc)
        sys.exit(2)
