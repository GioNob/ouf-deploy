"""D-162. The journal belongs to deploy. Spring reads one atomic selector on boot."""
import contextlib
import errno
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.module_release import contract
from tools.row_model_profiles import load, require
from tools.site_profile import d213, ontopia, ontopia_check, renewal_state as state
from tools.site_profile.ontopia_restart import NotReady, activate, maintenance, quiet

WEEK, HOUR = 7*86400, 3600
QUIET_SECONDS, VERIFY_SECONDS = 60, 900
TIMER = "ouf-ontopia.timer"
GID = d213.MODULES["semantic"][0]
ENV = dict(PATH="/usr/bin:/bin", LANG="C.UTF-8", GIT_CONFIG_NOSYSTEM="1",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")


def git(*args, cwd=None, timeout=60):
    return subprocess.run(["git", "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
                           "-c", "core.hooksPath=/dev/null", *args], env=ENV, check=True,
                          cwd=cwd or "/", capture_output=True, timeout=timeout).stdout


def resolve(source):
    branch = source["branch"]
    ref = "HEAD" if branch == "HEAD" else "refs/heads/"+branch
    answer = git("ls-remote", "--exit-code", "--refs" if branch != "HEAD" else "--quiet",
                 contract.github_repository(source["repository"]), ref)
    require(re.fullmatch(rb"[0-9a-f]{40}\t"+re.escape(ref.encode())+rb"\n", answer),
            "Risposta Git inattesa")
    return answer[:40].decode("ascii")


def retry(action):
    for delay in (2, 5):
        try:
            return action()
        except (OSError, ValueError, subprocess.SubprocessError):
            time.sleep(delay)
    return action()


def latest(source):
    return retry(lambda: resolve(source))


def check_tree(raw):
    """Check Git modes, names and expanded size before materializing any path."""
    require(raw.endswith(b"\0") and len(raw) <= 64 << 20, "Albero Git incompleto")
    files = set()
    size = 0
    for entry in raw[:-1].split(b"\0"):
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid, length = meta.split()
        parts = name.decode().split("/")
        require(mode in (b"100644", b"100755") and kind == b"blob" and re.fullmatch(b"[a-f0-9]{40}", oid)
                and length.isdigit() and int(length) <= 256 << 20 and name not in files
                and all(part and part.lower() not in (".", "..", ".git") and "\\" not in part
                        and part.isprintable() for part in parts), "Contenuto Git non ammesso")
        size += int(length)
        files.add(name)
        require(len(files) <= 200000 and size <= 4 << 30, "Albero Git troppo grande")
    require(b"LICENSE.md" in files and all(any(p.startswith(group+b"/") and p.endswith(b".ttl") for p in files)
            for group in (b"Ontologie", b"VocabolariControllati")), "Sorgenti incomplete")


class DownloadFailed(Exception):
    pass


def checkout(source, commit, path):
    branch = [] if source["branch"] == "HEAD" else ["--branch", source["branch"]]

    def clone():
        if path.exists():
            shutil.rmtree(path)
        git("clone", "--no-checkout", "--no-tags", "--depth=1", "--single-branch", *branch,
            "--", contract.github_repository(source["repository"]), str(path), timeout=600)
        require(git("rev-parse", "HEAD", cwd=path) == commit.encode()+b"\n", "Ramo cambiato")

    try:
        retry(clone)
    except (subprocess.SubprocessError, ValueError):
        raise DownloadFailed from None
    git("fsck", "--strict", "--no-dangling", cwd=path, timeout=300)
    paths = ("Ontologie", "VocabolariControllati", "LICENSE.md")
    check_tree(git("ls-tree", "-rlz", "HEAD", "--", *paths, cwd=path))
    git("restore", "--source=HEAD", "--worktree", "--", *paths, cwd=path, timeout=300)


def builder(root, batch):
    ci = batch["modules"]["semantic"]["ci"]
    jars = []
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(dict(ci=ci, inbox=str(root/"inbox")), archive, image_defaults={},
                                 migrations_field="flywayMigrations")
        d213.java_rows(archive, d213.MODULES["semantic"][3], "classpath:db/migration",
                       facts.get("migrations"), jars.append)
    jar, = jars
    require(d213.sha(jar) == batch["ontopia"]["jarSha256"], "Costruttore cambiato")
    return jar


def candidate_properties(raw, delivery, path):
    require(d213.sha(raw) == delivery["propertiesSha256"], "Configurazione cambiata")
    # Never let the installed overlay shadow the candidate in the D-144 JVM.
    raw = b"".join(line for line in raw.splitlines(keepends=True)
                   if not line.startswith(b"spring.config.import=optional:file:"))
    for key, old, new in (("snapshot-directory", delivery["snapshot"], str(path)),
                          ("manifest-sha256", delivery["policy"]["manifestSha256"], path.name)):
        prop = "ouf.semantic.providers.ontopia-mirror."+key
        line = d213.properties_bytes({prop: old})
        require(raw.splitlines(keepends=True).count(line) == 1, "Proprietà mirror inattesa")
        raw = raw.replace(line, d213.properties_bytes({prop: new}))
    return raw


def build(root, batch, commit, work):
    delivery = batch["ontopia"]
    src = work/"source"
    checkout(delivery["policy"]["weekly"], commit, src)
    jar = builder(root, batch)
    artifact = work/"builder.jar"
    artifact.write_bytes(jar)
    mirror = work/"mirror"
    main = "it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder"
    result = subprocess.run(["java", "-Xmx4g", "-Dloader.main="+main, "-cp", str(artifact),
                             "org.springframework.boot.loader.launch.PropertiesLauncher", str(src), str(mirror)],
                            check=True, cwd=work, env=ENV, timeout=1200, capture_output=True)
    shutil.copyfile(src/"LICENSE.md", mirror/"LICENSE")
    candidate = ontopia.inventory(mirror)
    pin = candidate["manifestSha256"]
    require(result.stdout.splitlines().count(b"manifestSha256="+pin.encode()) == 1
            and candidate["commit"] == commit and candidate["licenseSha256"] == delivery["policy"]["licenseSha256"],
            "Commit, licenza o impronta discordanti")
    # Use the final path in D-144. The release record still points at the good copy.
    target = (Path(delivery["snapshot"]) if pin == delivery["policy"]["manifestSha256"]
              else root/"ontopia-updates"/pin)
    raw = candidate_properties((root/"servizi/live/semantic.properties").read_bytes(), delivery, target)
    policy = delivery["policy"]
    return candidate, lambda: ontopia.calculate(jar, raw, policy["search"],
                                                 required=policy["terms"]+policy["schemes"])


def confirm(root, batch, row):
    from scripts.a5 import lettura
    service = row["service"]
    reader = (lettura.service(root, batch, "semantic", service, scratch=Path(tempfile.gettempdir()))
              if row["local"] else contextlib.nullcontext())
    delivery = batch["ontopia"]
    candidate = row["candidate"]
    returning = row["reason"] == "RETURN"
    target = row["active"] if returning else candidate["inventory"]
    policy = dict(delivery["policy"], **{k: target[k] for k in candidate["inventory"]})
    expected = dict(delivery, initialManifest=delivery["policy"]["manifestSha256"],
                    policy=policy, baseEpoch=row["baseEpoch"], returning=returning,
                    failedManifest=candidate["inventory"]["manifestSha256"],
                    frame=row["active"]["frame"] if returning else candidate["frame"])
    site = dict(tenant=delivery["tenant"], bootstrapReceipts=batch["receipts"])
    with reader:
        proof = ontopia_check.publication(site, service, expected, successor=row["active"])
    return proof


def clock():
    wall, mono, boot = state.clock()
    return int(wall), int(mono), boot


def protect(path):
    if os.name == "posix":
        os.chown(path, 0, GID)
        path.chmod(0o550 if path.is_dir() else 0o440)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def prepare_directory(root):
    folder = root/"ontopia-updates"
    folder.mkdir(mode=0o750, exist_ok=True)
    require(folder.resolve() == folder and folder.is_dir(), "Directory aggiornamenti non regolare")
    if os.name == "posix":
        os.chown(folder, 0, GID)
        folder.chmod(0o750)
    return folder


class Update:
    def __init__(self, root, batch, service="semantic", local=False):
        self.root, self.batch = root, batch
        self.service, self.local = service, local
        self.delivery = batch["ontopia"]
        self.source = ontopia.weekly(self.delivery["policy"]["weekly"])
        self.path = root/"ontopia-updates/release.json"
        self.lock = root/"renewals/ontopia.lock"
        self.work = self.lock.parent/"ontopia-work"
        self.binding = contract.digest(self.delivery)

    def initialize(self):
        with state.locked(self.lock):
            prepare_directory(self.root)
            if self.path.exists():
                self.read()
                return
            require(self.delivery["phase"] == "ACKED" and not any(self.path.parent.glob("[a-f0-9]"*64)),
                    "Manca la ricevuta iniziale")
            actual = ontopia.inventory(ontopia.snapshot(self.root, self.delivery["policy"]))
            now = clock()
            active = dict(actual, installed=now[0], frameGeneration=0, baseEpoch=1, **{
                k: self.delivery[k] for k in ("frame", "epoch", "generation", "publicationSetId", "catalogHash")})
            self.save(state.stamp("CURRENT", "OK", WEEK, now, binding=self.binding, service=self.service,
                                  local=self.local, active=active, previous=None, candidate=None))

    def save(self, row):
        state.save(self.path, row, reader_gid=GID)

    def directory(self, pin):
        require(contract.matches(contract.SHA, pin), "Impronta inattesa")
        if pin == self.delivery["policy"]["manifestSha256"]:
            return self.root/"ontopia"/pin
        return self.path.parent/pin

    def verify(self, record):
        actual = ontopia.inventory(self.directory(record["manifestSha256"]))
        require(all(record[k] == v for k, v in actual.items()), "Copia cambiata")

    def read(self):
        require(self.path.resolve() == self.path and self.path.is_file() and self.path.stat().st_size <= 16384,
                "Percorso ricevuta cambiato")
        row = load(self.path)
        require(row["binding"] == self.binding and row["service"] == self.service and row["local"] == self.local,
                "Generazione cambiata")
        self.verify(row["active"])
        if row["previous"]:
            self.verify(row["previous"])
        return row

    def collect(self, row):
        keep = {r["manifestSha256"] for r in (row["active"], row["previous"]) if r}
        if row["candidate"]:
            keep.add(row["candidate"]["inventory"]["manifestSha256"])
        if row.get("unpublished"):
            keep.add(row["unpublished"])
        for path in self.path.parent.iterdir():
            if contract.matches(contract.SHA, path.name) and path.name not in keep:
                require(path.resolve() == path, "Directory non regolare")
                shutil.rmtree(path)
            elif path.name.startswith((".release.json-", ".current.properties-", ".pins-")):
                path.unlink()
            elif re.fullmatch(r"pins-[0-9]+\.json", path.name) and not row["candidate"]:
                if all(not item or path.name != f"pins-{item.get('baseEpoch', 1)}.json"
                       for item in (row["active"], row["previous"])):
                    path.unlink()
        if self.work.exists():
            shutil.rmtree(self.work)

    def stage(self, commit):
        self.work.mkdir(mode=0o700)
        try:
            inventory, probe = build(self.root, self.batch, commit, self.work)
            mirror = self.work/"mirror"
            require(inventory == ontopia.inventory(mirror) and inventory["commit"] == commit
                    and inventory["licenseSha256"] == self.delivery["policy"]["licenseSha256"], "Copia incompleta")
            target = self.directory(inventory["manifestSha256"])
            if not target.exists():
                for path in reversed(list(mirror.rglob("*"))):
                    protect(path)
                protect(mirror)
                mirror.rename(target)
                if os.name == "posix":
                    from tools.platform_restart.profile import sync_dir
                    sync_dir(target.parent)
            self.verify(inventory)
            frame = probe()
            require(contract.matches(contract.SHA, frame), "Ricerca locale non riuscita")
            self.verify(inventory)
            return dict(inventory=inventory, frame=frame)
        finally:
            shutil.rmtree(self.work)

    def run(self):
        try:
            with state.locked(self.lock):
                return self.tick()
        except Exception:
            # Even an ambiguous fsync after replace must be reconciled by reading again.
            print("AVVISO OntoPiA, verifica in corso o ricevuta non disponibile. Riprovo al prossimo giro.")
            return 75

    def tick(self):
        row = self.read()
        self.collect(row)
        now = clock()
        remaining = state.remaining(row, now)
        if remaining > 0:
            if row["boot"] != now[2]:
                # Anchor the bounded remainder to the new monotonic clock only once.
                self.save(dict(row, boot=now[2], mono=now[1], delay=remaining, next=now[0]+remaining))
            return 75 if row["state"] == "WAITING" else 0
        if row["candidate"]:
            return self.rotate(row)
        reason = "NETWORK"
        try:
            commit = latest(self.source)
            require(re.fullmatch("[0-9a-f]{40}", commit), "Riferimento inatteso")
            if commit == (row.get("rejected") or {}).get("commit") or (
                    row.get("unpublished") and commit == row["active"]["commit"]):
                return self.reject(row, row["rejected"])
            if commit == row["active"]["commit"]:
                return self.finish(row)
            reason = "BUILD"
            candidate = self.stage(commit)
        except Exception as error:
            if isinstance(error, DownloadFailed):
                reason = "NETWORK"
            if isinstance(error, OSError) and error.errno == errno.ENOSPC:
                reason = "SPACE"
            if reason == "BUILD" and isinstance(error, (ValueError, EOFError, subprocess.CalledProcessError)):
                return self.reject(row, dict(commit=commit, cause=reason))
            now = clock()
            since = row["since"] if row["state"] == "WAITING" and row["reason"] == reason else now[0]
            if since == now[0] or int((now[0]-since)//WEEK) > int((row["at"]-since)//WEEK):
                print("AVVISO OntoPiA", state.MIRROR_REASONS[reason])
            delay = 86400 if reason == "BUILD" else HOUR
            self.save(row | state.stamp("WAITING", reason, delay, now, since))
            return 75
        row = dict(row, candidate=candidate) | state.stamp("WAITING", "PREPARED", 0, clock())
        self.save(row)
        return self.rotate(row)

    def reject(self, row, rejected):
        result = dict(row, candidate=None, rejected=rejected) | state.stamp("WAITING", "REJECTED", WEEK, clock())
        self.save(result)
        self.collect(result)
        return 75

    def rotate(self, row):
        with maintenance(self.root, self.batch) as service:
            if row["reason"] not in ("SWITCH", "RETURN"):
                self.verify(row["candidate"]["inventory"])
                service.started()
                deadline = time.monotonic() + QUIET_SECONDS
                while time.monotonic() < deadline:
                    try:
                        if quiet(self.batch):
                            break
                    except (OSError, ValueError, subprocess.SubprocessError):
                        pass
                    time.sleep(min(2, max(0, deadline-time.monotonic())))
                row = dict(row, baseEpoch=row["active"].get("baseEpoch", 1)+1, before=None)
                row.update(state.stamp("WAITING", "SWITCH", 0, clock()))
                self.save(row)
            return self.switch(row, service)

    def switch(self, row, service):
        active, candidate = row["active"], row["candidate"]
        returning = row["reason"] == "RETURN"
        target = active if returning else candidate["inventory"]
        old, new = (candidate, active) if returning else (active, candidate)
        self.verify(target)
        epoch = row["baseEpoch"]
        directory = self.directory(target["manifestSha256"])
        pins = self.path.parent/f"pins-{epoch}.json"
        _, base = ontopia.base(self.delivery["tenant"], self.delivery["policy"]["manifestSha256"])
        record = dict(base, epoch=epoch, mirrorManifestSha256=directory.name)
        if pins.exists():
            require(pins.resolve() == pins and load(pins) == record, "Pin di avvio cambiati")
        else:
            state.save(pins, record, reader_gid=GID)
        selector = self.path.parent/"current.properties"
        raw = selector_bytes(directory, pins)
        if not selector.exists() or selector.read_bytes() != raw:
            row = dict(row, before=service.started())
            self.save(row)
            activate(self.batch, old["frame"], new["frame"], active["frameGeneration"]+int(returning))
            state.save_bytes(selector, raw, reader_gid=GID)
        require(row["before"] and selector.resolve() == selector, "Scambio senza ricevuta")
        try:
            service.restart(row["before"])
            proof = self.verify_publication(row, target)
        except (NotReady, ValueError, TimeoutError) as error:
            if returning:
                # Never attest an older publication merely because its files are back.
                return 75
            cause = "READINESS" if isinstance(error, NotReady) else "VERIFY"
            rejected = dict(commit=target["commit"], cause=cause)
            row = dict(row, rejected=rejected, before=None, baseEpoch=epoch+1)
            row.update(state.stamp("WAITING", "RETURN", 0, clock()))
            self.save(row)
            return self.switch(row, service)
        row = {k:v for k,v in row.items() if k not in ("before", "baseEpoch")}
        if returning and proof.get("unpublished"):
            cursor = dict(active, baseEpoch=epoch, epoch=proof["epoch"], frameGeneration=proof["frameGeneration"],
                          publishedFrame=active.get("publishedFrame", active["frameGeneration"]))
            return self.reject(dict(row, active=cursor, unpublished=candidate["inventory"]["manifestSha256"]),
                               row["rejected"])
        installed = target | proof | dict(frame=new["frame"], baseEpoch=epoch, installed=clock()[0])
        if returning:
            return self.reject(dict(row, active=installed), row["rejected"])
        return self.finish(dict(row, previous=active, active=installed, candidate=None, rejected=None, unpublished=None))

    def verify_publication(self, row, target):
        deadline = time.monotonic() + VERIFY_SECONDS
        while True:
            try:
                proof = confirm(self.root, self.batch, row)
                break
            except TimeoutError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(min(5, max(0, deadline-time.monotonic())))
        self.verify(target)
        return proof

    def finish(self, row):
        result = row | state.stamp("CURRENT", "OK", WEEK, clock())
        self.save(result)
        self.collect(result)
        return 0


def selector_bytes(directory, pins):
    return d213.properties_bytes({
        "ouf.semantic.providers.ontopia-mirror.snapshot-directory": str(directory),
        "ouf.semantic.providers.ontopia-mirror.manifest-sha256": directory.name,
        "ouf.semantic.row-model.remote.release-file": str(pins),
    })


def describe(root, batch):
    return state.mirror_status(root, batch["ontopia"])


def check(root, batch, report):
    from tools.collaudo.report import OK, UNKNOWN, WAIT
    ok, detail = describe(root, batch)
    row = load(root/"ontopia-updates/release.json")
    job = Update(root, batch, row["service"], row["local"])
    job.read()
    report.pins["OntoPiA"] = detail
    report.add(0, "aggiornamento OntoPiA", OK if ok else UNKNOWN, "" if ok else WAIT)


def units(root, code, pin, service, local):
    require(all(re.fullmatch(r"/[A-Za-z0-9_./@+-]+", str(p)) for p in (root, code))
            and contract.matches(contract.SHA, pin) and re.fullmatch("[A-Za-z0-9_-]{1,63}", service),
            "Parametri timer OntoPiA")
    program = code/"tools/site_profile/ontopia_refresh.py"
    return {
        "ouf-ontopia.service": (
            "[Unit]\nAfter=ouf-platform-start.service network-online.target\n"
            "[Service]\nType=oneshot\nUMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\n"
            "PrivateTmp=yes\nSuccessExitStatus=75\nTimeoutStartSec=150min\nLimitFSIZE=6G\n"
            f"ReadWritePaths={root}/renewals {root}/ontopia-updates /var/lib/ouf-platform/receipts\n"
            f"ExecStart=/usr/bin/python3 -I -B {program} {root} {pin} {service} {int(local)}\n").encode(),
        TIMER: (b"[Timer]\nOnBootSec=2min\nOnCalendar=hourly\nPersistent=true\nAccuracySec=1min\n"
                b"[Install]\nWantedBy=timers.target\n")}


def main(root, pin, service, local):
    try:
        batch = load(root/"servizi/live/d213.json")
        require(contract.digest(batch) == pin and batch["ontopia"]["phase"] == "ACKED", "Distinta cambiata")
        return Update(root, batch, service, local).run()
    except Exception:
        print("AVVISO OntoPiA, distinta non disponibile. Riprovo al prossimo giro.")
        return 75


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4] == "1"))
