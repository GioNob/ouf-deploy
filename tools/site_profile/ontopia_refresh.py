"""D-162. The journal belongs to deploy. Spring reads one atomic selector on boot."""
import contextlib
import errno
import hashlib
import json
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
from tools.platform_restart import identity, mirror
from tools.platform_restart.mirror import selector_bytes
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
    tree = git("ls-tree", "-rlz", "HEAD", "--", *paths, cwd=path)
    try:
        check_tree(tree)
    except ValueError:
        raise ontopia.Incompatible from None
    git("restore", "--source=HEAD", "--worktree", "--", *paths, cwd=path, timeout=300)


def semantic_source(root, batch):
    """Caller owns the A2 lock. A staged delivery never selects the builder."""
    state = identity.EXECUTOR/"state"
    policy = identity.read(identity.EXECUTOR/"profile.json")
    profile = identity.publication_profile(policy, "semantic")
    installed = batch["modules"]["semantic"]
    require(profile["ci"] == installed["ci"] and profile["journal"] == installed["journal"]
            and profile["inbox"] == str(root/"inbox"), "Profilo Semantic cambiato")
    plan, terminal = identity.module_history(state, Path(profile["journal"]), "semantic")
    if plan["operation"] == "module-install":
        require(plan["ci"]["imageId"] == installed["ci"]["imageId"], "Installazione Semantic cambiata")
        return installed["ci"], batch["ontopia"]["jarSha256"]
    require(terminal.name == "receipt.json" and "receiptSigning" in profile and "custody" in plan,
            "Pubblicazione Semantic incompleta")
    receipt = identity.read(terminal)
    identity.check_publication(profile, plan, terminal, state, "semantic", receipt["successorCid"], {})
    return plan["ci"], receipt["jarSha256"]


def builder(root, batch, source=None):
    ci, pin = source or semantic_source(root, batch)
    jars = []
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(dict(ci=ci, inbox=str(root/"inbox")), archive, image_defaults={},
                                 migrations_field="flywayMigrations")
        d213.java_rows(archive, d213.MODULES["semantic"][3], "classpath:db/migration",
                       facts.get("migrations"), jars.append)
    jar, = jars
    require(d213.sha(jar) == pin, "Costruttore cambiato")
    return jar


def candidate_properties(raw, delivery, path):
    require(d213.sha(raw) == delivery["propertiesSha256"], "Configurazione cambiata")
    # Never let the installed overlay shadow the candidate in the D-144 JVM.
    raw = b"".join(line for line in raw.splitlines(keepends=True)
                   if not line.startswith(b"spring.config.import=optional:file:"))
    if "liveFiles" in delivery:
        from tools.ontopia_egress import projection
        raw += d213.properties_bytes({"spring.config.import": projection.IMPORT})
    for key, old, new in (("snapshot-directory", delivery["snapshot"], str(path)),
                          ("manifest-sha256", delivery["policy"]["manifestSha256"], path.name)):
        prop = "ouf.semantic.providers.ontopia-mirror."+key
        line = d213.properties_bytes({prop: old})
        require(raw.splitlines(keepends=True).count(line) == 1, "Proprietà mirror inattesa")
        raw = raw.replace(line, d213.properties_bytes({prop: new}))
    return raw


def build(root, batch, commit, work, source=None):
    delivery = batch["ontopia"]
    src = work/"source"
    checkout(delivery["policy"]["weekly"], commit, src)
    ontopia.check_memory()
    jar = builder(root, batch, source)
    artifact = work/"builder.jar"
    artifact.write_bytes(jar)
    mirror = work/"mirror"
    main = "it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder"
    ontopia.check_memory()
    result = subprocess.run(["java", *ontopia.JVM, "-Dloader.main="+main, "-cp", str(artifact),
                             "org.springframework.boot.loader.launch.PropertiesLauncher", str(src), str(mirror)],
                            check=True, cwd=work, env=ENV, timeout=1200, capture_output=True)
    if ontopia.file_hash(src/"LICENSE.md") != delivery["policy"]["licenseSha256"]:
        raise ontopia.Incompatible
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
    files = {}
    for name, pin in delivery.get("liveFiles", {}).items():
        data = (root/name).read_bytes()
        require(d213.sha(data) == pin, "Configurazione cataloghi cambiata")
        files[name] = data
    extra = {"live": files} if files else {}
    return candidate, lambda: ontopia.calculate(jar, raw, policy["search"], **extra,
                                                 required=policy["terms"]+policy["schemes"])


def refused_copy(batch, row):
    # V46/V58/V60. Read one boolean via the existing D-141 observer. Do not
    # grant the temporary D-213 reader access to reservation tokens.
    policy = batch["ontopia"]["policy"]
    scope = sorted({ns for ns in policy["namespaces"] if ns.startswith(ontopia.ONTO)})
    candidate = row["candidate"]
    pin = candidate["inventory"]["manifestSha256"]
    identity = "\n".join((batch["ontopia"]["tenant"], pin,
                          json.dumps(scope, ensure_ascii=False, separators=(",", ":")), "D-187/v1"))
    operation = hashlib.sha256(identity.encode()).hexdigest()
    # D-229 may have already restored the selector after failed readiness.
    # V58 closes the old attempt but retains its public reason.
    returning = row["reason"] == "RETURN"
    result = mirror.local(batch, """
        set local role :"owner";
        select exists(select from ouf_sem.ontopia_publication_attempt a
          join ouf_sem.discovery_frame f on f.generation=a.frame_generation+:'offset'::int
          join ouf_sem.discovery_frame_event e on e.generation=a.frame_generation-1 and e.action='ACTIVATE'
          where a.frame_generation=:'g' and e.configuration_digest=:'frame'
            and f.configuration_digest=:'current' and f.state='ACTIVE' and not f.urgent
            and a.operation_id=:'operation'
            and ((:'offset'::int=0 and a.state='BLOCKED') or (:'offset'::int=1 and a.state='SUPERSEDED'))
            and a.rejected_pin in ('ONTOPIA_ABNORMAL_LOSS','ONTOPIA_REMOVAL_UNPROVEN',
                                   'ONTOPIA_EMPTY_SCOPE','ONTOPIA_AMBIGUOUS_IDENTITY')
            and not exists(select from ouf_sem.ontopia_release r
                           where r.frame_generation=a.frame_generation and r.manifest_sha256=:'pin'));
        """, "operation="+operation, "g="+str(row["active"]["frameGeneration"]+1),
        "frame="+candidate["frame"], "pin="+pin, "offset="+str(int(returning)),
        "current="+(row["active"] if returning else candidate)["frame"], timeout=5)
    require(result in ([b"1", b"t"], [b"1", b"f"]), "Rifiuto Semantic non verificabile")
    return result[-1] == b"t"


def publication(root, batch, service, target, frame, epoch, *, returning=False, **check):
    """Il runner non determina mai le credenziali del lettore Semantic."""
    from scripts.a5 import lettura
    delivery = batch["ontopia"]
    policy = dict(delivery["policy"], **{k: target[k] for k in
                                        ("manifestSha256", "commit", "labelsSha256", "licenseSha256")})
    expected = dict(delivery, initialManifest=delivery["policy"]["manifestSha256"],
                    policy=policy, baseEpoch=epoch, returning=returning, frame=frame)
    site = dict(tenant=delivery["tenant"], bootstrapReceipts=batch["receipts"])
    with lettura.service(root, batch, "semantic", service, scratch=Path(tempfile.gettempdir())):
        return ontopia_check.publication(site, service, expected, **check)


def confirm(root, batch, row):
    candidate = row["candidate"]
    returning = row["reason"] == "RETURN"
    target = row["active"] if returning else candidate["inventory"]
    frame = row["active"]["frame"] if returning else candidate["frame"]
    try:
        return publication(root, batch, row["service"], target, frame, row["baseEpoch"],
                           returning=returning, successor=row["active"])
    except ontopia_check.PendingRelease:
        if not returning and refused_copy(batch, row):
            raise ontopia_check.RejectedCopy from None
        raise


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
        ontopia.check_memory()
        self.work.mkdir(mode=0o700)
        try:
            options = {}
            if "modules" in self.batch:
                with identity.release_locks([dict(executorRoot=identity.EXECUTOR)]):
                    options["source"] = semantic_source(self.root, self.batch)
            inventory, probe = build(self.root, self.batch, commit, self.work, **options)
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
            candidate = dict(inventory=inventory, frame=frame)
            if options:
                candidate["builderSha256"] = contract.digest(options["source"])
            return candidate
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
        # A pre-V58 cursor advanced the frame but not the publication. Never
        # report CURRENT just because upstream now points at the original commit.
        if row.get("unpublished"):
            return self.resume_publication(row)
        if row["reason"] not in ("SWITCH", "RETURN"):
            self.collect(row)
        now = clock()
        remaining = state.remaining(row, now)
        legacy_refusal = row["reason"] == "REJECTED" and row["rejected"]["cause"] not in ("CONTENT", "REFUSED")
        if remaining > 0 and not legacy_refusal:
            if row["boot"] != now[2]:
                # Anchor the bounded remainder to the new monotonic clock only once.
                pending = row["reason"] in ("SWITCH", "RETURN")
                with maintenance(self.root, self.batch) if pending else contextlib.nullcontext():
                    require(self.read() == row, "Ricevuta cambiata")
                    self.save(dict(row, boot=now[2], mono=now[1], delay=remaining, next=now[0]+remaining))
            return 75 if row["state"] == "WAITING" else 0
        if row["candidate"] and (row["reason"] != "PREPARED" or not row.get("failures")):
            return self.rotate(row)
        try:
            commit = latest(self.source)
            require(re.fullmatch("[0-9a-f]{40}", commit), "Riferimento inatteso")
        except Exception:
            return self.defer(row, "PREPARED" if row["candidate"] else "NETWORK")
        if row["candidate"]:
            # A failed start must not keep a fixed branch on a broken build.
            if commit == row["candidate"]["inventory"]["commit"]:
                return self.rotate(row)
            row = dict(row, candidate=None)
        reason = "BUILD"
        try:
            rejected = row.get("rejected") or {}
            if commit == rejected.get("commit") and rejected.get("cause") in ("CONTENT", "REFUSED"):
                return self.reject(row, rejected)
            if commit == row["active"]["commit"]:
                return self.finish(row)
            # Persist the next deadline before the cgroup can kill the entire
            # job. A successful build replaces it immediately with PREPARED.
            self.save(self.waiting(row, reason))
            candidate = self.stage(commit)
        except ontopia.Incompatible:
            return self.reject(row, dict(commit=commit, cause="CONTENT"))
        except Exception as error:
            if isinstance(error, DownloadFailed):
                reason = "NETWORK"
            elif isinstance(error, MemoryError):
                reason = "MEMORY"
            elif isinstance(error, OSError) and error.errno == errno.ENOSPC:
                reason = "SPACE"
            return self.defer(row, reason)
        row = dict(row, candidate=candidate, rejected=None, failures=0) | state.stamp("WAITING", "PREPARED", 0, clock())
        self.save(row)
        return self.rotate(row)

    def resume_publication(self, row):
        active = row["active"]
        if row["reason"] == "SEMANTIC" and state.remaining(row, clock()) > 0:
            return 75
        # Old RETURN already committed both D-141 moves. Check V58 at that
        # exact successor without replaying either activation or the restart.
        previous = dict(active, frameGeneration=active["frameGeneration"]-2)
        pending = dict(row, active=previous, reason="RETURN", baseEpoch=active["baseEpoch"])
        try:
            proof = confirm(self.root, self.batch, pending)
        except (OSError, ValueError, subprocess.SubprocessError):
            return self.defer(row, "SEMANTIC")
        with maintenance(self.root, self.batch) as service:
            service.started()
            require(self.read() == row and proof["frameGeneration"] == active["frameGeneration"]
                    and mirror.current_publication(self.batch, active["frame"], proof), "Ritorno cambiato")
            row.pop("unpublished")
            return self.finish(dict(row, active=active | proof))

    def waiting(self, row, reason):
        now = clock()
        failures = min(row.get("failures", 0), 5)
        delay = min(24, 2**failures)*HOUR
        since = row["since"] if row["reason"] == reason else now[0]
        return row | state.stamp("WAITING", reason, delay, now, since, failures=failures+1)

    def defer(self, row, reason):
        result = self.waiting(row, reason)
        since = result["since"]
        if since == result["at"] or (result["at"]-since)//WEEK > (row["at"]-since)//WEEK:
            print("AVVISO OntoPiA", state.MIRROR_REASONS[reason])
        self.save(result)
        return 75

    def reject(self, row, rejected):
        result = dict(row, candidate=None, rejected=rejected, failures=0) | state.stamp("WAITING", "REJECTED", WEEK, clock())
        self.save(result)
        print("AVVISO OntoPiA", state.MIRROR_REASONS[rejected["cause"]])
        self.collect(result)
        return 75

    def rotate(self, row):
        if row["reason"] == "PREPARED":
            self.verify(row["candidate"]["inventory"])
            deadline = time.monotonic() + QUIET_SECONDS
            while time.monotonic() < deadline:
                try:
                    if quiet(self.batch):
                        break
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
                time.sleep(min(2, max(0, deadline-time.monotonic())))
        with maintenance(self.root, self.batch) as service:
            require(self.read() == row, "Ricevuta cambiata")
            if row["reason"] == "PREPARED":
                service.started()
                if "modules" in self.batch and row["candidate"].get("builderSha256") != contract.digest(
                        semantic_source(self.root, self.batch)):
                    return self.defer(dict(row, candidate=None), "BUILD")
                row = dict(row, baseEpoch=row["active"]["baseEpoch"]+1, before=None)
                row.update(state.stamp("WAITING", "SWITCH", 0, clock()))
                self.save(row)
            while True:
                row = mirror.select(self.root, self.batch, row, service.started(), GID, activate)
                try:
                    service.restart(row["before"])
                    after = service.started()
                    break
                except NotReady:
                    if row["reason"] == "RETURN":
                        return self.defer(row, "RETURN")
                    row = mirror.rollback(row, clock())
                    self.save(row)

        # The job lock still excludes a second timer, but D-229 can now repair
        # dependencies. Only publish a proof for the very same receipt and JVM.
        target = mirror.target(row)
        refused = False
        try:
            proof = self.verify_publication(row, target)
        except ontopia_check.RejectedCopy:
            refused = True
            proof = None
        except (OSError, ValueError, subprocess.SubprocessError):
            proof = None
        with maintenance(self.root, self.batch) as service:
            require(self.read() == row and service.started() == after, "Riavvio o ricevuta cambiati")
            active, candidate = row["active"], row["candidate"]
            returning = row["reason"] == "RETURN"
            frame = active["frame"] if returning else candidate["frame"]
            if refused and not returning:
                require(refused_copy(self.batch, row)
                        and mirror.selected(self.root, self.batch, target, row["baseEpoch"]),
                        "Selettore cambiato durante il rifiuto")
                # Persist the refusal together with RETURN. Even D-229 or a crash
                # before the selector swap must not turn it into a start retry.
                row = mirror.rollback(row, clock())
                row["rejected"] = dict(commit=target["commit"], cause="REFUSED")
                self.save(row)
            elif refused:
                return self.defer(row, "RETURN")
            else:
                return self.complete(row, target, frame, proof)
        return self.rotate(row)

    def complete(self, row, target, frame, proof):
        active = row["active"]
        returning = row["reason"] == "RETURN"
        try:
            if (proof is None or not mirror.selected(self.root, self.batch, target, row["baseEpoch"])
                    or not mirror.current_publication(self.batch, frame, proof)):
                return self.defer(row, row["reason"])
        except (OSError, ValueError, subprocess.SubprocessError):
            return self.defer(row, row["reason"])
        require(proof["frameGeneration"] == active["frameGeneration"]+1+int(returning)
                and proof["epoch"] > active["epoch"], "Generazione cambiata")
        installed = target | proof | dict(frame=frame, baseEpoch=row["baseEpoch"], installed=clock()[0])
        row = {k:v for k,v in row.items() if k not in ("before", "baseEpoch")}
        if returning and (row.get("rejected") or refused_copy(self.batch, row)):
            refused = dict(commit=row["candidate"]["inventory"]["commit"], cause="REFUSED")
            return self.reject(dict(row, active=installed), refused)
        if returning:
            return self.defer(dict(row, active=installed), "PREPARED")
        return self.finish(dict(row, previous=active, active=installed, candidate=None))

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
        result = dict(row, candidate=None, failures=0, rejected=None) | state.stamp("CURRENT", "OK", WEEK, clock())
        self.save(result)
        self.collect(result)
        return 0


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
            f"Nice=15\nCPUWeight=10\nIOWeight=10\nMemoryMax={ontopia.MEMORY_MAX}M\nMemorySwapMax=0\n"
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
