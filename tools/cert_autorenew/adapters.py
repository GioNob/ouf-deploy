"""Effects used by the durable certificate state machine on Linux."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from .identity import future, validate
from . import common, flow
from .flow import MissingAck, NegativeAck
from tools.site_profile import expiry


def sync(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic(path, data, uid=None, *, gid=None, mode=None):
    if path.parent.resolve() != path.parent or path.is_symlink():
        raise ValueError("Percorso non canonico")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            if gid is not None and os.name == "posix":
                os.fchown(out.fileno(), 0, gid)
                os.fchmod(out.fileno(), 0o440)
            if uid is not None:
                os.fchown(out.fileno(), uid, uid)
            if mode is not None:
                os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
        sync(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def save(path, data):
    atomic(path, json.dumps(data, sort_keys=True).encode("ascii"))


def run(*cmd, timeout=180):
    return subprocess.run(cmd, check=True, timeout=timeout, input=b"", capture_output=True).stdout


def guard(path, uid=None):
    if path.resolve(strict=True) != path:
        raise ValueError("Percorso non canonico")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
        raise ValueError("File TLS irregolare")
    if uid is not None and (info.st_uid != uid or info.st_gid != uid or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("Custodia TLS diversa da quella attesa")


def closed_to_issuer(path=Path(__file__).resolve().with_name("issue.py")):
    """The issuer is an unprivileged dynamic user and must be able to read its own program."""
    try:
        return not path.stat().st_mode & 0o004 or any(not p.stat().st_mode & 0o001 for p in path.parents)
    except OSError:
        return True


def relay_position(error):
    """The worker says where it stopped, without values. Never let that line get lost."""
    for line in re.findall(rb"^Posizione runtime\.py \d{1,6} [A-Za-z]{1,40}$", error.stderr or b"", re.M)[-1:]:
        print(line.decode("ascii"), flush=True)


def worker_error(role, allowed, proof):
    if isinstance(proof, dict) and proof.keys() == {"service", "check", "status"}:
        service, check = proof["service"], proof["check"]
        if (isinstance(service, str) and service in allowed and isinstance(check, str)
                and check in flow.TRANSIENT | flow.PERMANENT):
            error = flow.failure(service, check)
            if error.status == proof["status"]:
                return error
    return flow.failure(role, "PROOF")


def worker(state, role, allowed, unit, timeout):
    # The manager holds the installation lock. Never read an earlier failure.
    result = state/"errors/worker.failure"
    result.parent.mkdir(mode=0o700, exist_ok=True)
    result.unlink(missing_ok=True)
    try:
        run("systemctl", "start", unit, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise flow.failure(role, "TIMEOUT") from None
    except subprocess.CalledProcessError:
        if result.exists():
            try:
                details = json.loads(expiry.read(result))
            except (OSError, ValueError):
                raise flow.failure(role, "PROOF") from None
            raise worker_error(role, allowed, details) from None
        raise flow.failure(role, "WORKER") from None


class Internal:
    def __init__(self, state, role, row, inventory, tx):
        self.state, self.role, self.row, self.inv, self.tx = state, role, row, inventory, tx
        self.live = [Path(f["path"]) for f in row["files"]]
        self.uid = row["files"][0]["uid"]
        suffix = "-ca-previous" if tx.get("rollover") else "-previous"
        self.old = [state/(role+suffix+ext) for ext in (".pem", ".key")]
        folder = Path("/var/lib/private")/("ouf-certificati@"+role)/tx["attempt"]
        self.new = [folder/"server.pem", folder/"server.key"]

    def check(self, paths, expired=False):
        for path in paths:
            guard(path, self.uid if paths == self.live else None)
        if hashlib.sha256(expiry.read(Path(self.row["chain"]))).hexdigest() != self.inv["caSha256"]:
            raise ValueError("CA interna diversa")
        return validate(self.row, *paths, expired=expired)

    def issue(self):
        # No probe, destination read or predecessor validation before signing.
        # A crash can leave an expired successful job before its first receipt.
        if self.new[0].exists() and (next(expiry.dates(self.new[0])) <= time.time()
                                     or future(self.new[0], time.time())):
            self.tx["attempt"] = os.urandom(32).hex()
            self.new = [p.parent.parent/self.tx["attempt"]/p.name for p in self.new]
        current = self.stage(self.tx["attempt"], self.new)
        self.tx.update(new=current, hashes=[[], [hashlib.sha256(p.read_bytes()).hexdigest()
                                                 for p in self.new]])

    def capture(self):
        if "old" in self.tx:
            return
        old = None
        if not self.tx.get("initial"):
            old = self.check(self.live, expired=True)
            for src, dst in zip(self.live, self.old):
                atomic(dst, src.read_bytes())
            if self.check(self.old, expired=True) != old:
                raise ValueError("Copia precedente incoerente")
        elif any(p.exists() or p.is_symlink() for p in self.live):
            raise ValueError("Prima emissione su file esistenti")
        if self.tx["new"] == old:
            raise ValueError("Certificato invariato")
        self.tx["old"] = old
        self.tx["hashes"][0] = [hashlib.sha256(p.read_bytes()).hexdigest() for p in self.old] if old else []

    def stage(self, attempt, paths):
        job = dict(role=self.role, attempt=attempt, ca=self.inv["caSha256"],
                   days=self.tx["days"], names=self.row["names"], uri=self.row["uri"], usage=self.row["usage"])
        if "signer" in self.tx:
            job["signer"] = self.tx["signer"]
            ca = self.state/("previous.pem" if self.tx.get("previousSigner") else "successor.pem")
            job["signingPem"] = expiry.read(ca).decode("ascii")
        self.sign(job)
        if "signer" not in self.tx:
            return self.check(paths)
        if hashlib.sha256(expiry.read(ca)).hexdigest() != self.tx["signer"]:
            raise ValueError("Firmatario inatteso")
        for path in paths:
            guard(path)
        return validate(dict(self.row, chain=str(ca)), *paths)

    def sign(self, job):
        save(self.state/(self.role+".job"), job)
        try:
            run("systemctl", "start", "ouf-certificati@"+self.role+".service")
        except subprocess.CalledProcessError:
            if closed_to_issuer():
                print("La cartella del programma non è leggibile da chi emette i certificati", flush=True)
            raise

    def refresh_expired(self, before=None):
        # A long outage can outlive a staged pair. Keep both pre-crash file
        # hashes admissible until replacement of a torn pair has completed.
        if not self.tx.get("new"):
            return False
        end, = expiry.dates(self.new[0], self.tx["new"])
        if end > (time.time() if before is None else before) and not future(self.new[0], time.time()):
            return False
        attempt = os.urandom(32).hex()
        paths = [p.parent.parent/attempt/p.name for p in self.new]
        current = self.stage(attempt, paths)
        hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
        self.tx["hashes"].append(self.tx["hashes"][1])
        self.tx["hashes"][1] = hashes
        self.new = paths
        self.tx.update(attempt=attempt, new=current)
        return True

    def publish(self, returning=False):
        source = self.old if returning else self.new
        expected = self.tx["old" if returning else "new"]
        if self.check(source) != expected:
            raise ValueError("Candidato diverso da quello emesso")
        for i, (src, dst) in enumerate(zip(source, self.live)):
            if self.tx.get("initial") and not dst.exists():
                atomic(dst, src.read_bytes(), self.uid)
                continue
            guard(dst, self.uid)
            current = hashlib.sha256(dst.read_bytes()).hexdigest()
            if current not in [side[i] for side in self.tx["hashes"] if side]:
                raise ValueError("Destinazione modificata")
            if current != self.tx["hashes"][int(not returning)][i]:
                atomic(dst, src.read_bytes(), self.uid)
        if self.check(self.live) != expected:
            raise ValueError("Pubblicazione incompleta")

    def valid_old(self):
        if not self.tx.get("old"):
            return False
        end, = expiry.dates(self.old[0], self.tx["old"])
        return (end > time.time() and not future(self.old[0], time.time())
                and self.check(self.old) == self.tx["old"])

    def probe_path(self):
        path = Path("/usr/libexec/ouf")/("prova-tls-"+self.row["verify"])
        for parent in (path, *path.parents):
            info = parent.lstat()
            if parent.is_symlink() or info.st_uid or info.st_mode & 0o022:
                raise ValueError("Custodia della sonda non valida")
        if not path.is_file() or not os.access(path, os.X_OK):
            raise OSError("Sonda non disponibile")
        return str(path)

    def verify(self, returning=False):
        expected = self.tx["old" if returning else "new"]
        try:
            if self.check(self.live) != expected:
                raise ValueError
        except (OSError, ValueError, subprocess.SubprocessError):
            raise flow.failure(self.role, "CERTIFICATE") from None
        client = self.row["verify"]
        allowed = {flow.service(self.role), client}
        if self.role == "authorization":
            allowed.add("m8")
        if not self.tx.get("initial"):
            unit = self.row["reload"]
            if unit.startswith("ouf-tls@"):
                worker(self.state, self.role, allowed | ({"public"} if self.role == "gateway" else set()),
                       unit, 420)
            else:
                run("systemctl", "try-reload-or-restart", unit, timeout=420)
        # Bind the installed worker response to this invocation and exact DER.
        challenge = os.urandom(16).hex()
        try:
            probe = self.probe_path()
        except (OSError, ValueError):
            raise flow.failure(self.role, "PROBE") from None
        try:
            proof = json.loads(run(probe, self.role, challenge, timeout=330))
        except subprocess.TimeoutExpired:
            raise flow.failure(self.role, "TIMEOUT") from None
        except subprocess.CalledProcessError as error:
            relay_position(error)
            raise flow.failure(self.role, "WORKER") from None
        except (OSError, ValueError):
            raise flow.failure(self.role, "WORKER") from None
        if not isinstance(proof, dict) or proof.pop("challenge", None) != challenge:
            raise flow.failure(self.role, "PROOF")
        if proof == dict(status="waiting"):
            raise flow.failure(self.role, "BUSY")
        if proof == dict(status="rejected"):
            raise NegativeAck
        if proof.get("ok") is not True or proof != dict(client=client, role=self.role, leafSha256=expected, ok=True):
            raise worker_error(self.role, allowed, proof)


class Delegate:
    """The owner is the only writer and resumes its own pending transaction."""
    def __init__(self, state, role, row, inventory, tx):
        self.state, self.tx = state, tx
        self.r3 = row["adapter"] == "r3"
        self.path = expiry.R3 if self.r3 else Path(inventory["storageRoot"])/"state/status.json"

    def issue(self):
        self.tx["started"] = time.time()

    def confirmed(self, receipt):
        return (not self.tx.get("renewCA") or receipt.get("caRenewed") is True
                or receipt.get("caPhase") in ("overlap", "finished"))

    def publish(self, returning=False):
        try:
            last = expiry.fresh(self.path, time.time())
            if (last.get("attempt") == self.tx["attempt"] and last.get("status") in ("RINNOVATO", "OK")
                    and self.confirmed(last)):
                return
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            pass
        unit = "ouf-r3-cert-renewal" if self.r3 else "ouf-certificati-storage"
        job = {k: self.tx[k] for k in ("days", "advance", "attempt", "force")}
        job["retryMinutes"] = self.tx.get("retryMinutes", [15, 30, 60])
        job["renewCA"] = self.tx.get("renewCA", False)
        if not self.r3 and self.tx.get("deferRetirement"):
            job["deferRetirement"] = True
        if "authority" in self.tx:
            job.update(authority=self.tx["authority"], sitePin=self.tx["sitePin"])
        save(self.state/(unit+".job"), job)
        dispatched = time.time()
        try:
            run("systemctl", "start", unit+".service", timeout=7300)
        except (OSError, subprocess.SubprocessError) as error:
            if self.r3:
                raise
            failed = time.time()
            if isinstance(error, subprocess.TimeoutExpired):
                raise flow.StorageError("STORAGE_SERVICE_TIMEOUT", failed) from None
            if not isinstance(error, subprocess.CalledProcessError):
                raise flow.StorageError("STORAGE_SERVICE_START", failed) from None
            # The same attempt id survives retries. A failed start must not
            # inherit the reason written by a previous invocation.
            try:
                receipt = expiry.fresh(self.path, failed)
                if (receipt.get("attempt") == self.tx["attempt"] and receipt.get("status") == "ERRORE"
                        and expiry.instant(receipt["completedAt"]) >= dispatched
                        and common.valid_code(receipt.get("reason"))):
                    raise flow.StorageError(receipt["reason"], failed) from None
            except (OSError, ValueError, KeyError, TypeError):
                pass
            raise flow.StorageError("STORAGE_SERVICE_RECEIPT", failed) from None

    def verify(self, returning=False):
        receipt = expiry.fresh(self.path, time.time())
        if (receipt.get("attempt") != self.tx["attempt"] or receipt["status"] not in ("OK", "RINNOVATO")
                or expiry.instant(receipt["completedAt"]) < self.tx["started"]):
            raise OSError("Verifica delegata da riprendere")
        if not self.confirmed(receipt):
            raise OSError("Cambio autorità non confermato")
        self.tx["result"] = receipt["status"]
        if "caPhase" in receipt:
            self.tx["caPhase"] = receipt["caPhase"]

    def valid_old(self):
        return False  # Return is performed under the owner's lock.
