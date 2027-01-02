"""Private files in a root-owned tree. Journal publication survives process loss."""
import hashlib
import json
import os
from pathlib import Path
import tempfile

from mandate import Held, canonical, need


def trusted(path, *, private=False):
    p = Path(path)
    need(p.is_absolute() and p.resolve(strict=True) == p, "ROOT_PATH_REQUIRED")
    for part in (*reversed(p.parents), p):
        info = part.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, "ROOT_CUSTODY_REQUIRED")
    need(p.is_file() and (not private or not info.st_mode & 0o077), "FILE_CUSTODY_REQUIRED")
    return p


def bound(binding):
    path = trusted(binding["path"])
    need(hashlib.sha256(path.read_bytes()).hexdigest() == binding["sha256"], "BOUND_FILE_DRIFT")
    return path


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value, *, replace=False):
    save_bytes(path, canonical(value), replace=replace)


def save_bytes(path, raw, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink()
            raise
    try:
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)
        sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def read(path):
    return json.loads(trusted(path, private=True).read_bytes())


def begin_plan(directory):
    """Reserve a fresh run under the entrypoint lock without consuming a review."""
    need(not directory.exists(), "PHASE_ALREADY_AUTHORIZED")
    Journal(directory)
    save(directory / "approvals", [])


def consume_approval(directory, phase, index):
    """Called under the entrypoint lock, before dispatching any phase effect."""
    ledger = directory / "approvals"
    existing = directory.exists()
    phases = []
    if existing:
        need(ledger.is_file(), "APPROVAL_JOURNAL_MISSING")
        phases = read(ledger)
        need(isinstance(phases, list) and all(isinstance(item, str) for item in phases)
             and len(set(phases)) == len(phases), "APPROVAL_JOURNAL_INVALID")
    need(phase not in phases, "PHASE_ALREADY_AUTHORIZED")
    need(index == len(phases) + 1, "EXACT_HUMAN_REVIEW_REQUIRED")
    if not existing:
        Journal(directory)
    save(ledger, [*phases, phase], replace=existing)


class Journal:
    def __init__(self, directory, *, guard=None):
        self.path, self.guard = directory, guard
        directory.mkdir(mode=0o700, exist_ok=True)
        sync_dir(directory.parent)

    def resume_verified(self, name, plan, action):
        """Reconcile a claimed effect against the live container or image before dispatch."""
        need(name in ("detach", "create", "start-gate", "load-image") and (self.path / (name + ".claim")).is_file(),
             "EFFECT_OUTCOME_REQUIRES_RECONCILIATION")
        return self._effect(name, plan, action, resume_verified=True)

    def effect(self, name, plan, action):
        return self._effect(name, plan, action, resume_verified=False)

    def _effect(self, name, plan, action, *, resume_verified):
        from mandate import digest
        stamp = digest(plan)
        claim = self.path / (name + ".claim")
        receipt = self.path / (name + ".receipt")
        if receipt.exists():
            row = read(receipt)
            need(read(claim) == plan and row["planSha256"] == stamp, "RECEIPT_PLAN_DRIFT")
            return row["result"]
        if claim.exists():
            need(resume_verified and read(claim) == plan, "EFFECT_OUTCOME_REQUIRES_RECONCILIATION")
        else:
            if self.guard is not None:
                self.guard()
            save(claim, plan)
        try:
            if self.guard is not None:
                self.guard()
            result = action()
        except Exception as error:
            failure = self.path / (name + ".failure")
            if not failure.exists():
                save(failure, {"planSha256": stamp,
                     "reason": str(error) if isinstance(error, Held) else "EFFECT_OUTCOME_UNPROVEN"})
            raise
        save(receipt, {"planSha256": stamp, "result": result})
        return result


def install_cert_renewal(req, review, root, trusted_book):
    import subprocess

    commit = req["commit"]
    book = trusted_book(root / "books" / "seaweedfs-cert-renewal" / commit
                        / "seaweedfs-cert-renewal-install.sh", private=True)
    result = subprocess.run(["/usr/bin/bash", str(book), commit], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=480)
    status = "SEAWEEDFS_CERT_RENEWAL_INSTALLED"
    need(result.returncode == 0 and result.stdout.splitlines()[-1:] == [f"{status} {commit}".encode()],
         "CERT_RENEWAL_INSTALL_UNPROVEN")
    return dict(status=status, commit=commit, digest=req["digest"], review=review)


def complete_policy(root):
    """The shared installation lock protects this check even before the operation lock."""
    cfg = read(root / "profile.json")
    need("contract" not in cfg and not any(root.glob("a2-initial-*"))
         and not any(root.glob("a2-capabilities-*")), "COMPLETE_INSTALLATION_REQUIRED")
    return cfg


def prepare_entry_environment():
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
