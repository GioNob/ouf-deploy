"""Invoke only the reviewed runbook for a protocol role, with a private HOME."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time
import uuid

from mandate import Held, canonical, hex64, need
from store import bound, read, save, trusted

SUCCESS = {"stop": "SEMANTIC_PROVIDER_R3_STOPPED", "start": "SEMANTIC_PROVIDER_R3_STARTED",
           "issue": "SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED",
           "upgrade": "SEMANTIC_PROVIDER_R3_UPGRADED_WAITING", "probe": "C_PROBE_PASSED"}


def quota_transition(cfg, version):
    return "r3QuotaBooks" in cfg and version in (43, 44)


def issued_probe_inputs(home, install_root, version):
    """Mirror the C probe's issuance pointer when supplying explicit inputs."""
    pointer = home / f".ouf-r3-v{version}-state"
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    try:
        fd = os.open(pointer, flags)
    except FileNotFoundError:
        return {}
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size <= 512, "C_R3_ISSUANCE_UNPROVEN")
        raw = os.read(fd, 513)
        need(len(raw) == info.st_size, "C_R3_ISSUANCE_UNPROVEN")
    finally:
        os.close(fd)
    match = re.fullmatch(rb"(/etc/ouf/deploy-snapshots/semantic-provider-r3-source\.[A-Za-z0-9]{8}) ([0-9]{1,20})\n?", raw)
    need(match, "C_R3_ISSUANCE_UNPROVEN")
    head = read(Path(install_root) / "authorization" / f"{version}.json")
    need(head["sequence"] == version and head["issuedAt"] == int(match[2]), "C_R3_ISSUANCE_UNPROVEN")
    path = match[1].decode("ascii") + "/inputs.json"
    return {"C_R3_INPUTS": path, "C_R3_INPUTS_SHA256": issued_inputs_sha256(path)}


def semantic_t2_probe_inputs(home, install_root, version, *, site=None):
    work = home / f"semantic-t2-{version}"
    metadata = read(work / "metadata.json")
    head = read(Path(install_root) / "authorization" / f"{version}.json")
    need(head["sequence"] == version and metadata["issuedAt"] == head["issuedAt"],
         "C_R3_ISSUANCE_UNPROVEN")
    path = str(work / "inputs.json")
    digest = issued_inputs_sha256(path)
    if site:
        need(metadata["siteSha256"] == site["sha256"] and metadata["inputsSha256"] == digest,
             "C_R3_ISSUANCE_UNPROVEN")
    return {"C_R3_INPUTS": path, "C_R3_INPUTS_SHA256": digest}


def semantic_t2_release(cfg, version):
    releases = cfg.get("semanticT2Base", {}).get("releases", {})
    matches = [books for origin, books in releases.items() if version - int(origin) in (1, 2)]
    need(len(matches) <= 1, "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED")
    return matches[0] if matches else None


def issued_inputs_sha256(path):
    path = Path(path)
    for parent in path.parents:
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
             and not info.st_mode & 0o022, "C_R3_INPUTS_UNPROVEN")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
             and 0 < info.st_size <= 131072, "C_R3_INPUTS_UNPROVEN")
        raw = os.read(fd, 131073)

        def identity(s):
            return (s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_nlink,
                    s.st_size, s.st_mtime_ns, s.st_ctime_ns)

        need(len(raw) == info.st_size and identity(info) == identity(os.fstat(fd)) == identity(path.lstat()),
             "C_R3_INPUTS_UNPROVEN")
    finally:
        os.close(fd)
    return hashlib.sha256(raw).hexdigest()


class Books:
    def __init__(self, cfg, home, *, guard=None):
        self.cfg, self.home = cfg, home
        self.probe_source = None
        self.probe_inputs = None
        self.guard = guard

    def binding(self, op, version):
        need(op in SUCCESS and type(version) is int and version >= 27, "UNKNOWN_OPERATION")
        need(f"{op}-{version}" in self.cfg["runbooks"], "RUNBOOK_BINDING_REQUIRED")
        binding = self.cfg["runbooks"][f"{op}-{version}"]
        path = bound(binding)
        pin = binding["sourceCommit"]
        need(re.fullmatch("[0-9a-f]{40}", pin) and pin != "0"*40
             and re.findall(rb"^C=([0-9a-f]{40})$", path.read_bytes(), re.M) == [pin.encode()],
             "RUNBOOK_COMMIT_DRIFT")
        return path

    def invoke(self, path, argv, env, approved):
        command = book_command(path, argv)
        options = {"cwd": self.home, "env": env, "stdin": subprocess.DEVNULL,
                   "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, **dispatch_lock_options()}
        if not approved or self.guard is None:
            return subprocess.run(command, **options, timeout=1200)
        started = time.monotonic()
        remaining = self.guard()
        deadline = started + min(remaining, 1200)
        # The reviewed shell may perform multiple effects. Stop its process
        # group at the window boundary and retain the one-shot claim.
        need(time.monotonic() < deadline, "R3_WINDOW_CLOSED")
        with subprocess.Popen(command, **options, start_new_session=True) as process:
            try:
                out, _ = process.communicate(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if remaining <= 1200:
                    raise Held("RUNBOOK_WINDOW_OUTCOME_UNPROVEN") from None
                raise
        return subprocess.CompletedProcess(command, process.returncode, out)

    def semantic_t2_env(self, books):
        return {"OUF_R3_T2_DELIVERY": books["delivery"],
                "OUF_R3_T2_PYTHON": str(bound(books["python"])),
                "OUF_R3_T2_PYTHON_SHA256": books["python"]["sha256"],
                "OUF_R3_T2_SITE": str(bound(books["site"])),
                "OUF_R3_T2_SITE_SHA256": books["site"]["sha256"]}

    def adopt(self, version, evidence, archive_head):
        books = self.cfg.get("semanticT2Base", {}).get("releases", {}).get(str(version))
        need(books, "ADOPTION_RELEASE_BOOK_REQUIRED")
        path = self.binding("issue", version + 1)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LC_ALL": "C",
               **self.semantic_t2_env(books)}
        args = ["adopt-plan", str(evidence["path"]), evidence["sha256"], archive_head]
        result = self.invoke(path, args, env, None)
        try:
            row = json.loads(result.stdout)
        except ValueError:
            raise Held("ADOPTION_BOOK_UNPROVEN") from None
        if result.returncode:
            reason = row.get("reason", "")
            code = reason if re.fullmatch(r"[A-Z0-9_]{1,100}", reason) else "ADOPTION_BOOK_UNPROVEN"
            raise Held(code)
        need(row["status"] == "SEMANTIC_T2_ADOPTION_VERIFIED", "ADOPTION_BOOK_UNPROVEN")
        return row

    def call(self, op, version, approved=None, *, observe_stopped=False):
        # A2's Semantic pipeline has a plan/apply digest protocol. D-107 uses
        # the root operator controller with its own migration and window inputs.
        need(op not in ("issue", "upgrade") or not quota_transition(self.cfg, version),
             "R3_QUOTA_OPERATOR_REQUIRED")
        path = stop_observation_binding(self, op, version, approved, observe_stopped)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LC_ALL": "C"}
        if op in ("start", "stop"):
            env["AZIONE"] = op
        registered = self.cfg.get("runbooks", {})
        t2_generation = version == 41 or (version == 42 and (
            "issue-42" in registered or "start-43" not in registered))
        t2 = self.cfg.get("semanticT2Base", {}).get("books") if t2_generation else None
        release = semantic_t2_release(self.cfg, version)
        if release:
            t2 = release
        if t2 and op in ("issue", "upgrade"):
            env.update(self.semantic_t2_env(t2))
        volatile = release or (self.cfg.get("semanticT2Base") if version == 40
                               or t2_generation else None)
        if op == "start" and volatile:
            env.update(OUF_R3_D042_RESULT=str(bound(volatile["d042"])),
                       OUF_R3_D042_SHA256=volatile["d042"]["sha256"],
                       OUF_R3_VOLATILE_SOURCE=volatile["volatileSource"])
        if op == "probe":
            for key in ("C_R3_INPUTS", "C_R3_INPUTS_SHA256", "C_INSTALLATION_PROFILE",
                        "C_INSTALLATION_PROFILE_SHA256"):
                env[key] = self.cfg["probe"][key]
            if self.probe_inputs:
                location = bound(self.probe_inputs)
                inputs = {"C_R3_INPUTS": str(location),
                          "C_R3_INPUTS_SHA256": self.probe_inputs["sha256"]}
            elif release:
                site = read(bound(release["site"]))
                inputs = semantic_t2_probe_inputs(Path(site["custody"]), self.cfg["installRoot"],
                                                 version, site=release["site"])
            else:
                read_inputs = (semantic_t2_probe_inputs if t2 and self.probe_source
                               else issued_probe_inputs)
                inputs = read_inputs(self.probe_source or self.home,
                                     self.cfg["installRoot"], version)
            need(self.probe_source is None or inputs, "C_R3_ISSUANCE_UNPROVEN")
            env.update(inputs)
            env["C_PROBE_STATE"] = str(self.home / f".ouf-c-probe-v{version}-state")
        need(approved is None or hex64(approved), "RUNBOOK_DIGEST")
        argv = ["apply", approved] if approved else ["plan"]
        result = self.invoke(path, argv, env, approved)
        # Legacy wrappers write delivery diagnostics before their final canonical JSON line.
        try:
            row = json.loads(result.stdout.splitlines()[-1])
        except (ValueError, IndexError):
            row = {}
        evidence = {"operation": op, "version": version, "mode": argv[0], "approved": approved,
                    "returncode": result.returncode, "stdoutSha256": hashlib.sha256(result.stdout).hexdigest(),
                    "result": row}
        save(self.home / ("book-" + uuid.uuid4().hex), evidence)
        # Persist the invocation above before treating its collision as no effect.
        if (op == "stop" and approved
                and stop_digest_changed(result.returncode, row)):
            raise RenewalCollision()
        if (op == "issue" and approved and result.returncode == 1 and row.get("status") == "HELD"
                and row.get("reason") == "PLAN_DIGEST_MISMATCH" and row.get("phase") == "PREFLIGHT"
                and row.get("doNotRerunApply") is False and row.get("signingAttempted") is False
                and row.get("privateKeysRead") == row.get("signaturesIssued") == 0 and row.get("writtenFiles") == []):
            save(self.home / "issue-no-effect", {"plan": approved, "result": row})
            raise Held("ISSUANCE_REQUIRES_NEW_REVIEW")
        need((result.returncode == 0 and row.get("status") == (SUCCESS[op] if approved else "PLAN_READY")
              and hex64(row["planSha256"]) and (not approved or row["planSha256"] == approved))
             or stopped_observation(observe_stopped, result.returncode, row), "RUNBOOK_HELD")
        if op in ("stop", "start") and result.returncode == 0:
            obs = row["lastObservation"]
            need(obs["authorization"]["sequence"] == version and obs["authorization"]["decision"] == "OPERATE",
                 "R3_HEAD_DRIFT")
        if op == "probe" and approved is None:
            need(row["observation"]["r3"]["authorization"]["sequence"] == version, "R3_HEAD_DRIFT")
        if op == "issue" and approved:
            need(row["sequence"] == version and row["signaturesIssued"] == 1
                 and row["decision"] == "OPERATE", "SIGNATURE_READBACK")
        return row

    def wait_renewal(self, *, required=True):
        path = trusted(self.cfg["leaseJournal"], private=True)
        previous = path.stat()
        until = time.monotonic() + 15
        while time.monotonic() < until:
            # The coordinator publishes by atomic replacement. Read the stamp
            # and the authorization from the same file, including across rename.
            with trusted(path, private=True).open("rb") as stream:
                current = os.fstat(stream.fileno())
                if (current.st_ino, current.st_mtime_ns) != (previous.st_ino, previous.st_mtime_ns):
                    lease = json.load(stream)
                    if lease["state"] == "LEASE_READY" and lease["leaseAuthorized"] is True:
                        return
            time.sleep(.1)
        # A quiet but still-authorized lease did not previously prevent the
        # initial, digest-checked stop (including cleanup after a failed start).
        if not required:
            lease = read(path)
            if lease["state"] == "LEASE_READY" and lease["leaseAuthorized"] is True:
                return
        need(False, "RENEWAL_TIMEOUT")


class RenewalCollision(Exception):
    pass


def stop(books, version, approved, record):
    # operate.observe projects the lease to state/leaseAuthorized. Candidate and
    # supervisor epochs identify live generations (including the Semantic peer).
    def scope(row):
        return canonical({k: v for k, v in row.items() if k not in ("outputDirectory", "planSha256")})

    current = approved
    for attempt in range(3):
        if attempt:
            # A collision can arrive while the coordinator is still updating.
            books.wait_renewal()
            try:
                current = books.call("stop", version)
            except Held as error:
                if str(error) == "R3_HEAD_DRIFT":
                    raise Held("STOP_REQUIRES_NEW_REVIEW") from error
                raise
            need(scope(current) == scope(approved), "STOP_REQUIRES_NEW_REVIEW")
            record(attempt, current)
        # Planning can take longer than a renewal period. Align the apply itself
        # with a fresh LEASE_READY publication, after any delivery and journaling.
        books.wait_renewal(required=attempt > 0)
        try:
            return books.call("stop", version, current["planSha256"])
        except RenewalCollision:
            need(attempt < 2, "STOP_RETRY_LIMIT")


def stop_observation_binding(books, op, version, approved, observe_stopped):
    need(not observe_stopped or (op == "stop" and approved is None), "STOP_OBSERVATION_SCOPE")
    return books.binding(op, version)


def stopped_observation(observe_stopped, returncode, row):
    # operate authenticates lastObservation before its stop precondition refuses the plan.
    return (observe_stopped and returncode == 1 and row.get("status") == "HELD"
            and row.get("reason") == "R3_STOP_NO_RUNNING_CANDIDATE" and row.get("action") == "stop"
            and row.get("dockerStopRequests") == 0 and row.get("doNotRerunApply") is False)


def stop_quiesced(books, version, proposal):
    need(proposal["observation"]["lease"] == {"state": "QUIESCED", "leaseAuthorized": False},
         "PARTIAL_STOP_LEASE_DRIFT")
    try:
        # The pinned operate apply re-observes the exact digest before submitting Docker stop.
        return books.call("stop", version, proposal["planSha256"])
    except RenewalCollision:
        raise Held("STOP_REQUIRES_NEW_REVIEW") from None


def stop_digest_changed(returncode, row):
    requests = row.get("dockerStopRequests")
    return (returncode == 1 and row.get("status") == "HELD"
            and row.get("reason") == "R3_PLAN_DIGEST_CHANGED" and row.get("doNotRerunApply") is False
            and row.get("outputCreated", False) is False and type(requests) is int and requests == 0)


def dispatch_lock_options():
    from r3_namespace_recovery import dispatch_lock_options as inherited_lock

    return inherited_lock()


def book_command(path, argv):
    if dispatch_lock_options():
        # Keep a process holding the inherited descriptor while the book
        # waits for commands such as sudo that close nonstandard descriptors.
        return ["/bin/bash", "-c", '/bin/bash "$@"; exit $?', "ouf-a2-book", str(path), *argv]
    return ["/bin/bash", str(path), *argv]
