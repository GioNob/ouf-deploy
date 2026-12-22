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
    return bound_t2_probe_inputs(path, metadata, site)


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
        self.probe_source, self.probe_inputs = None, None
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

    def invoke(self, path, argv, env, approved, *, deadline=None):
        command = book_command(path, argv)
        options = {"cwd": self.home, "env": env, "stdin": subprocess.DEVNULL,
                   "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, **dispatch_lock_options()}
        if deadline is None and (not approved or self.guard is None):
            return subprocess.run(command, **options, timeout=1200)
        started = time.monotonic()
        remaining = self.guard() if deadline is None else deadline - started
        deadline = started + min(remaining, 1200)
        # Stop the whole book, including its native child, at the deadline.
        # A guarded apply retains its one-shot claim.
        require_book_time(command, deadline, approved)
        with subprocess.Popen(command, **options, start_new_session=True) as process:
            try:
                out, _ = process.communicate(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if approved and remaining <= 1200:
                    raise Held("RUNBOOK_WINDOW_OUTCOME_UNPROVEN") from None
                raise
        return subprocess.CompletedProcess(command, process.returncode, out)

    def adopt(self, version, evidence, archive_head):
        return adopt_book(self, version, evidence, archive_head)

    def call(self, op: str, version: int, approved=None, *, observe_stopped=False, deadline=None):
        need(not (op in ("issue", "upgrade") and quota_transition(self.cfg, version)), "R3_QUOTA_OPERATOR_REQUIRED")
        path = stop_observation_binding(self, op, version, approved, observe_stopped)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LC_ALL": "C"}
        if op in ("start", "stop"):
            env["AZIONE"] = op
        base = self.cfg.get("semanticT2Base")
        t2_generation = legacy_t2_generation(self.cfg, version)
        release = semantic_t2_release(self.cfg, version)
        t2 = release or (base.get("books") if base and t2_generation else None)
        if op in ("issue", "upgrade") and t2:
            env.update(semantic_t2_env(t2), **quota_review(self, op, approved))
        volatile = quota_start(self.cfg, release, version, op) or (base if version == 40 or t2_generation else None)
        if op == "start" and volatile:
            env.update(OUF_R3_D042_RESULT=str(bound(volatile["d042"])),
                       OUF_R3_D042_SHA256=volatile["d042"]["sha256"],
                       OUF_R3_VOLATILE_SOURCE=volatile["volatileSource"])
        if op == "probe":
            for key in ("C_R3_INPUTS", "C_R3_INPUTS_SHA256", "C_INSTALLATION_PROFILE",
                        "C_INSTALLATION_PROFILE_SHA256"):
                env[key] = self.cfg["probe"][key]
            # Each selected release owns the inputs used for its probe.
            inputs = selected_probe_inputs(self, version, t2, release)
            need(self.probe_source is None or inputs, "C_R3_ISSUANCE_UNPROVEN")
            env.update(inputs)
            env["C_PROBE_STATE"] = str(self.home / f".ouf-c-probe-v{version}-state")
        need(approved is None or hex64(approved), "RUNBOOK_DIGEST")
        argv = ["apply", approved] if approved else ["plan"]
        result = self.invoke(path, argv, env, approved, **observation_timing(approved, deadline))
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
        success = (result.returncode == 0 and row.get("status") == (SUCCESS[op] if approved else "PLAN_READY")
                   and hex64(row["planSha256"]) and (not approved or row["planSha256"] == approved))
        require_book_result(success or stopped_observation(observe_stopped, result.returncode, row), result, row, deadline)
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
        until = time.monotonic() + renewal_wait_seconds(self.cfg)
        while time.monotonic() < until:
            # The coordinator publishes by atomic replacement. Read the stamp
            # and the authorization from the same file, including across rename.
            with trusted(path, private=True).open("rb") as stream:
                current = os.fstat(stream.fileno())
                if (current.st_ino, current.st_mtime_ns) != (previous.st_ino, previous.st_mtime_ns):
                    lease = json.load(stream)
                    if lease_ready(lease):
                        return
            time.sleep(.1)
        # A quiet but still-authorized lease did not previously prevent the
        # initial, digest-checked stop (including cleanup after a failed start).
        if not required:
            lease = read(path)
            if lease_ready(lease):
                return
        need(False, "RENEWAL_TIMEOUT")


class RenewalCollision(Exception):
    pass


def stop(books, version, approved, record):
    # The approved scope stays fixed across attempts. The first call uses the
    # original digest after aligning with a lease publication.
    approved_scope = stop_scope(approved)
    books.wait_renewal(required=False)

    current, submitted = approved, set()
    for attempt in range(3):
        if attempt:
            # The journal can still be updating after the first apply declines.
            # Take a ready snapshot before comparing the approved scope.
            current = replan_stop(
                books,
                approved_scope,
                observe=lambda deadline: books.call("stop", version, deadline=deadline),
                acceptable=lambda row: stop_retry_ready(row, submitted),
            )
            # Keep each admitted digest in the effect journal.
            record(attempt, current)
        # Submit the exact plan while its lease observation is fresh.
        # Keep each submitted digest out of later retries.
        submitted.add(current["planSha256"])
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
            and retryable_stop_reason(row) and row.get("doNotRerunApply") is False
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


def semantic_t2_env(books):
    return {**quota_environment(books), "OUF_R3_T2_DELIVERY": books["delivery"],
            "OUF_R3_T2_PYTHON": str(bound(books["python"])),
            "OUF_R3_T2_PYTHON_SHA256": books["python"]["sha256"],
            "OUF_R3_T2_SITE": str(bound(books["site"])),
            "OUF_R3_T2_SITE_SHA256": books["site"]["sha256"]}


def adopt_book(self, version, evidence, archive_head):
    books = self.cfg.get("semanticT2Base", {}).get("releases", {}).get(str(version))
    need(books, "ADOPTION_RELEASE_BOOK_REQUIRED")
    path = self.binding("issue", version + 1)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LC_ALL": "C",
           **semantic_t2_env(books)}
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

def semantic_t2_release(cfg, version):
    releases = cfg.get("semanticT2Base", {}).get("releases", {})
    matches = [books for origin, books in releases.items() if owns_t2_sequence(cfg, origin, version)]
    need(len(matches) <= 1, "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED")
    return matches[0] if matches else None


def bound_t2_probe_inputs(path, metadata, site):
    digest = issued_inputs_sha256(path)
    if site:
        need(metadata["siteSha256"] == site["sha256"] and metadata["inputsSha256"] == digest,
             "C_R3_ISSUANCE_UNPROVEN")
    return {"C_R3_INPUTS": path, "C_R3_INPUTS_SHA256": digest}


def legacy_t2_generation(cfg, version):
    registered = cfg.get("runbooks", {})
    return version == 41 or (version == 42 and ("issue-42" in registered or "start-43" not in registered))


def selected_probe_inputs(books, version, t2, release):
    root = books.cfg["installRoot"]
    if books.probe_inputs:
        location = bound(books.probe_inputs)
        return {"C_R3_INPUTS": str(location), "C_R3_INPUTS_SHA256": books.probe_inputs["sha256"]}
    if release:
        site = read(bound(release["site"]))
        return release_probe_inputs(books.cfg, Path(site["custody"]), root, version, release["site"])
    read_inputs = semantic_t2_probe_inputs if t2 and books.probe_source else issued_probe_inputs
    return read_inputs(books.probe_source or books.home, root, version)


STOP_PLAN_METADATA = ("outputDirectory", "planSha256")
STOP_LEASE_RENEWAL_FIELDS = ("epoch", "leaseEpoch", "expiresAt", "leaseExpiresAt", "renewal", "renewalObservation")
STOP_SUPERVISOR_VOLATILE_FIELDS = ("activationsLastHour",)
STOP_SUPERVISOR_RENEWAL_REASONS = {"RECOVERED", "RENEWAL_RETRY_PENDING", "RENEWED"}
# Keep complete signed head, candidate (CID, live epoch, image when present,
# Docker generation), table and supervisor bindings. Future fields also bind
# by default, including anything added outside the renewal fields below.
STOP_OBSERVATION_BINDINGS = ("authorization", "configurationSha256", "candidates", "tables", "supervisor")
RENEWAL_OBSERVATION_REASONS = {"C_R3_PRECONDITIONS_UNSATISFIED",
                               "C_R3_G3_PUBLICATION_CHANGED", "G3_JOURNAL_DENIED"}


def renewal_wait_seconds(cfg):
    seconds = cfg.get("r3RenewalWaitSeconds", 15)
    need(type(seconds) is int and 1 <= seconds <= 60, "R3_RENEWAL_WAIT_PROFILE")
    return seconds


def lease_ready(lease):
    return lease["state"] == "LEASE_READY" and lease["leaseAuthorized"] is True


def stop_observation_scope(observation):
    stable = {key: observation[key] for key in STOP_OBSERVATION_BINDINGS if key in observation}
    stable.update({key: value for key, value in observation.items() if key != "lease" and key not in stable})
    lease = observation["lease"]
    stable["lease"] = {key: value for key, value in lease.items() if key not in STOP_LEASE_RENEWAL_FIELDS}
    # Legacy and G3 writers use different authorization bits during the
    # pending publication. A quiesced, blocked, or invalid lease still binds.
    if lease["state"] == "LEASE_UPDATING" and type(lease["leaseAuthorized"]) is bool:
        stable["lease"].update(state="LEASE_READY", leaseAuthorized=True)
    if "supervisor" in stable:
        supervisor = {key: value for key, value in stable["supervisor"].items()
                      if key not in STOP_SUPERVISOR_VOLATILE_FIELDS}
        if supervisor.get("state") == "ACTIVE" and supervisor.get("reason") in STOP_SUPERVISOR_RENEWAL_REASONS:
            supervisor["reason"] = "LEASE_RENEWAL"
        stable["supervisor"] = supervisor
    return stable


def stop_scope(row):
    return canonical({
        key: stop_observation_scope(value) if key in ("observation", "lastObservation") else value
        for key, value in row.items() if key not in STOP_PLAN_METADATA
    })


def origin_preflight(cfg, observe, *, acceptable=None, code="R3_ORIGIN_NOT_OPERATING"):
    path, seconds = cfg["leaseJournal"], observation_seconds(cfg)
    end = time.monotonic() + renewal_wait_seconds(cfg)
    last_renewal_error = None
    while True:
        lease = read(path)
        if (started := time.monotonic()) >= end:
            break
        if lease_ready(lease):
            try:
                observation = observe(started + seconds)
            except subprocess.TimeoutExpired:
                raise Held(code) from None
            except Held as error:
                if str(error) not in RENEWAL_OBSERVATION_REASONS:
                    raise
                last_renewal_error = error
                if time.monotonic() >= end:
                    break
                # G3 can republish the same READY document before this readback.
                try:
                    lease = read(path)
                except (OSError, ValueError, Held):
                    raise error from None
            else:
                if time.monotonic() >= started + seconds:
                    raise Held(code)
                lease = read(path)
                # Read back the live lease even after the renewal wait expires.
                ready = lease_ready(lease)
                if ready and (acceptable is None or acceptable(observation)):
                    return observation
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        need(lease["state"] in ("LEASE_UPDATING", "LEASE_READY"), code)
        time.sleep(min(.1, remaining))
        if time.monotonic() >= end:
            break
    raise last_renewal_error or Held(code)


def stop_retry_ready(row, submitted):
    return row["planSha256"] not in submitted and lease_ready(row["observation"]["lease"])


def replan_stop(books, approved_scope, observe, acceptable):
    try:
        current = origin_preflight(books.cfg, observe, acceptable=acceptable, code="RENEWAL_TIMEOUT")
    except Held as error:
        if str(error) == "R3_HEAD_DRIFT":
            raise Held("STOP_REQUIRES_NEW_REVIEW") from error
        raise
    need(stop_scope(current) == approved_scope, "STOP_REQUIRES_NEW_REVIEW")
    return current


def retryable_stop_reason(row):
    return (row.get("reason") == "R3_PLAN_DIGEST_CHANGED"
            or (row.get("reason") == "R3_HEAD_DRIFT" and row.get("action") == "stop"
                and all(type(row.get(key)) is int and row[key] == 0 for key in
                        ("dockerStartRequests", "dockerUpdateRequests", "dockerRestartRequests"))))


def observation_timing(approved, deadline):
    need(deadline is None or approved is None, "RUNBOOK_OBSERVATION_SCOPE")
    return {"deadline": deadline} if deadline is not None else {}


def require_book_time(command, deadline, approved):
    if time.monotonic() >= deadline:
        need(not approved, "R3_WINDOW_CLOSED")
        raise subprocess.TimeoutExpired(command, 0)


def require_book_result(success, result, row, deadline):
    if deadline is not None and result.returncode == 1 and row.get("status") == "HELD":
        reason = row.get("reason")
        if isinstance(reason, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{1,95}", reason):
            raise Held(reason)
    need(success, "RUNBOOK_HELD")


def owns_t2_sequence(cfg, origin, version):
    offset = version - int(origin)
    return offset == 1 or (offset == 2 and f"retiredReturn{version}" not in cfg.get("semanticT2Base", {}))


def release_probe_inputs(cfg, custody, root, version, site):
    retirement = cfg["semanticT2Base"].get(f"retiredReturn{version + 1}")
    if retirement:
        metadata = bound(retirement["metadata"])
        need(metadata == custody / f"semantic-t2-{version}" / "metadata.json", "C_R3_ISSUANCE_UNPROVEN")
    inputs = semantic_t2_probe_inputs(custody, root, version, site=site)
    if retirement:
        need(retirement["inputs"] == {"path": inputs["C_R3_INPUTS"],
                                     "sha256": inputs["C_R3_INPUTS_SHA256"]}, "C_R3_ISSUANCE_UNPROVEN")
    return inputs


def observation_seconds(cfg):
    seconds = cfg.get("r3ObservationSeconds", 180)
    need(type(seconds) is int and 30 <= seconds <= 600, "R3_OBSERVATION_PROFILE")
    return seconds


def quota_environment(books):
    pair = books.get("quotaPair")
    return {"OUF_R3_T2_QUOTA": canonical(pair).decode("ascii")} if pair else {}


def quota_start(cfg, release, version, op):
    """Use the D-042 comparison for the selected cohort, including a retained return."""
    if op != "start" or not release or "quotaPair" not in release:
        return release
    site = read(bound(release["site"]))
    pins = release_probe_inputs(cfg, Path(site["custody"]), cfg["installRoot"], version, release["site"])
    index = read(bound({"path": pins["C_R3_INPUTS"], "sha256": pins["C_R3_INPUTS_SHA256"]}))
    files = index["files"]
    need("quotaMigration" in files, "R3_QUOTA_MIGRATION_REQUIRED")
    proof = read(bound(files["rootfs"]))
    head = read(Path(cfg["installRoot"]) / "authorization" / f"{version}.json")
    need(head["sequence"] == version and proof["rule"] == "D-042"
         and head["acceptanceSha256"] == files["acceptance"]["sha256"]
         and all(proof["roles"][role]["containerId"] == row["containerId"]
                 for role, row in head["roles"].items()), "R3_QUOTA_D042_DRIFT")
    return dict(release, d042=files["rootfs"])


def quota_review(books, op, approved):
    if op == "issue" and not approved and getattr(books, "quota_review", None):
        # Autostart belongs to the A2 plan only. Keep the sealed T2 input unchanged.
        review = {key: books.quota_review[key] for key in ("inputsSha256", "pending")}
        return {"OUF_R3_T2_QUOTA_REVIEW": canonical(review).decode("ascii")}
    return {}


def quota_effect(self, op, version, effect):
    release = semantic_t2_release(self.cfg, version)
    need(release and "quotaPair" in release, "R3_QUOTA_PAIR_DRIFT")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LC_ALL": "C",
           **semantic_t2_env(release), "OUF_R3_T2_QUOTA_EFFECT": effect}
    result = self.invoke(self.binding(op, version), ["plan"], env, None)
    try:
        row = json.loads(result.stdout.splitlines()[-1])
    except (ValueError, IndexError):
        raise Held("R3_QUOTA_RESULT_DRIFT") from None
    if effect == "readback":
        save(self.home / ("quota-observation-" + uuid.uuid4().hex), row)
    require_book_result(result.returncode == 0, result, row, True)
    return row


AUTOSTART_UNIT = Path("/etc/systemd/system/ouf-semantic-r3-autostart.service")
AUTOSTART_ROOT = Path("/etc/ouf/semantic-provider-r3-autostart")


def autostart_link(path):
    return os.readlink(path)


def autostart_absent(unit, root):
    # Directory entries include dangling symlinks. Never interpret a failed
    # read, a retained generation or an orphan enable link as absence.
    for parent in (unit.parent, root.parent):
        need(parent.resolve(strict=True) == parent, "R3_AUTOSTART_PATH_DRIFT")
    units = os.listdir(unit.parent)
    need(not any(name.startswith(unit.name) and name != unit.name for name in units), "R3_AUTOSTART_UNIT_DRIFT")
    wants = unit.parent / "multi-user.target.wants"
    if unit.name in units:
        need(not wants.is_symlink() and autostart_link(wants / unit.name) in (str(unit), f"../{unit.name}"),
             "R3_AUTOSTART_LINK_DRIFT")
        return False
    need(not any(name.startswith(root.name) for name in os.listdir(root.parent)),
         "R3_AUTOSTART_TREE_DRIFT")
    if wants.name in units:
        need(not wants.is_symlink() and unit.name not in os.listdir(wants), "R3_AUTOSTART_LINK_DRIFT")
    return True


def quota_start_sources(books, version, sources):
    required = {"tools/semantic_provider_routes/quota_migration.py", "tools/semantic_provider_r3/operate.py"}
    operate = "INSTALL_R3_OPERATE_WITH_QUOTA_PAIR"
    boot = "INSTALL_R3_AUTOSTART_WITH_QUOTA_PAIR"
    need(type(sources) is dict and sources.keys() == required and all(map(hex64, sources.values())), operate)
    for sequence in (version, version + 1):
        try:
            raw = books.binding("start", sequence).read_bytes()
            for name, stamp in sources.items():
                pattern = rb"^  fetch " + re.escape(name.encode()) + rb" (\S+)$"
                need(re.findall(pattern, raw, re.M) == [stamp.encode()], operate)
        except (OSError, Held):
            raise Held(operate) from None
    try:
        root, unit = AUTOSTART_ROOT, AUTOSTART_UNIT
        if autostart_absent(unit, root):
            return "ABSENT"
        raw = trusted(unit).read_bytes()
        commands = re.findall(rb"^ExecStart=(.+)$", raw, re.M)
        entry = root / "source/scripts/autostart-semantic-provider-r3.py"
        config = root / "config.json"
        expected = f"/usr/bin/python3.13 -I -B {entry.as_posix()} --config {config.as_posix()}"
        need(commands == [expected.encode()], boot)
        receipt = read(root / "installation-result.json")
        pins = receipt["installedSha256"]
        need(receipt["status"] == "R3_AUTOSTART_INSTALLED_ENABLED"
             and pins[str(unit)] == hashlib.sha256(raw).hexdigest()
             and str(config) in pins and str(entry) in pins, boot)
        for name, stamp in sources.items():
            need(pins[str(root / "source" / name)] == stamp, boot)
        for name, stamp in pins.items():
            if name != str(unit):
                need(name == str(config) or Path(name).is_relative_to(root / "source"), boot)
                bound({"path": name, "sha256": stamp})
        return "INSTALLED"
    except (OSError, Held, ValueError, KeyError, TypeError, RuntimeError):
        raise Held(boot) from None


def quota_preflight(self, version):
    row = quota_effect(self, "issue", version, "preflight")
    need(row["status"] == "QUOTA_PREFLIGHT_READY" and hex64(row["inputsSha256"]),
         "R3_QUOTA_PREFLIGHT_DRIFT")
    state = quota_start_sources(self, version, row.get("startSources"))
    return {"inputsSha256": row["inputsSha256"], "pending": row["pending"], "autostart": state}


def quota_readback(self, version):
    return quota_effect(self, "upgrade", version, "readback")
