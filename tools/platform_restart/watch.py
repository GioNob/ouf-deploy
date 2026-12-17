"""One recovery pass over the platform profile. A systemd timer repeats it (D-155)."""
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid

from . import identity
from .controller import Controller, java_gate, persist
from .docker import Docker
from .profile import HEX, Held, canonical, custody, require, sha, unique

FIRST_DELAY = 30       # Retry delays double from here
MAX_DELAY = 900        # up to here, without ever giving up.
SETTLED = 900          # Uptime that closes an episode and resets its delays.
REPORT_AFTER = 300     # Age of an episode that deserves an incident.
REPORT_RELEASE = 3600  # A release may legitimately wait for its approval.
EXIT_GRACE = 10        # A docker restart in progress belongs to its caller.
GATE_GRACE = 60        # So does a gate whose caller is about to open it.
START_BUDGET = 60
MAINTENANCE_LIMIT = 86400
STATE = "watch-state.json"
MAINTENANCE = "watch-maintenance.json"
FRAME = ('[{{json .Id}},{{json .Name}},{{json .State.Status}},{{json .State.StartedAt}},'
         '{{json .State.FinishedAt}},{{json .State.Pid}},{{json .State.ExitCode}},{{json .State.OOMKilled}}]')
FIELDS = ("cid", "name", "status", "startedAt", "finishedAt", "pid", "exitCode", "oomKilled")


def epoch(text):
    return datetime.fromisoformat(text).timestamp()


def age(text, now):
    """A date in the future means that the clock moved back: never wait for it."""
    elapsed = now - epoch(text)
    return elapsed if elapsed >= 0 else math.inf


def delay(failures):
    return min(MAX_DELAY, FIRST_DELAY * 2 ** min(failures - 1, 10))


def load(path):
    """An absent or damaged private file equals an empty one: recovery must not depend on it."""
    try:
        value = json.loads(path.read_bytes(), object_pairs_hook=unique)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, RecursionError, Held):
        return {}


def replace(directory, filename, value):
    temporary = f".{filename}.{uuid.uuid4().hex}"
    try:
        persist(directory, temporary, value)
        os.replace(Path(directory) / temporary, Path(directory) / filename)
    finally:
        (Path(directory) / temporary).unlink(missing_ok=True)


def at_gate(pid, entrypoint):
    """The shell of the gate is still PID 1. Opening it requires the complete verification."""
    try:
        argv = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    return argv[:len(entrypoint)] == [os.fsencode(arg) for arg in entrypoint]


def declare(directory, minutes, now):
    require(type(minutes) is int and 1 <= minutes <= MAINTENANCE_LIMIT // 60, "MAINTENANCE_DURATION_INVALID")
    replace(directory, MAINTENANCE, dict(schema="ouf.platform-maintenance.v1", declaredAt=now,
                                         until=now + minutes * 60))


def maintenance(directory, now, booted):
    """A declaration expires by itself. A governed stop lasts until a start or a reboot."""
    until = load(Path(directory) / MAINTENANCE).get("until")
    if type(until) in (int, float) and now < until <= now + MAINTENANCE_LIMIT:
        return "DECLARED"
    recent = []
    for path in Path(directory).iterdir():
        if path.suffix == ".json" and path.name.startswith(("apply-", "boot-")):
            modified = path.stat().st_mtime
            if modified > max(booted, now - MAINTENANCE_LIMIT):
                recent.append((modified, path))
    for _, path in sorted(recent, reverse=True):
        report = load(path)
        if report.get("events"):  # A denied operation leaves the platform as it was.
            return "GOVERNED_STOP" if report.get("action") == "stop" else None
    return None


class LocalDocker(Docker):
    """Accept the updated binary of the system: a fixed digest would end every recovery."""
    def verify(self):
        custody(self.cfg["docker"]["path"])
        custody(self.cfg["dockerSocket"], stat.S_ISSOCK)


# What the executor writes before its claim to stop the predecessor (stop-intent.json).
BEFORE_STOP = {"plan.json", "baseline.private.json", "return-frame.json", "database.private.json"}


def outcome(directory, plan):
    """How a transaction ended, once its module lock is gone: the table of docs/OUF_PLATFORM_WATCH.md.

    FORWARD: the successor is in service. RETURN: the predecessor is. NONE: the containers were never
    touched. Everything else is OPEN. The second value is the receipt that proves it.
    """
    # An unfinished write leaves its temporary name, and no effect ever follows it.
    names = {path.name for path in directory.iterdir() if not path.name.startswith("tmp")}
    returned = "return-intent.json" in names
    terminal = directory / ("return-receipt.json" if returned else "receipt.json")
    receipt = identity.read(terminal) if terminal.name in names else {}
    status = receipt.get("status")
    require(not receipt or receipt.get("planSha256") == directory.name, "MODULE_RECEIPT_DRIFT")
    if plan and plan["operation"] == "module-install":
        # It creates the first container, without a predecessor: never a proof, at most an obstacle.
        clean = status == "READY" and not names & {"park-intent.json", "failure.json"}
        return ("NONE" if clean or names == {"plan.json"} else "OPEN"), terminal
    if not names or status == "HELD" and "rollback" not in receipt and names <= BEFORE_STOP | {"receipt.json"}:
        return "NONE", terminal
    if plan and not returned and status == "READY":
        return "FORWARD", terminal
    if (plan and (status == "ROLLED_BACK" if returned else
                  status == "HELD" and receipt.get("rollback") == "ROLLED_BACK")
            and receipt.get("predecessorReadiness") == "UP" and receipt.get("restoredCid") == plan["oldCid"]):
        return "RETURN", terminal
    return "OPEN", terminal


def current(state, journal, module):
    """The container left in service by the releases of a module, its image and the proof.

    The executor keeps the module lock until a release is concluded. Approvals without a journal had
    no effect on the containers, so only the transactions count. The READY pointer names the last one
    that went forward. Each return then goes back to the predecessor of that transaction.
    """
    if os.path.lexists(journal / (module + ".lock")):
        raise identity.OpenTransaction("module-lock")
    found = {"FORWARD": {}, "RETURN": {}, "NONE": {}, "OPEN": {}}
    for directory in journal.iterdir():
        if not HEX.fullmatch(directory.name):
            continue
        plan = identity.read(directory / "plan.json") if (directory / "plan.json").is_file() else None
        if plan:
            if plan["module"] != module:
                continue
            require(identity.digest(plan) == directory.name
                    and plan["operation"] in ("module-release", "module-install"), "MODULE_RECEIPT_DRIFT")
        kind, terminal = outcome(directory, plan)
        if kind == "OPEN" and plan is None:
            raise identity.OpenTransaction("unpublished-plan")  # Of an unknown module.
        found[kind][directory.name] = (plan, terminal)
    forward, returns, unfinished = found["FORWARD"], found["RETURN"], found["OPEN"]
    pointer = state / ("module-" + module + ".ready")
    if os.path.lexists(pointer):
        source = identity.read_head(pointer)["planSha256"]
        if source in unfinished:
            raise identity.OpenTransaction(unfinished[source][1].name)
        require(source in forward or source in returns, "MODULE_RELEASE_HEAD_DRIFT")
        if source in forward:
            plan, terminal = forward[source]
            receipt = identity.read(terminal)
            identity.ready_head(state, module, source, plan, receipt)
            cid, image = receipt["successorCid"], plan["ci"]["imageId"]
        else:
            plan, terminal = returns[source]
            cid, image = plan["oldCid"], plan["oldImage"]
        # Earlier releases can be returned too, one after the other.
        created = {successor(proof): (plan, proof) for plan, proof in returns.values()}
        while cid in created:
            plan, terminal = created.pop(cid)
            cid, image = plan["oldCid"], plan["oldImage"]
    else:
        # No release has ever been published: every return leads to the same original container.
        for _, proof in unfinished.values():
            raise identity.OpenTransaction(proof.name)
        if forward:
            raise identity.OpenTransaction("ready-pointer")
        require(returns, "MODULE_RELEASE_HISTORY_UNPROVEN")
        require(len({plan["oldCid"] for plan, _ in returns.values()}) == 1, "MODULE_RETURN_ORDER_UNPROVEN")
        plan, terminal = next(iter(returns.values()))
        cid, image = plan["oldCid"], plan["oldImage"]
    if any(plan["oldCid"] == cid for plan, _ in forward.values()):
        raise identity.OpenTransaction("ready-pointer")  # Completed, but not yet published.
    # A release starts from the container in service. An unfinished one that started from another
    # container is therefore older than this outcome, unless it created the container itself.
    for plan, proof in unfinished.values():
        made = successor(proof)
        if cid in (plan.get("oldCid"), made) or made is None and plan["operation"] == "module-install":
            raise identity.OpenTransaction(proof.name)
    return cid, image, terminal


def successor(proof):
    """The container created by a transaction, if any."""
    path = proof.parent / "created.json"
    return identity.read(path)["cid"] if path.is_file() else None


def concluded(binding, name, cid, docker):
    """Prove from the executor's journal that this container is the outcome of a concluded release.

    Docker never changes the image, entrypoint and command of a container, so the CID named by the
    (signed) terminal receipt identifies them. Unlike the governed start, this needs neither the
    retained predecessor nor the private inputs of the CREATE request.
    """
    root, journal, module = Path(binding["executorRoot"]), Path(binding["journalRoot"]), binding["module"]
    state = root / "state"
    for directory in (state, journal):
        custody(directory, stat.S_ISDIR)
    expected, image, terminal = current(state, journal, module)
    profile = identity.read(root / "profile.json")["modules"][module]
    require(Path(profile["journal"]) == journal and profile["container"] == name
            and profile["dockerSocket"] == docker.cfg["dockerSocket"], "MODULE_PROFILE_DRIFT")
    signer = binding.get("receiptSigning")
    require((signer or {}).get("publicKey") == profile.get("receiptSigning", {}).get("publicKey"),
            "SIGNATURE_BINDING_CHANGED")
    if signer:  # The key is fixed. OpenSSL follows the updates of the system, under root custody.
        openssl = Path(signer["openssl"]["path"])
        custody(openssl)
        signer = dict(signer, openssl=dict(path=str(openssl), sha256=sha(openssl.read_bytes())))
    receipt = identity.read(terminal)
    # The executor signs only READY and the requested returns.
    identity.verify_signature(signer, terminal, receipt["status"] != "READY", {})
    require(cid == expected, "RELEASE_CID_MISMATCH")
    live = docker.release_launch(cid)
    require(live["Id"] == cid and live["Name"] == "/" + name, "RELEASE_CID_MISMATCH")
    require(live["Image"] == image, "RELEASE_IMAGE_MISMATCH")
    return dict(entrypoint=live["Config"]["Entrypoint"], command=live["Config"]["Cmd"], imageId=image)


def sound(entry, now):
    """Fields of an episode, whoever wrote the file."""
    def number(value):
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    return (isinstance(entry, dict) and number(entry.get("since")) and entry["since"] <= now
            and type(entry.get("failures")) is int and entry["failures"] >= 0 and isinstance(entry.get("reason"), str))


def sound_member(entry, now):
    return (sound(entry, now) and type(entry.get("nextAt")) in (int, float) and type(entry.get("down")) is bool
            and "cid" in entry and isinstance(entry["cid"], (str, type(None))))


class Watch(Controller):
    def __init__(self, cfg, profile_hash, docker, *, boot_id, booted, wall=time.time, gate=at_gate, **options):
        super().__init__(cfg, profile_hash, docker, **options)
        self.boot_id = boot_id
        self.booted = booted
        self.wall = wall
        self.at_gate = gate
        self.gates = {}
        self.levels = {m["containerName"]: number for number, level in enumerate(cfg["levels"], 1)
                       for m in level["containers"]}
        self.sources = [m["gate"]["identity"] for m in self.members.values() if "identity" in m.get("gate", {})]

    # Observation

    def frames(self, cids):
        if not cids:
            return {}
        lines = self.docker.command("inspect", "--type", "container", "--format", FRAME, *cids,
                                    deadline=time.monotonic() + self.cfg["inventoryTimeoutSeconds"]).splitlines()
        try:
            rows = [dict(zip(FIELDS, json.loads(line), strict=True)) for line in lines]
            return {row["name"][1:]: {**row, "name": row["name"][1:]} for row in rows}
        except (ValueError, TypeError, AttributeError):
            raise Held("INSPECT_INVALID") from None

    def observed(self):
        listing = self.docker.command("ps", "--all", "--no-trunc", "--format", "{{.ID}} {{.Names}}",
                                      deadline=time.monotonic() + self.cfg["inventoryTimeoutSeconds"])
        entries = (line.split(maxsplit=1) for line in listing.splitlines())
        return self.frames([cid for cid, names in entries if self.members.keys() & set(names.split(","))])

    def condition(self, name, row, now):
        """UP, SETTLING, the two recoverable conditions, or the reason that excludes recovery."""
        if row is None:
            return "MISSING_CONTAINER"
        if row["status"] == "created":
            return "FIRST_START_REQUIRES_UPGRADE_OWNER"
        if row["status"] == "exited":
            return "EXITED" if age(row["finishedAt"], now) >= EXIT_GRACE else "SETTLING"
        if row["status"] == "restarting":
            return "SETTLING"
        if row["status"] != "running":
            return "UNSUPPORTED_STATE"
        gate = self.members[name].get("gate")
        if gate and self.at_gate(row["pid"], gate["entrypoint"]):
            return "AT_GATE" if age(row["startedAt"], now) >= GATE_GRACE else "SETTLING"
        return "UP"

    def held(self):
        return maintenance(self.cfg["receipts"], self.wall(), self.booted)

    # Notices

    def notice(self, priority, code, **details):
        print(f"<{priority}>" + canonical(dict(code=code, **details)).decode(), file=sys.stderr, flush=True)

    def report(self, name, entry, now):
        """One incident for each episode, whatever the number of attempts."""
        threshold = REPORT_RELEASE if entry["reason"] == "RELEASE_TRANSACTION_OPEN" else REPORT_AFTER
        if entry.get("reported") or now - entry["since"] < threshold:
            return
        entry["reported"] = True
        incident = dict(schema="ouf.platform-restart-incident.v1", code="PLATFORM_SERVICE_NOT_RECOVERED",
                        at=datetime.now(timezone.utc).isoformat(), level=self.levels.get(name), container=name,
                        reason=entry["reason"], failures=entry["failures"])
        self.notice(3, **{k: v for k, v in incident.items() if k != "schema"})
        persist(self.cfg["incidents"], f"incident-{uuid.uuid4().hex}.json", incident)

    # Recovery

    def release(self, name, row):
        """The release journal decides whether this exact container may run."""
        gate = self.members[name]["gate"]
        require("identity" in gate, "RELEASE_STATE_UNPROVEN")
        try:
            if gate["identity"]["source"] == "semantic-a2":
                return identity.resolve(gate, name, row, self.docker, {})
            proven = concluded(gate["identity"], name, row["cid"], self.docker)
            require(proven["entrypoint"] == gate["entrypoint"], "RELEASE_ENTRYPOINT_MISMATCH")
            return proven
        except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
            raise Held("RELEASE_JOURNAL_UNVERIFIED") from None

    def open(self, name, row, gate, deadline):
        step = dict(containerName=name, observation=row)
        while True:
            try:
                generation, state = self.docker.gate_state(step, gate, deadline)
            except Held as error:
                # Between fork and exec the process is not yet the shell.
                if getattr(error, "detail", None) != "PID1_COMMAND_MISMATCH" or self.clock() >= deadline:
                    raise
                state = "arming"
            if state == "application":
                return generation
            if state == "armed":
                self.docker.command("kill", "--signal=USR1", row["cid"], deadline=deadline)
                return generation
            require(self.clock() < deadline, "GATE_NOT_ARMED")
            self.sleep(0.1)

    def recover(self, name, row, state, entry):
        gated = "gate" in self.members[name]
        if gated:
            # Without the lock: a pending release must never find it taken by this check.
            self.release(name, row)
        with identity.release_locks(self.sources):
            require(not self.held(), "MAINTENANCE")
            current = self.frames([row["cid"]]).get(name)
            require(current and all(current[k] == row[k] for k in ("cid", "status", "startedAt")), "TARGET_CHANGED")
            gate = self.gates[name] = self.release(name, row) if gated else None
            # Recorded before the effect: an interrupted pass keeps the increasing delays.
            self.failed(entry, "NOT_STABLE")
            self.save(state)
            deadline = self.clock() + START_BUDGET
            if row["status"] == "exited":
                self.docker.change("start", row["cid"], deadline)
            return self.open(name, row, gate, deadline) if gated else None

    def failed(self, entry, reason):
        entry["failures"] += 1
        entry.update(reason=reason, nextAt=self.wall() + delay(entry["failures"]))

    def await_ready(self, number, started):
        """Let a level answer before the next one starts. Its failure delays the others, never stops them."""
        deadline = self.clock() + self.cfg["levels"][number - 1]["timeoutSeconds"]
        stability = {}
        waiting = dict(started)
        while waiting and self.clock() < deadline and not self.held():
            for name, (row, generation) in list(waiting.items()):
                probe = self.members[name]["readiness"]
                try:
                    current = self.docker.inspect(row["cid"], deadline)
                    if not current["running"]:
                        del waiting[name]
                    elif generation is None:
                        if self.ready(current, probe, deadline, stability):
                            del waiting[name]
                    elif self.gated_ready(dict(containerName=name, observation=row), self.members[name], generation,
                                          deadline, check_started=java_gate(self.gates[name])):
                        del waiting[name]
                except Held:
                    pass
            if waiting:
                self.sleep(0.5)

    def save(self, state):
        replace(self.cfg["receipts"], STATE, state)

    def episodes(self, state, rows, now):
        """Update the open episodes and return the members whose turn has come."""
        members = state["members"]
        due = []
        for name in self.levels:
            row = rows.get(name)
            entry = members.get(name)
            if entry and row and entry["cid"] != row["cid"]:  # A release replaced the container.
                del members[name]
                entry = None
            condition = self.condition(name, row, now)
            if condition == "SETTLING":
                continue
            if condition == "UP":
                if entry and entry["down"]:
                    entry["down"] = False
                    self.notice(5, "SERVICE_RUNNING", container=name, failures=entry["failures"])
                    for other, blocked in members.items():  # Its dependents need not wait for their turn.
                        if self.levels.get(other, 0) > self.levels[name]:
                            blocked["nextAt"] = 0
                if entry and age(row["startedAt"], now) >= SETTLED:
                    del members[name]
                continue
            if entry is None:
                entry = members[name] = dict(cid=row["cid"] if row else None, since=now, failures=0, nextAt=0,
                                             reason=condition, down=False)
            if not entry["down"]:
                entry["down"] = True
                self.notice(4, "SERVICE_DOWN", container=name, condition=condition,
                            exitCode=row["exitCode"] if row else None, oomKilled=row["oomKilled"] if row else None)
            if condition not in ("EXITED", "AT_GATE"):
                entry["reason"] = condition
            elif not now < entry["nextAt"] <= now + MAX_DELAY:
                due.append(name)
        return due

    def run_once(self):
        now = self.wall()
        state = load(Path(self.cfg["receipts"]) / STATE)
        if (state.get("schema") != "ouf.platform-watch-state.v1" or state.get("bootId") != self.boot_id
                or state.get("profileSha256") != self.profile_hash):
            state = dict(schema="ouf.platform-watch-state.v1", bootId=self.boot_id, profileSha256=self.profile_hash,
                         maintenance=None, engine=None, members={})
        # Keep what is usable: a damaged entry must not cost the others their delays.
        members = state.get("members")
        state.update(maintenance=state.get("maintenance"),
                     engine=state["engine"] if sound(state.get("engine"), now) else None,
                     members={name: entry for name, entry in (members if isinstance(members, dict) else {}).items()
                              if name in self.levels and sound_member(entry, now)})
        before = canonical(state)
        held = self.held()
        if held != state["maintenance"]:
            self.notice(5, "MAINTENANCE", active=held)
            state.update(maintenance=held, members={}, engine=None)
        actions = []
        # During maintenance not even Docker is queried: its socket could start the service.
        if not held:
            try:
                rows = self.observed()
                state["engine"] = None
            except Held as error:
                state["engine"] = state["engine"] or dict(since=now, failures=0, reason="")
                state["engine"]["failures"] += 1
                state["engine"]["reason"] = str(error)
                self.report(None, state["engine"], now)
            else:
                due = self.episodes(state, rows, now)
                for number in sorted({self.levels[name] for name in due}):
                    started = {}
                    for name in [n for n in due if self.levels[n] == number]:
                        entry = state["members"][name]
                        action = dict(container=name, level=number, outcome="STARTED")
                        actions.append(action)
                        failures = entry["failures"]
                        try:
                            started[name] = (rows[name], self.recover(name, rows[name], state, entry))
                        except (Held, OSError) as error:
                            reason = str(error) if isinstance(error, Held) else "RELEASE_JOURNAL_UNVERIFIED"
                            action.update(outcome="HELD", reason=reason)
                            entry["reason"] = reason
                            # A release or a person at work is not a failure of the service.
                            if (not isinstance(error, identity.OpenTransaction) and entry["failures"] == failures
                                    and reason not in ("TARGET_CHANGED", "MAINTENANCE")):
                                self.failed(entry, reason)
                        action["failures"] = entry["failures"]
                        if action["outcome"] == "STARTED":
                            self.notice(5, "SERVICE_STARTED", container=name, failures=entry["failures"])
                    if any(self.levels[n] > number for n in due):
                        self.await_ready(number, started)
                for name, entry in state["members"].items():
                    if entry["down"]:
                        self.report(name, entry, now)
        if canonical(state) != before:
            self.save(state)
        return dict(schema="ouf.platform-watch-pass.v1", maintenance=held,
                    engine=(state["engine"] or {}).get("reason"), actions=actions)

    def check(self):
        """Read-only answer to: which services could this installation recover now, and why not the others?"""
        rows = self.observed()
        result = []
        for name, number in self.levels.items():
            row = rows.get(name)
            condition = self.condition(name, row, self.wall())
            reason = None if condition in ("UP", "SETTLING", "EXITED", "AT_GATE") else condition
            if reason is None and "gate" in self.members[name]:
                try:
                    self.release(name, row)
                except Held as error:
                    reason = str(error)
            result.append(dict(level=number, container=name, condition=condition, recoverable=reason is None,
                               reason=reason))
        return dict(schema="ouf.platform-watch-check.v1", maintenance=self.held(), services=result,
                    excluded=sorted(self.cfg["governedElsewhere"]))
