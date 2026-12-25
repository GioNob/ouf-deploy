"""Plan, apply without interruption, approved restart with automatic return, verify, rollback.

One state document describes the change in progress. Phases:

    applying -> applied -> restarting -> restarted      nominal path
    applying | restarting -> returned | applied         automatic return to the previous values
    any open phase -> return-failed                     return not confirmed, retried by any command
    any settled phase -> rolling-back -> rolled-back    return requested by the operator

A phase ending in "ing" found at the start of a command belongs to an interrupted run:
the command first settles it, then goes on.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import sys
import time
import uuid

from platform_restart.controller import persist, stamp
from platform_restart.profile import Held, canonical, require, sha, unique

from . import sizing

SCHEMA = "ouf.postgres-tuning-plan.v1"
OPEN = {"applying", "restarting", "rolling-back", "return-failed"}
RETURN_DELAYS = (0, 5, 15, 30, 60)


@contextmanager
def uninterrupted():
    """A dropped SSH session or a Ctrl-C must not leave the database halfway."""
    names = [getattr(signal, n) for n in ("SIGHUP", "SIGINT", "SIGTERM") if hasattr(signal, n)]
    previous = {number: signal.signal(number, signal.SIG_IGN) for number in names}
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def wanted(plan):
    return {row["name"]: sizing.parse(row["name"], row["proposed"]) for row in plan["settings"] if row["changed"]}


class Tuning:
    def __init__(self, cfg, profile_hash, commit, host, *, clock=time.monotonic, sleep=time.sleep):
        self.cfg, self.profile_hash, self.commit, self.host = cfg, profile_hash, commit, host
        self.clock, self.sleep = clock, sleep
        self.root = Path(cfg["receipts"])
        self.policy = dict(percent=cfg.get("memorySharePercent",
                                           100 if cfg["host"] == "dedicated" else sizing.SHARED_PERCENT),
                           minFreeMemory=cfg["minFreeMemoryMiB"] * sizing.MIB,
                           minFreeDisk=cfg["minFreeDiskMiB"] * sizing.MIB)

    # Durable documents

    def read(self, name):
        with (self.root / name).open("rb") as stream:
            return json.load(stream, object_pairs_hook=unique)

    def journal(self):
        return self.read("state.json") if (self.root / "state.json").exists() else None

    def enter(self, phase, plan, **facts):
        state = {**(self.journal() or {}), **facts, "phase": phase, "plan": plan, "at": stamp()}
        name = f"state-{uuid.uuid4().hex}.tmp"
        persist(self.root, name, state)
        os.replace(self.root / name, self.root / "state.json")
        persist(self.root, f"receipt-{uuid.uuid4().hex}.json", state)

    def keep(self, name, raw):
        """Copy of the previous settings, durable before anything changes. Never overwritten."""
        fd = os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        return name

    # Observation

    def observe(self):
        frame = self.host.bind()
        require(frame["status"] == "running", "POSTGRES_NOT_RUNNING")
        state = self.host.state()
        require(state["version"] >= sizing.MIN_VERSION, "POSTGRES_VERSION_UNSUPPORTED")
        require(state["superuser"], "POSTGRES_SUPERUSER_REQUIRED")
        require(not state["recovery"], "POSTGRES_IN_RECOVERY")
        require(state["alterSystem"] == "on", "ALTER_SYSTEM_DISABLED")
        return frame, state, self.host.facts(frame, state)

    def plan(self):
        """Read-only on the database and on the host. Only the plan document is written."""
        journal = self.journal()
        frame, state, facts = self.observe()
        _, conf = self.host.read_conf(state["dataDirectory"])
        values, reasons, problems, warnings = sizing.propose(facts, self.policy, self.cfg["settings"])
        rows = []
        for name in sizing.KINDS:
            _, _, context, source, _ = state["settings"][name]
            current = state["current"][name]
            changed = values[name] != current
            if changed and source in ("command line", "environment variable"):
                problems.append("SETTING_FIXED_AT_CONTAINER_START:" + name)
            rows.append(dict(name=name, current=sizing.show(name, current), source=source,
                             proposed=sizing.show(name, values[name]), reason=reasons[name],
                             changed=changed, restart=changed and context == "postmaster"))
        warnings += ["OVERRIDDEN_FOR_ROLE_OR_DATABASE:" + name
                     for name in state["overrides"] if name in sizing.KINDS]
        if any(row["restart"] for row in rows):
            if frame["restartPolicy"]["name"] in ("", "no"):
                warnings.append("NO_RESTART_POLICY")
            if any(net["live"] and not net["static"] for net in frame["networks"].values()):
                warnings.append("ADDRESS_NOT_STATIC")
        if journal and journal["phase"] in OPEN:
            problems.append("OPERATION_TO_SETTLE:" + journal["plan"])
        body = dict(schema=SCHEMA, profileSha256=self.profile_hash, commit=self.commit,
                    container=dict(name=frame["name"], cid=frame["cid"], image=frame["image"]),
                    dataDirectory=state["dataDirectory"], version=state["version"], autoConfSha256=conf,
                    facts=facts, settings=rows, warnings=sorted(warnings), problems=sorted(problems))
        digest = sha(canonical(body))
        if not (self.root / f"plan-{digest}.json").exists():
            persist(self.root, f"plan-{digest}.json", body)
        return dict(status="HELD" if problems else "PLANNED" if any(r["changed"] for r in rows) else "NOTHING_TO_DO",
                    planSha256=digest, activity=self.host.activity(), **body)

    def load(self, digest):
        path = self.root / f"plan-{digest}.json"
        require(path.exists(), "PLAN_NOT_FOUND")
        plan = self.read(path.name)
        require(sha(canonical(plan)) == digest, "PLAN_CHANGED")
        require(plan["schema"] == SCHEMA and plan["profileSha256"] == self.profile_hash, "PROFILE_CHANGED")
        require(plan["commit"] == self.commit, "SOURCE_CHANGED")
        return plan

    def confirm(self, digest, plan):
        """The approved target is still the one observed, and still fits the machine."""
        frame, state, facts = self.observe()
        require(frame["cid"] == plan["container"]["cid"], "POSTGRES_CONTAINER_CHANGED")
        archive, conf = self.host.read_conf(plan["dataDirectory"])
        journal = self.journal()
        known = plan["autoConfSha256"]
        if journal and journal["plan"] == digest:
            known = journal["autoConfSha256"]
        require(conf == known, "CONFIGURATION_CHANGED")
        target = wanted(plan)
        problems = sizing.check({**state["current"], **target}, facts, self.policy)
        require(not problems, problems[0] if problems else "")
        pending = {name: value for name, value in target.items() if value != state["current"][name]}
        return frame, state, facts, archive, conf, target, pending

    def effective(self, target, seconds=15):
        """A reload reaches new sessions within moments."""
        limit = self.clock() + seconds
        while True:
            current = self.host.state()["current"]
            wrong = sorted(name for name, value in target.items() if current[name] != value)
            if not wrong or self.clock() >= limit:
                return wrong
            self.sleep(0.5)

    # Changes

    def settle(self):
        journal = self.journal()
        if not journal or journal["phase"] not in OPEN:
            return
        digest, previous = journal["plan"], journal["previous"]
        plan = self.load_any(digest)
        frame = self.host.bind()
        require(frame["cid"] == plan["container"]["cid"], "POSTGRES_CONTAINER_CHANGED")
        if self.host.healthy(10):
            state = self.host.state()
            if journal["phase"] == "restarting" and not self.effective(wanted(plan), 0):
                # Only the last receipt was missing: the approved restart had succeeded.
                _, conf = self.host.read_conf(plan["dataDirectory"])
                self.enter("restarted", digest, autoConfSha256=conf)
                return
            if self.needs_restart(state, previous):
                self.quiet()
        self.give_back(digest, plan, journal["copy"], previous, self.phase_before(journal))

    @staticmethod
    def needs_restart(state, previous):
        return any(value != state["current"][name] and state["settings"][name][2] == "postmaster"
                   for name, value in previous.items())

    @staticmethod
    def phase_before(journal):
        if journal["phase"] == "rolling-back" or journal["copy"] == journal["original"]["copy"]:
            return "rolled-back" if journal["phase"] == "rolling-back" else "returned"
        return "applied"  # The restart failed after a successful apply, which stays in force.

    def load_any(self, digest):
        plan = self.read(f"plan-{digest}.json")
        require(sha(canonical(plan)) == digest, "PLAN_CHANGED")
        return plan

    def give_back(self, digest, plan, copy, previous, phase):
        """Restore the copied file. Restart only when the running values or the service require it."""
        archive = (self.root / copy).read_bytes()
        for delay in RETURN_DELAYS:
            self.sleep(delay)
            try:
                if self.host.healthy(10):
                    self.host.write_conf(plan["dataDirectory"], archive)
                    self.host.reload()
                    if not self.effective(previous, 5):
                        break
                self.host.stop()
                self.host.write_conf(plan["dataDirectory"], archive)
                self.host.start()
                if self.host.healthy(self.cfg["healthTimeoutSeconds"]) and not self.effective(previous, 5):
                    break
            except (Held, OSError, ValueError, KeyError):
                continue
        else:
            try:
                self.host.start()  # Never leave the container stopped, whatever went wrong.
            finally:
                self.enter("return-failed", digest)
                raise Held("RETURN_FAILED")
        _, conf = self.host.read_conf(plan["dataDirectory"])
        self.enter(phase, digest, autoConfSha256=conf)

    def begin(self, phase, digest, archive, conf, previous):
        copy = self.keep(f"previous-{uuid.uuid4().hex}.tar", archive)
        journal = self.journal()
        # The rollback always aims at the settings found before the first change of this plan.
        original = (journal["original"] if journal and journal["plan"] == digest
                    and journal["phase"] in ("applied", "restarted")
                    else dict(copy=copy, previous=previous))
        self.enter(phase, digest, autoConfSha256=conf, copy=copy, previous=previous, original=original)

    def apply(self, digest):
        plan = self.load(digest)
        require(not plan["problems"], "PLAN_HAS_PROBLEMS")
        self.settle()
        _, state, facts, archive, conf, target, pending = self.confirm(digest, plan)
        restart = {row["name"] for row in plan["settings"] if row["restart"]}
        now = {name: value for name, value in pending.items() if name not in restart}
        waiting = sorted(pending.keys() & restart)
        if now:
            # The pending restart values are not written here: an unplanned reboot must not use them.
            self.host.rehearse(facts["uid"], facts["walSegment"], now)
            self.begin("applying", digest, archive, conf, state["current"])
            try:
                self.host.alter(now)
                self.host.reload()
                wrong = self.effective(now)
                require(not wrong, "NOT_EFFECTIVE:" + ",".join(wrong))
                _, conf = self.host.read_conf(plan["dataDirectory"])
            except Exception as error:
                self.returned(digest, plan, error)
            self.enter("applied", digest, autoConfSha256=conf)
        return dict(status="APPLIED" if now else "ALREADY_APPLIED", applied=sorted(now), waitingRestart=waiting)

    def returned(self, digest, plan, error):
        journal = self.journal()
        self.give_back(digest, plan, journal["copy"], journal["previous"], self.phase_before(journal))
        reason = str(error) if isinstance(error, Held) else type(error).__name__
        raise Held("RETURNED_TO_PREVIOUS:" + reason) from None

    def quiet(self):
        limit = self.clock() + self.cfg["quietSeconds"]
        while True:
            busy = self.host.activity()
            require(not busy, "WORK_IN_PROGRESS:" + ",".join(busy))
            if self.clock() >= limit:
                return
            self.sleep(1)

    def restart(self, digest):
        plan = self.load(digest)
        require(not plan["problems"], "PLAN_HAS_PROBLEMS")
        self.settle()
        frame, state, facts, archive, conf, target, pending = self.confirm(digest, plan)
        if not pending:
            return dict(status="ALREADY_APPLIED", applied=[])
        if not any(row["restart"] and row["name"] in pending for row in plan["settings"]):
            return dict(status="RESTART_NOT_NEEDED", applied=[])
        require(not self.host.activity(), "WORK_IN_PROGRESS")
        self.host.rehearse(facts["uid"], facts["walSegment"], target)
        self.host.checkpoint()  # Written now, not while the database is stopping.
        self.quiet()
        self.begin("restarting", digest, archive, conf, state["current"])
        try:
            self.host.alter(pending)
            require(not self.host.activity(), "WORK_IN_PROGRESS")
            began = self.clock()
            self.host.restart()
            require(self.host.healthy(self.cfg["healthTimeoutSeconds"]), "POSTGRES_NOT_HEALTHY")
            elapsed = round(self.clock() - began, 1)
            wrong = self.effective(target, 5)
            require(not wrong, "NOT_EFFECTIVE:" + ",".join(wrong))
            _, conf = self.host.read_conf(plan["dataDirectory"])
        except Exception as error:
            self.returned(digest, plan, error)
        self.enter("restarted", digest, autoConfSha256=conf)
        moved = {name: net["live"] for name, net in self.host.frame()["networks"].items()} != \
                {name: net["live"] for name, net in frame["networks"].items()}
        return dict(status="RESTARTED", applied=sorted(pending), secondsToHealthy=elapsed, addressChanged=moved)

    def verify(self, digest):
        plan = self.load(digest)
        _, state, _ = self.observe()
        _, conf = self.host.read_conf(plan["dataDirectory"])
        rows = [dict(name=row["name"], expected=row["proposed"],
                     effective=sizing.show(row["name"], state["current"][row["name"]]),
                     matches=state["current"][row["name"]] == sizing.parse(row["name"], row["proposed"]))
                for row in plan["settings"]]
        journal = self.journal()
        same = not journal or journal["plan"] != digest or journal["autoConfSha256"] == conf
        return dict(status="VERIFIED" if same and all(row["matches"] for row in rows) else "DIFFERENT",
                    configurationUnchanged=same, settings=rows)

    def rollback(self, digest, allow_restart):
        plan = self.load_any(digest)
        self.settle()
        journal = self.journal()
        require(journal and journal["plan"] == digest, "NOTHING_TO_ROLL_BACK")
        if journal["phase"] in ("returned", "rolled-back"):
            return dict(status="ALREADY_PREVIOUS")
        frame, state, _ = self.observe()
        require(frame["cid"] == plan["container"]["cid"], "POSTGRES_CONTAINER_CHANGED")
        _, conf = self.host.read_conf(plan["dataDirectory"])
        require(conf == journal["autoConfSha256"], "CONFIGURATION_CHANGED")
        original = journal["original"]
        needs = self.needs_restart(state, original["previous"])
        if needs:
            require(allow_restart, "RESTART_APPROVAL_REQUIRED")
            self.host.checkpoint()
            self.quiet()
        self.enter("rolling-back", digest, copy=original["copy"], previous=original["previous"])
        self.give_back(digest, plan, original["copy"], original["previous"], "rolled-back")
        return dict(status="ROLLED_BACK", restarted=needs)


def run(tuning, mode, digest=None, allow_restart=False):
    if mode == "plan":
        return tuning.plan()
    if mode == "verify":
        return tuning.verify(digest)
    with uninterrupted():
        if mode == "rollback":
            return tuning.rollback(digest, allow_restart)
        return tuning.apply(digest) if mode == "apply" else tuning.restart(digest)


def lock(directory):
    """One operator at a time. The lock ends with the process."""
    if sys.platform != "linux":
        return None
    import fcntl
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Held("OPERATION_IN_PROGRESS") from None
    return fd
