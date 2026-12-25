"""Plan, apply without interruption, approved restart with automatic return, verify, rollback, close.

At rest the settings files and the running values coincide: no plan starts otherwise. A change goes
from one settings file to another, and both are written in the state document before anything moves.

    at rest         applied | restarted | returned | rolled-back | closed
    writing         the new file may be in place; the database has not been touched
    restarting      the restart was approved and the last look at the work in progress was clean
    return-pending  the previous file is back and the database serves, but some values need a restart
    return-failed   the previous file is back and the database does not answer yet

A phase that is not at rest, found at the start of a command, belongs to an interrupted run. The way
out depends only on what is observed (container, file, answers, values), never on what was intended:

    observed                                    way out
    container replaced                          close (open phase) or a new plan (at rest)
    stopped, or starting over and over          previous file back, started; from any phase
    silent after an approved restart            previous file back, restarted once
    silent otherwise                            nothing is touched: the same command later
    answers, file changed by others             close (open phase) or a new plan (at rest)
    answers, new file and new values            the change had succeeded
    answers, any other values                   previous file back and reloaded
    ... some values still need a restart        rollback --restart

A database that answers is stopped only by an approved restart, right after a look at the work in
progress. One restart made by others while this looks is not a database that is down.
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
REST = {"applied", "restarted", "returned", "rolled-back", "closed"}
NEXT = {
    "writing": {*REST, "restarting", "return-pending", "return-failed"},
    "restarting": {*REST, "return-pending", "return-failed"},
    "return-pending": {*REST, "writing", "return-pending", "return-failed"},
    "return-failed": {*REST, "return-pending", "return-failed"},
}
ENGINE_DELAYS = (0, 5, 15)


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


class Tuning:
    def __init__(self, cfg, profile_hash, commit, host, *, clock=time.monotonic, sleep=time.sleep):
        self.cfg, self.profile_hash, self.commit, self.host = cfg, profile_hash, commit, host
        self.clock, self.sleep = clock, sleep
        self.requested = 0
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

    def enter(self, phase, **facts):
        journal = self.journal() or {}
        require(phase in NEXT.get(journal.get("phase"), {"writing"}), "TRANSITION_INVALID")
        state = {**journal, **facts, "phase": phase, "at": stamp()}
        if phase in REST:
            state["approved"] = False  # An approval is worth one operation.
        name = f"state-{uuid.uuid4().hex}.tmp"
        persist(self.root, name, state)
        os.replace(self.root / name, self.root / "state.json")
        persist(self.root, f"receipt-{uuid.uuid4().hex}.json", state)

    def keep(self, name, raw):
        """Durable copy of a settings file. Never overwritten."""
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
        differences = self.host.differences(state)
        problems += ["FILE_DIFFERS_FROM_ACTIVE:" + row["name"] for row in differences]
        warnings += ["NOT_COMPARABLE:" + name for name in self.host.unverified]
        warnings += ["BATCH_CHECK_NOT_APPLICABLE:" + name for name in self.host.not_applicable()]
        rows = []
        for name in sizing.KINDS:
            _, _, context, source, *_ = state["settings"][name]
            current = state["current"][name]
            changed = values[name] != current
            if changed and source in ("command line", "environment variable"):
                problems.append("SETTING_FIXED_AT_CONTAINER_START:" + name)
            if source in ("user", "database", "database user"):
                problems.append("HIDDEN_BY_ROLE_OR_DATABASE:" + name)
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
        if journal and journal["phase"] not in REST:
            problems.append(("OPERATION_TO_SETTLE:" if journal["cid"] == frame["cid"] else
                             "OPERATION_ON_REPLACED_CONTAINER:") + journal["plan"])
        body = dict(schema=SCHEMA, profileSha256=self.profile_hash, commit=self.commit,
                    container=dict(name=frame["name"], cid=frame["cid"], image=frame["image"]),
                    dataDirectory=state["dataDirectory"], version=state["version"], autoConfSha256=conf,
                    facts=facts, settings=rows, differences=differences,
                    warnings=sorted(warnings), problems=sorted(problems))
        digest = sha(canonical(body))
        if not (self.root / f"plan-{digest}.json").exists():
            persist(self.root, f"plan-{digest}.json", body)
        return dict(status="HELD" if problems else "PLANNED" if any(r["changed"] for r in rows) else "NOTHING_TO_DO",
                    planSha256=digest, activity=self.host.activity(), **body)

    def load(self, digest):
        plan = self.load_any(digest)
        require(plan["schema"] == SCHEMA and plan["profileSha256"] == self.profile_hash, "PROFILE_CHANGED")
        require(plan["commit"] == self.commit, "SOURCE_CHANGED")
        return plan

    def load_any(self, digest):
        """A return must stay possible also after an update of the tool or of the profile."""
        require((self.root / f"plan-{digest}.json").exists(), "PLAN_NOT_FOUND")
        plan = self.read(f"plan-{digest}.json")
        require(sha(canonical(plan)) == digest, "PLAN_CHANGED")
        return plan

    def bound(self, plan):
        """What is observed now on the container of this plan."""
        frame, state, facts = self.observe()
        require(frame["cid"] == plan["container"]["cid"], "POSTGRES_CONTAINER_CHANGED")
        archive, conf = self.host.read_conf(plan["dataDirectory"])
        return frame, state, facts, dict(archive=archive, sha=conf, values=state["current"])

    def aligned(self, state, halfway=False):
        """Halfway back our own settings differ by definition: the file was already recognised."""
        found = [row["name"] for row in self.host.differences(state)
                 if not (halfway and row["name"] in sizing.KINDS)]
        require(not found, "FILE_DIFFERS_FROM_ACTIVE:" + ",".join(found))

    def confirm(self, digest, plan):
        """The approved target is still the one observed, and still fits the machine."""
        frame, state, facts, live = self.bound(plan)
        journal = self.journal()
        ours = journal and journal["plan"] == digest and journal["phase"] != "closed"
        require(live["sha"] == (journal["conf"] if ours else plan["autoConfSha256"]), "CONFIGURATION_CHANGED")
        self.aligned(state)
        target = {row["name"]: sizing.parse(row["name"], row["proposed"]) for row in plan["settings"]}
        problems = sizing.check(target, facts, self.policy)
        require(not problems, problems[0] if problems else "")
        pending = {name for name, value in target.items() if value != state["current"][name]}
        return frame, state, facts, live, target, pending

    def effective(self, values, seconds=15):
        """A reload reaches new sessions within moments."""
        limit = self.clock() + seconds
        while True:
            current = self.host.state()["current"]
            wrong = sorted(name for name, value in values.items() if current[name] != value)
            if not wrong or self.clock() >= limit:
                return wrong
            self.sleep(0.5)

    @staticmethod
    def drift(before, after):
        """Settings outside this tool whose value moved. Values the server derives by itself do not count."""
        fixed = {"configuration file", "command line", "environment variable"}
        return sorted(name for name in before.keys() & after.keys() - sizing.KINDS.keys()
                      if before[name][0] != after[name][0]
                      and {before[name][1], after[name][1]} <= {*fixed, "default"}
                      and {before[name][1], after[name][1]} & fixed)

    # Change of the settings file

    def compose(self, live, values):
        archive, conf = self.host.compose(live["archive"], values)
        return dict(archive=archive, sha=conf, values={**live["values"], **values})

    def prove(self, state, facts, document):
        """A server started with this very file answers, and with the expected values."""
        seen = self.host.rehearse(facts, state, document["archive"])
        wrong = [name for name, value in document["values"].items() if seen["current"][name] != value]
        wrong += self.drift(self.host.snapshot(), seen["snapshot"])
        require(not wrong, "REHEARSAL_DIFFERS:" + ",".join(sorted(wrong)))

    def begin(self, digest, plan, before, after, done, generation):
        journal = self.journal()
        same = journal and journal["plan"] == digest and journal["phase"] in {"applied", "restarted", "return-pending"}
        undone = "returned" if not same else journal["phase"] if journal["phase"] in REST else journal["undone"]
        sides = {side: dict(copy=self.keep(f"{side}-{uuid.uuid4().hex}.tar", document["archive"]),
                            sha=document["sha"], values=document["values"])
                 for side, document in (("before", before), ("after", after))}
        self.enter("writing", plan=digest, cid=plan["container"]["cid"], directory=plan["dataDirectory"],
                   done=done, undone=undone,
                   generation=generation, approved=False,
                   # The rollback always aims at the settings found before the first change of this plan.
                   original=journal["original"] if same else sides["before"], **sides)

    def change(self, digest, plan, before, after, done, restart=False):
        """The only way from one settings file to another. Returns what really happened."""
        generation, seen = self.host.frame()["startedAt"], self.host.snapshot()
        self.begin(digest, plan, before, after, done, generation)
        result = {}
        try:
            if after["sha"] != before["sha"]:
                self.host.write_conf(plan["dataDirectory"], after["archive"], before["sha"])
            if restart:
                self.enter("restarting", approved=True)
                self.idle()  # Nothing may come between this look and the restart.
                result["secondsToHealthy"] = self.interrupt(generation)
            else:
                self.host.reload()
            wrong = self.effective(after["values"]) or self.drift(seen, self.host.snapshot())
            require(not wrong, "NOT_EFFECTIVE:" + ",".join(wrong))
        except Exception as error:
            waiting = self.give_back(self.journal())
            require(not waiting, "RETURN_NEEDS_RESTART:" + ",".join(waiting))
            reason = str(error) if isinstance(error, Held) else type(error).__name__
            raise Held("RETURNED_TO_PREVIOUS:" + reason) from None
        self.enter(done, conf=after["sha"])
        return result

    def interrupt(self, generation):
        began = self.clock()
        try:
            self.reboot()
        except Held:
            if self.generation() == generation:
                raise  # Refused by the Engine: the database was not touched.
        require(self.condition() == "answering", "POSTGRES_NOT_HEALTHY")
        return round(self.clock() - began, 1)

    def idle(self):
        busy = self.host.activity()
        require(not busy, "WORK_IN_PROGRESS:" + ",".join(busy))

    def quiet(self, plan):
        told = {row.partition(":")[2] for row in plan["warnings"] if row.startswith("BATCH_CHECK_NOT_APPLICABLE:")}
        absent = self.host.not_applicable()
        lost = sorted(set(absent) - told)
        require(not lost, "BATCH_CHECK_FAILED:" + ",".join(lost))
        limit = self.clock() + self.cfg["quietSeconds"]
        while True:
            self.idle()
            if self.clock() >= limit:
                return absent
            self.sleep(1)

    def reboot(self):
        self.requested += 1
        self.host.restart()

    def condition(self):
        return self.host.condition(self.cfg["healthTimeoutSeconds"])

    # Return. These methods give back the names of the values that only a restart can return.

    def serving(self, journal):
        """A silent database is left alone, it may be at work: unless a restart was approved and did happen."""
        condition = self.condition()
        if condition == "answering":
            return True
        restarted = journal["approved"] and self.generation() != journal["generation"]
        require(condition == "down" or restarted or journal["phase"] == "return-failed", "POSTGRES_NOT_ANSWERING")
        return False

    def give_back(self, journal):
        return self.take_back(journal) if self.serving(journal) else self.recover(journal)

    def take_back(self, journal):
        before = journal["before"]
        _, conf = self.host.read_conf(journal["directory"])
        require(conf in (before["sha"], journal["after"]["sha"]), "CONFIGURATION_CHANGED")
        if conf != before["sha"]:
            self.host.write_conf(journal["directory"], (self.root / before["copy"]).read_bytes(), conf)
        if conf != before["sha"] or journal["phase"] != "return-pending":
            self.host.reload()
        return self.returned(journal)

    def recover(self, journal):
        """The database is already down: starting it again with the previous file interrupts nothing."""
        generation, limit = self.generation(), self.clock() + self.cfg["healthTimeoutSeconds"]
        while not self.put_back(journal):  # A container that keeps starting may refuse the copy for a while.
            if self.clock() >= limit:
                return self.failed()
            self.sleep(1)
        # With the right file its restart policy may already have brought it back.
        if self.generation() in (None, generation) or self.condition() != "answering":
            for delay in ENGINE_DELAYS:  # The Engine may refuse for a moment. The database is restarted once.
                self.sleep(delay)
                last = self.generation()
                try:
                    self.reboot()
                    break
                except Held:
                    if self.generation() not in (None, last):
                        break
            if self.condition() != "answering":
                return self.failed()
        return self.returned(journal)

    def failed(self):
        self.enter("return-failed")
        raise Held("RETURN_FAILED")

    def put_back(self, journal):
        try:
            self.set_aside(journal)
            self.host.restore_conf(journal["directory"], (self.root / journal["before"]["copy"]).read_bytes())
            return True
        except Held:
            return False

    def generation(self):
        try:
            return self.host.frame()["startedAt"]
        except Held:
            return None

    def bound_generation(self):
        try:
            return self.host.bind()["startedAt"]
        except Held:
            return None

    def set_aside(self, journal):
        """A change made by others while the database was going down is kept, not lost."""
        try:
            archive, conf = self.host.read_conf(journal["directory"])
        except Held:
            return  # No readable file: there is nothing to keep.
        name = f"foreign-{conf}.tar"
        if conf not in (journal["before"]["sha"], journal["after"]["sha"]) and not (self.root / name).exists():
            self.keep(name, archive)

    def returned(self, journal):
        waiting = self.effective(journal["before"]["values"])
        if waiting:
            self.enter("return-pending", approved=False)
        else:
            self.enter(journal["undone"], conf=journal["before"]["sha"])
        return waiting

    def settle(self):
        """Close what an interrupted run left open, whatever its phase."""
        journal = self.journal()
        if not journal or journal["phase"] in REST:
            return []
        require(self.host.bind()["cid"] == journal["cid"], "OPERATION_ON_REPLACED_CONTAINER")
        if not self.serving(journal):
            return self.recover(journal)
        _, conf = self.host.read_conf(journal["directory"])
        if conf == journal["after"]["sha"] and not self.effective(journal["after"]["values"], 0):
            self.enter(journal["done"], conf=conf)  # Only the last receipt was missing.
            return []
        return self.take_back(journal)

    def settled(self):
        waiting = self.settle()
        require(not waiting, "RETURN_NEEDS_RESTART:" + ",".join(waiting))

    def revive(self, journal):
        """At rest, but the database is down: the settings found before this plan bring it back."""
        side = next(side for side in (journal["after"], journal["before"]) if side["sha"] == journal["conf"])
        self.enter("writing", before=journal["original"], after=side, done=journal["phase"], undone="rolled-back",
                   generation=self.generation())
        waiting = self.recover(self.journal())
        require(not waiting, "RETURN_NEEDS_RESTART:" + ",".join(waiting))
        return dict(status="ROLLED_BACK", checksNotApplicable=[])

    # Commands

    def apply(self, digest):
        plan = self.load(digest)
        require(not plan["problems"], "PLAN_HAS_PROBLEMS")
        self.settled()
        _, state, facts, live, target, pending = self.confirm(digest, plan)
        restart = {row["name"] for row in plan["settings"] if row["restart"]}
        # The values that need a restart are not written here: an unplanned reboot must not use them.
        now, result = {name: target[name] for name in pending - restart}, {}
        if now:
            after = self.compose(live, now)
            self.prove(state, facts, after)
            result = self.change(digest, plan, live, after, "applied")
        return dict(status="APPLIED" if now else "ALREADY_APPLIED", applied=sorted(now),
                    waitingRestart=sorted(pending & restart), **result)

    def restart(self, digest):
        plan = self.load(digest)
        require(not plan["problems"], "PLAN_HAS_PROBLEMS")
        self.settled()
        frame, state, facts, live, target, pending = self.confirm(digest, plan)
        if not pending:
            return dict(status="ALREADY_APPLIED", applied=[])
        if not any(row["restart"] and row["name"] in pending for row in plan["settings"]):
            return dict(status="RESTART_NOT_NEEDED", applied=[])
        self.idle()
        # Every value is written: wal_buffers left automatic would follow shared_buffers.
        after = self.compose(live, target)
        self.prove(state, facts, live)  # The file to return to, if the restart fails.
        self.prove(state, facts, after)
        self.host.checkpoint()  # Written now, not while the database is stopping.
        absent = self.quiet(plan)
        result = self.change(digest, plan, live, after, "restarted", restart=True)
        moved = {name: net["live"] for name, net in self.host.frame()["networks"].items()} != \
                {name: net["live"] for name, net in frame["networks"].items()}
        return dict(status="RESTARTED", applied=sorted(pending), addressChanged=moved, checksNotApplicable=absent,
                    **result)

    def verify(self, digest):
        plan = self.load(digest)
        _, state, _, live = self.bound(plan)
        rows = [dict(name=row["name"], expected=row["proposed"],
                     effective=sizing.show(row["name"], state["current"][row["name"]]),
                     matches=state["current"][row["name"]] == sizing.parse(row["name"], row["proposed"]))
                for row in plan["settings"]]
        journal = self.journal()
        same = not journal or journal["plan"] != digest or journal.get("conf") == live["sha"]
        differences = self.host.differences(state)
        return dict(status="VERIFIED" if same and not differences and all(row["matches"] for row in rows)
                    else "DIFFERENT", configurationUnchanged=same, differences=differences, settings=rows)

    def rollback(self, digest, allow_restart):
        plan, journal = self.load_any(digest), self.journal()
        require(journal and journal["plan"] == digest and journal["phase"] != "closed", "NOTHING_TO_ROLL_BACK")
        if journal["phase"] in REST:
            require(self.host.bind()["cid"] == journal["cid"], "POSTGRES_CONTAINER_CHANGED")
            if not self.serving(journal):
                return self.revive(journal)
        half = bool(self.settle())
        journal = self.journal()
        if journal["phase"] in ("returned", "rolled-back"):
            return dict(status="ALREADY_PREVIOUS")
        _, state, facts, live = self.bound(plan)
        require(live["sha"] == (journal["before"]["sha"] if half else journal["conf"]), "CONFIGURATION_CHANGED")
        self.aligned(state, half)
        original = journal["original"]
        document = dict(archive=(self.root / original["copy"]).read_bytes(), sha=original["sha"],
                        values=original["values"])
        needs = any(value != state["current"][name] and state["settings"][name][2] == "postmaster"
                    for name, value in original["values"].items())
        require(not needs or allow_restart, "RESTART_APPROVAL_REQUIRED")
        if half:  # The file in place already stands for these values.
            live["values"] = journal["before"]["values"]
        if needs:
            self.idle()
            self.prove(state, facts, live)
        self.prove(state, facts, document)
        absent = []
        if needs:
            self.host.checkpoint()
            absent = self.quiet(plan)
        result = self.change(digest, plan, live, document, "rolled-back", restart=needs)
        return dict(status="ROLLED_BACK", checksNotApplicable=absent, **result)

    def close(self, digest):
        """Give up an open operation. The database, its files and the container are not touched."""
        journal = self.journal()
        require(journal and journal["plan"] == digest and journal["phase"] not in REST, "NOTHING_TO_CLOSE")
        replaced = self.host.bind()["cid"] != journal["cid"]
        differences = []
        if not replaced:  # A database that is down is brought back by the other commands.
            _, state, _ = self.observe()
            if journal["phase"] == "return-pending" and \
                    self.host.read_conf(journal["directory"])[1] == journal["before"]["sha"]:
                self.settled()  # The file is still ours: closing would leave the values halfway.
                raise Held("NOTHING_TO_CLOSE")
            differences = self.host.differences(state)
        self.enter("closed")
        return dict(status="CLOSED", containerReplaced=replaced, differences=differences,
                    previousSettings=journal["before"]["copy"])


def run(tuning, mode, digest=None, allow_restart=False):
    if mode == "plan":
        return tuning.plan()
    if mode == "verify":
        return tuning.verify(digest)
    with uninterrupted():
        before, tuning.requested = tuning.bound_generation(), 0

        def told():
            """What happened to the container during this command, also when the command is refused."""
            changed = tuning.bound_generation() != before
            return dict(restarted=changed and tuning.requested > 0,
                        restartedByOthers=changed and not tuning.requested)
        try:
            if mode == "rollback":
                result = tuning.rollback(digest, allow_restart)
            else:
                result = dict(apply=tuning.apply, restart=tuning.restart, close=tuning.close)[mode](digest)
        except Held as error:
            vars(error).update(told())
            raise
        return {**result, **told()}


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
