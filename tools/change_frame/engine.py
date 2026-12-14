"""Restartable change of frame. Caller holds the deploy lock, owns custody and effects."""
from enum import Enum, auto
import time

from .contract import Adapter, Change, VERSION, digest, name, pin, require


class State(Enum):
    NOT_STARTED = auto()
    BEGUN = auto()
    DRAIN_FAILED = auto()
    DRAINED = auto()
    URGENT = auto()
    STOPPED = auto()
    SUCCESSOR_ISOLATED = auto()
    SECOND_PROOF = auto()
    ACTIVATED = auto()


class Ledger:
    """Immutable files. The executor supplies private read, exclusive save and claim-before-effect."""
    def __init__(self, change, log, read, save, *, prefix=None):
        self.log, self.read, self.save = log, read, save
        self.prefix = prefix or change.module
        require(name(self.prefix), "invalid journal prefix")
        self.root = log.path.parent
        self.change = change
        self.record("begin")  # Validate the run before publishing any locator.
        base = f"{self.prefix}-{change.site}-{change.role}-"
        self.begin = self.root / (base + "begin")
        self.failure = self.root / (base + "failed")
        self.stop = self.root / (base + "stopped")
        self.activation = self.root / (base + "activation")
        self.first = self.root / (base + "drained")

    def record(self, name, proof=None):
        run = self.log.path.name if proof is None else proof["run"]
        require(type(run) is str and run.isascii() and run.isdigit() and 0 < len(run) <= 21, "invalid run")
        return self.root / run / (self.prefix + "-" + name)

    def origin(self):
        initial = self.read(self.begin)
        claim = {"initial": initial, "maxSeconds": self.change.max_seconds}
        self.confirm("begin", claim, {"generation": initial["generation"], "state": "DRAINING"}, initial)
        return initial

    def confirm(self, name, claim, result, proof=None):
        expected = {"planSha256": digest(claim), "result": result}
        require(not self.record(name + ".failure", proof).exists()
                and digest(self.read(self.record(name + ".claim", proof))) == digest(claim)
                and digest(self.read(self.record(name + ".receipt", proof))) == digest(expected),
                "unconfirmed effect")

    def inherited(self):
        raise ValueError("no inherited fence")

    def failed(self, initial):
        failure = self.read(self.failure)
        require(self.read(self.record("failed", failure)) == failure, "missing failure")
        return failure

    def read_first(self):
        return self.read(self.first)

    def validate(self, proof):
        require(self.read(self.record("outgoing", proof)) == proof, "missing first proof")
        return self.origin()

    def urgent(self, proof):
        return self.read(self.record("urgent", proof)) if proof["urgent"] else None


class Engine:
    """Transitions under one exclusive owner. Re-open with a fresh run for a replan."""
    held = "FRAME_HELD"
    urgent_required = "URGENT_RETURN_REQUIRED"
    timeout = "DRAIN_TIMEOUT_UNCONFIRMED"
    error = ValueError

    def __init__(self, change: Change, decision: str, adapter: Adapter, ledger: Ledger):
        self.change, self.decision = change, decision
        self.adapter, self.book = adapter, ledger
        self.check(adapter.contract == VERSION and adapter.module == change.module
                   and ledger.change == change and pin(decision))

    def check(self, condition):
        if not condition:
            raise self.error(self.held)

    def scope(self):
        c = self.change
        return {"contract": VERSION, "module": c.module, "siteSha256": c.site, "role": c.role,
                "changeSha256": digest(vars(c))}

    def validate(self, row, *, successor=False, initial=None):
        expected = self.change.target_digest if successor else self.change.source_digest
        scope = self.scope()
        self.check(type(row) is dict and row.keys() == scope.keys() | {
            "run", "decision", "observedAtNs", "generation", "configurationDigest", "urgent", "state"}
            and all(row[k] == v for k, v in scope.items())
            and type(row["generation"]) is int and 0 <= row["generation"] < 2**63 - 1
            and type(row["urgent"]) is bool and row["configurationDigest"] == expected
            and type(row["observedAtNs"]) is int and row["observedAtNs"] > 0
            and pin(row["decision"]) and row["state"] in ("ACTIVE", "DRAINING", "DRAINED", "DRAIN_FAILED"))
        if initial is not None:
            self.match_generation(row, initial["generation"])
            self.check(row["decision"] == initial["decision"])

    def match_generation(self, row, generation):
        self.check(row["generation"] == generation)

    def observe(self, successor=False, deadline=None, expected=None):
        status = self.adapter.status(successor=successor, deadline=deadline)
        self.check(type(status) is dict and status.keys() == {"state", "generation", "configurationDigest", "urgent"})
        row = {**self.scope(), "run": self.book.log.path.name, "decision": self.decision,
               "observedAtNs": time.time_ns(), **status}
        if expected is not None:
            self.match_generation(row, expected)
        self.validate(row, successor=successor)
        return row

    def initial(self, first=None):
        book = self.book
        initial = book.validate(first) if first is not None else book.origin()
        if book.begin.exists():
            self.validate(initial)
            self.check(initial["state"] == "ACTIVE" and not initial["urgent"])
        else:
            self.check(self.change.returning and initial == book.inherited())
        return initial

    def failure(self, initial):
        failed = self.book.failed(initial)
        self.validate(failed, initial=initial)
        self.check(failed["state"] == "DRAIN_FAILED" and not failed["urgent"])
        return failed

    def check_urgent(self, initial, receipt):
        failed = self.failure(initial)
        self.check(self.change.returning and type(receipt) is dict
                   and receipt.keys() == {"failedRun", "stopProofSha256", "event"}
                   and receipt["failedRun"] == failed["run"] and pin(receipt["stopProofSha256"])
                   and receipt["event"] == digest({"failure": failed, "stopProofSha256": receipt["stopProofSha256"]}))

    def frozen(self):
        first = self.book.read_first()
        initial = self.initial(first)
        self.validate(first, initial=initial)
        self.check(first["state"] == "DRAINED" and first["urgent"] == self.book.failure.exists())
        if first["urgent"]:
            self.check_urgent(initial, self.book.urgent(first))
        return first

    def state(self):
        b = self.book
        if b.stop.exists():
            first = self.frozen()
            self.check(b.read(b.stop) == first)
            return self.activation_state(first)
        if b.first.exists():
            return State.URGENT if self.frozen()["urgent"] else State.DRAINED
        if b.failure.exists():
            self.failure(self.initial())
            return State.DRAIN_FAILED
        if b.begin.exists():
            self.initial()
            return State.BEGUN
        return State.NOT_STARTED

    def _start(self, initial):
        self.check(initial["state"] == "ACTIVE" and not initial["urgent"])
        seconds = self.change.max_seconds

        def begin():
            self.book.save(self.book.begin, initial)
            return self.adapter.beginDrain(initial, seconds)

        self.book.log.effect(self.book.prefix + "-begin", {"initial": initial, "maxSeconds": seconds}, begin)

    def poll(self, initial, row):
        self.check(self.adapter.verifyFrame(initial, None) is True)
        elapsed = max(0, time.time_ns() - initial["observedAtNs"]) / 1e9
        deadline = time.monotonic() + self.change.max_seconds - elapsed
        while row["state"] == "DRAINING":
            self.check(not row["urgent"])
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self.error(self.timeout)
            time.sleep(min(1, remaining))
            row = self.observe(expected=initial["generation"])
        return row

    def outgoing(self, *, already_drained=False):
        b, state = self.book, self.state()
        self.check(state in (State.NOT_STARTED, State.BEGUN, State.DRAIN_FAILED, State.DRAINED, State.URGENT))
        row = self.observe()
        if already_drained:
            self.check(row["state"] == "DRAINED" and not row["urgent"])
        if state == State.NOT_STARTED and row["state"] == "ACTIVE":
            self._start(row)
            state = State.BEGUN
            row = self.observe(expected=row["generation"])
        frozen = None
        if state == State.NOT_STARTED:
            self.check(self.change.returning and row["state"] == "DRAINED" and not row["urgent"])
            initial = b.inherited()
        elif state in (State.DRAINED, State.URGENT):
            frozen = self.frozen()
            initial = self.initial(frozen)
        else:
            initial = self.initial()
        self.match_generation(row, initial["generation"])
        if state == State.BEGUN and row["state"] == "DRAINING":
            row = self.poll(initial, row)
        proof = dict(row, decision=initial["decision"])
        if row["state"] == "DRAIN_FAILED":
            self.check(state in (State.BEGUN, State.DRAIN_FAILED) and not row["urgent"])
            self.check(self.adapter.verifyFrame(initial, None) is True)
            if state == State.BEGUN:
                b.save(b.record("failed"), proof)
                b.save(b.failure, proof)
            raise self.error(self.urgent_required)
        self.check(row["state"] == "DRAINED" and row["urgent"] == b.failure.exists())
        urgent = None
        if row["urgent"]:
            self.check(self.change.returning)
            urgent = self.adapter.authorizeUrgentReturn(initial, self.failure(initial))
            self.check_urgent(initial, urgent)
            if frozen:
                self.check(urgent == b.urgent(frozen))
        self.check(self.adapter.proveQuiet(proof) is True)
        self.check(self.adapter.verifyFrame(initial, urgent and urgent["event"]) is True)
        if urgent:
            b.save(b.record("urgent"), urgent)
        b.save(b.record("outgoing"), proof)
        if not frozen:
            b.save(b.first, proof)

    def stopped(self):
        # The caller has verified the exited cohort and its quiescence.
        first = self.frozen()
        if self.book.stop.exists():
            self.check(self.book.read(self.book.stop) == first)
        else:
            self.book.save(self.book.stop, first)
        return first

    def isolated(self, first, stage_digest):
        return {"contract": VERSION, "module": self.change.module, "changeSha256": digest(vars(self.change)),
                "first": digest(first), "decision": self.decision, "stageSha256": stage_digest}

    def activation_target(self, second):
        return second["configurationDigest"]

    def activation_state(self, first):
        b = self.book
        isolated, claim, receipt = map(b.record, ("isolated", "activate.claim", "activate.receipt"))
        if not isolated.exists():
            self.check(not claim.exists() and not receipt.exists())
            return State.STOPPED
        row = b.read(isolated)
        self.check(pin(row["stageSha256"]) and row == self.isolated(first, row["stageSha256"]))
        if not claim.exists():
            self.check(not receipt.exists())
            return State.SUCCESSOR_ISOLATED
        saved = b.read(claim)
        self.check(b.read(b.activation) == self.activation_link(row, saved))
        second = saved["second"]
        self.validate(second, successor=True)
        self.check(second["run"] == b.log.path.name and second["decision"] == self.decision
                   and second["generation"] == first["generation"] and second["state"] == "DRAINED"
                   and second["urgent"] == first["urgent"] and saved == self.claim(first, second))
        if not receipt.exists():
            return State.SECOND_PROOF  # A claim alone is never permission to replay.
        b.confirm("activate", saved, {"generation": first["generation"] + 1, "state": "ACTIVE"})
        return State.ACTIVATED

    def activation_link(self, marker, claim):
        return {"run": self.book.log.path.name, "isolation": digest(marker), "claim": digest(claim)}

    def claim(self, first, second):
        return {"first": digest(first), "second": second, "target": self.activation_target(second)}

    def successor_isolated(self, stamp, stage_digest):
        b, first = self.book, self.frozen()
        self.check(b.stop.is_file() and b.read(b.stop) == first and digest(first) == stamp and pin(stage_digest))
        state = self.activation_state(first)
        self.check(not b.activation.exists())
        marker = self.isolated(first, stage_digest)
        if state == State.STOPPED:
            b.save(b.record("isolated"), marker)
        else:
            self.check(state == State.SUCCESSOR_ISOLATED and b.read(b.record("isolated")) == marker)
        return first, marker

    def activate(self, stamp, stage_digest, deadline):
        b = self.book
        first, marker = self.successor_isolated(stamp, stage_digest)
        second = self.observe(True, deadline, first["generation"])
        if second["state"] == "DRAIN_FAILED":
            b.save(b.record("failed"), dict(second, decision=first["decision"]))
            raise self.error(self.urgent_required)
        self.check(second["state"] == "DRAINED" and second["urgent"] == first["urgent"])
        self.check(self.adapter.proveQuiet(second) is True)
        claim, urgent = self.claim(first, second), b.urgent(first)
        # Reserve across runs before the per-run claim. Neither can be replayed.
        b.save(b.activation, self.activation_link(marker, claim))
        b.log.effect(b.prefix + "-activate", claim, lambda: self.adapter.activateFrame(
            first, claim["target"], urgent and urgent["event"], deadline))
        self.check(self.activation_state(first) == State.ACTIVATED)
