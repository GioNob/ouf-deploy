"""D-141. A2 confirms an already quiet frame. Only Semantic reconciles unfinished work."""
from enum import Enum, auto
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import time

from mandate import Held, digest, need
import semantic_database as database
from semantic_t2_install_books import (STEP_A, check_drain_observation, drain_profile, drained_file,
                                       evidence_digest, row_bytes, unique)
from store import read, save


HELD = "SEMANTIC_DISCOVERY_DRAIN_HELD"
URGENT = "SEMANTIC_DISCOVERY_URGENT_RETURN_REQUIRED"
GENERATION = "SEMANTIC_DISCOVERY_GENERATION_DRIFT"
PATH = "/api/semantic/v1/operations/discovery/drain"


BEGIN_FILES = {"discovery-begin.claim", "discovery-begin.receipt"}


class State(Enum):
    NOT_STARTED = auto()
    BEGUN = auto()
    DRAIN_FAILED = auto()
    DRAINED = auto()
    STOPPED = auto()


def observation_run(root, proof):
    run = proof["run"]
    need(type(run) is str and re.fullmatch("[1-9][0-9]{0,20}", run), HELD)
    return root / run


class History:
    """Immutable milestones under the entrypoint lock. Run numbers only locate evidence."""
    def __init__(self, root, plan, role, *, home=None):
        self.root, self.plan, self.role = root, plan, role
        self.home = home
        self.model, self.site = plan["rowModel"], plan["rowSiteSha256"]
        self.roles = self.model["roles"]
        need(evidence_digest(self.site) and role in self.roles.values(), HELD)
        prefix = f"discovery-{self.site}-{role}-"
        self.begin = root / (prefix + "begin")
        self.failure = root / (prefix + "failed")
        self.stop = root / (prefix + "stopped")

    def origin(self):
        initial = read(self.begin)
        check_drain_observation(initial, self.role, self.model, self.site, "ACTIVE", need)
        run = observation_run(self.root, initial)
        plan = read(run / "plan")
        direction = "forward" if "successorImage" in plan else "return"
        claim = {"initial": initial, "maxSeconds": self.model["discoveryDrain"]["maxSeconds"]}
        # Older BEGIN receipts recorded the intermediate state. Neither format
        # proves DRAINED: that always requires the independent control reads.
        receipt = run / "discovery-begin.receipt"
        committed = {"planSha256": digest(claim), "result": {"generation": initial["generation"], "action": "BEGIN"}}
        previous = {**committed, "result": {"generation": initial["generation"], "state": "DRAINING"}}
        need(plan["rowModel"] == self.model and plan["rowSiteSha256"] == self.site
             and plan["old"] == self.plan["old"] and plan["rowDatabase"] == self.plan["rowDatabase"]
             and self.roles[direction] == self.role and initial["decision"] == digest(plan)
             and receipt.is_file() and (run / "discovery-begin.claim").is_file()
             and read(run / "discovery-begin.claim") == claim
             and read(receipt) in (committed, previous)
             and not (run / "discovery-begin.failure").exists(), HELD)
        return initial

    def failed(self, initial):
        failed = read(self.failure)
        check_drain_observation(failed, self.role, self.model, self.site, "DRAIN_FAILED", need)
        run = observation_run(self.root, failed)
        need(failed["decision"] == initial["decision"] and failed["generation"] == initial["generation"]
             and read(run / "discovery-failed") == failed, HELD)
        return failed

    def authorization(self, initial, receipt):
        failed = self.failed(initial)
        need(self.role == STEP_A["return"] and type(receipt) is dict
             and receipt.keys() == {"failedRun", "stopProofSha256"} and receipt["failedRun"] == failed["run"]
             and evidence_digest(receipt["stopProofSha256"]), HELD)
        return {**receipt, "event": digest({"failure": failed, "stopProofSha256": receipt["stopProofSha256"]})}

    def inherited(self):
        need(self.role == self.roles["return"] and not self.begin.exists(), HELD)
        owner = History(self.root, self.plan, self.roles["forward"])
        need(owner.stop.is_file(), HELD)
        stopped = read(owner.stop)
        # Offline stop accounting has only the journal. Live transitions also
        # require the original book proof, even after a return was interrupted.
        if self.home is not None:
            raw = row_bytes(self.home / drained_file(owner.role), need)
            need(json.loads(raw, object_pairs_hook=unique) == stopped, HELD)
        return owner.validate(stopped)

    def validate(self, proof):
        check_drain_observation(proof, self.role, self.model, self.site, "DRAINED", need)
        run = observation_run(self.root, proof)
        need(read(run / "discovery-outgoing") == proof, HELD)
        initial = self.origin() if self.begin.exists() else self.inherited()
        need(proof["generation"] == initial["generation"] and proof["decision"] == initial["decision"]
             and proof["urgent"] == self.failure.exists(), HELD)
        if proof["urgent"]:
            urgent = read(run / "discovery-urgent")
            need(urgent == self.authorization(initial, {k: urgent[k] for k in ("failedRun", "stopProofSha256")}), HELD)
        return initial


def stop_evidence(directory, plan):
    """Only account for a complete BEGIN pair in its own run, including on replan."""
    files = {name for name in BEGIN_FILES if os.path.lexists(directory / name)}
    if "rowModel" not in plan:
        return None if files else {}
    try:
        direction = "forward" if "successorImage" in plan else "return"
        history = History(directory.parent, plan, plan["rowModel"]["roles"][direction])
        proof = read(directory / "discovery-outgoing")
        initial = history.validate(proof)
        need(proof["run"] == directory.name and files == (BEGIN_FILES if initial["run"] == directory.name else set()), HELD)
        evidence = {"begin": initial, "outgoing": proof}
        if proof["urgent"]:
            evidence["urgent"] = read(directory / "discovery-urgent")
        return {"discovery": evidence}
    except (Held, OSError, KeyError, ValueError, TypeError):
        return None


def frame_condition(initial):
    source = initial["configurationDigest"]
    need(evidence_digest(source), HELD)
    legacy = ",'LEGACY'" if initial["role"] == STEP_A["forward"] else ""
    return f"configuration_digest IN ('{source}'{legacy})"


def events(g, ref, urgent=None):
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and (urgent is None or evidence_digest(urgent)), HELD)
    def exists(action, decision):
        return f"""EXISTS (SELECT FROM ouf_sem.discovery_frame_event
            WHERE generation={g} AND action='{action}' AND decision_ref='{decision}')"""
    return exists("BEGIN", ref) + (" AND " + exists("URGENT", urgent) if urgent else "")


def status(home, profile, side, deadline):
    """Use only the private, rotating operations grant. No redirect, proxy or HTTP fallback."""
    try:
        grant = json.loads(row_bytes(home / "operations-token.json", need, limit=32768),
                           object_pairs_hook=unique)
        need(grant.keys() == {"tenant", "capability", "accessToken"}
             and grant["tenant"] == profile["operationsTenant"]
             and grant["capability"] == profile["capability"]
             and re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", grant["accessToken"]), HELD)
        conn = http.client.HTTPSConnection(profile[side + "Host"], timeout=database.observation_timeout(deadline))
        try:
            conn.request("GET", PATH, headers={"Authorization": "Bearer " + grant["accessToken"],
                                              "Cache-Control": "no-cache", "Accept": "application/json"})
            response = conn.getresponse()
            cache = {v.strip().lower() for v in response.getheader("Cache-Control", "").split(",")}
            need(response.status == 200 and "no-store" in cache
                 and response.getheader("Content-Type", "").partition(";")[0] == "application/json", HELD)
            raw = response.read(8193)
            need(len(raw) <= 8192, HELD)
            return json.loads(raw, object_pairs_hook=unique)
        finally:
            conn.close()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException):
        raise Held(HELD) from None


def confirm_if_quiet(proof):
    """Run after BEGIN under its exclusive fence, in a fresh READ COMMITTED statement."""
    # DiscoveryFrame.progress's ordinary final step. Evaluate the clock *after*
    # the full V33 predicate. No slot, job, lease or urgent recovery writes.
    sql = f"""UPDATE ouf_sem.discovery_frame SET state='DRAINED'
 WHERE generation={proof["generation"]} AND state='DRAINING' AND NOT urgent
   AND CASE WHEN ouf_sem.discovery_quiescent() THEN deadline>clock_timestamp() ELSE false END;"""
    if proof["role"] == STEP_A["forward"]:
        # #85 cannot progress a frozen frame. Roll back BEGIN too if quiet
        # was lost between preflight and the fence, or the deadline elapsed.
        sql += """
 IF NOT FOUND THEN RAISE EXCEPTION 'legacy drain unconfirmed'; END IF;"""
    return sql


def command(db, oid, proof, argument, guard, *, activation=None, urgent_event=None):
    """Fixed invoker SQL, no interpolation of HTTP text, host names or decision text."""
    g, ref = proof["generation"], proof["decision"]
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and re.fullmatch("[0-9]+", oid), HELD)
    if activation is not None:
        need(evidence_digest(activation) and (argument == "LEGACY" or evidence_digest(argument)), HELD)
        call = f"activate_discovery_frame({g},'{argument}','{activation}')"
        urgent = "true" if proof["urgent"] else "false"
        need(proof["urgent"] == (urgent_event is not None), HELD)
        condition = f"urgent={urgent} AND {events(g, ref, urgent_event)}"
    else:
        need(type(argument) is int and 0 < argument < 2**31, HELD)
        call = f"begin_discovery_drain({g},{argument},'{ref}')"
        condition = "NOT urgent AND " + frame_condition(proof)
    db.guarded_commit(f"""BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path=pg_catalog,ouf_sem;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='10s';
DO $drain$ BEGIN
 IF (SELECT oid::text FROM pg_database WHERE datname=current_database()) IS DISTINCT FROM '{oid}'
    OR session_user <> current_user THEN RAISE EXCEPTION 'database drift'; END IF;
 PERFORM FROM ouf_sem.discovery_frame WHERE generation={g} AND {condition} FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'frame drift'; END IF;
 IF ouf_sem.{call} IS DISTINCT FROM true THEN RAISE EXCEPTION 'transition denied'; END IF;
 {confirm_if_quiet(proof) if activation is None else ""}
END $drain$;
""", guard)
    if activation is None:
        return {"generation": g, "action": "BEGIN"}
    return {"generation": g + 1, "state": "ACTIVE"}


class Drain:
    def __init__(self, executor, plan):
        self.log = executor.log
        self.model = model = plan["rowModel"]
        self.role = model["roles"][executor.req["direction"]]
        self.profile = profile = executor.cfg["semantic"]["discoveryDrain"]
        drain_profile(profile, need)
        need(profile == model["discoveryDrain"], HELD)
        binding = executor.cfg["semanticT2Base"]["releases"][str(model["origin"])]["site"]
        raw = row_bytes(Path(binding["path"]), need, limit=8388608)
        need(hashlib.sha256(raw).hexdigest() == binding["sha256"], HELD)
        site = json.loads(raw, object_pairs_hook=unique)
        need(site["rowModel"] == model and site["originalCid"] == plan["old"], HELD)
        self.home = Path(site["custody"])
        self.scope = {"role": self.role, "siteSha256": binding["sha256"]}
        self.source, self.target = ("source", "target") if executor.forward else ("target", "source")
        self.decision = digest(plan)
        self.db = database.Database(executor.cfg)
        self.oid = plan["rowDatabase"]["databaseOid"]
        self.first = self.home / drained_file(self.role)
        self.forward = executor.forward
        need(plan["rowSiteSha256"] == binding["sha256"], HELD)
        self.history = History(self.log.path.parent, plan, self.role, home=self.home)

    def guard(self, deadline):
        if self.log.guard is not None:
            self.log.guard()
        need(deadline is None or time.monotonic() < deadline, "DISCOVERY_WINDOW_EXPIRED")

    def observe(self, side, deadline=None, expected=None):
        self.guard(deadline)
        row = status(self.home, self.profile, side, deadline)
        need(type(row) is dict and row.keys() - {"deadline"} == {"state", "generation", "configurationDigest", "urgent"}
             and row["state"] in ("ACTIVE", "DRAINING", "DRAINED", "DRAIN_FAILED")
             and type(row["generation"]) is int and 0 <= row["generation"] < 2**63 - 1
             and type(row["urgent"]) is bool and evidence_digest(row["configurationDigest"]), HELD)
        proof = {**self.scope, "run": self.log.path.name, "decision": self.decision, "observedAtNs": time.time_ns(),
                 **{k: row[k] for k in ("state", "generation", "configurationDigest", "urgent")}}
        self.match_generation(proof, expected)
        need(row["configurationDigest"] == self.profile[side + "Digest"], HELD)
        self.guard(deadline)
        return proof

    def match_generation(self, proof, expected):
        if expected is not None and proof["generation"] != expected:
            save(self.log.path / "discovery-generation-drift", {**proof, "expected": expected})
            raise Held(GENERATION)

    def state(self):
        history = self.history
        if history.stop.exists():
            need(read(history.stop) == self.frozen(), HELD)
            return State.STOPPED
        if self.first.exists():
            return State.DRAINED
        if history.failure.exists():
            need(history.begin.is_file(), HELD)
            return State.DRAIN_FAILED
        if history.begin.exists():
            return State.BEGUN
        return State.NOT_STARTED

    def verify_frame(self, initial, urgent=None):
        g = initial["generation"]
        need(re.fullmatch("[0-9]+", self.oid), HELD)
        condition = events(g, initial["decision"], urgent)
        self.guard(None)
        need(self.db.psql(f"""SELECT to_json(EXISTS(SELECT FROM ouf_sem.discovery_frame
            WHERE generation={g} AND urgent={'true' if urgent else 'false'} AND {frame_condition(initial)}
            AND (SELECT oid::text FROM pg_database WHERE datname=current_database())='{self.oid}'
            AND {condition}));""", observe=True) is True, HELD)
        self.guard(None)

    def start(self, initial):
        need(initial["state"] == "ACTIVE" and not initial["urgent"], HELD)
        if self.role == STEP_A["forward"]:
            # Keep #85 ACTIVE and the one-shot claim available until it has
            # finished. This advisory read never substitutes for the locked check.
            self.guard(None)
            need(self.db.psql("SELECT to_json(ouf_sem.discovery_quiescent());", observe=True) is True,
                 "SEMANTIC_DISCOVERY_LEGACY_NOT_QUIESCENT")
        seconds = self.profile["maxSeconds"]
        def begin():
            # Publish the locator before committing. An uncertain claim cannot be replayed.
            save(self.history.begin, initial)
            return command(self.db, self.oid, initial, seconds, lambda: self.guard(None))
        self.log.effect("discovery-begin", {"initial": initial, "maxSeconds": seconds}, begin)

    def outgoing(self, *, already_drained=False):
        state = self.state()
        need(state != State.STOPPED, HELD)
        row = self.observe(self.source)
        if already_drained:
            need(row["state"] == "DRAINED" and not row["urgent"], HELD)
        frozen = None
        if state == State.NOT_STARTED and row["state"] == "ACTIVE":
            self.start(row)
            state = State.BEGUN
            row = self.observe(self.source, expected=row["generation"])
        if state == State.NOT_STARTED:
            # Only a stopped, unactivated forward can supply a pre-existing fence.
            need(not self.forward and row["state"] == "DRAINED" and not row["urgent"], HELD)
            initial = self.history.inherited()
        elif state == State.DRAINED:
            frozen = self.read_first()
            initial = self.history.validate(frozen)
        else:
            initial = self.history.origin()
        self.match_generation(row, initial["generation"])
        if state == State.BEGUN and row["state"] == "DRAINING":
            self.verify_frame(initial)
            elapsed = max(0, time.time_ns() - initial["observedAtNs"]) / 1e9
            deadline = time.monotonic() + self.profile["maxSeconds"] - elapsed
            while row["state"] == "DRAINING":
                need(not row["urgent"], HELD)
                remaining = deadline - time.monotonic()
                need(remaining > 0, "DISCOVERY_TIMEOUT_UNCONFIRMED")
                time.sleep(min(1, remaining))
                row = self.observe(self.source, expected=initial["generation"])
        proof = dict(row, decision=initial["decision"])
        if row["state"] == "DRAIN_FAILED":
            need(state in (State.BEGUN, State.DRAIN_FAILED) and not row["urgent"], HELD)
            self.verify_frame(initial)
            if state == State.BEGUN:
                save(self.log.path / "discovery-failed", proof)
                save(self.history.failure, proof)
            raise Held(URGENT)
        need(row["state"] == "DRAINED" and row["urgent"] == self.history.failure.exists(), HELD)
        if frozen:
            need(row["urgent"] == frozen["urgent"], HELD)
        self.publish(proof, initial, frozen)

    def publish(self, proof, initial, frozen):
        urgent = None
        if proof["urgent"]:
            receipt = json.loads(row_bytes(self.home / "urgent-return.json", need), object_pairs_hook=unique)
            urgent = self.history.authorization(initial, receipt)
            if frozen:
                need(urgent == read(observation_run(self.log.path.parent, frozen) / "discovery-urgent"), HELD)
        self.verify_frame(initial, urgent and urgent["event"])
        if urgent:
            save(self.log.path / "discovery-urgent", urgent)
        save(self.log.path / "discovery-outgoing", proof)
        if not frozen:
            save(self.first, proof)

    def read_first(self):
        return json.loads(row_bytes(self.first, need), object_pairs_hook=unique)

    def frozen(self):
        proof = self.read_first()
        self.history.validate(proof)
        return proof

    def stopped(self):
        # Called only after the pipeline verifies quiescence and the exited cohort.
        proof = self.frozen()
        if self.history.stop.exists():
            need(read(self.history.stop) == proof, HELD)
        else:
            save(self.history.stop, proof)
        return proof

    def activate(self, stamp, deadline):
        first = self.frozen()
        need(read(self.history.stop) == first and digest(first) == stamp, HELD)
        second = self.observe(self.target, deadline, first["generation"])
        if second["state"] == "DRAIN_FAILED":
            save(self.log.path / "discovery-failed", dict(second, decision=first["decision"]))
            raise Held(URGENT)
        need(second["state"] == "DRAINED" and second["urgent"] == first["urgent"], HELD)
        target = "LEGACY" if self.role == STEP_A["return"] else second["configurationDigest"]
        claim = {"first": stamp, "second": second, "target": target}
        urgent = read(observation_run(self.log.path.parent, first) / "discovery-urgent") if first["urgent"] else None
        self.log.effect("discovery-activate", claim,
                        lambda: command(self.db, self.oid, first, target, lambda: self.guard(deadline), activation=self.decision,
                                        urgent_event=urgent and urgent["event"]))
