"""D-141. A2 owns the SQL transitions. Only the outgoing poller can certify quiet."""
from change_frame.contract import Change, VERSION, release_pin
from change_frame.engine import Engine, Ledger, State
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
        receipt = {"planSha256": digest(claim), "result": {"generation": initial["generation"], "state": "DRAINING"}}
        need(plan["rowModel"] == self.model and plan["rowSiteSha256"] == self.site
             and plan["old"] == self.plan["old"] and plan["rowDatabase"] == self.plan["rowDatabase"]
             and self.roles[direction] == self.role and initial["decision"] == digest(plan)
             and (run / "discovery-begin.receipt").is_file()
             and read(run / "discovery-begin.claim") == claim
             and read(run / "discovery-begin.receipt") == receipt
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
END $drain$;
""", guard)
    return {"generation": g + int(activation is not None), "state": "ACTIVE" if activation else "DRAINING"}


class SemanticLedger(Ledger):
    """Retain the V33 book, journal paths and site custody checks."""
    def __init__(self, change, log, plan, home):
        super().__init__(change, log, read, save, prefix="discovery")
        self.history = History(self.root, plan, change.role, home=home)
        self.first = home / drained_file(change.role)

    def origin(self):
        return self.history.origin()

    def inherited(self):
        return self.history.inherited()

    def validate(self, proof):
        return self.history.validate(proof)

    def failed(self, initial):
        return self.history.failed(initial)

    def read_first(self):
        return json.loads(row_bytes(self.first, need), object_pairs_hook=unique)


class Drain(Engine):
    """V33 adapter. The existing row transition binds both releases and qualification.json."""
    contract, module = VERSION, "semantic"
    held, urgent_required, timeout, error = HELD, URGENT, "DISCOVERY_TIMEOUT_UNCONFIRMED", Held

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
        self.source, self.target = ("source", "target") if executor.forward else ("target", "source")
        self.decision = digest(plan)
        self.db = database.Database(executor.cfg)
        self.oid = plan["rowDatabase"]["databaseOid"]
        need(plan["rowSiteSha256"] == binding["sha256"], HELD)

        def release(side):
            return release_pin({"image": model[side + "Image"], "configurationSha256": model[side + "Sha256"],
                                "switches": model["before" if side == "source" else "after"],
                                "expectedSchema": "V33"})
        try:
            change = Change(self.module, binding["sha256"], self.role, profile["maxSeconds"],
                            release(self.source), release(self.target), profile[self.source + "Digest"],
                            profile[self.target + "Digest"], model["qualificationSha256"], not executor.forward)
        except ValueError:
            raise Held(HELD) from None
        super().__init__(change, self.decision, self, SemanticLedger(change, self.log, plan, self.home))

    def scope(self):
        # The closed V33 wire format has an implicit module (discovery-* and rowModel).
        return {"role": self.role, "siteSha256": self.change.site}

    def guard(self, deadline):
        if self.log.guard is not None:
            self.log.guard()
        need(deadline is None or time.monotonic() < deadline, "DISCOVERY_WINDOW_EXPIRED")

    def status(self, *, successor, deadline):
        side = self.target if successor else self.source
        self.guard(deadline)
        row = status(self.home, self.profile, side, deadline)
        need(type(row) is dict and row.keys() - {"deadline"} == {"state", "generation", "configurationDigest", "urgent"}
             and row["state"] in ("ACTIVE", "DRAINING", "DRAINED", "DRAIN_FAILED")
             and type(row["generation"]) is int and 0 <= row["generation"] < 2**63 - 1
             and type(row["urgent"]) is bool and evidence_digest(row["configurationDigest"]), HELD)
        self.guard(deadline)
        return {k: row[k] for k in ("state", "generation", "configurationDigest", "urgent")}

    def match_generation(self, proof, expected):
        if expected is not None and proof["generation"] != expected:
            save(self.log.path / "discovery-generation-drift", {**proof, "expected": expected})
            raise Held(GENERATION)

    def verifyFrame(self, initial, urgent=None):
        g = initial["generation"]
        need(re.fullmatch("[0-9]+", self.oid), HELD)
        condition = events(g, initial["decision"], urgent)
        self.guard(None)
        need(self.db.psql(f"""SELECT to_json(EXISTS(SELECT FROM ouf_sem.discovery_frame
            WHERE generation={g} AND urgent={'true' if urgent else 'false'} AND {frame_condition(initial)}
            AND (SELECT oid::text FROM pg_database WHERE datname=current_database())='{self.oid}'
            AND {condition}));""", observe=True) is True, HELD)
        self.guard(None)
        return True

    def beginDrain(self, initial, seconds):
        return command(self.db, self.oid, initial, seconds, lambda: self.guard(None))

    def authorizeUrgentReturn(self, initial, failure):
        # HUMAN/DBA owns authorization. verifyFrame additionally requires the SQL URGENT event.
        receipt = json.loads(row_bytes(self.home / "urgent-return.json", need), object_pairs_hook=unique)
        return self.book.history.authorization(initial, receipt)

    def proveQuiet(self, observation):
        # Only the private module poller certifies quiet. A queue snapshot cannot replace it.
        return observation["state"] == "DRAINED" and (not observation["urgent"] or self.role == STEP_A["return"])

    def activation_target(self, second):
        return "LEGACY" if self.role == STEP_A["return"] else second["configurationDigest"]

    def activateFrame(self, first, target, urgent_event, deadline):
        return command(self.db, self.oid, first, target, lambda: self.guard(deadline),
                       activation=self.decision, urgent_event=urgent_event)
