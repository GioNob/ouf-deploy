"""D-141. A2 owns the SQL transitions. Only the outgoing poller can certify quiet."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import time

from mandate import Held, digest, need
import semantic_database as database
from semantic_t2_install_books import (STEP_A, check_drained, drain_profile, drained_file,
                                       evidence_digest, row_bytes, unique)
from store import read, save


HELD = "SEMANTIC_DISCOVERY_DRAIN_HELD"
URGENT = "SEMANTIC_DISCOVERY_URGENT_RETURN_REQUIRED"
GENERATION = "SEMANTIC_DISCOVERY_GENERATION_DRIFT"
PATH = "/api/semantic/v1/operations/discovery/drain"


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


def command(db, oid, proof, argument, guard, *, activation=None):
    """Fixed invoker SQL, no interpolation of HTTP text, host names or decision text."""
    g, ref = proof["generation"], proof["decision"]
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and re.fullmatch("[0-9]+", oid), HELD)
    if activation is not None:
        need(evidence_digest(activation) and (argument == "LEGACY" or evidence_digest(argument)), HELD)
        call = f"activate_discovery_frame({g},'{argument}','{activation}')"
        urgent = "true" if proof["urgent"] else "false"
        condition = f"""urgent={urgent} AND EXISTS (
          SELECT FROM ouf_sem.discovery_frame_event
          WHERE generation={g} AND action='BEGIN' AND decision_ref='{ref}')"""
    else:
        need(type(argument) is int and 0 < argument < 2**31, HELD)
        call = f"begin_discovery_drain({g},{argument},'{ref}')"
        source = proof["configurationDigest"]
        need(evidence_digest(source), HELD)
        legacy = ",'LEGACY'" if proof["role"] == STEP_A["forward"] else ""
        condition = f"NOT urgent AND configuration_digest IN ('{source}'{legacy})"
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
        if expected is not None and row["generation"] != expected:
            save(self.log.path / "discovery-generation-drift", {**proof, "expected": expected})
            raise Held(GENERATION)
        if row["state"] == "DRAIN_FAILED":
            save(self.log.path / "discovery-failed", proof)
            raise Held(URGENT)
        need(row["configurationDigest"] == self.profile[side + "Digest"], HELD)
        self.guard(deadline)
        return proof

    def outgoing(self, *, already_drained=False):
        initial = self.observe(self.source)
        if already_drained:
            need(initial["state"] == "DRAINED" and not initial["urgent"], HELD)
        if initial["state"] == "DRAINED" and initial["urgent"]:
            proof = self.reconciled(initial)
        elif initial["state"] == "DRAINED" and not self.forward:
            # The signed or gated forward never activated. Preserve its BEGIN fence.
            forward = self.frozen(self.model["roles"]["forward"])
            if initial["generation"] != forward["generation"]:
                save(self.log.path / "discovery-generation-drift", {**initial, "expected": forward["generation"]})
                raise Held(GENERATION)
            proof = {**initial, "decision": forward["decision"]}
        else:
            need(initial["state"] == "ACTIVE" and not initial["urgent"], HELD)
            seconds = self.profile["maxSeconds"]
            self.log.effect("discovery-begin", {"initial": initial, "maxSeconds": seconds},
                            lambda: command(self.db, self.oid, initial, seconds, lambda: self.guard(None)))
            deadline = time.monotonic() + seconds
            while True:
                # The DB clock alone decides DRAIN_FAILED, including on the final GET.
                proof = self.observe(self.source, expected=initial["generation"])
                need(not proof["urgent"] and proof["state"] in ("DRAINING", "DRAINED"), HELD)
                if proof["state"] == "DRAINED":
                    break
                remaining = deadline - time.monotonic()
                need(remaining > 0, "DISCOVERY_TIMEOUT_UNCONFIRMED")
                time.sleep(min(1, remaining))
        save(self.log.path / "discovery-outgoing", proof)
        save(self.first, proof)

    def reconciled(self, proof):
        # Only a new reviewed return may consume the DBA's completed urgent recovery.
        need(self.role == STEP_A["return"], HELD)
        receipt = json.loads(row_bytes(self.home / "urgent-return.json", need), object_pairs_hook=unique)
        need(type(receipt) is dict and receipt.keys() == {"failedRun", "stopProofSha256"}
             and type(receipt["failedRun"]) is str and re.fullmatch("[1-9][0-9]{0,20}", receipt["failedRun"])
             and evidence_digest(receipt["stopProofSha256"]), HELD)
        run = self.log.path.parent / receipt["failedRun"]
        failed = read(run / "discovery-failed")
        g = proof["generation"]
        begin = read(run / "discovery-begin.claim")
        if failed["generation"] != g:
            save(self.log.path / "discovery-generation-drift", {**proof, "expected": failed["generation"]})
            raise Held(GENERATION)
        need(read(run / "discovery-begin.receipt") == {
             "planSha256": digest(begin), "result": {"generation": g, "state": "DRAINING"}}
             and begin["initial"]["decision"] == failed["decision"]
             and begin["initial"]["generation"] == g and failed["run"] == run.name
             and failed["state"] == "DRAIN_FAILED" and failed["urgent"] is False
             and all(failed[k] == v for k, v in self.scope.items())
             and failed["decision"] == digest(read(run / "plan"))
             and failed["configurationDigest"] == proof["configurationDigest"], HELD)
        ref = digest({"failure": failed, "stopProofSha256": receipt["stopProofSha256"]})
        need(self.db.psql(f"""SELECT to_json(EXISTS(SELECT FROM ouf_sem.discovery_frame_event
              WHERE generation={g} AND action='URGENT' AND decision_ref='{ref}'));""", observe=True) is True, HELD)
        save(self.log.path / "discovery-urgent", {**receipt, "event": ref})
        return {**proof, "decision": failed["decision"]}

    def frozen(self, role=None):
        role = role or self.role
        raw = row_bytes(self.home / drained_file(role), need)
        proof = json.loads(raw, object_pairs_hook=unique)
        check_drained(proof, role, self.model, self.scope["siteSha256"], need)
        need(read(self.log.path.parent / proof["run"] / "discovery-outgoing") == proof, HELD)
        return proof

    def activate(self, stamp, deadline):
        first = self.frozen()
        need(digest(first) == stamp, HELD)
        second = self.observe(self.target, deadline, first["generation"])
        need(second["state"] == "DRAINED" and second["urgent"] == first["urgent"], HELD)
        target = "LEGACY" if self.role == STEP_A["return"] else second["configurationDigest"]
        claim = {"first": stamp, "second": second, "target": target}
        self.log.effect("discovery-activate", claim,
                        lambda: command(self.db, self.oid, first, target, lambda: self.guard(deadline), activation=self.decision))
