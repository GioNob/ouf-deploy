"""Private A2 subprocess. All operations inherit the weekly service's flock."""
from enum import Enum, auto
import http.client
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "semantic_provider_r3")]
import ontopia_weekly as w
import pipeline
import runbooks
import semantic
import semantic_discovery_drain as drain
from semantic_t2_install_books import (DIRECT, MIRROR_KEYS, WEEKLY_FILES, channel_source,
                                       mirror_binding, row_bytes, weekly_values)
from store import Journal, read, save
from ontopia_weekly import require


# One MVCC snapshot. Only the reference columns of the published revisions and
# the D-158 candidate are projected. Never expand a map of source values.
USAGE = r"""
BEGIN READ ONLY;
SELECT bool_and(to_regclass('ouf_sem.' || name) IS NOT NULL) AS supported
FROM unnest(ARRAY['semantic_publication_set','semantic_publication_member','artifact_revision',
 'revision_adoption','immutable_semantic_snapshot','external_semantic_origin','semantic_dependency',
 'codelist_receipt','codelist_page']) AS tables(name) \gset
\if :supported
WITH published AS (
 SELECT m.semantic_id AS id, m.publication_set_id AS release, m.revision_id,
        r.definition_json AS definition
 FROM ouf_sem.semantic_publication_set s
 JOIN ouf_sem.semantic_publication_member m USING (publication_set_id)
 JOIN ouf_sem.artifact_revision r USING (revision_id)
 WHERE s.status='PUBLISHED'
), publications AS (
 SELECT id, release, ARRAY(
   SELECT DISTINCT uri FROM (
     SELECT p.id AS uri
     UNION ALL SELECT o.canonical_uri FROM ouf_sem.revision_adoption a
       JOIN ouf_sem.immutable_semantic_snapshot s USING (snapshot_id)
       JOIN ouf_sem.external_semantic_origin o USING (origin_id)
       WHERE a.revision_id=p.revision_id
     UNION ALL SELECT target_semantic_id FROM ouf_sem.semantic_dependency WHERE source_revision_id=p.revision_id
     UNION ALL SELECT regexp_replace(p.definition->>'targetVocabulary', '@[0-9a-fA-F-]{36}$', '')
     UNION ALL SELECT v #>> '{}' FROM jsonb_path_query(p.definition,
       'strict $.** ? (@.type() == "object").keyvalue() ? (@.key == "classIri" ||
        @.key == "propertyIri" || @.key == "rangeIri" || @.key == "schemeIri" ||
        @.key == "conceptIri" || @.key == "concept" || @.key == "vocabularyRef" ||
        @.key == "canonicalUri").value') v
     UNION ALL SELECT jsonb_array_elements_text(p.definition->'domainRefs')
     UNION ALL SELECT jsonb_array_elements_text(p.definition->'rangeRefs')
   ) refs WHERE uri ~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$' ORDER BY uri
 ) AS uris FROM published p
), candidates AS (
 SELECT tenant_id, index_ref, candidate->'rule' AS rule
 FROM ouf_sem.codelist_receipt WHERE candidate IS NOT NULL AND candidate <> 'null'::jsonb
), rules AS (
 SELECT DISTINCT rule->>'ruleId' AS id, rule->>'publicationSetId' AS release,
   ARRAY(SELECT DISTINCT uri FROM (
      SELECT unnest(ARRAY[rule->>'propertyIri',rule->>'rangeIri',rule->>'branchIri',
                          rule#>>'{vocabulary,schemeIri}']) AS uri
      UNION ALL SELECT concept->>'iri' FROM ouf_sem.codelist_page page
      CROSS JOIN LATERAL jsonb_array_elements(page.content->'concepts') concept
      WHERE page.tenant_id=c.tenant_id AND page.index_ref=c.index_ref
   ) refs ORDER BY uri) AS uris
 FROM candidates c
)
SELECT json_build_object('complete',true,
 'publications',coalesce((SELECT json_agg(p ORDER BY id,release) FROM publications p),'[]'),
 'rules',coalesce((SELECT json_agg(r ORDER BY id,release) FROM rules r),'[]'));
\else
SELECT json_build_object('schemaUnsupported',true);
\endif
COMMIT;
"""


def snapshot_mount(cfg, doc=None):
    if doc is None:
        doc = semantic.Engine(cfg["socket"]).inspect(cfg["containerName"])
    if "runtimeIdentity" in cfg:
        require(cfg["runtimeIdentity"].split()[1:] == [doc["Id"], doc["Image"]], "semantic_drift")
    root = Path(cfg.get("containerRoot", cfg["snapshotRoot"]))
    mount, = [m for m in doc["Mounts"] if root.is_relative_to(m["Destination"])]
    require(mount["Type"] == "bind" and mount["RW"] is False
            and not any(root in Path(m["Destination"]).parents for m in doc["Mounts"]), "snapshot_mount")
    local = Path(mount["Source"]) / root.relative_to(mount["Destination"])
    require(local.is_absolute() and local.resolve(strict=True) == local and local.is_dir(), "snapshot_mount")
    cfg.update(containerRoot=str(root), snapshotRoot=str(local))


def literal(doc, initial):
    env = dict(item.split("=", 1) for item in doc["Config"]["Env"])
    return tuple(env[k] for k in MIRROR_KEYS) == ("true", *values(initial))


def tree_for(doc, initial):
    env = dict(item.split("=", 1) for item in doc["Config"]["Env"])
    require(literal(doc, initial) or tuple(env[k] for k in MIRROR_KEYS) == ("true", *weekly_values(initial)), "weekly_profile")
    return channel_source(env["SPRING_CONFIG_IMPORT"], True, doc["Mounts"], require)


def values(binding):
    return binding["snapshotDirectory"], binding["manifestSha256"]


def check_tree(tree, binding, initial, *, previous=None, keys=WEEKLY_FILES):
    # During recovery either leaf can already have been replaced.
    for i, key in enumerate(keys):
        path = tree / key
        actual = (row_bytes(path, require, private=False).decode() if path.exists()
                  else values(initial)[i])
        require(not path.is_symlink() and (actual == values(binding)[i] or
                previous and actual == values(previous)[i]), "weekly_tree")


def publish_tree(tree, binding, initial, previous, *, keys=WEEKLY_FILES, undo=False):
    check_tree(tree, binding, initial, previous=previous, keys=keys)
    for name, value in zip(keys, values(binding)):
        path = tree / name
        if undo or (keys == WEEKLY_FILES and binding == initial):
            path.unlink(missing_ok=True)
        else:
            w.atomic(path, value.encode(), mode=0o444)
    w.sync_dir(tree)
    check_tree(tree, binding, initial, keys=keys)


def measure(policy, version, doc, candidate=None):
    release = runbooks.semantic_t2_release(policy, version)
    harness = Path(release["site"]["path"]).with_name(drain.HARNESS)
    pin = policy["semantic"]["discoveryDrain"]["harnessSha256"]
    config, mounts, image = doc["Config"], doc["Mounts"], doc["Image"]
    require(config["Image"] == image and config["Entrypoint"] == semantic.ENTRY)
    if candidate:
        # Project the two resolved values without touching the live configtree.
        changes = dict(zip(MIRROR_KEYS[1:], values(candidate)))
        if "ontopia" in policy["semantic"] and literal(doc, policy["semantic"]["ontopia"]):
            # Spring environment outranks the installed canonical configtree leaves.
            overrides = [key.upper().replace(".", "_").replace("-", "") + "=" + value
                         for key, value in zip(DIRECT, values(candidate))]
            config = dict(config, Env=[*config["Env"], *overrides])
        config = dict(config, Env=[k + "=" + changes[k] if k in changes else item
                                   for item in config["Env"] for k in [item.partition("=")[0]]])
    def checked():
        require(w.sha(row_bytes(harness, require, private=False)) == pin, "harness")
    checked()
    frame = drain.material_frame(config, mounts, image, pin, pending=set())
    stamp = drain.digest(frame)
    result = drain.calculate(policy["socket"], image, harness, config, mounts, required=frame["activeReferences"])
    checked()
    root = None if candidate else Path("/proc") / str(doc["State"]["Pid"]) / "root"
    require(drain.materials(config, mounts, image, pin, root=root, expected=stamp) == stamp, "material_drift")
    return result


class GateState(Enum):
    CLOSED = auto()
    ACTIVE = auto()
    RETIRE = auto()


class Cohort(pipeline.Cutover):
    """Reuse the installed head and the same gated CID. Never issue a new claim for a lost reply."""
    def __init__(self, policy, site):
        self.cfg, self.site = policy, site
        self.version = self.current_version()
        self.sup = self.supervisor(self.version)
        self.profile = self.sup["semanticIngress"]["profile"]
        self.name = site.cfg["containerName"]
        require(self.profile["containerName"] == self.name)
        self.engine = semantic.Engine(policy["socket"], guard=self.guard)
        self.doc = self.engine.inspect(self.name)
        self.cid = self.doc["Id"]
        require(self.doc["Name"] == "/" + self.name and self.doc["Image"] == self.profile["image"]
                and self.doc["Config"]["Entrypoint"] == semantic.ENTRY)
        snapshot_mount(site.cfg, self.doc)
        self.initial = policy["semantic"]["ontopia"]
        self.tree = tree_for(self.doc, self.initial)
        self.keys = DIRECT if literal(self.doc, self.initial) else WEEKLY_FILES
        local = Path(site.cfg["snapshotRoot"])
        require(not local.is_relative_to(self.tree), "snapshot_configtree")
        self.binding = w.parse(site.profile.read_bytes())["ontopia"]
        mirror_binding(self.binding, require)
        self.txn = w.parse(site.pending.read_bytes()) if site.pending.exists() else None
        if self.txn and self.txn.get("state") == "detected":
            self.txn = None  # Only read-only operations until the plan is durable.
        if self.txn:
            site.oid = self.txn["databaseOid"]
        self.frame = site.frame()

    def guard(self):
        require(self.current_version() == self.version and self.site.frame() == self.frame
                and self.engine.inspect(self.name)["Id"] == self.cid, "site_drift")
        return self.site.cfg["buildSeconds"] // 2

    def process(self, kind):
        return self.engine.process(self.cid, self.profile, kind)

    def discovery_request(self, suffix="", payload=None):
        from vertical_mock_admin import read_token
        token = read_token({"admin": {"tokenFile": self.site.cfg["discoveryTokenFile"]}})
        conn = http.client.HTTPConnection(self.profile["ipv4"], self.cfg["readinessPort"], timeout=5)
        try:
            conn.request("POST" if payload else "GET", "/api/semantic/v1/discovery-requests" + suffix,
                         body=w.encode(payload) if payload else None,
                         headers={"Authorization": "Bearer " + token, "Accept": "application/json",
                                  "Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read(65537)
            require(response.status == 200 and len(raw) <= 65536, "discovery")
            return w.parse(raw)
        finally:
            conn.close()

    def search(self, pin):
        job = self.discovery_request(payload=dict(requestedArtifactType="CLASS", intent="comune",
                                     preferredLanguages=["it"], idempotencyKey=str(w.uuid.uuid4())))
        rid = job.get("requestId")
        require(w.valid_request(rid), "discovery")
        deadline = w.time.monotonic() + self.site.cfg["operationSeconds"]
        while job.get("state") in ("PENDING", "RUNNING"):
            require(job.get("recoveryState") not in ("BLOCKED", "PAUSED_EXHAUSTED", "CANCELLED"), "discovery")
            require(w.time.monotonic() < deadline, "discovery_timeout")
            w.time.sleep(1)
            job = self.discovery_request("/" + rid)
            require(job.get("requestId") == rid, "discovery")
        require(job.get("state") == "SUCCEEDED", "discovery")
        # The HTTP projection omits provenance. V17 retains the provider's
        # N-Triples companion. Match the subject as well as the predicate.
        pins = self.site.psql(f"""
SELECT coalesce(json_agg(DISTINCT CASE WHEN provider_id='ONTOPIA_MIRROR'
 AND artifact_type='CLASS' THEN (
   SELECT substring(line FROM '"([0-9a-f]{{64}})" [.]$')
   FROM unnest(string_to_array(convert_from(ontology_rdf,'UTF8'),chr(10))) AS triples(line)
   WHERE starts_with(line, '<' || source_location ||
     '> <https://w3id.org/ouf/semantic/provenance#manifestSha256> "')
 ) END),'[]')
FROM ouf_sem.discovery_candidate
WHERE request_id='{rid}'::uuid AND expires_at > transaction_timestamp();
""")
        require(pins == [pin], "discovery")

    keys = WEEKLY_FILES

    def verify(self):
        check_tree(self.tree, self.binding, self.initial, keys=self.keys)
        directory = w.local_snapshot(self.site.cfg, self.binding)
        w.verify(self.site.cfg, directory, self.binding["manifestSha256"])
        doc = self.engine.inspect(self.cid)
        require(doc["State"]["Running"])
        result = measure(self.cfg, self.version, doc)
        self.guard()
        check_tree(self.tree, self.binding, self.initial, keys=self.keys)
        return dict(configurationDigest=result, manifestSha256=self.binding["manifestSha256"])

    def probe(self):
        require(self.frame["state"] == "ACTIVE")
        generation = self.process("APPLICATION_RUNNING")
        result = self.verify()
        require(result["configurationDigest"] == self.frame["databaseConfigurationDigest"])
        self.ready(self.cid, self.profile, generation)
        self.check_verified(self.sup, self.profile, self.cid, self.version)
        # verify() already ran OntopiaMirrorSearch against the pinned tree.
        # The technical subject can still be BLOCKED by the rejected candidate.
        state = self.txn.get("state") if self.txn else "detected"
        local = state in ("detected", "returning")
        if state == "returning":
            require(self.binding == self.txn["old"] and result["configurationDigest"] == self.txn["source"])
        if not local:
            self.search(result["manifestSha256"])
        self.guard()
        require(generation == self.process("APPLICATION_RUNNING"), "process_drift")
        return dict(result, localMirror=True) if local else dict(result, discovery=True)

    def calculate(self, candidate):
        mirror_binding(candidate, require)
        require(not self.txn and self.frame["state"] == "ACTIVE")
        check_tree(self.tree, self.binding, self.initial, keys=self.keys)
        w.manifest(w.local_snapshot(self.site.cfg, candidate), candidate["manifestSha256"])
        generation = self.process("APPLICATION_RUNNING")
        target = measure(self.cfg, self.version, self.doc, candidate)
        self.guard()
        require(generation == self.process("APPLICATION_RUNNING"))
        return dict(configurationDigest=target)

    def transition(self, op):
        t, f = self.txn, self.frame
        n = f["generation"] - t["generation"]
        restarting = t.get("state") in ("restarting", "regated")
        active = op == "start" or restarting
        if restarting:
            require(t["restart"]["generation"] == f["generation"]
                    and (t["state"] == "regated") == (op == "start"), "restart_frame")
            check_tree(self.tree, self.binding, self.initial, keys=self.keys)
            if op == "stop" and self.doc["State"]["Running"]:
                self.process("GATE_WAITING")
        retirement = t.get("retire", {})
        retiring = retirement.get("generation") == f["generation"] - int(active)
        require(f["state"] == ("ACTIVE" if active else "DRAINED")
                and (retiring or n - int(active) in (0, 1)))
        if active:
            require((self.binding == t["old"] and f["databaseConfigurationDigest"] == t["source"])
                    or (n == 1 and self.binding == t["new"] and f["databaseConfigurationDigest"] == t["target"]))
        elif retiring:
            require(f["beginDecision"] == retirement["decision"] and self.binding == t["old"]
                    and f["databaseConfigurationDigest"] == t["source"])
        else:
            require(f["beginDecision"] == t["returnDecision" if n else "decision"]
                    and f["databaseConfigurationDigest"] == t["target" if n else "source"])
        require(self.binding in (t["old"], t["new"]))
        self.guard()
        identity = self.site.state / (t["id"] + ".cohort")
        scope = dict(cid=self.cid, version=self.version, profile=self.profile,
                     mounts=drain.digest(self.doc["Mounts"]))
        if not identity.exists():
            require(op == "stop" and n == 0)
            self.process("APPLICATION_RUNNING")
            save(identity, scope)
        require(read(identity) == scope, "cohort_drift")
        self.path = self.operation_path(op, f["generation"], active)
        self.log = Journal(self.path, guard=self.guard)
        self.books = runbooks.Books(self.cfg, self.path, guard=self.guard)
        return getattr(self, op)()

    def operation_path(self, op, generation, active):
        # A later drain of this generation must keep its own stop/stage books.
        prefix = self.txn["id"] + "-" + str(generation)
        restart = self.txn.get("restart", {})
        if active and restart.get("generation") == generation:
            prefix += "-restart-" + restart["id"]
        return self.site.state / (prefix + "-" + op)

    def fresh_book(self, op):
        # Only after observing that the desired lease state has not been reached.
        if (self.path / (op + ".claim")).exists():
            attempt = self.path / w.uuid.uuid4().hex
            self.log = Journal(attempt, guard=self.guard)
            self.books = runbooks.Books(self.cfg, attempt, guard=self.guard)

    def stop(self):
        try:
            self.closed(self.sup)
        except pipeline.Held:
            self.fresh_book("stop")
            proposal = self.books.call("stop", self.version)
            def apply():
                if proposal["observation"]["lease"]["state"] == "QUIESCED":
                    return runbooks.stop_quiesced(self.books, self.version, proposal)
                return runbooks.stop(self.books, self.version, proposal,
                                     lambda i, p: save(self.log.path / f"retry-{i}", p))
            self.log.effect("stop", proposal, apply)
            self.closed(self.sup)
        row = self.engine.inspect(self.cid)
        if row["State"]["Running"]:
            try:
                self.process("APPLICATION_RUNNING")
            except pipeline.Held:
                self.process("GATE_WAITING")
            self.engine.call("POST", f"containers/{self.cid}/stop?t=30")
        state = self.engine.inspect(self.cid)["State"]
        require(state["Status"] == "exited" and not state["Running"] and state["Pid"] == 0)
        self.closed(self.sup)
        self.guard()
        return dict(workersStopped=True)

    def stage(self):
        self.closed(self.sup)
        if not self.doc["State"]["Running"]:
            require(self.doc["State"]["Pid"] == 0 and self.doc["State"]["Status"] == "exited")
            other = self.txn["old"] if self.binding == self.txn["new"] else self.txn["new"]
            if self.txn.get("state") != "restarting":
                publish_tree(self.tree, self.binding, self.initial, other, keys=self.keys,
                             undo=self.txn.get("migration") and self.txn["state"] == "returning")
            config = dict(self.doc["Config"], HostConfig=self.doc["HostConfig"])
            config.pop("MacAddress", None)
            self.engine.start_gate(self.cid, self.name, config, self.doc["Image"])
        generation = pipeline.until(lambda: self.process("GATE_WAITING"), 15, "gate")
        if self.txn.get("migration"):
            present = self.txn["state"] != "returning" and not self.txn.get("undoStaged")
            require(all((self.tree / key).exists() == present for key in DIRECT), "binding_missing")
        result = self.verify()
        self.closed(self.sup)
        require(generation == self.process("GATE_WAITING"))
        gate = self.path / result["manifestSha256"]
        # A return can itself be interrupted before ACTIVE. The next stop
        # retires that PID and the same drain can acquire a fresh gate.
        record = self.path / drain.digest(generation)
        if not record.exists():
            save(record, generation)
        save(gate, generation, replace=True)
        return dict(result, workersStopped=True)

    def gate_state(self, staged):
        if read(self.sup["statusPath"])["state"] == "ACTIVE":
            return GateState.ACTIVE
        try:
            self.closed(self.sup)
            if self.process("GATE_WAITING") == staged:
                return GateState.CLOSED
        except pipeline.Held:
            # Partial R3 startup or a consumed gate requires a new stop book.
            pass
        return GateState.RETIRE

    def start(self):
        state = self.engine.inspect(self.cid)["State"]
        if not state["Running"]:
            require(state["Status"] == "exited" and state["Pid"] == 0, "process_drift")
            return {"retireGate": True}
        require(self.verify()["configurationDigest"] == self.frame["databaseConfigurationDigest"])
        number = self.frame["generation"]
        restarted = self.txn.get("restart", {}).get("generation") == number
        gate = self.operation_path("stage", number if restarted else number - 1, restarted)
        staged = read(gate / self.binding["manifestSha256"])
        gate_state = self.gate_state(staged)
        if gate_state is GateState.RETIRE:
            return {"retireGate": True}
        if gate_state is GateState.CLOSED:
            self.fresh_book("start")
            proposal = self.books.call("start", self.version)
            require(proposal["observation"]["authorization"]["sequence"] == self.version)
            self.apply_book("start", self.version, proposal, drain.digest(self.frame))
        pipeline.until(lambda: self.check_verified(self.sup, self.profile, self.cid, self.version), 60, "ingress")
        try:
            generation = self.process("APPLICATION_RUNNING")
        except pipeline.Held:
            generation = self.process("GATE_WAITING")
            if generation != staged:
                return {"retireGate": True}
            self.guard()
            if (self.path / "signal.claim").exists() or any(self.path.glob("*/signal.claim")):
                return {"retireGate": True}
            with pipeline.verified(self.sup, self.profile, self.cid, self.version) as deadline:
                semantic.signal_once(self.engine, self.log, self.cid, self.profile, generation, deadline)
        if generation != staged:
            return {"retireGate": True}
        pipeline.until(lambda: self.ready(self.cid, self.profile, generation), 120, "readiness")
        self.guard()
        return dict(started=True)


def schedule(path, ack=None):
    """Read or close one reservation under the inherited A2 lock."""
    require(not path.is_symlink(), "schedule_link")
    try:
        row = w.parse(path.read_bytes())
    except FileNotFoundError:
        row = {}
    current = dict(intervalSeconds=row.get("intervalSeconds", w.DEFAULT_INTERVAL),
                   requestId=row.get("requestId"))
    if ack is None:
        return current
    require(set(ack) == {"requestId", "outcome", "finishedAt"}
            and w.valid_request(ack["requestId"])
            and ack["outcome"] in ("unchanged", "installed", "skipped", "recovered")
            and type(ack["finishedAt"]) is int, "invalid_ack")
    if current["requestId"] == ack["requestId"]:
        w.atomic(path, w.encode(dict(row, requestId=None, lastAck=ack)))
    else:
        require(row.get("lastAck") == ack, "request_mismatch")
    return {"acknowledged": True}


def execute(policy, site, op, payload):
    require((op in ("calculate", "ack")) == (payload is not None))
    if op in ("schedule", "ack"):
        return schedule(Path(site.cfg["scheduleFile"]), payload)
    if op == "usage":
        result = site.psql(USAGE)
        if result == {"schemaUnsupported": True}:
            return result
        w.impact({}, {}, result)
        for rule in result["rules"]:
            require(all(w.urlsplit(uri).scheme for uri in rule["uris"]), "rule_uri")
        return result
    cohort = Cohort(policy, site)
    if op == "calculate":
        return cohort.calculate(payload)
    if op == "probe":
        return cohort.probe()
    require(op in ("stop", "stage", "start") and cohort.txn)
    return cohort.transition(op)


def main(op, fd):
    import fcntl
    root = HERE.parent
    require(os.path.samestat(os.fstat(fd), (root / "lock").stat()), "lock")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    policy = w.parse((root / "profile.json").read_bytes())
    site = w.Site(w.installed_config(root, policy, root / "state/ontopia"))
    result = execute(policy, site, op, w.parse(sys.stdin.buffer.read()))
    sys.stdout.buffer.write(w.encode(result))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
