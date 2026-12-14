"""D-141. A2 confirms an already quiet frame. Only Semantic reconciles unfinished work."""
from enum import Enum, auto
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import time

from mandate import Held, digest, need
import semantic_database as database
from semantic_t2_install_books import (STEP_A, channel_source, check_drain_observation, drain_profile, drained_file,
                                       evidence_digest, row_bytes, unique)
from store import read, save


HELD = "SEMANTIC_DISCOVERY_DRAIN_HELD"
URGENT = "SEMANTIC_DISCOVERY_URGENT_RETURN_REQUIRED"
GENERATION = "SEMANTIC_DISCOVERY_GENERATION_DRIFT"


BEGIN_FILES = {"discovery-begin.claim", "discovery-begin.receipt"}


MATERIALS = "SEMANTIC_DISCOVERY_MATERIALS_DRIFT"
CALCULATOR = "SEMANTIC_DISCOVERY_CALCULATION_HELD"
HARNESS = "discovery-digest.jar"


def content_identity(path):
    """Fingerprint a regular file or a complete tree, without following links."""
    before = path.lstat()
    if stat.S_ISDIR(before.st_mode):
        result = {child.name: content_identity(child) for child in sorted(path.iterdir())}
    else:
        need(stat.S_ISREG(before.st_mode), MATERIALS)
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb") as stream:
            need(os.path.samestat(before, os.fstat(stream.fileno())), MATERIALS)
            result = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.lstat()
    need(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
         and before.st_mtime_ns == after.st_mtime_ns and before.st_size == after.st_size, MATERIALS)
    return result


def bindings(config, mounts):
    """Project the actual Spring channels. Do not mount unrelated credentials or sockets."""
    env = dict(item.split("=", 1) for item in config["Env"])
    need(len(env) == len(config["Env"]), MATERIALS)
    paths = {}
    for key in ("JDK_JAVA_OPTIONS", "SPRING_CONFIG_IMPORT", "SPRING_CONFIG_ADDITIONAL_LOCATION"):
        if key in env:
            value = env[key]
            if key == "SPRING_CONFIG_ADDITIONAL_LOCATION":  # explicit file in the CI fixture
                need(value.startswith("file:/"), MATERIALS)
                value = "@" + value[5:]
            tree = key == "SPRING_CONFIG_IMPORT"
            dest = value[len("configtree:"):-1] if tree else value[1:]
            paths[dest] = channel_source(value, tree, mounts, need)
    if env.get("OUF_ONTOPIA_MIRROR_ENABLED") == "true":
        dest = env["OUF_ONTOPIA_SNAPSHOT_DIRECTORY"]
        paths[dest] = channel_source("@" + dest, False, mounts, need)
    # Neither the application archive nor implicit Boot config locations may
    # be shadowed in the application and absent in the calculator.
    work = PurePosixPath(config["WorkingDir"])
    need(work.is_absolute(), MATERIALS)
    for mount in mounts:
        dest = PurePosixPath(mount["Destination"])
        need(dest != work and dest not in work.parents and dest != PurePosixPath("/app/application.jar")
             and not (work in dest.parents and dest.relative_to(work).parts[0].startswith(("config", "application."))),
             MATERIALS)
    return paths


def materials(config, mounts, image, harness_sha, *, root=None):
    paths = bindings(config, mounts)
    contents = {}
    for dest, path in paths.items():
        contents[dest] = content_identity(path)
        if root is not None:
            # Docker inspect alone cannot detect an old inode retained by a bind.
            live = root.joinpath(*PurePosixPath(dest).parts[1:])
            need(content_identity(live) == contents[dest], MATERIALS)
    declared = sorted(({k: m[k] for k in ("Type", "Source", "Destination", "RW")} for m in mounts),
                      key=lambda m: m["Destination"])
    return digest({"image": image, "harnessSha256": harness_sha, "env": config["Env"],
                   "workdir": config["WorkingDir"], "mounts": declared, "contents": contents})


def calculate(docker, image, harness, config, mounts):
    """Run only the digest entry point in the admitted image. No values in argv or logs."""
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", image), CALCULATOR)
    jar = "/" + HARNESS
    args = [*docker, "run", "--rm", "--pull=never", "--network", "none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", "10001:10001",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev", "--env-file", "/dev/stdin",
            "--workdir", config["WorkingDir"], "--entrypoint", "java"]
    paths = bindings(config, mounts)
    need(jar not in paths, CALCULATOR)
    for dest, path in [*paths.items(), (jar, harness)]:
        need(path.is_absolute() and not any(c in str(path) + dest for c in ',\"\r\n'), CALCULATOR)
        args.extend(["--mount", f"type=bind,src={path},dst={dest},readonly"])
    args.extend([image, "-XX:MaxRAMPercentage=75", "-Dloader.path=" + jar,
                 "-Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.DiscoveryDigest",
                 "-cp", "/app/application.jar", "org.springframework.boot.loader.launch.PropertiesLauncher"])
    # The original application.yml binds discovery through these ENV families.
    # Preserve relaxed Spring aliases too. No datasource or launcher overrides.
    values = []
    for item in config["Env"]:
        key, _, value = item.partition("=")
        name = re.sub("[^A-Z0-9]", "", key.upper())
        if name.startswith(("OUFDISCOVERY", "OUFSEMDISCOVERY", "OUFSCHEMAGOV", "OUFONTOPIA",
                            "OUFSEMANTICDISCOVERY", "OUFSEMANTICPROVIDERS", "SPRINGJACKSON",
                            "SPRINGCONFIG", "SPRINGPROFILES")) or key == "JDK_JAVA_OPTIONS":
            need(not any(c in item for c in "\r\n\0") and "${" not in value, CALCULATOR)
            values.append(item)
    try:
        result = subprocess.run(args, input=("\n".join(values) + "\n").encode(),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90)
    except (OSError, subprocess.TimeoutExpired):
        raise Held(CALCULATOR) from None
    lines = [line for line in result.stdout.splitlines() if line.startswith(b"D144=")]
    need(result.returncode == 0 and len(lines) == 1 and re.fullmatch(rb"D144=[0-9a-f]{64}", lines[0]), CALCULATOR)
    return lines[0][5:].decode("ascii")


def reviewed_calculations(cfg, frame):
    model = frame["rowModel"]
    profile = model["discoveryDrain"]
    image = model["targetImage"]  # #88 also computes the local projection of #85
    ci = frame["successorImage"]["ci"]
    need(ci["pullRequest"] == 88 and ci["sourceCommit"] == "2f3c3a8187feb2ef8684a9899316082d991caef0"
         and ci["imageId"] == image, CALCULATOR)
    pin = profile["harnessSha256"]
    site = cfg["semanticT2Base"]["releases"][str(model["origin"])]["site"]
    harness = Path(site["path"]).with_name(HARNESS)
    docker = ["/usr/bin/docker", "--host", "unix://" + cfg["socket"]]
    result = {}
    mounts = frame["template"]["Mounts"]
    try:
        for side, config in (("source", frame["template"]["Config"]), ("target", frame["request"])):
            sha = materials(config, mounts, image, pin)
            need(sha == profile[side + "MaterialsSha256"], MATERIALS)
            need(hashlib.sha256(row_bytes(harness, need, private=False)).hexdigest() == pin, CALCULATOR)
            if side == "target" and sha == result["source"]["materialsSha256"]:
                result[side] = result["source"]
                continue
            local = calculate(docker, image, harness, config, mounts)
            need(local == profile[side + "Digest"], CALCULATOR)
            need(sha == materials(config, mounts, image, pin)
                 and hashlib.sha256(row_bytes(harness, need, private=False)).hexdigest() == pin, MATERIALS)
            result[side] = {"localConfigurationDigest": local, "materialsSha256": sha}
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise Held(MATERIALS) from None
    return result


def verify_materials(plan, side, doc, cid, *, pid=None):
    model = plan["rowModel"]
    profile = model["discoveryDrain"]
    try:
        need(doc["Id"] == cid and doc["Image"] == model[side + "Image"], MATERIALS)
        if pid is not None:
            need(type(pid) is int and pid > 0 and doc["State"]["Pid"] == pid, MATERIALS)
        root = Path("/proc") / str(pid) / "root" if pid is not None else None
        sha = materials(doc["Config"], doc["Mounts"], model["targetImage"], profile["harnessSha256"], root=root)
        need(sha == profile[side + "MaterialsSha256"] == plan["discoveryCalculations"][side]["materialsSha256"],
             MATERIALS)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise Held(MATERIALS) from None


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
        # proves DRAINED: that always requires the independent SQL reads.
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
             and failed["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"]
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
             and proof["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"]
             and proof["urgent"] == self.failure.exists(), HELD)
        if proof["urgent"]:
            urgent = read(run / "discovery-urgent")
            receipt = {k: urgent[k] for k in ("failedRun", "stopProofSha256")}
            need(urgent["event"] == proof["urgentEvent"] and urgent == self.authorization(initial, receipt), HELD)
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
    source = initial["databaseConfigurationDigest"]
    need(source == "LEGACY" or evidence_digest(source), HELD)
    return f"configuration_digest='{source}'"


def events(g, ref, urgent=None):
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and (urgent is None or evidence_digest(urgent)), HELD)
    def exists(action, decision):
        return f"""EXISTS (SELECT FROM ouf_sem.discovery_frame_event
            WHERE generation={g} AND action='{action}' AND decision_ref='{decision}')"""
    return exists("BEGIN", ref) + (" AND " + exists("URGENT", urgent) if urgent else "")


def status(db, oid, deadline):
    """One snapshot. Only V33 decides effective state, even when the poller has stopped."""
    need(re.fullmatch("[0-9]+", oid), HELD)
    return db.psql(f"""SELECT json_build_object(
        'state',s.state,'generation',s.generation,'urgent',s.urgent,
        'deadlineUs',(extract(epoch FROM s.deadline)*1000000)::bigint,
        'databaseConfigurationDigest',f.configuration_digest,
        'beginDecision',b.decision_ref,'urgentEvent',u.decision_ref)
      FROM ouf_sem.discovery_drain_status s
      JOIN ouf_sem.discovery_frame f ON f.generation=s.generation
      LEFT JOIN ouf_sem.discovery_frame_event b ON b.generation=s.generation AND b.action='BEGIN'
      LEFT JOIN ouf_sem.discovery_frame_event u ON u.generation=s.generation AND u.action='URGENT'
     WHERE (SELECT oid::text FROM pg_database WHERE datname=current_database())='{oid}'
       AND session_user=current_user
       AND (s.state='ACTIVE' OR (b.deadline=s.deadline AND b.configuration_digest=f.configuration_digest));""",
                   observe=True, deadline=deadline)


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
    """Fixed invoker SQL. Only checked integers and digests enter the commands."""
    g, ref = proof["generation"], proof["decision"]
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and re.fullmatch("[0-9]+", oid), HELD)
    locked = ""
    if activation is not None:
        need(evidence_digest(activation) and (argument == "LEGACY" or evidence_digest(argument)), HELD)
        call = f"activate_discovery_frame({g},'{argument}','{activation}')"
        urgent = "true" if proof["urgent"] else "false"
        need(proof["urgent"] == (urgent_event is not None), HELD)
        limit = proof["deadlineUs"]
        need(type(limit) is int and limit > 0 and proof["urgentEvent"] == urgent_event, HELD)
        condition = f"urgent={urgent} AND {frame_condition(proof)}"
        # Separate statement after FOR UPDATE for a fresh READ COMMITTED view.
        locked = f"""IF NOT EXISTS (SELECT FROM ouf_sem.discovery_drain_status
    WHERE generation={g} AND state='DRAINED' AND urgent={urgent}
      AND (extract(epoch FROM deadline)*1000000)::bigint={limit}
      AND {events(g, ref, urgent_event)}) THEN RAISE EXCEPTION 'drain drift'; END IF;"""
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
 {locked}
 IF ouf_sem.{call} IS DISTINCT FROM true THEN RAISE EXCEPTION 'transition denied'; END IF;
 {confirm_if_quiet(proof) if activation is None else ""}
END $drain$;
""", guard)
    if activation is None:
        return {"generation": g, "action": "BEGIN"}
    return {"generation": g + 1, "state": "ACTIVE"}


def same_drain(first, second):
    need(all(first[k] == second[k] for k in ("generation", "decision", "urgent", "urgentEvent",
                                             "deadlineUs", "databaseConfigurationDigest")), HELD)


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
        self.calculations = plan["discoveryCalculations"]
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
        row = status(self.db, self.oid, deadline)
        need(type(row) is dict and row.keys() == {"state", "generation", "urgent", "deadlineUs",
             "databaseConfigurationDigest", "beginDecision", "urgentEvent"}
             and row["state"] in ("ACTIVE", "DRAINING", "DRAINED", "DRAIN_FAILED")
             and type(row["generation"]) is int and 0 <= row["generation"] < 2**63 - 1
             and type(row["urgent"]) is bool, HELD)
        local = self.calculations[side]
        need(local == {"localConfigurationDigest": self.profile[side + "Digest"],
                       "materialsSha256": self.profile[side + "MaterialsSha256"]}, HELD)
        decision = row["beginDecision"]
        proof = {**self.scope, "run": self.log.path.name, "decision": decision, "observedAtNs": time.time_ns(),
                 **local, **{k: row[k] for k in row if k != "beginDecision"}}
        self.match_generation(proof, expected)
        if proof["state"] == "ACTIVE":
            need(decision is None and proof["deadlineUs"] is None and not proof["urgent"], HELD)
            proof["decision"] = self.decision
            check_drain_observation(proof, self.role, self.model, self.scope["siteSha256"], "ACTIVE", need)
        else:
            need(evidence_digest(decision) and type(proof["deadlineUs"]) is int and proof["deadlineUs"] > 0
                 and (evidence_digest(proof["urgentEvent"]) if proof["urgent"] else proof["urgentEvent"] is None), HELD)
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
            limit = row["deadlineUs"]
            while row["state"] == "DRAINING":
                need(not row["urgent"] and row["decision"] == initial["decision"]
                     and row["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"], HELD)
                remaining = deadline - time.monotonic()
                need(remaining > 0, "DISCOVERY_TIMEOUT_UNCONFIRMED")
                time.sleep(min(1, remaining))
                row = self.observe(self.source, expected=initial["generation"])
                need(row["deadlineUs"] == limit, HELD)
        need(row["decision"] == initial["decision"]
             and row["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"], HELD)
        proof = row
        if row["state"] == "DRAIN_FAILED":
            need(state in (State.BEGUN, State.DRAIN_FAILED) and not row["urgent"], HELD)
            self.verify_frame(initial)
            if state == State.BEGUN:
                save(self.log.path / "discovery-failed", proof)
                save(self.history.failure, proof)
            raise Held(URGENT)
        need(row["state"] == "DRAINED" and row["urgent"] == self.history.failure.exists(), HELD)
        if frozen:
            same_drain(frozen, row)
        self.publish(proof, initial, frozen)

    def publish(self, proof, initial, frozen):
        urgent = None
        if proof["urgent"]:
            receipt = json.loads(row_bytes(self.home / "urgent-return.json", need), object_pairs_hook=unique)
            urgent = self.history.authorization(initial, receipt)
            if frozen:
                need(urgent == read(observation_run(self.log.path.parent, frozen) / "discovery-urgent"), HELD)
        need(proof["urgentEvent"] == (urgent and urgent["event"]), HELD)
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
        same_drain(first, second)
        if second["state"] == "DRAIN_FAILED":
            save(self.log.path / "discovery-failed", second)
            raise Held(URGENT)
        need(second["state"] == "DRAINED" and second["urgent"] == first["urgent"], HELD)
        target = "LEGACY" if self.role == STEP_A["return"] else second["localConfigurationDigest"]
        claim = {"first": stamp, "second": second, "target": target}
        urgent = read(observation_run(self.log.path.parent, first) / "discovery-urgent") if first["urgent"] else None
        self.log.effect("discovery-activate", claim,
                        lambda: command(self.db, self.oid, first, target, lambda: self.guard(deadline), activation=self.decision,
                                        urgent_event=urgent and urgent["event"]))
