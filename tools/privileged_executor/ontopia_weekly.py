"""D-162. Installed service entry point. No runner-supplied paths or revisions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "semantic_application_cutover")]
from semantic_t2_install_books import evidence_digest, mirror_binding, unique

PACKAGE = "it.comune.trieste.ouf.semantic.adapters.discovery."


def require(ok, reason="invalid_binding"):
    if not ok:
        raise ValueError(reason)


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def atomic(path, data, *, mode=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        if mode is not None:
            os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)
    sync_dir(path.parent)


def sync_dir(path):
    if os.name == "posix":
        fd = os.open(path, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def retry(action):
    for attempt in range(3):
        try:
            return action()
        except (OSError, subprocess.SubprocessError, ValueError):
            if attempt == 2:
                raise
            time.sleep(3)


def run(argv, timeout, data=b"", **options):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="https")
    return subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True, env=env, **options).stdout


def latest(url):
    u = urlsplit(url)
    require(u.scheme == "https" and u.hostname and not (u.username is not None or u.query or u.fragment))
    line = run(["git", "ls-remote", "--exit-code", url, "HEAD"], 25).decode().strip()
    require(re.fullmatch("[a-f0-9]{40}\tHEAD", line), "invalid_head")
    return line[:40]


def manifest(directory, pin):
    raw = (directory / "manifest.json").read_bytes()
    require(evidence_digest(pin) and sha(raw) == pin, "manifest_pin")
    doc = parse(raw)
    require(doc["formatVersion"] == 1 and re.fullmatch("[a-f0-9]{40}", doc["commit"]), "manifest")
    return doc


def runtime(cfg):
    docker = ["/usr/bin/docker", "--host", "unix://" + cfg["socket"]]
    identity = run(docker + ["container", "inspect", "--format",
                             "{{.State.Running}} {{.Id}} {{.Image}}", cfg["containerName"]], 15).decode().strip()
    require(re.fullmatch(r"true [0-9a-f]{64} sha256:[0-9a-f]{64}", identity), "semantic_identity")
    return docker, identity


def launch(cfg, main, mounts, args, properties=()):
    docker, identity = runtime(cfg)
    require(cfg.setdefault("runtimeIdentity", identity) == identity, "semantic_drift")
    command = docker + ["run", "--rm", "--pull=never", "--network=none", "--read-only",
                        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=10001:10001",
                        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev"]
    for source, target in mounts:
        require("," not in str(source) and not source.is_symlink(), "mount")
        if target == "/snapshot,readonly" and os.name == "posix":
            command.extend(["--group-add", str(source.stat().st_gid)])
        command.extend(["--mount", f"type=bind,src={source},dst={target}"])
    result = run(command + ["--entrypoint", "java", identity.split()[-1], *properties,
                            "-Dloader.main=" + PACKAGE + main, "-cp", "/app/application.jar",
                            "org.springframework.boot.loader.launch.PropertiesLauncher", *args],
                 cfg["buildSeconds"])
    require(runtime(cfg)[1] == identity, "semantic_drift")
    return result


def verify(cfg, directory, pin):
    doc = manifest(directory, pin)
    result = parse(launch(cfg, "OntopiaMirrorSearch", [(directory, "/snapshot,readonly")],
                          ["/snapshot", "CLASS", "comune"], ["-Dontopia.manifestSha256=" + pin]))
    require(isinstance(result, list) and len(result) == 1 and result[0]["providerId"] == "ONTOPIA_MIRROR"
            and result[0]["artifactType"] == "CLASS" and isinstance(result[0]["candidates"], list)
            and b"ONTOPIA_SNAPSHOT_UNAVAILABLE" not in encode(result), "snapshot")
    with (directory / "resources.json").open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == doc["artifactSha256"], "artifact")
    return doc["commit"]


def local_snapshot(cfg, binding):
    directory = Path(binding["snapshotDirectory"])
    if "containerRoot" in cfg:
        require(str(directory.parent) == cfg["containerRoot"], "snapshot_root")
        return Path(cfg["snapshotRoot"]) / directory.name
    return directory


def snapshot_entries(root):
    """Validate before opening anything, including the root and the manifest."""
    files, directories = [], []

    def visit(path):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            for child in path.iterdir():
                visit(child)
            directories.append(path)
        else:
            require(path != root and stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "snapshot_entry")
            files.append(path)

    visit(root)
    return files, directories


def snapshot_hashes(root):
    files, _ = snapshot_entries(root)
    result = {}
    for path in files:
        with path.open("rb") as stream:
            result[path.relative_to(root).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def prepare(cfg, commit):
    root = Path(cfg["snapshotRoot"])
    target = root / (commit + "-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(dir=root) as work:
        def download():
            checkout = Path(work) / uuid.uuid4().hex
            run(["git", "clone", "--no-tags", "--depth=1", "--", cfg["repository"], checkout],
                cfg["downloadSeconds"])
            require(run(["git", "-C", checkout, "rev-parse", "HEAD"], 10).decode().strip() == commit,
                    "head_moved")
            return checkout
        try:
            checkout = retry(download)
        except Exception as error:
            # Nothing was built yet: the next hourly tick may try again.
            raise ValueError("download_failed") from error
        # The JRE image lacks Git. Expose only its executable and the read-only checkout.
        output = Path(work) / "output"
        output.mkdir()
        if os.name == "posix":
            os.chown(output, 10001, 10001)
        out = launch(cfg, "OntopiaSnapshotBuilder",
                     [(checkout, "/checkout,readonly"), (Path("/usr/bin/git"), "/usr/bin/git,readonly"),
                      (output, "/output")], ["/checkout", "/output/snapshot"])
        snapshot = output / "snapshot"
        files, directories = snapshot_entries(snapshot)
        pin = sha((snapshot / "manifest.json").read_bytes())
        require("manifestSha256=" + pin in out.decode().splitlines(), "builder_pin")
        require(verify(cfg, snapshot, pin) == commit, "wrong_commit")
        for path in files:
            with path.open("r+b") as stream:
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o440)
                os.fsync(stream.fileno())
        for directory in directories:
            if os.name == "posix":
                directory.chmod(0o550)
            sync_dir(directory)
        snapshot.rename(target)
    sync_dir(root)
    return {"enabled": True, "snapshotDirectory": str(Path(cfg.get("containerRoot", root)) / target.name), "manifestSha256": pin}


def terms(directory):
    result, members = {}, {}
    for item in parse((directory / "resources.json").read_bytes()):
        key = item["type"], item["uri"]
        require(key not in result, "duplicate_term")
        value = sha(encode({k: v for k, v in item.items() if k not in ("sourceFile", "fileSha256")}))
        result[key] = value
        if key[0] == "CONCEPT":
            owners = set(re.findall(r"<[^>]*#(?:inScheme|topConceptOf)>\s+<([^>]+)>", item["rdf"]))
            owners.add(item["ontology"])
            for owner in owners:
                members.setdefault(owner, []).append((key[1], value))
    for owner, values in members.items():
        key = "VOCABULARY", owner
        if key in result:
            result[key] = sha(encode([result[key], sorted(values)]))
    return result


def impact(before, after, usage):
    changes = []
    touched = set()
    for kind, uri in sorted(before.keys() | after.keys()):
        key = kind, uri
        if before.get(key) == after.get(key):
            continue
        change = "added" if key not in before else "removed" if key not in after else "changed"
        changes.append(dict(type=kind, uri=uri, change=change))
        touched.add(uri)
    review = []
    require(usage["complete"] is True, "usage_incomplete")
    for source in ("publications", "rules"):
        require(isinstance(usage[source], list))
        for row in usage[source]:
            require(set(row) == {"id", "release", "uris"} and isinstance(row["uris"], list)
                    and all(isinstance(s, str) and s for s in [row["id"], row["release"], *row["uris"]]))
            affected = sorted(touched.intersection(row["uris"]))
            if affected:
                review.append(dict(source=source, id=row["id"], release=row["release"], uris=affected))
    return dict(changes=changes, thsReview=review)


TRANSITIONS = {
    "detected": {"prepared", "returning"},
    "prepared": {"drained", "returning"},
    "drained": {"stopped", "returning"},
    "stopped": {"installed", "returning"},
    "installed": {"started", "returning"},
    "started": {"verified", "returning"},
    "verified": {"confirmed", "returning"},
    "confirmed": set(),
    "returning": {"restarting", "restored"},
    "restarting": {"regated"},
    "regated": {"restarting", "returning"},
    "restored": set(),
}


# A failure in these phases has already paid for a build. Retry it once a day.
BUILT = ("build_and_verify", "impact", "plan")
BUILD_RETRY = 86400


class ReturnDeferred(Exception):
    """V33 kept the active frame. Resume the same return on the next tick."""


class Site:
    def __init__(self, cfg):
        import semantic_discovery_drain
        self.drain = semantic_discovery_drain
        self.cfg = cfg
        self.oid = cfg.get("databaseOid")
        self.profile = Path(cfg["profile"])
        self.state = Path(cfg["stateDirectory"])
        self.pending = self.state / "pending.json"
        self.builder = self.state / "builder.json"
        self.phase = "lock"

    def initialize_profile(self):
        if not self.profile.exists():
            require(not self.pending.exists(), "profile_missing")
            atomic(self.profile, encode({"ontopia": self.cfg["initialBinding"]}))

    def preflight(self):
        for operation in ("usage", "calculate", "probe", "stop", "stage", "start"):
            argv = self.cfg["commands"].get(operation)
            require(isinstance(argv, list) and argv and all(isinstance(s, str) for s in argv)
                    and Path(argv[0]).is_absolute() and os.access(argv[0], os.X_OK), "site_adapter")
            if "lockFd" in self.cfg:
                require(len(argv) == 5 and Path(argv[3]).is_file() and argv[4] == operation, "site_adapter")
        require(not self.profile.is_symlink() and self.profile.stat().st_nlink == 1, "profile_link")
        require(all(type(self.cfg[k]) is int and self.cfg[k] > 0 for k in
                    ("buildSeconds", "operationSeconds", "downloadSeconds", "maxSeconds")), "timeouts")

    def call(self, operation, payload=None):
        argv = self.cfg["commands"].get(operation)
        require(isinstance(argv, list) and Path(argv[0]).is_absolute())
        if "lockFd" in self.cfg:
            fd = self.cfg["lockFd"]
            try:
                limit = "operationSeconds" if operation in ("schedule", "ack") else "buildSeconds"
                return parse(run([*argv, str(fd)], self.cfg[limit], encode(payload), pass_fds=(fd,)))
            except subprocess.TimeoutExpired:
                if operation in ("stop", "stage", "start") and self.pending.exists():
                    # A surviving book shares this open file description. Leave
                    # recovery to a fresh owner after all holders have exited.
                    incident(self, ValueError("timeout_pending"))
                    raise SystemExit(75) from None
                raise
        return parse(run(argv, self.cfg["operationSeconds"], encode(payload)))

    def sql(self, sql):
        return run(self.drain.database.Database(self.cfg).args, self.cfg["operationSeconds"], sql.encode())

    def psql(self, sql, **options):
        return parse(self.sql(sql))

    def guarded_commit(self, sql, guard):
        guard()
        # Never leave DRAINING committed. Recheck under the same V33 fence.
        if self.begin_generation is not None:
            generation = self.begin_generation
            require(type(generation) is int and generation >= 0)
            sql += f"""
DO $quiet$ BEGIN
 IF NOT EXISTS (SELECT FROM ouf_sem.discovery_drain_status
                WHERE generation={generation} AND state='DRAINED' AND NOT urgent AND ouf_sem.discovery_quiescent())
 THEN RAISE EXCEPTION 'busy'; END IF;
END $quiet$;
"""
        self.sql(sql + "COMMIT;\n")

    def frame(self):
        if self.oid is None:
            self.oid = self.psql("SELECT to_json(oid::text) FROM pg_database WHERE datname=current_database();")
        row = self.drain.status(self, self.oid, None)
        require(row and row["urgent"] is False and evidence_digest(row["databaseConfigurationDigest"]),
                "frame_drift")
        return row

    def quiet(self):
        return self.psql("SELECT to_json(ouf_sem.discovery_quiescent());") is True

    def wait_quiet(self):
        # Advisory only. Avoid taking the fence while Semantic is still finishing
        # work. A concurrent arrival is handled by the transactional check.
        limit = self.cfg["maxSeconds"]
        until = time.monotonic() + min(limit, self.cfg.get("operationSeconds", limit))
        while not self.quiet():
            remaining = until - time.monotonic()
            require(remaining > 0, "discovery_busy")
            time.sleep(min(1, remaining))

    def freeze(self, row, decision):
        proof = dict(row, decision=decision, role="ontopia-weekly")
        self.begin_generation = row["generation"]
        try:
            self.drain.command(self, self.oid, proof, self.cfg["maxSeconds"], lambda: None)
        except subprocess.CalledProcessError:
            # Only classify a rolled-back BEGIN. Never infer the outcome of
            # a lost COMMIT from an advisory observation alone.
            if self.frame() == row and not self.quiet():
                raise ValueError("discovery_busy") from None
            raise
        finally:
            self.begin_generation = None
        return self.frozen(row, decision)

    def frozen(self, initial, decision):
        row = self.frame()
        require(row["state"] == "DRAINED" and row["beginDecision"] == decision
                and row["generation"] == initial["generation"]
                and row["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"],
                "drain_drift")
        return dict(row, decision=decision)

    def activate(self, proof, target, decision):
        self.begin_generation = None
        second = self.frozen(proof, proof["decision"])
        self.drain.same_drain(proof, second)
        self.drain.command(self, self.oid, proof, target, lambda: None, activation=decision)
        self.active(proof["generation"] + 1, target)

    def active(self, generation, digest):
        row = self.frame()
        require(row["generation"] == generation and row["state"] == "ACTIVE"
                and row["databaseConfigurationDigest"] == digest, "activation")

    def probe(self, binding, generation, digest, *, local=False):
        result = self.call("probe")
        evidence = "localMirror" if local else "discovery"
        require(result.get(evidence) is True and result["manifestSha256"] == binding["manifestSha256"]
                and result["configurationDigest"] == digest, "discovery")
        self.active(generation, digest)

    def source_ready(self, binding, row):
        self.phase = "verify_source"
        require(row["state"] == "ACTIVE", "plan")
        retry(lambda: self.probe(binding, row["generation"], row["databaseConfigurationDigest"], local=True))
        (self.state / "source-incident.json").unlink(missing_ok=True)
        self.phase = "drain"
        self.wait_quiet()

    def move(self, txn, state):
        require(state in TRANSITIONS[txn["state"]], "transition")
        txn["state"] = state
        atomic(self.pending, encode(txn))

    def confirm(self, txn):
        if txn["state"] == "verified":
            self.move(txn, "confirmed")
        # Confirmation is durable before any queue row becomes visible.
        if not txn.get("migration"):
            # Journals from older releases do not attest a builder.
            if "image" in txn:
                atomic(self.builder, encode(dict(image=txn["image"], binding=txn["new"])))
            report = parse((self.state / (txn["id"] + ".impact.json")).read_bytes())
            terms = {}
            for ref in report["thsReview"]:
                for uri in ref["uris"]:
                    terms.setdefault(uri, []).append(dict(ref, uris=[uri]))
            queue = self.state / "ths"
            queue.mkdir(mode=0o700, exist_ok=True)
            sync_dir(self.state)
            changes = {}
            for change in report["changes"]:
                changes.setdefault(change["uri"], []).append(change)
            for uri, refs in terms.items():
                key = sha(encode([txn["id"], uri]))
                path = queue / (key + ".json")
                if not path.exists():
                    atomic(path, encode(dict(key=key, installation=txn["id"], uri=uri,
                        previous=report["old"], manifest=report["new"],
                        references=refs, changes=changes[uri], status="pending")))
        self.finish(txn, "installed")

    def replace(self, txn, proof, reverse):
        self.phase = "stop"
        binding = txn["old" if reverse else "new"]
        digest = txn["source" if reverse else "target"]
        require(self.call("stop") == {"workersStopped": True}, "stop")
        if not reverse:
            self.move(txn, "stopped")
        current = self.profile.read_bytes()
        require(sha(current) in (txn["original"], txn["candidate"]), "profile_drift")
        raw = (self.state / (txn["id"] + (".old" if reverse else ".new"))).read_bytes()
        require(sha(raw) == txn["original" if reverse else "candidate"])
        self.phase = "stage"
        atomic(self.profile, raw)
        require(self.call("stage") == dict(workersStopped=True, configurationDigest=digest,
                                           manifestSha256=binding["manifestSha256"]), "stage")
        if not reverse:
            self.move(txn, "installed")
        elif txn.get("migration"):
            txn["undoStaged"] = True
            atomic(self.pending, encode(txn))
        self.phase = "activate"
        self.activate(proof, digest, sha(encode([txn["id"], reverse, proof["generation"], "activate"])))
        self.phase = "start"
        require(self.call("start") == {"started": True}, "start")
        if not reverse:
            self.move(txn, "started")
        self.phase = "probe"
        retry(lambda: self.probe(binding, proof["generation"] + 1, digest, local=reverse))

    def resume_workers(self, txn, row, candidate):
        # A stopped worker cannot finish the probe. Reopen the identical
        # ACTIVE frame, with a separate gate and claim namespace per attempt.
        generation = row["generation"]
        digest = txn["target" if candidate else "source"]
        binding = txn["new" if candidate else "old"]
        require(sha(self.profile.read_bytes()) == txn["candidate" if candidate else "original"],
                "profile_drift")
        self.active(generation, digest)
        if txn["state"] == "returning":
            result = self.call("start")
            if result == {"started": True}:
                return True
            require(result == {"retireGate": True}, "start")
            # Retire a spent gate under a new drain only if already quiet.
            # Otherwise reopen the same ACTIVE frame without waiting.
            if not candidate and self.quiet():
                return False
            txn["restart"] = dict(generation=generation, id=uuid.uuid4().hex)
            self.move(txn, "restarting")
        require(txn["restart"]["generation"] == generation, "restart_frame")
        if txn["state"] == "restarting":
            require(self.call("stop") == {"workersStopped": True}, "stop")
            require(self.call("stage") == dict(workersStopped=True, configurationDigest=digest,
                                               manifestSha256=binding["manifestSha256"]), "stage")
            self.move(txn, "regated")
        result = self.call("start")
        if result == {"retireGate": True}:
            txn["restart"]["id"] = uuid.uuid4().hex
            self.move(txn, "restarting")
            raise ValueError("restart_gate")
        require(result == {"started": True}, "start")
        self.active(generation, digest)
        self.move(txn, "returning")
        return True

    def recover(self):
        txn = parse(self.pending.read_bytes())
        self.oid = txn.get("databaseOid", self.oid)
        state = txn.setdefault("state", "prepared")
        if state == "confirmed":
            return self.confirm(txn)
        if state == "verified":
            require(sha(self.profile.read_bytes()) == txn["candidate"], "profile_drift")
            try:
                retry(lambda: self.probe(txn["new"], txn["generation"] + 1, txn["target"]))
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                self.phase = "probe"
                incident(self, error)
            else:
                return self.confirm(txn)
        if state == "restored":
            return self.finish(txn, "returned")
        restarting = state in ("restarting", "regated")
        if state != "returning" and not restarting:
            txn["drainObserved"] = state in ("drained", "stopped", "installed", "started", "verified")
            self.move(txn, "returning")
        if "generation" not in txn:
            # Detection and offline preparation cannot touch the live cohort.
            require(sha(self.profile.read_bytes()) == txn["original"], "profile_drift")
            self.move(txn, "restored")
            return self.finish(txn, "returned")
        row = self.frame()
        n = row["generation"] - txn["generation"]
        original = row["databaseConfigurationDigest"] == txn["source"]
        retirement = txn.get("retire", {})
        retiring = retirement.get("generation") == row["generation"]
        require((original and (n in (0, 1, 2) or retiring or
                 retirement.get("generation") == row["generation"] - 1)) or
                (n == 1 and row["databaseConfigurationDigest"] == txn["target"]), "unrelated_frame")
        # The bootstrap has the same digest on both sides. A failed
        # post-activation check must remove the two leaves under a new drain.
        undo = txn.get("migration") and n == 1 and (row["state"] == "DRAINED" or not txn.get("undoStaged"))
        if (not original or undo) and row["state"] == "ACTIVE" and (restarting or not self.quiet()):
            self.resume_workers(txn, row, candidate=True)
            if (self.state / "checking.json").exists() and not self.quiet():
                incident(self, ValueError("discovery_busy"))
        if row["state"] == "ACTIVE" and original and not retiring and not undo:
            require(sha(self.profile.read_bytes()) == txn["original"])
            if n:
                if self.resume_workers(txn, row, candidate=False):
                    self.probe(txn["old"], row["generation"], txn["source"], local=True)
                else:
                    retirement = txn["retire"] = dict(generation=row["generation"],
                        decision=sha(encode([txn["id"], "retire", row["generation"]])))
                    atomic(self.pending, encode(txn))
                    retiring = True
        if retiring or undo or row["state"] != "ACTIVE" or not original:
            require(retiring or undo or n == 0 or not original)
            ref = retirement["decision"] if retiring else txn["returnDecision" if n else "decision"]
            try:
                proof = self.freeze(row, ref) if row["state"] == "ACTIVE" else self.frozen(row, ref)
            except ValueError as error:
                if str(error) != "discovery_busy":
                    raise
                # V33 itself vetoed the change. Keep the plan and the
                # running frame, never declare the old digest restored.
                if (self.state / "checking.json").exists():
                    incident(self, error)
                return "deferred"
            txn["drainObserved"] = True
            atomic(self.pending, encode(txn))
            self.replace(txn, proof, True)
        self.move(txn, "restored")
        self.finish(txn, "returned")

    def finish(self, txn, outcome):
        # Persist the scheduling fence before retiring the recovery journal.
        if outcome == "returned" and txn.get("drainObserved"):
            self.defer_update(txn.get("image"), txn["old"])
        os.replace(self.pending, self.state / (txn["id"] + "." + outcome))
        sync_dir(self.state)

    def bootstrap(self):
        from ontopia_site import DIRECT, literal, snapshot_mount, tree_for, semantic, check_tree
        marker = self.state / "binding.json"
        if marker.exists():
            return
        self.initialize_profile()
        self.phase = "binding"
        doc = semantic.Engine(self.cfg["socket"]).inspect(self.cfg["containerName"])
        snapshot_mount(self.cfg, doc)
        initial = self.cfg["initialBinding"]
        tree = tree_for(doc, initial)
        raw = self.profile.read_bytes()
        binding = parse(raw)["ontopia"]
        row = self.frame()
        digest = row["databaseConfigurationDigest"]
        self.preflight()
        self.source_ready(binding, row)
        if literal(doc, initial):
            check_tree(tree, binding, initial, keys=DIRECT)
            if not all((tree / key).exists() for key in DIRECT):
                require(binding == initial and not any((tree / key).exists() for key in DIRECT),
                        "partial_binding")
                self.install(uuid.uuid4().hex, raw, raw, binding, binding, row, digest, digest, True)
                check_tree(tree, binding, initial, keys=DIRECT)
                require(all((tree / key).exists() for key in DIRECT), "binding_missing")
        atomic(marker, encode(dict(cid=doc["Id"], binding=binding)))

    def defer_update(self, image, binding, wait=None):
        note = dict(at=int(time.time()), image=image, binding=binding)
        if wait:
            note["wait"] = wait
        atomic(self.state / "returned.json", encode(note))

    def built_by(self, image, binding):
        return self.builder.exists() and parse(self.builder.read_bytes()) == dict(image=image, binding=binding)

    def update(self, token=None):
        from ontopia_site import snapshot_mount
        self.phase = "detect"
        raw = self.profile.read_bytes()
        profile = parse(raw)
        old = profile["ontopia"]
        mirror_binding(old, require)
        self.cfg["runtimeIdentity"] = runtime(self.cfg)[1]
        image = self.cfg["runtimeIdentity"].split()[-1]
        snapshot_mount(self.cfg)
        directory = local_snapshot(self.cfg, old)
        installed = manifest(directory, old["manifestSha256"])["commit"]
        commit = retry(lambda: latest(self.cfg["repository"]))
        if installed == commit and self.built_by(image, old):
            return "unchanged"
        token = token or uuid.uuid4().hex
        atomic(self.pending, encode(dict(state="detected", id=token, commit=commit, original=sha(raw), image=image)))
        try:
            return self.prepare_update(token, raw, old, directory, installed, commit)
        except Exception:
            if self.pending.exists() and parse(self.pending.read_bytes())["state"] == "detected":
                self.recover()
            raise

    def prepare_update(self, token, raw, old, directory, installed, commit):
        self.phase = "preflight"
        self.preflight()
        self.phase = "usage"
        usage = retry(lambda: self.call("usage"))
        unsupported = self.state / "unsupported.json"
        if usage == {"schemaUnsupported": True}:
            raise ValueError("schema_unsupported")
        unsupported.unlink(missing_ok=True)
        self.phase = "verify_source"
        # Pin the builder to the same runtime used for the source check.
        verify(self.cfg, directory, old["manifestSha256"])
        row = retry(self.frame)
        source = row["databaseConfigurationDigest"]
        self.source_ready(old, row)
        self.phase = "build_and_verify"
        new = prepare(self.cfg, commit)
        mirror_binding(new, require)
        candidate_dir = local_snapshot(self.cfg, new)
        require(candidate_dir.parent == directory.parent and candidate_dir != directory, "snapshot_root")
        if snapshot_hashes(directory) == snapshot_hashes(candidate_dir):
            require(self.profile.read_bytes() == raw, "profile_drift")
            shutil.rmtree(candidate_dir)
            sync_dir(directory.parent)
            atomic(self.builder, encode(dict(image=self.cfg["runtimeIdentity"].split()[-1], binding=old)))
            self.pending.unlink()
            sync_dir(self.state)
            return "unchanged"
        self.phase = "impact"
        report = impact(terms(directory), terms(candidate_dir), usage)
        atomic(self.state / (token + ".impact.json"), encode(dict(report, before=installed, after=commit,
                                                                 old=old["manifestSha256"], new=new["manifestSha256"])))
        self.phase = "plan"
        candidate = encode(dict(parse(raw), ontopia=new))
        target = retry(lambda: self.call("calculate", new))["configurationDigest"]
        require(evidence_digest(target) and source != target, "plan")
        self.active(row["generation"], source)
        return self.install(token, raw, candidate, old, new, row, source, target)

    def install(self, token, raw, candidate, old, new, row, source, target, migration=False):
        txn = dict(state="detected", migration=migration, id=token, databaseOid=self.oid,
                   old=old, new=new, source=source, target=target, generation=row["generation"],
                   original=sha(raw), candidate=sha(candidate), decision=sha(encode([token, "begin"])),
                   returnDecision=sha(encode([token, "return"])))
        if "runtimeIdentity" in self.cfg:
            txn["image"] = self.cfg["runtimeIdentity"].split()[-1]
        if migration:
            atomic(self.pending, encode(txn))
        atomic(self.state / (token + ".old"), raw)
        atomic(self.state / (token + ".new"), candidate)
        require(self.profile.read_bytes() == raw, "profile_drift")
        self.move(txn, "prepared")
        try:
            self.phase = "drain"
            proof = self.freeze(row, txn["decision"])
            self.move(txn, "drained")
            self.replace(txn, proof, False)
            self.move(txn, "verified")
            self.confirm(txn)
        except Exception as error:
            failed = self.phase
            if failed == "probe":
                incident(self, error)
            if self.pending.exists() and retry(self.recover) == "deferred":
                raise ReturnDeferred from error
            self.phase = failed
            raise
        return "installed"


DEFAULT_INTERVAL = 604800


def valid_request(value):
    return isinstance(value, str) and bool(re.fullmatch(
        r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value, re.I))


def planning(site):
    try:
        row = site.call("schedule")
        seconds, request = row["intervalSeconds"], row["requestId"]
        require(type(seconds) is int and (request is None or valid_request(request)))
    except Exception:
        seconds, request = DEFAULT_INTERVAL, None
    interval = min(7776000, max(86400, seconds))
    plan = dict(reason="immediate" if request else "scheduled",
                requestId=request, intervalSeconds=interval)
    if interval != seconds:
        plan["requestedIntervalSeconds"] = seconds
    return plan


def acknowledge(site, proof):
    if proof["requestId"]:
        try:
            site.call("ack", {k: proof[k] for k in ("requestId", "outcome", "finishedAt")})
        except Exception:
            print("ONTOPIA_INCIDENT ack pending", flush=True)


def within_interval(site, interval):
    success = site.state / "success.json"
    returned = site.state / "returned.json"
    last = parse(success.read_bytes()) if success.exists() else None
    attempt = parse(returned.read_bytes()) if returned.exists() else None
    # Older releases recorded only a timestamp.
    if type(attempt) is int:
        attempt = dict(at=attempt)
    now = time.time()
    waiting = attempt is not None and now < attempt["at"] + min(interval, attempt.get("wait", interval))
    if not waiting and (last is None or now >= last + interval):
        return False
    image = runtime(site.cfg)[1].split()[-1]
    binding = parse(site.profile.read_bytes())["ontopia"] if site.profile.exists() else site.cfg["initialBinding"]
    if waiting and attempt.get("image") == image and attempt["binding"] == binding:
        return True
    return site.built_by(image, binding)


def check(site):
    state = site.state
    current = state / "checking.json"
    recovered = None
    if site.pending.exists():
        site.phase = "recover"
        result = retry(site.recover)
        if result == "deferred" and not current.exists():
            return "skipped"
        recovered = "recovered"
    if current.exists():
        proof = parse(current.read_bytes())
        installed = (state / (proof["id"] + ".installed")).exists()
        outcome = "skipped" if site.pending.exists() else proof.get("outcome", "installed" if installed else "recovered")
        recovered = finish_check(site, proof, outcome)
        if site.pending.exists():
            return recovered

    plan = planning(site)
    request = plan["requestId"]
    if request:
        previous = state / (request + ".check.json")
        if previous.exists():
            acknowledge(site, parse(previous.read_bytes()))
            return recovered or "idle"
    elif recovered:
        return recovered
    elif within_interval(site, plan["intervalSeconds"]):
        return "idle"

    proof = dict(plan, id=request or uuid.uuid4().hex, startedAt=int(time.time()))
    atomic(current, encode(proof))
    try:
        if "discoveryTokenFile" in site.cfg:
            site.cfg["runtimeIdentity"] = runtime(site.cfg)[1]
            site.bootstrap()
        site.initialize_profile()
        outcome = site.update(proof["id"])
    except ReturnDeferred:
        outcome = "skipped"
    except Exception as error:
        incident(site, error)
        if site.pending.exists():
            raise SystemExit(75) from None
        if site.phase == "verify_source" or str(error) == "discovery_busy":
            site.defer_update(site.cfg["runtimeIdentity"].split()[-1], parse(site.profile.read_bytes())["ontopia"])
        elif site.phase in BUILT and str(error) != "download_failed":
            # Never rebuild at every tick, but do not leave a new release without its copy for a week.
            site.defer_update(site.cfg["runtimeIdentity"].split()[-1], parse(site.profile.read_bytes())["ontopia"],
                              BUILD_RETRY)
        outcome = "skipped"
    return finish_check(site, parse(current.read_bytes()), outcome)


def finish_check(site, proof, outcome):
    state = site.state
    current = state / "checking.json"
    proof.update(outcome=outcome, finishedAt=proof.get("finishedAt", int(time.time())))
    atomic(current, encode(proof))
    if outcome in ("installed", "unchanged"):
        atomic(state / "success.json", encode(proof["finishedAt"]))
        for cause in ("source", "busy", "probe", "build"):
            (state / (cause + "-incident.json")).unlink(missing_ok=True)
    os.replace(current, state / (proof["id"] + ".check.json"))
    sync_dir(state)
    acknowledge(site, proof)
    return outcome


def incident(site, error):
    reason = str(error) if type(error) is ValueError and re.fullmatch("[a-z_]+", str(error)) else type(error).__name__
    current = site.state / "checking.json"
    if current.exists():
        proof = parse(current.read_bytes())
        if proof.get("incident"):
            return
        atomic(current, encode(dict(proof, incident=reason)))
    if reason == "schema_unsupported":
        name = "unsupported.json"
    elif reason == "discovery_busy":
        name = "busy-incident.json"
    elif reason == "discovery" or site.phase == "probe":
        name = "probe-incident.json"
    elif site.phase == "verify_source":
        name = "source-incident.json"
    elif site.phase in BUILT:
        name = "build-incident.json"
    else:
        name = None
    if name:
        marker = site.state / name
        if marker.exists() and parse(marker.read_bytes())["reason"] == reason:
            return
        atomic(marker, encode({"reason": reason}))
    print("ONTOPIA_INCIDENT " + site.phase + " " + reason, flush=True)


def installed_config(root, policy, state):
    cfg = parse((root / "lib/ontopia-weekly.json").read_bytes())
    semantic = policy["semantic"]
    binding = semantic["ontopia"]
    mirror_binding(binding, require)
    profile = state / "active.json"
    require(profile.exists() or not (state / "pending.json").exists(), "profile_missing")
    return dict(cfg, initialBinding=binding, profile=str(profile), stateDirectory=str(state),
                discoveryTokenFile=str(root / "semantic-discovery.token"),
                snapshotRoot=str(Path(binding["snapshotDirectory"]).parent),
                containerName=policy["originalProfile"]["containerName"],
                maxSeconds=semantic["discoveryDrain"]["maxSeconds"],
                socket=policy["socket"], semanticDatabase=policy["semanticDatabase"],
                commands=cfg.get("ontopiaCommands", {}))


def main(config, timer=False):
    import fcntl
    root = Path(config).parent
    with (root / "lock").open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if timer:
                return "busy"
            retry(lambda: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB))
        state = root / "state/ontopia"
        state.mkdir(mode=0o700, exist_ok=True)
        site = Site(installed_config(root, parse(Path(config).read_bytes()), state))
        site.cfg["lockFd"] = lock.fileno()
        try:
            return check(site)
        except Exception as error:
            incident(site, error)
            if site.pending.exists():
                raise SystemExit(75) from None
            return "skipped"


if __name__ == "__main__":
    try:
        outcome = main(sys.argv[1], sys.argv[2:] == ["--timer"])
        if outcome not in ("busy", "idle"):
            print(outcome)
        if outcome in ("skipped", "recovered"):
            sys.exit(10)
    except Exception as error:
        print("ONTOPIA_INCIDENT " + type(error).__name__)
        sys.exit(1)
