"""D-162. Installed service entry point. No runner-supplied paths or revisions."""
import hashlib
import json
import os
from pathlib import Path
import re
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


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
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


def run(argv, timeout, data=b""):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="https")
    return subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True, env=env).stdout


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


def verify(cfg, directory, pin):
    doc = manifest(directory, pin)
    result = run(["java", "-cp", cfg["classpath"], PACKAGE + "OntopiaWeeklyCheck",
                  directory, pin], cfg["buildSeconds"])
    require(("verified=" + doc["commit"] + ":" + pin) in result.decode().splitlines(), "snapshot")
    with (directory / "resources.json").open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == doc["artifactSha256"], "artifact")
    return doc["commit"]


def prepare(cfg, commit):
    root = Path(cfg["snapshotRoot"])
    target = root / (commit + "-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory() as work:
        def download():
            checkout = Path(work) / uuid.uuid4().hex
            run(["git", "clone", "--no-tags", "--depth=1", "--", cfg["repository"], checkout],
                cfg["downloadSeconds"])
            require(run(["git", "-C", checkout, "rev-parse", "HEAD"], 10).decode().strip() == commit,
                    "head_moved")
            return checkout
        checkout = retry(download)
        out = run(["java", "-cp", cfg["classpath"], PACKAGE + "OntopiaSnapshotBuilder",
                   checkout, target], cfg["buildSeconds"])
    pin = sha((target / "manifest.json").read_bytes())
    require("manifestSha256=" + pin in out.decode().splitlines(), "builder_pin")
    require(verify(cfg, target, pin) == commit, "wrong_commit")
    for name in ("manifest.json", "resources.json"):
        with (target / name).open("r+b") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o440)
            os.fsync(stream.fileno())
    if os.name == "posix":
        target.chmod(0o550)
    sync_dir(target)
    sync_dir(root)
    return {"snapshotDirectory": str(target), "manifestSha256": pin}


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


class Site:
    def __init__(self, cfg):
        import semantic_discovery_drain
        self.drain = semantic_discovery_drain
        self.cfg = cfg
        self.oid = cfg["databaseOid"]
        self.profile = Path(cfg["profile"])
        self.state = Path(cfg["stateDirectory"])
        self.pending = self.state / "pending.json"
        self.phase = "lock"

    def preflight(self):
        for operation in ("usage", "calculate", "probe", "stop", "stage", "start"):
            argv = self.cfg["commands"][operation]
            require(isinstance(argv, list) and argv and all(isinstance(s, str) for s in argv)
                    and Path(argv[0]).is_absolute() and os.access(argv[0], os.X_OK), "site_adapter")
        require(not self.profile.is_symlink() and self.profile.stat().st_nlink == 1, "profile_link")
        require(all(type(self.cfg[k]) is int and self.cfg[k] > 0 for k in
                    ("buildSeconds", "operationSeconds", "downloadSeconds", "maxSeconds")), "timeouts")

    def call(self, operation, payload=None):
        argv = self.cfg["commands"][operation]
        require(isinstance(argv, list) and Path(argv[0]).is_absolute())
        return parse(run(argv, self.cfg["operationSeconds"], encode(payload)))

    def sql(self, sql):
        return run(["psql", "-XqAtw", "-v", "ON_ERROR_STOP=1"], self.cfg["operationSeconds"], sql.encode())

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
        row = self.drain.status(self, self.oid, None)
        require(row and row["urgent"] is False and evidence_digest(row["databaseConfigurationDigest"]),
                "frame_drift")
        return row

    def freeze(self, row, decision):
        # Advisory only. Avoid taking the fence while Semantic is still finishing
        # work. A concurrent arrival is handled by the transactional check.
        until = time.monotonic() + self.cfg["maxSeconds"]
        while self.psql("SELECT to_json(ouf_sem.discovery_quiescent());") is not True:
            remaining = until - time.monotonic()
            require(remaining > 0, "discovery_busy")
            time.sleep(min(1, remaining))
        proof = dict(row, decision=decision, role="ontopia-weekly")
        self.begin_generation = row["generation"]
        try:
            self.drain.command(self, self.oid, proof, self.cfg["maxSeconds"], lambda: None)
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

    def probe(self, binding, generation, digest):
        result = self.call("probe")
        require(result["discovery"] is True and result["manifestSha256"] == binding["manifestSha256"]
                and result["configurationDigest"] == digest, "discovery")
        self.active(generation, digest)

    def replace(self, txn, proof, reverse):
        self.phase = "stop"
        binding = txn["old" if reverse else "new"]
        digest = txn["source" if reverse else "target"]
        require(self.call("stop") == {"workersStopped": True}, "stop")
        current = self.profile.read_bytes()
        require(sha(current) in (txn["original"], txn["candidate"]), "profile_drift")
        raw = (self.state / (txn["id"] + (".old" if reverse else ".new"))).read_bytes()
        require(sha(raw) == txn["original" if reverse else "candidate"])
        self.phase = "stage"
        atomic(self.profile, raw)
        require(self.call("stage") == dict(workersStopped=True, configurationDigest=digest,
                                           manifestSha256=binding["manifestSha256"]), "stage")
        self.phase = "activate"
        self.activate(proof, digest, sha(encode([txn["id"], reverse, "activate"])))
        self.phase = "start"
        require(self.call("start") == {"started": True}, "start")
        self.phase = "probe"
        retry(lambda: self.probe(binding, proof["generation"] + 1, digest))

    def recover(self):
        txn = parse(self.pending.read_bytes())
        row = self.frame()
        n = row["generation"] - txn["generation"]
        digest = row["databaseConfigurationDigest"]
        # A failed stage can also reactivate the source directly at g+1.
        original = digest == txn["source"]
        require((original and n in (0, 1, 2)) or
                (n == 1 and digest == txn["target"]), "unrelated_frame")
        ref = txn["returnDecision" if n == 1 else "decision"]
        if row["state"] == "ACTIVE" and original:
            require(sha(self.profile.read_bytes()) == txn["original"])
            if n:
                require(self.call("start") == {"started": True})
                self.probe(txn["old"], row["generation"], txn["source"])
        else:
            require(n == 0 or not original)
            proof = self.freeze(row, ref) if row["state"] == "ACTIVE" else self.frozen(row, ref)
            self.replace(txn, proof, True)
        self.finish(txn, "returned")

    def finish(self, txn, outcome):
        os.replace(self.pending, self.state / (txn["id"] + "." + outcome))
        sync_dir(self.state)

    def update(self):
        self.phase = "detect"
        raw = self.profile.read_bytes()
        profile = parse(raw)
        old = profile["ontopia"]
        mirror_binding(old, require)
        directory = Path(old["snapshotDirectory"])
        installed = manifest(directory, old["manifestSha256"])["commit"]
        commit = retry(lambda: latest(self.cfg["repository"]))
        if installed == commit:
            return "unchanged"
        self.phase = "preflight"
        self.preflight()
        self.phase = "verify_source"
        verify(self.cfg, directory, old["manifestSha256"])
        self.phase = "build_and_verify"
        new = prepare(self.cfg, commit)
        mirror_binding(new, require)
        self.phase = "impact"
        report = impact(terms(directory), terms(Path(new["snapshotDirectory"])),
                        retry(lambda: self.call("usage")))
        token = uuid.uuid4().hex
        atomic(self.state / (token + ".impact.json"), encode(dict(report, before=installed, after=commit,
                                                                 old=old["manifestSha256"], new=new["manifestSha256"])))
        self.phase = "plan"
        candidate = encode(dict(profile, ontopia=new))
        target = retry(lambda: self.call("calculate", new))["configurationDigest"]
        row = retry(self.frame)
        source = row["databaseConfigurationDigest"]
        require(row["state"] == "ACTIVE" and evidence_digest(target) and source != target, "plan")
        retry(lambda: self.probe(old, row["generation"], source))
        txn = dict(id=token, old=old, new=new, source=source, target=target, generation=row["generation"],
                   original=sha(raw), candidate=sha(candidate), decision=sha(encode([token, "begin"])),
                   returnDecision=sha(encode([token, "return"])))
        atomic(self.state / (token + ".old"), raw)
        atomic(self.state / (token + ".new"), candidate)
        require(self.profile.read_bytes() == raw, "profile_drift")
        atomic(self.pending, encode(txn))
        try:
            self.phase = "drain"
            proof = self.freeze(row, txn["decision"])
            self.replace(txn, proof, False)
            self.finish(txn, "installed")
        except Exception:
            failed = self.phase
            if self.pending.exists():
                retry(self.recover)
            self.phase = failed
            raise
        return "installed"


def main(config, recovery_only=False):
    import fcntl
    cfg = parse(Path(config).read_bytes())
    site = Site(cfg)
    with open(cfg["lock"], "rb") as lock:
        try:
            retry(lambda: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB))
            if site.pending.exists():
                site.phase = "recover"
                retry(site.recover)
                return "recovered"
            if recovery_only:
                return "idle"
            return site.update()
        except Exception as error:
            reason = str(error) if type(error) is ValueError and re.fullmatch("[a-z_]+", str(error)) else type(error).__name__
            print("ONTOPIA_INCIDENT " + site.phase + " " + reason, flush=True)
            if site.pending.exists():
                raise SystemExit(75) from None
            return "skipped"


if __name__ == "__main__":
    try:
        outcome = main(sys.argv[1], sys.argv[2:] == ["--recover"])
        print(outcome)
        if outcome in ("skipped", "recovered"):
            sys.exit(10)
    except Exception as error:
        print("ONTOPIA_INCIDENT " + type(error).__name__)
        sys.exit(1)
