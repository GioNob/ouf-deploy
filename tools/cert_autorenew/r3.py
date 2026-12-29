"""R3 authority and leaf renewal. Only the installed A2 books can change R3 lifecycle."""
from functools import lru_cache
import errno
import json
import os
import re
import stat
import subprocess
from pathlib import Path
import sys
import tempfile
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = Path("/opt/ouf-a2")
sys.path[:0] = [str(HERE), str(ROOT / "lib")]
import certs
import change
import ack
import flow
import model as m
import common
from common import Held, docker, need, private_dir, run, sync_dir
from main import atomic_json, journal, locked, read_json, utc_now
import main as renewal
import renewable_tls as tls

STATE = Path("/var/lib/ouf-r3-cert-renewal")
WORK = STATE / "private"
CONFIG = Path("/etc/ouf/r3-cert-renewal")
CA = CONFIG / "ca.crt"
ISSUER = CONFIG / "issuer.key"
PENDING = WORK / "pending.json"
MANAGED = WORK / "managed.json"
ACTIVE = STATE / "active.json"
CA_ACTIVE = STATE / "active-ca.json"
CA_PENDING = WORK / "authority.json"
STATUS = STATE / "status.json"
HOSTS = ("ouf-semantic-provider-v2", "ouf-semantic-southbound-v2")
TIMER = "ouf-certificati.timer"


def read_store(path):
    # This file has a different owner/group contract from signed provider sources.
    need(path.resolve(strict=True) == path, "R3_STORE_PATH")
    for parent in path.parents:
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022, "R3_STORE_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(info.st_mode == 0o100440 and info.st_uid == 0 and info.st_gid == 10001
             and info.st_nlink == 1 and 0 < info.st_size <= 1048576, "R3_STORE_CUSTODY")
        raw = os.read(fd, info.st_size+1)
        need(len(raw) == info.st_size and os.path.samestat(info, path.lstat())
             and info.st_ctime_ns == os.fstat(fd).st_ctime_ns, "R3_STORE_DRIFT")
        return raw
    finally:
        os.close(fd)


def atomic_bytes(path, raw, uid=0, mode=0o600, *, gid=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fchown(out.fileno(), uid, uid if gid is None else gid)
            os.fsync(out.fileno())
            os.replace(tmp, path)
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def live(files):
    return [tls.read_file(row["source"], row["uid"], row["mode"], row["maxBytes"]) for row in files]


def hashes(raw):
    return [tls.digest(value) for value in raw]


def pairs(raw):
    return (tuple(raw[:2]), tls.routes(raw[2])[1])


def validate(raw, pins, ca=None):
    ca = ca or CA
    need(tls.digest(tls.read_file(ca)) == pins["ca"] and tls.routes(raw[2])[0] == pins["routes"],
         "R3_TLS_SCOPE")
    for host, pair in zip(HOSTS, pairs(raw)):
        tls.verify_leaf(ca, host, *pair)


def expiry(raw):
    return min(certs.dates(cert)[1] for cert, _ in pairs(raw))


@lru_cache(maxsize=1)
def timing():
    if not os.environ.get("CREDENTIALS_DIRECTORY"):
        return 90, 30, False, None
    data = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"])/"timing").read_bytes())
    need(7 <= data["advance"] < data["days"] <= 90, "R3_RENEWAL_INTERVAL")
    if "authority" in data:
        cfg = data["authority"]
        need(data["days"] < cfg["overlapDays"] < cfg["advance"] < cfg["days"] <= 3650, "R3_CA_INTERVAL")
        return data["days"], data["advance"], data["force"], data["attempt"], cfg, data["renewCA"], data["retryMinutes"]
    return data["days"], data["advance"], data["force"], data["attempt"]


def prepare(scope, old, now, signing=None, *, days=None):
    days = days or timing()[0]
    ca, issuer = (signing/'ca.pem', signing/'issuer.key') if signing else (CA, ISSUER)
    private_dir(CONFIG)
    need(tls.digest(tls.read_file(ca)) == scope["pins"]["ca"], "R3_CA_DRIFT")
    info = issuer.lstat()
    need(info.st_uid == info.st_gid == 0 and info.st_mode == 0o100600 and info.st_nlink == 1,
         "R3_ISSUER_CUSTODY")
    need(certs.dates(ca.read_bytes())[1] > now + timedelta(days=days), "R3_CA_ROLLOVER_REQUIRED")
    window = Path(tempfile.mkdtemp(prefix="rotation-", dir=WORK))
    issued = []
    for host in HOSTS:
        directory = window / host
        directory.mkdir(mode=0o700)
        profile = SimpleNamespace(HOST=host, P256=True, LEAF_DAYS=days,
                                  TARGETS={"ca.pem": (ca,), "issuer.key": (issuer,)})
        certs.prepare_pair(directory, False, profile=profile)
        issued.append(tuple((directory / name).read_bytes() for name in ("server.pem", "server.key")))
    new = [*issued[0], tls.routes(old[2], issued[1])[2]]
    validate(new, scope["pins"], ca)
    need(all(len(value) <= row["maxBytes"] for value, row in zip(new, scope["files"])), "R3_TLS_SIZE")
    for side, values in (("old", old), ("new", new)):
        for i, value in enumerate(values):
            atomic_bytes(window / f"{side}-{i}", value)
    sync_dir(WORK)
    return dict(scope=scope, runId=window.name, old=hashes(old), new=hashes(new),
                phase=m.success(m.PRODUCE, False), started=now.isoformat())


def snapshot(tx, side):
    need(renewal.WINDOW_NAME.fullmatch(tx["runId"]), "R3_TLS_WINDOW")
    window = WORK / tx["runId"]
    private_dir(window)
    raw = [tls.read_file(window / f"{side}-{i}") for i in range(3)]
    need(hashes(raw) == tx[side], "R3_TLS_BACKUP_DRIFT")
    return raw


def install(tx, side):
    raw = snapshot(tx, side)
    scope = tx["scope"]
    validate(raw, scope["pins"])
    files = scope["files"]
    current = hashes(live(files))
    need(all(h in (old, new) for h, old, new in zip(current, tx.get("baseline", tx["old"]), tx["new"])), "R3_TLS_DRIFT")
    for i, row in enumerate(files):
        if current[i] != tx[side][i]:
            atomic_bytes(Path(row["source"]), raw[i], row["uid"])
    need(hashes(live(files)) == tx[side], "R3_TLS_READBACK")
    # Both observers check the complete triplet. No mixed pair can start.
    atomic_json(ACTIVE, tx[side], 0o600)


def checkpoint(tx, phase):
    tx["phase"] = phase
    atomic_json(PENDING, tx, 0o600)


def refresh_expired(tx, now):
    """Replace an expired, unfinished window without trusting a torn pair for return."""
    if tx["phase"] in m.TERMINAL or (now >= datetime.fromisoformat(tx["started"])
                                     and expiry(snapshot(tx, "new")) > now):
        return tx
    fresh = replacement(tx, now)
    checkpoint(fresh, "switch")
    return fresh


def replacement(tx, now):
    current = live(tx["scope"]["files"])
    need(all(h in (old, new) for h, old, new in zip(hashes(current), tx["old"], tx["new"])),
         "R3_TLS_DRIFT")
    fresh = prepare(tx["scope"], current, now)
    fresh.update(previousRun=tx["runId"], forwardOnly=True, rolling=tx.get("rolling", False))
    return fresh


def resume(tx, owner, now):
    need(now >= datetime.fromisoformat(tx["started"]), "R3_CLOCK_REGRESSED")

    def commit():
        atomic_json(PENDING, tx, 0o600)

    def valid():
        return not tx.get("forwardOnly") and expiry(snapshot(tx, "old")) > now

    def deliver(side):
        if not tx.get("rolling"):
            owner.close()
        install(tx, side)

    def verify(side):
        try:
            if tx.get("rolling"):
                owner.roll(tx, PENDING, tx[side])
            else:
                owner.start()
            owner.confirm(tx[side])
            owner.verify(tx[side])
        except flow.NegativeAck as error:
            if side == "new":
                tx["failure"] = failure_kind(error)
            raise
        except Exception as error:
            if tx.get("rolling") and failure_kind(error) == "RETRY":
                raise flow.MissingAck from error
            raise

    if tx["phase"] in (m.RETURN, m.BACK) and not valid():
        flow.move(tx, m.maintenance(tx["phase"], previous_expired=True))
        commit()
    flow.drive(tx, {m.DELIVER: lambda: deliver("new"), m.ACK: lambda: verify("new"),
                    m.RETURN: lambda: deliver("old"), m.BACK: lambda: verify("old")},
               commit, authority=False, can_return=valid)
    return "RINNOVATO" if tx["phase"] == m.DONE else "RITORNO"


class Owner:
    def __init__(self, cfg, version):
        import runbooks
        self.cfg, self.version, self.books = cfg, version, runbooks
        root = Path(cfg["installRoot"])
        self.base = root / "versions" / str(version)
        raw = tls.read_file(root / "authorization" / f"{version}.json")
        self.head = json.loads(raw)
        self.sha = tls.digest(raw)
        self.policies = {}
        for role, row in self.head["roles"].items():
            policy = tls.read_file(self.base / "documents" / role / "frame-policy.json")
            need(tls.digest(policy) == row["framePolicySha256"], "R3_POLICY_DRIFT")
            self.policies[role] = json.loads(policy)

    def book(self):
        book = self.books.Books(self.cfg, Path(tempfile.mkdtemp(prefix="book-", dir=WORK)))
        book.probe_inputs = read_json(WORK / f"bridge-{self.version}.json")
        return book

    def check(self, obs):
        auth = obs["authorization"]
        need(auth["sha256"] == self.sha and auth["sequence"] == self.version
             and auth["decision"] == "OPERATE"
             and {r: v["cid"] for r, v in obs["candidates"].items()} ==
                 {r: v["containerId"] for r, v in self.head["roles"].items()}, "R3_HEAD_DRIFT")

    def idle(self):
        book = self.book()
        plan = self.proposal(book, "start")
        self.check(plan["observation"])
        return book, plan

    def proposal(self, book, operation):
        # A bounded observation preserves the book's refusal code. An apply
        # keeps its original one-shot semantics and never receives this deadline.
        deadline = time.monotonic() + self.books.observation_seconds(self.cfg)
        try:
            return book.call(operation, self.version, deadline=deadline)
        except self.books.Held as error:
            if str(error) == "C_R3_G3_PUBLICATION_CHANGED":
                raise BlockingIOError() from None
            raise

    def close(self):
        try:
            self.idle()
            return
        except Exception:
            pass
        book = self.book()
        stop = book.call("stop", self.version)
        obs = stop["observation"]
        self.check(obs)
        if obs["lease"] == {"state": "QUIESCED", "leaseAuthorized": False}:
            self.books.stop_quiesced(book, self.version, stop)
        else:
            self.books.stop(book, self.version, stop, lambda i, p: atomic_json(
                book.home / f"retry-{i}", p, 0o600))
        self.idle()

    def start(self):
        try:
            book, plan = self.idle()
        except Exception:
            # Lost start acknowledgement: require both live epochs and probe them.
            obs = self.book().call("stop", self.version)["observation"]
            self.check(obs)
            need(all(row["docker"]["Running"] and row["epoch"]["live"]
                     and row["epoch"]["state"] == "STARTED" for row in obs["candidates"].values()),
                 "R3_START_INCOMPLETE")
            return
        book.call("start", self.version, plan["planSha256"])

    def remount(self, tx, mode):
        cid = tx["semantic"]
        need(re.fullmatch("[0-9a-f]{64}", cid), "R3_SEMANTIC_ID")
        store = Path(tx["store"])
        profile = json.loads(tls.read_file(CONFIG/"client.json"))
        need(profile["store"] == str(store) and tls.digest(read_store(store)) == tx["stores"][mode],
             "R3_STORE_DRIFT")
        target = profile["trust"]
        def observe():
            fmt = "[{{json .Id}},{{json .State.Running}},{{json .State.Pid}},{{json .Mounts}}]"
            actual, running, pid, mounts = json.loads(docker("R3_SEMANTIC", "inspect", "--type",
                                                        "container", "-f", fmt, cid).stdout)
            need(actual == cid and running is True and pid > 1, "R3_SEMANTIC_ABSENT")
            mount, = [m for m in mounts if m["Destination"] == target]
            need(mount["Type"] == "bind" and mount["RW"] is False
                 and mount["Source"] == str(store), "R3_STORE_BIND")
            return os.path.samefile(Path(f"/proc/{pid}/root")/target.lstrip("/"), store)
        row = dict(cid=cid, application="SemanticRegistryApplication")
        mounted = observe()
        if mounted and tx.get("reloadSemantic") and "semanticStart" in tx:
            # Lost before restart or after it? Never signal the old epoch.
            mounted = change.startup_frame(row, None)[2] != tx["semanticStart"]
        if not mounted or (tx.get("reloadSemantic") and "semanticStart" not in tx):
            gated, pid, stamp = change.startup_frame(row, None)
            need(pid > 1, "R3_SEMANTIC_ABSENT")
            if gated:
                # The store may already be remounted on recovery while PID 1
                # is waiting for its signal. Only release a newer generation.
                tx["semanticStart"] = stamp
                atomic_json(CA_PENDING, tx, 0o600)
            docker("R3_SEMANTIC_RESTART", "restart", "--time", "40", cid, timeout=90)
            need(observe(), "R3_STORE_BIND")
        if "semanticStart" in tx:
            evidence = dict(gateOpened=False, javaStarted=False, startedLogLine=None)
            change.wait_application(row, evidence, tx["semanticStart"])
            need(observe(), "R3_STORE_BIND")
            del tx["semanticStart"]
            atomic_json(CA_PENDING, tx, 0o600)

    def roll(self, tx, journal_path, expected):
        """One reviewed restart per epoch. A lost reply is reconciled by observation."""
        roles = ("adapter", "southbound")
        if (tx.get("roll", {}).get("phase") != tx["phase"]
                or tx["roll"]["expected"] != expected):
            tx["roll"] = dict(phase=tx["phase"], expected=expected, index=0)
        progress = tx["roll"]

        def frame(obs):
            self.check(obs)
            return {k:[v["epoch"]["epoch"], v["docker"]["Pid"]] for k,v in obs["candidates"].items()}

        while progress["index"] < len(roles):
            role = roles[progress["index"]]
            sibling = roles[1-progress["index"]]
            book = self.book()
            plan = book.call("start", self.version, restart_role=role)
            current = frame(plan["observation"])
            if "before" not in progress:
                progress["before"] = current
                atomic_json(journal_path, tx, 0o600)
            before = progress["before"]
            if (current[sibling] != before[sibling] or current[role][0] > before[role][0]+1):
                # The cohort restarted independently. A new approved observation
                # is required for each role; never reuse an old apply digest.
                need(all(current[r][0] >= before[r][0] for r in roles), "R3_RESTART_EPOCH")
                del tx["roll"]
                atomic_json(journal_path, tx, 0o600)
                raise BlockingIOError
            if current == before:
                result = book.call("start", self.version, plan["planSha256"], restart_role=role)
                current = frame(result["lastObservation"])
            need(current[sibling] == before[sibling] and current[role][0] == before[role][0]+1,
                 "R3_RESTART_EPOCH")
            if role == "adapter":
                # Southbound is still serving the previous pair under dual trust.
                if tx["phase"] == m.DUAL:
                    self.provider_sample("adapter", ca_anchors(WORK/tx["runId"], "dual"), True)
                else:
                    self.verify(expected, adapter_only=True)
            progress.update(index=progress["index"]+1, before=current)
            atomic_json(journal_path, tx, 0o600)

    def provider_sample(self, role, anchors, staging=False):
        cid = self.head["roles"][role]["containerId"]
        files = []
        for entry in self.policies[role]["sources"]:
            path = Path(entry["source"])
            if path.name == "trust-bundle.pem":
                if anchors:
                    raw = tls.read_file(path, 0, 0o644, entry["maxBytes"])
                    actual = [certs.fingerprint(pem.group()) for pem in certs.PEM.finditer(raw)]
                    need(actual[-len(anchors):] == anchors, "R3_TRUST_DRIFT")
            elif staging or (path.name not in ("server.crt", "server.key") and
                             entry["target"] != "/run/ouf-semantic-provider/historical-apisix.yaml"):
                continue
            files.append((path, entry["target"]))
        need(any(path.name == "trust-bundle.pem" for path, _ in files), "R3_TRUST_SCOPE")
        return epoch(cid, files)

    def confirm(self, expected, anchors=None, staging=False):
        if not staging:
            raw = live(tls.select(self.policies))
            need(hashes(raw) == expected == read_json(ACTIVE), "R3_PAIR_CHANGED")
        for role in ("adapter", "southbound"):
            self.provider_sample(role, anchors, staging)

    def quorum(self, expected, anchors, tx):
        def verify():
            need(certs.fingerprint(tls.read_file(CA)) == anchors[1], "R3_CA_DRIFT")
            self.verify(expected)
        ack.quorum({"adapter":lambda:self.provider_sample("adapter", anchors),
                    "southbound":lambda:self.provider_sample("southbound", anchors),
                    "semantic":lambda:semantic_sample(tx, "dual")}, verify)

    def verify(self, expected, *, application=True, adapter_only=False):
        import probes
        import java_tls
        import site_profile as site
        book = self.book()
        proposal = self.proposal(book, "probe")
        obs = proposal["observation"]
        self.check(obs["r3"])
        raw = live(tls.select(self.policies))
        need(hashes(raw) == expected == read_json(ACTIVE), "R3_PAIR_CHANGED")
        adapter, south = pairs(raw)
        target = obs["targets"]
        need((target["adapterHost"], target["southboundHost"]) == HOSTS, "R3_SNI_DRIFT")
        pid = obs["r3"]["candidates"]["southbound"]["docker"]["Pid"]
        site.HOST, site.PORT = HOSTS[0], target["adapterPort"]
        need(probes.openssl_peer(pid, target["adapterAddress"], CA, None)
             == certs.fingerprint(adapter[0]), "R3_ADAPTER_FINGERPRINT")
        if adapter_only:
            return
        site.HOST, site.PORT = HOSTS[1], target["southboundPort"]
        cid = obs["semantic"]["containerId"]
        need(cid == getattr(self, "semantic", cid), "R3_SEMANTIC_ID")
        profile = json.loads(tls.read_file(CONFIG / "client.json"))
        row = dict(cid=cid, java=profile["java"], trust=profile["trust"], r3=True)
        options = json.loads(docker("JVM_CONFIG", "inspect", "--type", "container",
                                    "--format", "{{json .Config.Env}}", cid).stdout)
        config = dict(item.split("=", 1) for item in options if "=" in item)
        need(java_tls.java_peer(row, config, target["southboundAddress"], Path(profile["store"]))
             == certs.fingerprint(south[0]), "R3_SOUTHBOUND_FINGERPRINT")
        if application:
            book.call("probe", self.version, proposal["planSha256"])
        self.semantic = cid
        need(hashes(live(tls.select(self.policies))) == expected, "R3_PAIR_CHANGED")


def notify(status, *, observed=None, **data):
    if observed is not None:
        data["leafDates"] = [certs.dates(cert)[1].isoformat() for cert, _ in pairs(observed)]
    result = dict(schema="ouf.r3.cert-renewal.status.v1", status=status,
                  completedAt=utc_now().isoformat(), **data)
    if timing()[3]:
        result["attempt"] = timing()[3]
    renewal.remember_renewal(STATUS, result)
    atomic_json(STATUS, result, 0o644)
    journal("result", **result)


def scope_for(owner, pins):
    return dict(version=owner.version, head=owner.sha, pins=pins, files=tls.select(owner.policies))


def cutover(cfg, action, version, now):
    """Called under the executor lock, once per generation, before and after the signed upgrade."""
    run("TIMER_REQUIRED", "/usr/bin/systemctl", "is-enabled", "--quiet", TIMER)
    run("TIMER_REQUIRED", "/usr/bin/systemctl", "is-active", "--quiet", TIMER)
    need(not CA_PENDING.exists(), "R3_RENEWAL_PENDING")
    if PENDING.exists():
        pending = read_json(PENDING)
        expected = version - 1 if action == "stage" else version
        need(pending["scope"]["version"] == expected, "R3_PENDING_SCOPE")
        if action != "attach":
            need(read_json(MANAGED) == pending["scope"], "R3_PENDING_SCOPE")
            raise Held("R3_RENEWAL_PENDING")
        need((WORK / f"bridge-{version}.json").exists(), "R3_ORIGIN_DRIFT")
        atomic_json(MANAGED, pending["scope"], 0o600)
        return
    owner = Owner(cfg, version - 1 if action == "stage" else version)
    staged = WORK / f"first-{version}.json"
    observer = Path("source/tools/semantic_frame_compiler/frame-observer-v2.py")
    if action == "stage":
        client = json.loads(tls.read_file(CONFIG / "client.json"))
        need(client.keys() == {"java", "trust", "store"}
             and all(Path(name).is_absolute() and ".." not in Path(name).parts for name in client.values()),
             "R3_CLIENT_PROFILE")
        scope = scope_for(owner, tls.origin(owner.policies, tls.read_file(owner.base / observer)))
        tx = read_json(staged)
        if tx is not None:
            need(tx["scope"] == scope, "R3_STAGING_DRIFT")
        if tx is None or expiry(snapshot(tx, "new")) <= now:
            tx = prepare(scope, live(scope["files"]), now)
            atomic_json(staged, tx, 0o600)
        need(read_json(staged)["scope"] == scope, "R3_STAGING_DRIFT")
        validate(snapshot(read_json(staged), "new"), scope["pins"])
        return
    if action == "verify":
        scope = read_json(MANAGED)
        need(scope == scope_for(owner, scope["pins"]), "R3_TLS_HEAD")
        owner.verify(read_json(ACTIVE), application=False)  # A2 already ran C.
        raw = live(scope["files"])
        atomic_json(WORK / f"confirmed-{version}.json", hashes(raw), 0o600)
        notify("RITORNO" if (WORK / f"restored-{version}.json").exists() else "RINNOVATO",
               observed=raw, sequence=version, fingerprints=[certs.fingerprint(cert) for cert, _ in pairs(raw)],
               leafNotAfter=expiry(raw).isoformat())
        return
    # Return to the original Semantic also retains the renewable TLS observer.
    first = version - 1 if action == "carry" else version
    tx = read_json(WORK / f"first-{first}.json")
    scope = scope_for(owner, tx["scope"]["pins"])
    need(scope["files"] == tx["scope"]["files"], "R3_TLS_SCOPE")
    if read_json(MANAGED) == scope and hashes(live(scope["files"])) == read_json(ACTIVE):
        return
    owner.idle()
    old = owner.base.parent / str(first - 1) / observer
    expected = tls.observer(tls.read_file(old), owner.policies, scope["pins"])
    need(tls.read_file(owner.base / observer) == expected, "R3_SIGNED_OBSERVER_REQUIRED")
    if action == "attach":
        # The operator has installed an OPERATE successor with the original Semantic.
        # This command can use its authenticated C inputs, never issue a signature.
        path = CONFIG / "tls-site.json"
        raw = tls.read_file(path)
        site = json.loads(raw)
        need(site["schema"] == "ouf.semantic-provider-r3-tls-site.v1"
             and site["baseAuthorization"]["sha256"] == tx["scope"]["head"]
             and owner.head["supersedes"] == tx["scope"]["head"], "R3_ORIGIN_DRIFT")
        inputs = owner.books.semantic_t2_probe_inputs(Path(site["custody"]), cfg["installRoot"], version,
                                                     site=dict(sha256=tls.digest(raw)))
        binding = dict(path=inputs["C_R3_INPUTS"], sha256=inputs["C_R3_INPUTS_SHA256"])
        atomic_json(WORK / f"bridge-{version}.json", binding, 0o600)
        # Publish the intent first. A kill before MANAGED can repeat attach safely.
        checkpoint(dict(tx, scope=scope), "switch")
        atomic_json(MANAGED, scope, 0o600)
        return
    # The A2 return may follow a failed first C/JSSE check. Never roll back
    # a subsequently renewed pair, or select an expired predecessor.
    if (action == "carry" and not (WORK / f"confirmed-{first}.json").exists()
            and read_json(ACTIVE) in (None, tx["old"], tx["new"])
            and expiry(snapshot(tx, "old")) > now):
        install(tx, "old")
        atomic_json(WORK / f"restored-{version}.json", tx["old"], 0o600)
    elif action == "activate" or not ACTIVE.exists() or hashes(live(scope["files"])) != read_json(ACTIVE):
        install(tx, "new")
    validate(live(scope["files"]), scope["pins"])
    atomic_json(MANAGED, scope, 0o600)


def authority_window(owner, scope, raw, now, options):
    """Prepare under the executor lock. Never mutate a legacy, fixed-CA generation."""
    old = tls.read_file(CA)
    need(tls.digest(old) == scope["pins"]["ca"], "R3_CA_DRIFT")
    previous = read_json(CA_ACTIVE)
    anchor = tls.digest(previous["links"][0]["prior"].encode("ascii")) if previous else tls.digest(old)
    observer = owner.base/"source/tools/semantic_frame_compiler/frame-observer-v2.py"
    source = tls.read_file(observer)
    need(b"def admitted_ca(" in source and
         tls.observer(source, owner.policies, dict(scope["pins"], ca=anchor)) == source,
         "R3_SIGNED_CA_OBSERVER_REQUIRED")
    need(ISSUER.lstat().st_mode == 0o100600 and ISSUER.lstat().st_nlink == 1, "R3_ISSUER_CUSTODY")
    certs.check_key(CA, ISSUER)
    latest = max(certs.dates(cert)[1] for cert, _ in pairs(raw))
    window = Path(tempfile.mkdtemp(prefix="rotation-", dir=WORK))
    key = certs.create_authority(window, "OUF R3 "+window.name, options["days"])
    new = (window/"ca.pem").read_bytes()
    pin = tls.digest(new)
    proof = run("R3_CA_CONTINUITY", "/usr/bin/openssl", "dgst", "-sha256", "-sign", ISSUER,
                "-passin", "pass:", data=b"ouf.r3.ca.v1\n"+pin.encode("ascii")).stdout
    links = previous["links"] if previous else []
    chain = dict(phase="dual", current=new.decode("ascii"), links=links+[
        dict(prior=old.decode("ascii"), next=pin, signature=proof.hex())])
    first, _, _ = tls.continuity(anchor, chain)
    bundles = {}
    for policy in owner.policies.values():
        entry, = [r for r in policy["sources"] if Path(r["source"]).name == "trust-bundle.pem"]
        path = entry["source"]
        value = tls.read_file(path, 0, 0o644, entry["maxBytes"])
        prefix = value[:-len(old)]
        need(value.endswith(old) and tls.digest(prefix+first) == entry["sha256"]
             and len(value)+len(new)+1 <= entry["maxBytes"], "R3_TRUST_SCOPE")
        bundles[path] = prefix.decode("ascii")
    atomic_bytes(window/"prior.pem", old)
    for path in (key, window/"ca.pem"):
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    sync_dir(window)
    sync_dir(WORK)
    return dict(phase=m.success(m.CREATE), runId=window.name, scope=scope, chain=chain, previous=previous,
                files=hashes(raw), bundles=bundles, since=now.timestamp(), options=options,
                oldEnd=certs.dates(old)[1].timestamp(),
                end=certs.dates(new)[1].isoformat(),
                until=max(latest+timedelta(seconds=1),
                          now+timedelta(days=options["overlapDays"])).isoformat())


def replace_spent(tx, window, now):
    """The signed observer accepts exactly prior+current. Re-sign from the
    original key, retaining it and all old windows until the last quorum.
    """
    prior = tls.read_file(window/"prior.pem")
    need(tls.digest(prior) == tx["scope"]["pins"]["ca"], "R3_CA_DRIFT")
    original = WORK/tx.get("originalWindow", window.name)
    key = original/"prior.key" if (original/"prior.key").exists() else ISSUER
    certs.check_key(window/"prior.pem", key)
    fresh = Path(tempfile.mkdtemp(prefix="rotation-", dir=WORK))
    atomic_bytes(fresh/"prior.pem", prior)
    tx["originalWindow"] = original.name
    options = tx["options"]
    issuer = certs.create_authority(fresh, "OUF R3 "+fresh.name, options["days"])
    new = tls.read_file(fresh/"ca.pem")
    pin = tls.digest(new)
    proof = run("R3_CA_CONTINUITY", "/usr/bin/openssl", "dgst", "-sha256", "-sign", key,
                "-passin", "pass:", data=b"ouf.r3.ca.v1\n"+pin.encode("ascii")).stdout
    chain = tx["chain"]
    link = dict(prior=prior.decode("ascii"), next=pin, signature=proof.hex())
    chain.update(current=new.decode("ascii"), links=chain["links"][:-1]+[link])
    tls.continuity(tls.digest(chain["links"][0]["prior"].encode("ascii")), chain)
    for path in (issuer, fresh/"ca.pem"):
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    sync_dir(fresh)
    sync_dir(WORK)
    tx.setdefault("expired", []).append(window.name)
    tx.pop("refreshing", None)
    tx.update(runId=fresh.name, forwardOnly=True, sealed=False, end=certs.dates(new)[1].isoformat(),
              until=(now+timedelta(days=options["overlapDays"])).isoformat())
    if "stores" in tx:
        tx["admittedStores"] = list(tx.pop("stores").values())
    flow.move(tx, m.success(m.CREATE))
    atomic_json(CA_PENDING, tx, 0o600)
    return fresh


def publish_trust(tx, window, mode):
    prior, current = (tls.read_file(window/name) for name in ("prior.pem", "ca.pem"))
    need(tls.digest(prior) == tx["scope"]["pins"]["ca"] and
         current.decode("ascii") == tx["chain"]["current"], "R3_CA_DRIFT")
    anchors = dict(old=prior, dual=prior.rstrip()+b"\n"+current, new=current)
    allowed = list(anchors.values())
    for name in tx.get("expired", []):
        expired = tls.read_file(WORK/name/"ca.pem")
        allowed.extend((expired, prior.rstrip()+b"\n"+expired))
    for path, prefix in tx["bundles"].items():
        value = tls.read_file(path, 0, 0o644)
        need(value in [prefix.encode("ascii")+anchor for anchor in allowed], "R3_TRUST_DRIFT")
        desired = prefix.encode("ascii")+anchors[mode]
        if desired != value:
            atomic_bytes(Path(path), desired, mode=0o644)
    if mode == "old":
        if tx["previous"]:
            atomic_json(CA_ACTIVE, tx["previous"], 0o600)
        else:
            CA_ACTIVE.unlink(missing_ok=True)
            sync_dir(STATE)
    else:
        atomic_json(CA_ACTIVE, dict(tx["chain"], phase="dual" if mode == "dual" else "single"), 0o600)


def publish_client(tx, window, mode, owner=None):
    if "stores" not in tx:
        from stores import reconcile
        store = Path(json.loads(tls.read_file(CONFIG/"client.json"))["store"])
        original = read_store(store)
        if "admittedStores" in tx:
            need(tls.digest(original) in tx["admittedStores"], "R3_STORE_DRIFT")
        stores = {}
        for side in ("old", "dual", "new"):
            content = original if side == "old" else reconcile(store, window/"prior.pem", window/"ca.pem", side,
                      [WORK/name/"ca.pem" for name in tx.get("expired", [])])
            atomic_bytes(window/side, content)
            stores[side] = tls.digest(content)
        tx.update(stores=stores, store=str(store))
        atomic_json(CA_PENDING, tx, 0o600)
    store = Path(tx["store"])
    content = tls.read_file(window/mode)
    current = read_store(store)
    need(tls.digest(content) == tx["stores"][mode] and
         tls.digest(current) in tx["stores"].values(), "R3_STORE_DRIFT")
    if current != content:
        atomic_bytes(store, content, mode=0o440, gid=10001)
    if owner:
        owner.remount(tx, mode)


def select_issuer(window, scope, side, original):
    cert = window/("ca.pem" if side == "new" else "prior.pem")
    key = window/"issuer.key" if side == "new" else original/"prior.key"
    if side == "new" and not (original/"prior.key").exists():
        certs.check_key(window/"prior.pem", ISSUER)
        atomic_bytes(original/"prior.key", tls.read_file(ISSUER))
    if side == "old" and not key.exists():
        certs.check_key(cert, ISSUER)
        need(tls.digest(tls.read_file(CA)) == scope["pins"]["ca"], "R3_CA_DRIFT")
        return scope
    certs.check_key(cert, key)
    atomic_bytes(CA, tls.read_file(cert))
    atomic_bytes(ISSUER, tls.read_file(key))
    return dict(scope, pins=dict(scope["pins"], ca=tls.digest(tls.read_file(cert))))


def ca_anchors(window, mode):
    names = {"dual": ("prior.pem", "ca.pem"), "new": ("ca.pem",), "old": ("prior.pem",)}
    return [certs.fingerprint(tls.read_file(window/name)) for name in names[mode]]


def epoch(cid, files):
    try:
        raw = docker("R3_EPOCH", "inspect", "-f", ack.FRAME, cid).stdout
        return ack.epoch(raw, cid, files)
    except ack.Reload:
        raise
    except (Held, OSError) as exc:
        raise flow.MissingAck from exc


def semantic_sample(tx, mode):
    profile = json.loads(tls.read_file(CONFIG/"client.json"))
    store = Path(tx["store"])
    need(profile["store"] == str(store) and tls.digest(read_store(store)) == tx["stores"][mode],
         "R3_STORE_DRIFT")
    frame = epoch(tx["semantic"], [(store, profile["trust"])])
    if len(change.java_pids(dict(cid=tx["semantic"]))) != 1:
        raise ack.Reload
    return frame


def ca_step(tx, owner, now):
    """Publish a complete triplet before admitting any restart to the signed observer."""
    need(renewal.WINDOW_NAME.fullmatch(tx["runId"]), "R3_CA_WINDOW")
    window = WORK/tx["runId"]
    private_dir(window)
    scope = tx["scope"]
    need(scope_for(owner, scope["pins"]) == scope, "R3_CA_HEAD")
    if "semantic" in tx:
        owner.semantic = tx["semantic"]
    def save():
        atomic_json(CA_PENDING, tx, 0o600)


    def issue():
        raw = live(scope["files"])
        if "leaf" in tx:
            leaf = tx["leaf"]
            need(all(a in (b, c) for a,b,c in zip(hashes(raw), leaf.get("baseline", leaf["old"]), leaf["new"])), "R3_TLS_DRIFT")
            tx["forwardOnly"] = True
        else:
            need(hashes(raw) == tx["files"], "R3_PAIR_CHANGED")
        pin = tls.digest(tx["chain"]["current"].encode("ascii"))
        successor = dict(scope, pins=dict(scope["pins"], ca=pin))
        tx["leaf"] = prepare(successor, raw, now, signing=window)

    def publish(mode):
        # The observer admits a single triplet, the client store is independent.
        def write(role):
            if role == "semantic":
                publish_client(tx, window, mode)
            else:
                publish_trust(tx, window, mode)
        flow.each(tx, ("semantic", "providers"), write, save, now.timestamp(), tx.get("delays", [15,30,60]))

    def anchors(mode):
        return ca_anchors(window, mode)

    def client(mode):
        def sample():
            if "semantic" not in tx:
                obs = owner.proposal(owner.book(), "probe")["observation"]
                owner.check(obs["r3"])
                tx["semantic"] = owner.semantic = obs["semantic"]["containerId"]
                save()
            return semantic_sample(tx, mode)
        try:
            if "semanticStart" in tx:
                # A replacement is admitted only by a fresh owner plan.
                epoch(tx["semantic"], [(Path(tx["store"]), json.loads(
                    tls.read_file(CONFIG/"client.json"))["trust"])])
                owner.remount(tx, mode)
            ack.confirm("semantic", sample, lambda:None)
        except (ack.Reload, flow.NegativeAck):
            tx["reloadSemantic"] = True
            owner.remount(tx, mode)
            tx.pop("reloadSemantic", None)
            ack.confirm("semantic", sample, lambda:None)
        except flow.MissingAck:
            # Only a fresh signed probe plan may rebind a replaced Semantic.
            tx.pop("semantic", None)
            tx.pop("semanticStart", None)
            tx.pop("reloadSemantic", None)
            save()
            raise

    def ordinary():
        days, advance = timing()[:2]
        days = m.ordinary_days(tx["phase"], now.timestamp(), tx.get("oldEnd", 0), days,
                               switched=tx.get("switched"), sealed=tx.get("sealed"))
        if not days:
            return
        job = tx.get("interim")
        if not job or job.get("done") or expiry(snapshot(job, "new")) <= now:
            raw = list(live(scope["files"]))
            if not job or job.get("done"):
                need(hashes(raw) == tx["files"], "R3_PAIR_CHANGED")
                if expiry(raw) > now+timedelta(days=min(advance, days//2)):
                    return
            else:
                need(all(a in (b, c) for a,b,c in zip(hashes(raw), job["old"], job["new"])),
                     "R3_TLS_DRIFT")
            job = tx["interim"] = prepare(scope, raw, now, days=days)
            tx["forwardOnly"] = True
            end = expiry(snapshot(job, "new")) + timedelta(seconds=1)
            tx["until"] = max(datetime.fromisoformat(tx["until"]), end).isoformat()
            save()
        install(job, "new")
        # Replace the baseline only after an exact triplet readback. The
        # successor is still staged and rollback to its old snapshot is barred.
        tx["files"] = job["new"]
        tx["leaf"]["baseline"] = job["new"]
        save()
        roll(job["new"])
        owner.confirm(job["new"], anchors("dual"))
        owner.verify(job["new"])
        job["done"] = True
        save()

    def stage():
        try:
            client("dual")
            expected = tx.get("current", tx.get("files"))
            try:
                owner.confirm(expected, anchors("dual"), staging=True)
            except (ack.Reload, flow.NegativeAck):
                roll(expected)
                owner.confirm(expected, anchors("dual"), staging=True)
        except (flow.MissingAck, TimeoutError, BlockingIOError):
            ordinary()
            raise
        except Held as error:
            if failure_kind(error) == "RETRY":
                ordinary()
            raise
        if "interim" in tx and not tx["interim"].get("done"):
            ordinary()
        tx["switched"] = True

    def valid():
        return (not tx.get("sealed") and not tx.get("forwardOnly") and "leaf" in tx
                and expiry(snapshot(tx["leaf"], "old")) > now)

    def deliver(side):
        current = select_issuer(window, scope, side, WORK/tx.get("originalWindow", window.name))
        leaf = tx["leaf"]
        install(dict(leaf, scope=current), side)
        tx["current"] = leaf[side]

    def roll(expected):
        try:
            owner.roll(tx, CA_PENDING, expected)
        except (flow.NegativeAck, flow.MissingAck):
            raise
        except Exception as error:
            if isinstance(error, OSError) or failure_kind(error) == "RETRY":
                raise flow.MissingAck from error
            raise

    def prove(mode="dual", restart=True):
        expected = tx["current"]
        if restart:
            roll(expected)
        owner.confirm(expected, anchors(mode))
        client(mode)
        owner.verify(expected)
        if tx["phase"] == m.PROVE:
            owner.quorum(expected, anchors(mode), tx)
        atomic_json(MANAGED, scope if tx["phase"] in m.BACKWARD else tx["leaf"]["scope"], 0o600)

    def cleanup():
        for directory in [window, *(WORK/name for name in tx.get("expired", []))]:
            for name in ("prior.key", "issuer.key"):
                (directory/name).unlink(missing_ok=True)
            sync_dir(directory)

    phase = tx["phase"]
    corrected = now.timestamp() < tx.get("clock", tx.get("since", 0))
    if corrected:
        m.rebase(tx, now.timestamp())
        tx["until"] = max(now+timedelta(days=tx["options"]["overlapDays"]),
                          expiry(live(scope["files"]))+timedelta(seconds=1)).isoformat()
    tx["clock"] = now.timestamp()
    if ("end" in tx and (datetime.fromisoformat(tx["end"]) <= now + timedelta(days=timing()[0])
                         or corrected and certs.dates(tls.read_file(window/"ca.pem"))[0] > now)
            and phase not in (*m.TERMINAL, m.DISCARD, m.FINISH)):
        window = replace_spent(tx, window, now)
        phase = tx["phase"]
    if phase in (m.RETURN, m.BACK, m.UNDO, m.OLD) and not valid():
        flow.move(tx, m.maintenance(phase, previous_expired=True))
        save()
    if "leaf" in tx and phase not in (*m.BACKWARD, *m.TERMINAL, m.FINISH, m.PRODUCE):
        job = timing()
        forced = (phase == m.HOLD and len(job) > 5 and job[2] and not job[5]
                  and job[3] != tx.get("refreshAttempt"))
        if (forced or now < datetime.fromisoformat(tx["leaf"]["started"])
                or expiry(snapshot(tx["leaf"], "new")) <= now + timedelta(days=job[1])):
            if forced:
                tx["refreshAttempt"] = job[3]
            if phase in (m.TRUST, m.DUAL):
                issue()
            else:
                if tx.get("switched") and m.ordinary_refresh(phase, tx.get("sealed")):
                    tx["refreshing"] = True
                flow.move(tx, m.maintenance(phase, expired=True))
            save()
    effects = {
        m.PRODUCE: issue, m.TRUST: lambda: publish("dual"), m.DUAL: stage,
        m.DELIVER: lambda: deliver("new"), m.ACK: prove,
        m.PROVE: lambda: prove(restart=False), m.REMOVE: lambda: publish("new"),
        m.SINGLE: lambda: prove("new"), m.FINISH: cleanup,
        m.RETURN: lambda: deliver("old"), m.BACK: prove, m.UNDO: lambda: publish("old"),
        m.OLD: lambda: prove("old"), m.DISCARD: cleanup,
    }
    flow.drive(tx, effects, save, can_return=valid,
               elapsed=lambda: common.overlap_time(now.timestamp()) >= datetime.fromisoformat(tx["until"]).timestamp())
    if tx["phase"] == m.HOLD:
        return None if phase == m.HOLD else "RINNOVATO"
    return "RITORNO" if tx["phase"] == m.RETURNED else "RINNOVATO"


def complete_authority(tx, owner, now):
    status = ca_step(tx, owner, now)
    raw = live(tx["scope"]["files"])
    notify(status or "OK", observed=raw, sequence=owner.version, leafNotAfter=expiry(raw).isoformat(),
           caRenewed=tx["phase"] == m.HOLD, caPhase=tx["phase"])
    if tx["phase"] in m.TERMINAL:
        CA_PENDING.unlink()
        sync_dir(WORK)


def tick(cfg, now):
    scope = read_json(MANAGED)
    need(scope is not None, "R3_WAITING_FOR_SIGNED_HEAD")
    owner = Owner(cfg, scope["version"])
    need(scope_for(owner, scope["pins"]) == scope, "R3_TLS_HEAD")
    tx = read_json(PENDING)
    rollover = read_json(CA_PENDING)
    if tx and rollover:
        need(rollover.get("adopted") == tx["runId"], "R3_RENEWAL_PENDING")
        PENDING.unlink()
        sync_dir(WORK)
    if rollover:
        return complete_authority(rollover, owner, now)
    if tx and tx["phase"] not in m.TERMINAL and certs.dates(tls.read_file(CA))[1] <= now:
        # Adopt a torn ordinary delivery into the authority transaction.
        raw = live(scope["files"])
        need(tx["scope"] == scope and all(a in (b,c) for a,b,c in zip(
            hashes(raw), tx["old"], tx["new"])), "R3_PENDING_SCOPE")
        options = timing()[4] if len(timing()) > 4 else dict(days=365, advance=120, overlapDays=91)
        rollover = authority_window(owner, scope, raw, now, options)
        rollover.update(forwardOnly=True, adopted=tx["runId"])
        atomic_json(CA_PENDING, rollover, 0o600)
        PENDING.unlink()
        sync_dir(WORK)
        return tick(cfg, now)
    if tx is None:
        raw = live(scope["files"])
        need(hashes(raw) == read_json(ACTIVE), "R3_TLS_DRIFT")
        leaf_end, ca_end = expiry(raw), certs.dates(tls.read_file(CA))[1]
        future = any(certs.dates(cert)[0] > now for cert, _ in pairs(raw))
        due, _ = renewal.due((None, leaf_end, ca_end), now, timing()[1], 0)
        options = timing()[4] if len(timing()) > 4 else dict(days=365, advance=120, overlapDays=91)
        ca_due = not rollover and (ca_end <= now+timedelta(days=options["advance"])
                                   or (len(timing()) > 5 and timing()[5]))
        ca_due |= certs.dates(tls.read_file(CA))[0] > now
        if not ca_due and not due and not future and not timing()[2]:
            validate(raw, scope["pins"])
            notify("OK", observed=raw, sequence=owner.version, leafNotAfter=leaf_end.isoformat(),
                   caNotAfter=ca_end.isoformat(), caWarning=ca_end - now <= timedelta(days=180))
            return
        if ca_due:
            rollover = authority_window(owner, scope, raw, now, options)
            rollover["delays"] = timing()[6] if len(timing()) > 6 else [15,30,60]
            atomic_json(CA_PENDING, rollover, 0o600)
            return complete_authority(rollover, owner, now)
        tx = prepare(scope, raw, now)
        tx["rolling"] = True
        checkpoint(tx, "switch")
    need(tx["scope"] == scope, "R3_PENDING_SCOPE")
    tx = refresh_expired(tx, now)
    status = resume(tx, owner, now)
    raw = live(scope["files"])
    notify(status, observed=raw, sequence=owner.version, runId=tx["runId"],
           caPhase=rollover["phase"] if rollover else None, leafNotAfter=expiry(raw).isoformat(),
           **({"failure": tx["failure"]} if status == "RITORNO" and "failure" in tx else {}),
           fingerprints=[certs.fingerprint(cert) for cert, _ in pairs(raw)])
    if status != "RETRY":
        PENDING.unlink()
        sync_dir(WORK)


def failure_kind(error):
    reason = renewal.reason(error)
    retry = (isinstance(error, (flow.MissingAck, ConnectionError, TimeoutError, BlockingIOError, InterruptedError,
                                subprocess.TimeoutExpired))
             or isinstance(error, OSError) and error.errno in {
                 errno.EBUSY, errno.EIO, errno.ENOSPC, errno.ENOMEM, errno.EMFILE, errno.ENFILE,
                 errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ESTALE}
             or isinstance(error, Held) and (
                 reason.endswith("_TIMEOUT") or reason.startswith(("JVM_CONFIG_EXIT_", "JAVA_PROCESS_EXIT_"))
                 or reason in {"R3_SEMANTIC_ABSENT", "RENEWAL_BUSY", "R3_RENEWAL_PENDING", "R3_CLOCK_REGRESSED",
                               "R3_SIGNED_CA_OBSERVER_REQUIRED", "R3_PROVIDER_ABSENT", "R3_START_INCOMPLETE", "TLS_CONNECTION_REFUSED",
                               "JAVA_PROCESS_NOT_STARTED", "TIMER_REQUIRED_EXIT_3"}))
    return "RETRY" if retry else "REFUSED"


def failure(error, *, locked_state=True):
    status = failure_kind(error)
    reason = renewal.reason(error)
    code = 75 if status == "RETRY" else 2
    if locked_state:
        try:
            notify(status, reason=reason)
            return code
        except OSError:
            pass  # Reporting must not change the cutover decision.
    journal("result", status=status, reason=reason)
    return code


def main():
    import fcntl
    need(os.geteuid() == 0 and sys.flags.isolated, "ROOT_ONLY")
    os.umask(0o077)
    os.chdir("/")
    installation = os.open(ROOT.parent, os.O_DIRECTORY)
    fcntl.flock(installation, fcntl.LOCK_SH | fcntl.LOCK_NB)
    from pipeline import complete_policy, prepare_entry_environment
    timing()  # Read the systemd credential before A2 clears the environment.
    prepare_entry_environment()
    with (ROOT / "lock").open("rb") as lock:
        if len(sys.argv) == 1 or sys.argv[1] in ("prepare", "attach"):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with locked(STATE):
            try:
                private_dir(WORK)
                cfg = complete_policy(ROOT)
                if len(sys.argv) == 1:
                    tick(cfg, utc_now())
                else:
                    _, action, number = sys.argv
                    need(action in ("stage", "activate", "carry", "verify", "prepare", "attach"), "R3_TLS_ACTION")
                    cutover(cfg, "stage" if action == "prepare" else action, int(number), utc_now())
                if len(sys.argv) == 1:
                    result = read_json(STATUS)
                    if result["status"] in ("RITORNO", "RETRY"):
                        return 2 if result.get("failure") == "REFUSED" else 75
                return 0
            except Exception as exc:
                return failure(exc)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        sys.exit(failure(error, locked_state=False))
