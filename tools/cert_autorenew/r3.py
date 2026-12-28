"""R3 authority and leaf renewal. Only the installed A2 books can change R3 lifecycle."""
from functools import lru_cache
import errno
import json
import os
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


def atomic_bytes(path, raw, uid=0, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fchown(out.fileno(), uid, uid)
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


def validate(raw, pins):
    need(tls.digest(tls.read_file(CA)) == pins["ca"] and tls.routes(raw[2])[0] == pins["routes"],
         "R3_TLS_SCOPE")
    for host, pair in zip(HOSTS, pairs(raw)):
        tls.verify_leaf(CA, host, *pair)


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
        return data["days"], data["advance"], data["force"], data["attempt"], cfg, data["renewCA"]
    return data["days"], data["advance"], data["force"], data["attempt"]


def prepare(scope, old, now):
    private_dir(CONFIG)
    need(tls.digest(tls.read_file(CA)) == scope["pins"]["ca"], "R3_CA_DRIFT")
    info = ISSUER.lstat()
    need(info.st_uid == info.st_gid == 0 and info.st_mode == 0o100600 and info.st_nlink == 1,
         "R3_ISSUER_CUSTODY")
    need(certs.dates(CA.read_bytes())[1] > now + timedelta(days=timing()[0]), "R3_CA_ROLLOVER_REQUIRED")
    window = Path(tempfile.mkdtemp(prefix="rotation-", dir=WORK))
    issued = []
    for host in HOSTS:
        directory = window / host
        directory.mkdir(mode=0o700)
        profile = SimpleNamespace(HOST=host, P256=True, LEAF_DAYS=timing()[0],
                                  TARGETS={"ca.pem": (CA,), "issuer.key": (ISSUER,)})
        certs.prepare_pair(directory, False, profile=profile)
        issued.append(tuple((directory / name).read_bytes() for name in ("server.pem", "server.key")))
    new = [*issued[0], tls.routes(old[2], issued[1])[2]]
    validate(new, scope["pins"])
    need(all(len(value) <= row["maxBytes"] for value, row in zip(new, scope["files"])), "R3_TLS_SIZE")
    for side, values in (("old", old), ("new", new)):
        for i, value in enumerate(values):
            atomic_bytes(window / f"{side}-{i}", value)
    sync_dir(WORK)
    return dict(scope=scope, runId=window.name, old=hashes(old), new=hashes(new),
                phase="switch", started=now.isoformat())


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
    need(all(h in (old, new) for h, old, new in zip(current, tx["old"], tx["new"])), "R3_TLS_DRIFT")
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
    if tx["phase"] in ("renewed", "returned") or expiry(snapshot(tx, "new")) > now:
        return tx
    current = live(tx["scope"]["files"])
    need(all(h in (old, new) for h, old, new in zip(hashes(current), tx["old"], tx["new"])),
         "R3_TLS_DRIFT")
    fresh = prepare(tx["scope"], current, now)
    fresh.update(previousRun=tx["runId"], forwardOnly=True)
    checkpoint(fresh, "switch")
    return fresh


def resume(tx, owner, now):
    """Re-observe before every effect. Only a verified start admits a probe."""
    need(now >= datetime.fromisoformat(tx["started"]), "R3_CLOCK_REGRESSED")
    if tx["phase"] == "return" and expiry(snapshot(tx, "old")) <= now:
        checkpoint(tx, "switch")
    if tx["phase"] == "switch":
        owner.close()
        install(tx, "new")
        checkpoint(tx, "verify")
    if tx["phase"] == "verify":
        try:
            owner.start()
            owner.verify(tx["new"])
            checkpoint(tx, "renewed")
        except Exception as error:
            if tx.get("forwardOnly") or expiry(snapshot(tx, "old")) <= now:
                checkpoint(tx, "switch")
                raise
            tx["failure"] = failure_kind(error)
            checkpoint(tx, "return")
    if tx["phase"] == "return":
        owner.close()
        install(tx, "old")
        checkpoint(tx, "verify-return")
    if tx["phase"] == "verify-return":
        if expiry(snapshot(tx, "old")) <= now:
            checkpoint(tx, "switch")
            return "RETRY"
        try:
            owner.start()
        except Exception:
            checkpoint(tx, "return")
            raise
        owner.verify(tx["old"])
        checkpoint(tx, "returned")
    need(tx["phase"] in ("renewed", "returned"), "R3_TLS_PHASE")
    return "RINNOVATO" if tx["phase"] == "renewed" else "RITORNO"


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

    def verify(self, expected, *, application=True):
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
        site.HOST, site.PORT = HOSTS[1], target["southboundPort"]
        cid = obs["semantic"]["containerId"]
        profile = json.loads(tls.read_file(CONFIG / "client.json"))
        row = dict(cid=cid, java=profile["java"], trust=profile["trust"], r3=True)
        options = json.loads(docker("JVM_CONFIG", "inspect", "--type", "container",
                                    "--format", "{{json .Config.Env}}", cid).stdout)
        config = dict(item.split("=", 1) for item in options if "=" in item)
        need(java_tls.java_peer(row, config, target["southboundAddress"], Path(profile["store"]))
             == certs.fingerprint(south[0]), "R3_SOUTHBOUND_FINGERPRINT")
        if application:
            book.call("probe", self.version, proposal["planSha256"])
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
    store = Path(json.loads(tls.read_file(CONFIG/"client.json"))["store"])
    meta = store.lstat()
    original = tls.read_file(store, meta.st_uid, meta.st_mode & 0o777)
    atomic_bytes(window/"prior.pem", old)
    from stores import reconcile
    stores = {}
    for mode in ("old", "dual", "new"):
        content = original if mode == "old" else reconcile(store, window/"prior.pem", window/"ca.pem", mode)
        atomic_bytes(window/mode, content)
        stores[mode] = tls.digest(content)
    for path in (key, window/"ca.pem"):
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    sync_dir(window)
    sync_dir(WORK)
    latest = max(certs.dates(cert)[1] for cert, _ in pairs(raw))
    return dict(phase="trust", runId=window.name, scope=scope, chain=chain, previous=previous,
                files=hashes(raw), bundles=bundles, store=str(store), stores=stores, uid=meta.st_uid,
                mode=meta.st_mode & 0o777, until=max(latest+timedelta(seconds=1),
                now+timedelta(days=options["overlapDays"])).isoformat())


def publish_trust(tx, window, mode):
    prior, current = (tls.read_file(window/name) for name in ("prior.pem", "ca.pem"))
    need(tls.digest(prior) == tx["scope"]["pins"]["ca"] and
         current.decode("ascii") == tx["chain"]["current"], "R3_CA_DRIFT")
    anchors = dict(old=prior, dual=prior.rstrip()+b"\n"+current, new=current)
    for path, prefix in tx["bundles"].items():
        value = tls.read_file(path, 0, 0o644)
        need(value in [prefix.encode("ascii")+anchor for anchor in anchors.values()], "R3_TRUST_DRIFT")
        atomic_bytes(Path(path), prefix.encode("ascii")+anchors[mode], mode=0o644)
    store = Path(tx["store"])
    content = tls.read_file(window/mode)
    need(tls.digest(content) == tx["stores"][mode] and
         tls.digest(tls.read_file(store, tx["uid"], tx["mode"])) in tx["stores"].values(), "R3_STORE_DRIFT")
    atomic_bytes(store, content, tx["uid"], tx["mode"])
    if mode == "old":
        if tx["previous"]:
            atomic_json(CA_ACTIVE, tx["previous"], 0o600)
        else:
            CA_ACTIVE.unlink(missing_ok=True)
            sync_dir(STATE)
    else:
        atomic_json(CA_ACTIVE, dict(tx["chain"], phase="dual" if mode == "dual" else "single"), 0o600)


def ca_step(tx, owner, now):
    """Never start a partially installed triplet. Resume writes before consulting the observer."""
    need(renewal.WINDOW_NAME.fullmatch(tx["runId"]), "R3_CA_WINDOW")
    window = WORK/tx["runId"]
    private_dir(window)
    scope = tx["scope"]
    need(scope_for(owner, scope["pins"]) == scope, "R3_CA_HEAD")
    def step(phase):
        tx["phase"] = phase
        atomic_json(CA_PENDING, tx, 0o600)
    def select(side):
        cert = window/("ca.pem" if side == "new" else "prior.pem")
        key = window/("issuer.key" if side == "new" else "prior.key")
        if side == "new" and not (window/"prior.key").exists():
            certs.check_key(window/"prior.pem", ISSUER)
            atomic_bytes(window/"prior.key", tls.read_file(ISSUER))
        if side == "old" and not key.exists():
            certs.check_key(cert, ISSUER)
            need(tls.digest(tls.read_file(CA)) == scope["pins"]["ca"], "R3_CA_DRIFT")
            return scope
        certs.check_key(cert, key)
        atomic_bytes(CA, tls.read_file(cert))
        atomic_bytes(ISSUER, tls.read_file(key))
        return dict(scope, pins=dict(scope["pins"], ca=tls.digest(tls.read_file(cert))))
    if tx["phase"] == "trust":
        owner.close()
        step("publish-dual")
    if tx["phase"] == "publish-dual":
        publish_trust(tx, window, "dual")
        step("verify-dual")
    if tx["phase"] == "verify-dual":
        try:
            owner.start()
            owner.verify(tx["files"])
            step("issue")
        except Exception:
            step("return")
    if tx["phase"] == "issue":
        owner.close()
        step("switch")
    if tx["phase"] == "switch":
        successor = select("new")
        if "leaf" not in tx or expiry(snapshot(tx["leaf"], "new")) <= now:
            original = snapshot(tx["leaf"], "old") if "leaf" in tx else live(scope["files"])
            need(hashes(original) == tx["files"], "R3_PAIR_CHANGED")
            tx["leaf"] = prepare(successor, original, now)
            step("switch")
        install(tx["leaf"], "new")
        step("verify")
    if tx["phase"] == "verify":
        try:
            owner.start()
            owner.verify(tx["leaf"]["new"])
            atomic_json(MANAGED, tx["leaf"]["scope"], 0o600)
            step("overlap")
            return "RINNOVATO"
        except Exception:
            if expiry(snapshot(tx["leaf"], "old")) <= now:
                raise
            step("return")
    if tx["phase"] in ("return", "restore") and "leaf" in tx and expiry(snapshot(tx["leaf"], "old")) <= now:
        owner.close()
        step("switch")
        raise BlockingIOError
    if tx["phase"] == "return":
        owner.close()
        step("restore")
    if tx["phase"] == "restore":
        select("old")
        if "leaf" in tx:
            install(dict(tx["leaf"], scope=scope), "old")
        publish_trust(tx, window, "old")
        step("verify-old")
    if tx["phase"] == "verify-old":
        owner.start()
        owner.verify(tx["files"])
        atomic_json(MANAGED, scope, 0o600)
        step("returned")
    if tx["phase"] == "overlap":
        if now < datetime.fromisoformat(tx["until"]):
            return None
        raw = live(scope["files"])
        validate(raw, tx["leaf"]["scope"]["pins"])
        owner.verify(hashes(raw))
        tx["current"] = hashes(raw)
        step("remove")
    if tx["phase"] == "remove":
        owner.close()
        step("publish-single")
    if tx["phase"] == "publish-single":
        publish_trust(tx, window, "new")
        step("verify-single")
    if tx["phase"] == "verify-single":
        try:
            owner.start()
            owner.verify(tx["current"])
            step("finished")
        except Exception:
            step("recover")
    if tx["phase"] == "recover":
        owner.close()
        step("restore-dual")
    if tx["phase"] == "restore-dual":
        publish_trust(tx, window, "dual")
        step("recheck")
    if tx["phase"] == "recheck":
        owner.start()
        owner.verify(tx["current"])
        step("overlap")
        raise BlockingIOError
    need(tx["phase"] in ("finished", "returned"), "R3_CA_PHASE")
    for name in ("prior.key", "issuer.key"):
        (window/name).unlink(missing_ok=True)
    sync_dir(window)
    CA_PENDING.unlink()
    sync_dir(WORK)
    return "RITORNO" if tx["phase"] == "returned" else "RINNOVATO"


def tick(cfg, now):
    scope = read_json(MANAGED)
    need(scope is not None, "R3_WAITING_FOR_SIGNED_HEAD")
    owner = Owner(cfg, scope["version"])
    need(scope_for(owner, scope["pins"]) == scope, "R3_TLS_HEAD")
    tx = read_json(PENDING)
    rollover = read_json(CA_PENDING)
    if not tx and rollover:
        status = ca_step(rollover, owner, now)
        if status:
            raw = live(scope["files"])
            notify(status, observed=raw, sequence=owner.version, leafNotAfter=expiry(raw).isoformat(),
                   caRenewed=rollover["phase"] == "overlap", caPhase=rollover["phase"])
            return
    if tx is None:
        raw = live(scope["files"])
        need(hashes(raw) == read_json(ACTIVE), "R3_TLS_DRIFT")
        leaf_end, ca_end = expiry(raw), certs.dates(tls.read_file(CA))[1]
        need(all(certs.dates(cert)[0] <= now for cert, _ in pairs(raw)), "R3_CLOCK_REGRESSED")
        due, _ = renewal.due((None, leaf_end, ca_end), now, timing()[1], 0)
        options = timing()[4] if len(timing()) > 4 else dict(days=365, advance=120, overlapDays=91)
        ca_due = not rollover and (ca_end <= now+timedelta(days=options["advance"])
                                   or (len(timing()) > 5 and timing()[5]))
        if not ca_due and not due and not timing()[2]:
            validate(raw, scope["pins"])
            owner.verify(hashes(raw), application=False)
            notify("OK", observed=raw, sequence=owner.version, leafNotAfter=leaf_end.isoformat(),
                   caNotAfter=ca_end.isoformat(), caWarning=ca_end - now <= timedelta(days=180))
            return
        journal("due", sequence=owner.version, days=(leaf_end - now).days)
        # Never turn a planned outage into an unattended start.
        observation = owner.book().call("stop", owner.version)["observation"]
        owner.check(observation)
        need(all(row["docker"]["Running"] for row in observation["candidates"].values()),
             "R3_PROVIDER_ABSENT")
        if leaf_end > now:
            owner.verify(hashes(raw), application=False)
        if ca_due:
            rollover = authority_window(owner, scope, raw, now, options)
            atomic_json(CA_PENDING, rollover, 0o600)
            status = ca_step(rollover, owner, now)
            raw = live(scope["files"])
            notify(status, observed=raw, sequence=owner.version, leafNotAfter=expiry(raw).isoformat(),
                   caRenewed=rollover["phase"] == "overlap", caPhase=rollover["phase"])
            return
        tx = prepare(scope, raw, now)
        checkpoint(tx, "switch")
    need(tx["scope"] == scope, "R3_PENDING_SCOPE")
    tx = refresh_expired(tx, now)
    status = resume(tx, owner, now)
    raw = live(scope["files"])
    notify(status, observed=raw, sequence=owner.version, runId=tx["runId"], leafNotAfter=expiry(raw).isoformat(),
           **({"failure": tx["failure"]} if status == "RITORNO" and "failure" in tx else {}),
           fingerprints=[certs.fingerprint(cert) for cert, _ in pairs(raw)])
    if status != "RETRY":
        PENDING.unlink()
        sync_dir(WORK)


def failure_kind(error):
    reason = renewal.reason(error)
    retry = (isinstance(error, (ConnectionError, TimeoutError, BlockingIOError, InterruptedError,
                                subprocess.TimeoutExpired))
             or isinstance(error, OSError) and error.errno in {
                 errno.EBUSY, errno.EIO, errno.ENOSPC, errno.ENOMEM, errno.EMFILE, errno.ENFILE,
                 errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ESTALE}
             or isinstance(error, Held) and (
                 reason.endswith("_TIMEOUT") or reason.startswith(("JVM_CONFIG_EXIT_", "JAVA_PROCESS_EXIT_"))
                 or reason in {"RENEWAL_BUSY", "R3_RENEWAL_PENDING", "R3_CLOCK_REGRESSED",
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
