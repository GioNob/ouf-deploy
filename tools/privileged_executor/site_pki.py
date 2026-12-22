"""Step 11. First issuance, atomic publication and client proof under the 09 locks."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import subprocess
import sys
import time
import types
from urllib.parse import urlsplit

if __name__ != "a2_site_pki":
    from . import site_networks as networks

promotion = networks.promotion
bootstrap = promotion.bootstrap
require, canonical, digest = bootstrap.require, bootstrap.canonical, promotion.digest
OP = "site-pki"
SCOPE = "PKI_SCOPE"
DRIFT = "PKI_PLAN_DRIFT"
CUSTODY = "PKI_CUSTODY"
REVIEW = "PKI_REVIEW_REQUIRED"
REVIEW_CONTRACT = "ouf.site-pki-review.v1"
RECONCILE = "PKI_RECONCILIATION_REQUIRED"
TLS = "PKI_TLS_UNPROVEN"


@contextmanager
def renewal(code, blob):
    """Reuse the standalone book without adding checkout paths to isolated Python."""
    names = ("common", "site_profile", "certs", "java_tls", "stores", "probes")
    saved = {k: sys.modules.get(k) for k in names}
    try:
        for name in names:
            module = sys.modules[name] = types.ModuleType(name)
            module.__file__ = str(code / (name + ".py"))
            exec(compile(blob(name + ".py"), module.__file__, "exec"), vars(module))
        yield types.SimpleNamespace(**{k: sys.modules[k] for k in names}, code=code)
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


def san(value):
    try:
        return str(ip_address(value))
    except ValueError:
        name = value.rstrip(".").lower()
        require(value.isascii() and len(name) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in name.split(".")), SCOPE, "$.pki.certificates.*.sans")
        return name


def listener_targets(site, active, gateways):
    """Use 03's route-to-listener resolution, including cross-host flows and gateway routes."""
    from tools.site_profile.validate import _networks, _listeners

    subnets, _, allocations = _networks(site, active)
    targets, _, owners = _listeners(site, active, subnets, allocations, gateways)
    return targets, owners


def desired(site, ci, host):
    network = networks.desired(site, ci, host)
    active = {k: m for k, m in site["modules"].items() if m["enabled"]}
    targets, owners = listener_targets(site, active, ci["gateways"])
    pki, endpoints = site["pki"], site["endpoints"]
    refs = [pki[k] for k in ("caRef", "installerKeyRef", "attestorKeyRef",
                             "installerPublicKeyRef", "attestorPublicKeyRef")]
    certificates, servers, clients, checks = {}, {}, {}, {}
    for key, row in sorted(pki["certificates"].items()):
        refs.extend((row["certRef"], row["keyRef"]))
        names = sorted(map(san, row["sans"]))
        ep = endpoints[key]
        require(targets.get(key) == key and ep["caRef"] == pki["caRef"]
                and len(names) == len(set(names)) and san(ep["tlsName"]) in names
                and all(san(urlsplit(ep[k]).hostname) in names for k in ("internalOrigin", "publicOrigin")
                        if k in ep), SCOPE, "$.pki.certificates.*")
        certificates[key] = {"hostId": row["hostId"], "names": names}
        if row["hostId"] == host:
            servers[key] = {**certificates[key], "certRef": row["certRef"], "keyRef": row["keyRef"]}
            if key in owners:
                mod = active[owners[key]]
                servers[key]["owner"] = [mod["uid"], mod["gid"]]
    require(len(refs) == len(set(refs)), CUSTODY, "$.pki")
    for instance, mod in site["modules"].items():
        listener = mod["endpointIds"].get("listen")
        own = pki["certificates"].get(listener, {})
        for bind in mod["binds"]:
            ref = bind.get("secretRef")
            if ref in refs:
                require(owners.get(listener) == instance and bind["mode"] == "ro"
                        and ref in (own.get("certRef"), own.get("keyRef")),
                        CUSTODY, "$.modules.*.binds")
    for items in (site["iam"]["clients"], site["storage"]["s3"], site["storage"]["databases"]):
        require(not any(r.get(k) in refs for r in items.values() for k in ("secretRef", "migrationSecretRef")),
                CUSTODY)

    def connect(client, key, java=False, *, host_listener=None):
        ep = endpoints[key]
        origin = urlsplit(ep["internalOrigin"])
        if origin.scheme == "http":
            require(not java and targets.get(key) not in certificates, "PKI_TLS_REQUIRED",
                    "$.endpoints.*.internalOrigin")
            return
        listener = targets.get(key)
        require(listener in certificates and ep["caRef"] == pki["caRef"], SCOPE, "$.endpoints.*")
        server = endpoints[listener]
        address = server["listenAddress"]
        if ip_address(address).is_unspecified:
            candidates = {n["allocations"][owners[listener]] for n in site["networks"].values()
                          if owners.get(listener) in n["allocations"]}
            require(len(candidates) == 1, SCOPE)
            address, = candidates
        if client:
            mod = active[client]
            row = clients.setdefault(client, {"owner": [mod["uid"], mod["gid"]], "java": False})
            row["java"] |= java
        for name in {san(ep["tlsName"]), san(origin.hostname)}:
            require(name in certificates[listener]["names"], SCOPE)
            check = {"listener": listener, "client": client, "name": name, "address": address,
                     "port": server["listenPort"], "protocol": origin.scheme, "java": java}
            if host_listener:
                require(host_listener in servers, SCOPE)
                check["hostListener"] = host_listener
            checks[digest(check)] = check

    for key in servers:
        connect("", key)
    for key, peer in network["peers"].items():
        if "hostListener" in peer:
            connect("", key, host_listener=peer["hostListener"])
    issuer = networks.iam_listener(site)
    for client, mod in sorted(active.items()):
        if mod["hostId"] != host:
            continue
        if issuer and "clientId" in mod:
            connect(client, issuer)
        for role, key in mod["endpointIds"].items():
            if role != "listen":
                connect(client, key, role == "staging")
        for field, kind in (("databaseId", "databases"), ("s3Id", "s3")):
            if field in mod:
                connect(client, site["storage"][kind][mod[field]]["endpointId"], field == "s3Id")
        if mod["module"] == "gateway":
            for service in ci["gateways"][client]["services"].values():
                connect(client, active[service]["endpointIds"]["listen"])
    peers = {c["listener"]: certificates[c["listener"]] for c in checks.values()
             if c["listener"] not in servers}
    require((servers or clients) and checks, SCOPE)
    return network, {"servers": servers, "clients": clients, "peers": peers, "checks": checks,
                     "caRef": pki["caRef"], "renewBeforeDays": pki["renewBeforeDays"]}


def identity(info):
    return [info.st_dev, info.st_ino]


def metadata(path, mode, owner=(0, 0), kind=stat.S_ISREG):
    info = path.lstat()
    require(kind(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
            and (info.st_uid, info.st_gid) == tuple(owner)
            and (kind == stat.S_ISDIR or info.st_nlink == 1)
            and (kind != stat.S_ISREG or 0 < info.st_size <= 65536), CUSTODY)
    return identity(info)


def write_file(path, data):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def publish(source, destination):
    """Both directories have the same trusted parent. Never replace even an empty directory."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    at_fdcwd, rename_noreplace = -100, 1
    require(libc.renameat2(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination),
                           rename_noreplace) == 0, RECONCILE)


def issuer(socket_path, request):
    """Only a CSR crosses the local custodian boundary. Never retry a signing request."""
    import struct
    metadata(socket_path, 0o600, kind=stat.S_ISSOCK)
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(20)
        channel.connect(str(socket_path))
        _, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == 0, CUSTODY)
        channel.sendall(canonical(request))
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as stream:
            response = stream.read(65537)
        require(0 < len(response) <= 65536, TLS)
        return response


def files(spec):
    for key, server in spec["servers"].items():
        yield "server", key, server["owner"], {"server.key", "server.pem", "ca.pem"}
    for key, client in spec["clients"].items():
        yield "client", key, client["owner"], {"ca.pem", "trust.p12"} if client["java"] else {"ca.pem"}


def folder(base, role, key):
    return base / (role + "-" + digest(key))


class Material:
    def __init__(self, inst, journal, spec, policy, book):
        self.inst, self.journal, self.spec, self.book = inst, journal, spec, book
        self.policy = policy
        self.ca = journal / "a2-pki-ca.pem"
        self.signer = journal / "a2-pki-issuer.sock"
        self.base = Path(policy["bindRoot"])
        self.stage, self.live = self.base / ".pki-pending", self.base / "pki"

    def inputs(self, action):
        bootstrap.private_dir(self.base, 0)
        facts = {"root": metadata(self.base, 0o700, kind=stat.S_ISDIR),
                 "ca": metadata(self.ca, 0o600)}
        self.book.certs.initial_certificate(self.ca, self.policy["caSha256"])
        if action == "issue" and self.spec["servers"]:
            facts["issuer"] = metadata(self.signer, 0o600, kind=stat.S_ISSOCK)
        for pin in self.policy["tools"].values():
            path = Path(pin["path"])
            require(path.is_absolute() and ".." not in path.parts and str(path) == pin["path"], CUSTODY)
            bootstrap.root_tree(path)
            require(self.book.common.sha(self.book.common.binary(path)) == pin["sha256"], CUSTODY)
        if action == "verify":
            for key, peer in self.spec["peers"].items():
                public = self.journal / ("a2-pki-peer-" + digest(key) + ".pem")
                metadata(public, 0o600)
                facts["peer:" + key] = self.book.certs.initial_certificate(
                    self.ca, self.policy["caSha256"], public, peer["names"])
        return facts

    def keytool(self, path, *args):
        tool = self.policy["tools"]["keytool"]["path"]
        return self.book.common.run("PKI_STORE", tool, "-J-Duser.language=en", "-J-Duser.country=US",
                                    "-J-XX:-UsePerfData", *args, "-keystore", path, "-storetype", "PKCS12",
                                    data=b"changeit\nchangeit\n").stdout

    def check_pair(self, path, key):
        leaf = path / "server.pem"
        fingerprint = self.book.certs.initial_certificate(
            self.ca, self.policy["caSha256"], leaf, self.spec["servers"][key]["names"], path / "server.key")
        self.book.certs.lifetime(leaf, self.policy["leafDays"])
        require(self.book.certs.dates(leaf.read_bytes())[1] > datetime.now(timezone.utc)
                + timedelta(days=self.spec["renewBeforeDays"]), TLS)
        return fingerprint

    def sign(self, path, key, plan, record, before_sign):
        row = self.spec["servers"][key]
        private = path / "server.key"
        ssl = self.book.common.ssl
        ssl("KEY_GENERATION", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", private)
        san_list = []
        for name in row["names"]:
            try:
                ip_address(name)
                san_list.append("IP:" + name)
            except ValueError:
                san_list.append("DNS:" + name)
        csr = ssl("CSR_CREATION", "req", "-new", "-key", private, "-passin", "pass:", "-sha256",
                  "-subj", "/CN=service", "-addext", "subjectAltName=" + ",".join(san_list)).stdout
        request = {"contract": "ouf.site-pki-csr.v1", "caRef": self.spec["caRef"], "endpointId": key,
                   "csr": csr.decode("ascii"), "leafDays": self.policy["leafDays"],
                   **{k: plan[k] for k in ("installationId", "revision", "hostId", "planSha256")}}
        before_sign()
        reply = issuer(self.signer, request)
        record(key, bootstrap.sha(reply))
        write_file(path / "server.pem", reply)

    def issue(self, plan, record, before_sign):
        self.stage.mkdir(mode=0o700)
        identities = [identity(self.stage.lstat())]
        for role, key, owner, names in files(self.spec):
            path = folder(self.stage, role, key)
            path.mkdir(mode=0o700)
            identities.append(identity(path.lstat()))
            write_file(path / "ca.pem", self.ca.read_bytes())
            if role == "server":
                self.sign(path, key, plan, record, before_sign)
                self.check_pair(path, key)
            elif "trust.p12" in names:
                self.keytool(path / "trust.p12", "-importcert", "-noprompt", "-alias", "site",
                             "-file", path / "ca.pem")
            for name in sorted(names):
                with (path / name).open("r+b") as stream:
                    fd = stream.fileno()
                    identities.append(identity(os.fstat(fd)))
                    os.fchown(fd, *owner)
                    os.fchmod(fd, 0o600 if role == "server" else 0o400)
                    os.fsync(fd)
            self.inst.sync_dir(path)
        self.inst.sync_dir(self.stage)
        self.inst.sync_dir(self.base)
        return digest(identities)

    def read(self):
        present = []
        for path in (self.stage, self.live):
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            present.append(path)
        if not present:
            return {"location": "absent", "resources": {}}
        require(len(present) == 1, RECONCILE)
        base, = present
        identities = [metadata(base, 0o700, kind=stat.S_ISDIR)]
        require(set(base.iterdir()) == {folder(base, r, k) for r, k, _, _ in files(self.spec)}, CUSTODY)
        resources = {}
        for role, key, owner, names in files(self.spec):
            path = folder(base, role, key)
            identities.append(metadata(path, 0o700, kind=stat.S_ISDIR))
            require({p.name for p in path.iterdir()} == names, CUSTODY)
            for name in sorted(names):
                identities.append(metadata(path / name, 0o600 if role == "server" else 0o400, owner))
            ca = self.policy["caSha256"]
            require((path / "ca.pem").read_bytes() == self.ca.read_bytes(), CUSTODY)
            row = {"caSha256": ca}
            if role == "server":
                row["leafSha256"] = self.check_pair(path, key)
                row["pemSha256"] = self.book.common.sha(path / "server.pem")
            elif "trust.p12" in names:
                store = path / "trust.p12"
                listed = self.book.stores.listed(self.keytool(store, "-list", "-rfc"))
                require(listed == {"site": ca}, CUSTODY)
                row["storeSha256"] = self.book.common.sha(store)
            resources[role + ":" + key] = row
        return {"location": "staged" if base == self.stage else "installed",
                "resources": resources, "identitySha256": digest(identities)}

    def install(self):
        publish(self.stage, self.live)
        self.inst.sync_dir(self.base)

    def probe(self, state, inputs):
        results = []
        for ref, row in sorted(self.spec["checks"].items()):
            listener, client = row["listener"], row["client"]
            expected = (inputs["peer:" + listener] if listener in self.spec["peers"]
                        else state["resources"]["server:" + listener]["leafSha256"])
            path = (folder(self.live, "client", client) if client
                    else folder(self.live, "server", row.get("hostListener", listener)))
            address, port, name = row["address"], row["port"], row["name"]
            start = time.monotonic_ns()
            if listener in self.spec["peers"]:
                require({a[4][0] for a in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)}
                        == {address}, TLS)
            self.book.probes.initial_peer(address, port, name, path / "ca.pem", row["protocol"], expected)
            if row["java"]:
                self.book.probes.initial_java_peer(self.policy["tools"]["java"]["path"], self.book.code,
                                                   path / "trust.p12", address, port, name, expected)
            results.append({"name": "tls-jsse" if row["java"] else "tls", "checkSha256": ref,
                            "leafSha256": expected, "status": "VERIFIED",
                            "durationMs": (time.monotonic_ns() - start) // 1_000_000})
        return results


def published_mounts(site, net, spec, base):
    """Only the owning service can bind its individual published files read-only."""
    listeners = {site["modules"][key]["endpointIds"].get("listen"): key
                 for key in net["containerNames"]}
    allowed = set()
    for role, key, _, names in files(spec):
        instance = listeners.get(key) if role == "server" else key
        if instance is not None:
            path = folder(base, role, key)
            allowed.update((net["containerNames"][instance], str(path / name)) for name in names)
    return allowed


def network_proof(root, journal, pins, spec, adapter, used, bind_root, readonly, *, project=None):
    """Replay 10's journal. Services may now occupy their planned ports."""
    results = sorted(journal.glob("site-networks-*.result.json"))
    require(results, SCOPE)
    closed = promotion.record(results[-1], SCOPE)
    require(closed["status"] == "READY", SCOPE)
    before = promotion.record(networks.journal_path(journal, 1, "intent"), SCOPE)["plan"]["before"]
    state = {"inventorySha256": before["inventorySha256"], "resources": closed["resources"],
             "flows": closed["flows"], "pending": []}
    _, ready = networks.history(root, journal, pins, spec, state, used, None)
    promotion.matches(ready, closed, SCOPE)
    live, observed = adapter.inventory(), {}
    if project:
        project(adapter, live, digest(closed))
    tree = networks.resolved(bind_root, policy=CUSTODY)
    tree_id = adapter.source_identity(tree)
    require(tree_id is not None, CUSTODY)
    published = adapter.source_identity(tree / "pki") is not None
    # Every existing PKI directory and file is protected by identity, not only the root.
    protected = adapter.tree_identities(tree) | {tree_id}
    networks.check_mounts(live, adapter, [tree], protected, protected, denial=CUSTODY,
                          readonly=readonly if published else ())
    frame, _ = networks.network_facts(spec, live, observed)
    require(frame.keys() == spec["networks"].keys(), DRIFT)
    for key, row in frame.items():
        require(row["NetworkID"] == closed["networks"][key]["NetworkID"], DRIFT)
    # Validate installed services separately from the sealed observer and baseline.
    _, pending, projected = networks.consumer_facts(spec, live, frame, observed, installed=True)
    require(not pending, DRIFT)
    networks.check_flow_dns(spec, projected)
    flows, probes = networks.probe_flows(spec, adapter, live["interfaces"], frame, pending, observed)
    require(all(p["status"] == "VERIFIED" for p in probes), DRIFT)
    for key, row in frame.items():
        observed["network:" + key].update(row)
    promotion.matches(observed, {k: v for k, v in state["resources"].items()
                                 if k.startswith(("network:", "observer:"))}, DRIFT)
    promotion.matches(flows, closed["flows"], DRIFT)
    return digest(closed), live["socket"]


def authorize(inst, args, source, cfg):
    host = cfg["hostId"]
    require(args.operation == OP and args.target_id == host and args.mode in ("plan", "apply")
            and promotion.RESERVED[OP] == ("11", "certificate", ("networks",), ("plan", "apply", "sign")),
            SCOPE)
    prior = types.SimpleNamespace(**{**vars(args), "operation": networks.OP, "mode": "plan"})
    journal, site, ci, path, pins, used, observers = networks.authorize(inst, cfg, source, prior)
    net, spec = desired(site, ci, host)
    networks.bind_observers(net, observers)
    scope = {"operation": OP, "targetId": host}
    mandate = journal / f"a2-mandate-{digest(scope)}.json"
    policy = promotion.record(mandate, promotion.MANDATE)
    require(policy["bindRoot"] in site["hosts"][host]["paths"]["bindRoots"], CUSTODY)
    root = PurePosixPath(policy["bindRoot"])
    missing = {key for key, server in spec["servers"].items() if "owner" not in server}
    require(set(policy["owners"]) == missing, CUSTODY)
    for key, pair in policy["owners"].items():
        spec["servers"][key]["owner"] = pair
    readonly = published_mounts(site, net, spec, root / "pki")

    def project(adapter, live, proof):
        if not (any(journal.glob("site-postgresql-*")) or
                any(inst.ROOT.parent.glob(inst.ROOT.name + "-site-postgresql-*"))):
            return
        owner = types.ModuleType("a2_site_postgres")
        owner.pki = types.SimpleNamespace(**globals())
        exec(compile(bootstrap.pinned_blob(cfg, "site_postgres"), "site_postgres.py", "exec"), vars(owner))
        owner.project_installed(inst.ROOT, journal, cfg, site, net, policy, adapter, live, proof, used)

    try:
        proof, engine = network_proof(inst.ROOT, journal, pins, net, networks.Linux(path), used,
                                      policy["bindRoot"], readonly, project=project)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(networks.INVENTORY, "$.networks.*") from None
    identity = promotion.identity(cfg, site, host)
    prior_scope = {"operation": networks.OP, "targetId": host}
    grant = promotion.record(journal / f"a2-mandate-{digest(prior_scope)}.json", promotion.MANDATE)
    require(digest(grant) == pins["mandateSha256"], DRIFT)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, **scope, "seedReceiptSha256": grant["seedReceiptSha256"],
                "networksReceiptSha256": proof, "caRef": spec["caRef"], "phases": ["sign", "apply"],
                **{k: policy[k] for k in ("validFrom", "validUntil", "caSha256", "leafDays",
                                          "bindRoot", "owners", "tools")}}
    promotion.matches(policy, expected, promotion.MANDATE)
    require(not any(root in PurePosixPath(v["path"]).parents for v in net["volumes"].values())
            and type(policy["leafDays"]) is int and policy["leafDays"] > spec["renewBeforeDays"]
            and re.fullmatch("[0-9a-f]{64}", policy["caSha256"]), CUSTODY)
    for _, _, pair, _ in files(spec):
        require(isinstance(pair, list) and len(pair) == 2 and
                all(type(n) is int and 0 <= n < 2**32 - 1 for n in pair), CUSTODY)
    java = any(c["java"] for c in spec["clients"].values())
    require(set(policy["tools"]) == ({"java", "keytool"} if java else set())
            and all(set(t) == {"path", "sha256"} and re.fullmatch("[0-9a-f]{64}", t["sha256"])
                    for t in policy["tools"].values()), CUSTODY)
    # Network probes may take time. Re-read the grant at the point of use.
    recheck_mandate(mandate, policy)
    bindings = {**identity, **scope, "step": "11", "seedRef": cfg["seedRef"],
                "configSha256": digest(cfg), "mandateSha256": digest(policy), "desiredSha256": digest(spec),
                "networksReceiptSha256": proof, "networkInputsSha256": digest([pins, engine])}
    return journal, bindings, policy, spec, used


def recheck_mandate(path, policy):
    promotion.matches(promotion.record(path, promotion.MANDATE), policy, promotion.MANDATE)
    promotion.current(policy, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))


def reviewed(journal, plan, used, *, contract=REVIEW_CONTRACT, denial=REVIEW):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), denial)
    bootstrap.verify_review(review, plan, denial, contract=contract)
    require(used.isdisjoint(promotion.review_keys(review)), denial)
    return review


def proposal(pins, action, before, inputs, attempt, previous, recovery):
    doc = {"contract": "ouf.site-pki-plan.v1", **pins, "status": "PLANNED", "phase": "plan",
           "action": action, "protectedPhase": "sign" if action == "issue" else "apply",
           "factsSha256": digest([before, inputs]), "before": before, "inputs": inputs, **recovery}
    return bootstrap.bind_attempt(doc, attempt, previous)


def receipt(intent, state, probes, status, finished, duration, effect=None):
    plan = intent["plan"]
    result = {**{k: v for k, v in plan.items() if k not in ("inputs", "before", "protectedPhase")},
              **{k: intent["review"][k] for k in ("reviewRef", "runId", "runAttempt", "jobId")},
              "contract": "ouf.install-receipt.v1", "phase": plan["protectedPhase"], "status": status,
              "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": duration,
              "intentSha256": digest(intent), "readbackSha256": digest(state),
              "resources": state["resources"], "probes": probes, "artifacts": [], "migrations": []}
    if status == "UNCERTAIN":
        result["reasonCode"] = RECONCILE
        if effect:
            result["lastEffect"] = effect
    elif status == "ISOLATED":
        result["reasonCode"] = "PKI_PUBLICATION_PENDING" if plan["action"].endswith("issue") else "PKI_TLS_PENDING"
    return result


def path_for(journal, attempt, kind):
    return journal / f"site-pki-{attempt:08d}.{kind}.json"


def seal_path(root, attempt):
    return root.with_name(f"{root.name}-site-pki-{attempt:08d}.closed.json")


def close_result(inst, journal, attempt, result):
    seal_result(inst, path_for(journal, attempt, "result"), seal_path(inst.ROOT, attempt),
                attempt, result, RECONCILE)


def seal_result(inst, destination, path, attempt, result, denial):
    try:
        bootstrap.append_record(inst, destination, result)
        bootstrap.root_tree(path.parent)
        seal = bootstrap.closure(attempt, digest(result))
        write_file(path, canonical(seal))
        inst.sync_dir(path.parent)
        promotion.matches(promotion.record(path, denial), seal, denial)
    except OSError:
        raise bootstrap.Invalid(denial, "$.paths.journal") from None


def issue_identity(state):
    return {"identitySha256": state["identitySha256"],
            "certificates": {k.partition(":")[2]: row["pemSha256"]
                             for k, row in state["resources"].items() if k.startswith("server:")}}


def check_decision(journal, decision):
    path = journal / ("a2-reconcile-" + decision["effect"]["intentSha256"] + ".json")
    promotion.matches(promotion.record(path, RECONCILE), decision, RECONCILE)


def transition(action, before, after):
    if action == "issue":
        require(before["location"] == "absent" and after["location"] == "staged", RECONCILE)
    elif action == "install":
        require(before["location"] == "staged", RECONCILE)
        promotion.matches(after, dict(before, location="installed"), RECONCILE)
    else:
        require(before["location"] == ("staged" if action == "reconcile-issue" else "installed"), RECONCILE)
        promotion.matches(after, before, RECONCILE)


def verify_probes(spec, state, inputs, rows):
    require(len(rows) == len(spec["checks"]), TLS)
    for (ref, check), row in zip(sorted(spec["checks"].items()), rows):
        listener = check["listener"]
        leaf = (inputs["peer:" + listener] if listener in spec["peers"]
                else state["resources"]["server:" + listener]["leafSha256"])
        require(type(row["durationMs"]) is int and row["durationMs"] >= 0, TLS)
        promotion.matches(row, {"name": "tls-jsse" if check["java"] else "tls", "checkSha256": ref,
                                "leafSha256": leaf, "status": "VERIFIED", "durationMs": row["durationMs"]}, TLS)


def history(root, journal, pins, spec, state, used, resume):
    """Each protected attempt has at most one effect. A lost close never authorizes a replay."""
    pending = set(journal.glob("site-pki-*")) | set(root.parent.glob(root.name + "-site-pki-*"))
    previous, recovery, attempt, action = None, {}, 1, "issue"
    expected = {"location": "absent", "resources": {}}
    last = None

    def take(kind):
        path = seal_path(root, attempt) if kind == "closed" else path_for(journal, attempt, kind)
        require(path in pending, RECONCILE)
        pending.remove(path)
        return promotion.record(path, RECONCILE)

    while pending:
        intent = take("intent")
        require(set(intent) == {"plan", "review", "startedAt"}, RECONCILE)
        raw = intent["plan"]
        plan = proposal(pins, action, expected, raw["inputs"], attempt, previous, recovery)
        promotion.matches(raw, plan, RECONCILE)
        approval = reviewed(journal, plan, used)
        promotion.matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        result = take("result") if path_for(journal, attempt, "result") in pending else None
        if result is not None:
            promotion.matches(take("closed"), bootstrap.closure(attempt, digest(result)), RECONCILE)
        following = path_for(journal, attempt + 1, "intent")
        after = (promotion.record(following, RECONCILE)["plan"]["before"]
                 if following in pending else state)
        transition(action, expected, after)
        effect = decision = None
        if action == "issue":
            # Unknown or partially signed staging trees cannot be adopted.
            promotion.matches(take("sealed"), {"intentSha256": digest(intent),
                                               "readbackSha256": digest(after)}, RECONCILE)
            certificates = {}
            for key in spec["servers"]:
                marker = take("signed-" + digest(key))
                certificates[key] = marker["pemSha256"]
                promotion.matches(marker, {"intentSha256": digest(intent), "endpointId": key,
                                           "pemSha256": certificates[key]}, RECONCILE)
            response = take("returned")
            returned = response["returned"]
            promotion.matches(response, {"intentSha256": digest(intent), "action": action,
                                         "returned": {"identitySha256": returned["identitySha256"],
                                                      "certificates": certificates}}, RECONCILE)
            observed = issue_identity(after)
            effect = {**response, "observed": observed}
            if canonical(returned) != canonical(observed):
                require(result is None or result["status"] == "UNCERTAIN", RECONCILE)
                decision = {"contract": "ouf.site-pki-reconciliation.v1", "decision": "ACCEPT_OBSERVED",
                            "hostId": pins["hostId"], "planSha256": plan["planSha256"],
                            "effect": effect, "receiptSha256": digest(result) if result else None}
                check_decision(journal, decision)
        if result is not None:
            duration = result["durationMs"]
            require(type(duration) is int and duration >= 0
                    and bootstrap.utc_timestamp(result["finishedAt"]) >= started, RECONCILE)
            uncertain = result["status"] == "UNCERTAIN"
            status = "UNCERTAIN" if uncertain else "READY" if action == "verify" else "ISOLATED"
            probes = result["probes"] if status == "READY" else []
            if status == "READY":
                verify_probes(spec, after, plan["inputs"], probes)
            promotion.matches(result, receipt(intent, expected if uncertain else after, probes,
                                              status, result["finishedAt"], duration, effect), RECONCILE)
            previous = digest(result)
        else:
            previous = None
        if result is None or result["status"] == "UNCERTAIN":
            recovery = {"resume_plan": recovery.get("resume_plan", plan["planSha256"]),
                        "previousIntentSha256": digest(intent)}
            if decision:
                recovery["reconciliation"] = decision
            if action != "verify":
                action = "reconcile-" + action.removeprefix("reconcile-")
        else:
            last = result
            recovery = {}
            if action == "verify":
                require(not pending, RECONCILE)
                action = "ready"
            else:
                action = "install" if action.endswith("issue") else "verify"
        expected = after
        attempt += 1
    promotion.matches(expected, state, RECONCILE)
    require(resume == recovery.get("resume_plan") or
            (not recovery and last and resume == last.get("resume_plan")), RECONCILE)
    return action, attempt, previous, recovery, last


def execute(inst, args, source, cfg, book):
    journal, pins, policy, spec, used = authorize(inst, args, source, cfg)
    material = Material(inst, journal, spec, policy, book)
    # Check root, CA and pinned tools before inspecting even an unknown tree.
    base = material.inputs("inspect")
    state = material.read()
    action, attempt, previous, recovery, last = history(
        inst.ROOT, journal, pins, spec, state, used, args.resume_plan_sha256)
    retry = last and args.mode == "apply" and args.plan_sha256 == last["planSha256"] and not recovery
    if args.resume_plan_sha256 and not recovery:
        require(retry or action == "ready", RECONCILE)
    if action == "ready" or retry:
        require(args.mode == "plan" or retry, DRIFT)
        if action == "ready":
            original = promotion.record(path_for(journal, last["attempt"], "intent"), RECONCILE)
            inputs = original["plan"]["inputs"]
            promotion.matches(material.inputs("verify"), inputs, DRIFT)
            verify_probes(spec, state, inputs, material.probe(state, inputs))
            promotion.matches(material.inputs("verify"), inputs, DRIFT)
        promotion.matches(material.read(), state, DRIFT)
        promotion.matches(authorize(inst, args, source, cfg)[1], pins, DRIFT)
        return {"status": "UNCHANGED", "planSha256": last["planSha256"],
                "previousReceiptSha256": digest(last), "readbackSha256": digest(state)}
    inputs = material.inputs(action)
    promotion.matches({k: inputs[k] for k in base}, base, DRIFT)
    plan = proposal(pins, action, state, inputs, attempt, previous, recovery)
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)

    def verify(expected=None):
        promotion.matches(material.inputs(action), inputs, DRIFT)
        # Between signatures the staging tree is intentionally incomplete.
        if expected is not None:
            promotion.matches(material.read(), expected, DRIFT)
        promotion.matches(reviewed(journal, plan, used), review, REVIEW)
        if "reconciliation" in plan:
            check_decision(journal, plan["reconciliation"])
        promotion.matches(authorize(inst, args, source, cfg)[1], pins, DRIFT)

    verify(state)
    clock = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}
    bootstrap.append_record(inst, path_for(journal, attempt, "intent"), intent)
    certificates = {}

    def signed(key, fingerprint):
        marker = {"intentSha256": digest(intent), "endpointId": key, "pemSha256": fingerprint}
        bootstrap.append_record(inst, path_for(journal, attempt, "signed-" + digest(key)), marker)
        certificates[key] = fingerprint

    effect = None
    try:
        verify(state)
        probes = []
        if action == "issue":
            created = material.issue(plan, signed, verify)
            response = {"intentSha256": digest(intent), "action": action,
                        "returned": {"identitySha256": created, "certificates": certificates}}
            effect = {**response, "observed": None}
            bootstrap.append_record(inst, path_for(journal, attempt, "returned"), response)
        elif action == "install":
            material.install()
        elif action == "verify":
            probes = material.probe(state, inputs)
            verify_probes(spec, state, inputs, probes)
        after = material.read()
        if effect:
            effect["observed"] = issue_identity(after)
        transition(action, state, after)
        verify(after)
        promotion.matches(promotion.record(path_for(journal, attempt, "intent"), RECONCILE), intent, RECONCILE)
        if action == "issue":
            bootstrap.append_record(inst, path_for(journal, attempt, "sealed"),
                                    {"intentSha256": digest(intent), "readbackSha256": digest(after)})
            promotion.matches(effect["observed"], effect["returned"], RECONCILE)
        history(inst.ROOT, journal, pins, spec, after, set(), plan.get("resume_plan", plan["planSha256"]))
        status = "READY" if action == "verify" else "ISOLATED"
    except Exception:
        if certificates and effect is None:
            effect = {"intentSha256": digest(intent), "action": action,
                      "returned": {"certificates": certificates}, "observed": None}
        result = receipt(intent, state, [], "UNCERTAIN", datetime.now(timezone.utc).isoformat(),
                         (time.monotonic_ns() - clock) // 1_000_000, effect)
        close_result(inst, journal, attempt, result)
        raise bootstrap.Invalid(RECONCILE, "$.paths.journal") from None
    finished = datetime.now(timezone.utc)
    require(finished >= started, RECONCILE)
    result = receipt(intent, after, probes, status, finished.isoformat(),
                     (time.monotonic_ns() - clock) // 1_000_000)
    close_result(inst, journal, attempt, result)
    return result


def run(inst, args, source, cfg):
    code = inst.REPO / "tools/cert_autorenew"

    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob",
             cfg["deployCommit"] + ":tools/cert_autorenew/" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        with networks.dependencies(inst, cfg), renewal(code, blob) as book:
            bootstrap.root_tree(code / "TlsProbe.class")
            require(book.java_tls.verify_probe(code) == blob("TlsProbe.class"), DRIFT)
            result = execute(inst, args, source, cfg, book)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(TLS, "$.pki") from None
    print(canonical(result).decode())
