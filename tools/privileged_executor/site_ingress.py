"""15. Private ingress preparation under the promotion lock. No public activation."""
from base64 import b64encode
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
from ipaddress import ip_address, ip_network
import io
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import time
import types
from urllib.parse import urlsplit
import zipfile

if __name__ != "a2_site_ingress":
    from . import site_pki as pki, site_iam as iam_owner

networks, promotion, bootstrap = pki.networks, pki.promotion, pki.bootstrap
require, canonical, digest = pki.require, pki.canonical, pki.digest
matches = promotion.matches
OP = "site-ingress"
REVIEW_CONTRACT = "ouf.site-ingress-review.v1"
SCOPE = "INGRESS_SCOPE"
DRIFT = "INGRESS_PLAN_DRIFT"
CUSTODY = "INGRESS_CUSTODY"
IAM = "INGRESS_IAM_PROOF_REQUIRED"
BUNDLE = "INGRESS_BUNDLE_DENIED"
TLS = "INGRESS_TLS_UNPROVEN"
QUORUM = "INGRESS_QUORUM_UNPROVEN"
CLOSED = "INGRESS_ISOLATION_UNPROVEN"
REVIEW = "INGRESS_REVIEW_REQUIRED"
RECONCILE = "INGRESS_RECONCILIATION_REQUIRED"
ROLES = ("readers", "collector", "owner", "apisix", "caddy")
SHA = r"[a-f0-9]{64}"


@contextmanager
def publisher(blob):
    """Use the native v3 verifier and 02 projection, including in isolated Python."""
    import tools.site_profile as site_profile
    from tools.module_release import contract

    names = ("module_release", "module_release.contract", "module_release.provenance",
             "mandate", "gateway_policy", "gateway_bundle")
    saved = {k: sys.modules.get(k) for k in names}
    try:
        package = sys.modules["module_release"] = types.ModuleType("module_release")
        package.__path__ = []
        sys.modules["module_release.contract"] = contract

        def load(key, path):
            mod = types.ModuleType(key)
            mod.__package__ = key.rpartition(".")[0]
            exec(compile(blob(path), path, "exec"), vars(mod))
            return mod

        for key in names[2:]:
            path = key.replace(".", "/") if "." in key else "privileged_executor/" + key
            sys.modules[key] = load(key, path + ".py")
        site_profile.Invalid = site_profile.schema.Invalid
        projections = load("tools.site_profile.projections", "site_profile/projections.py")
        yield types.SimpleNamespace(bundle=sys.modules["gateway_bundle"], policy=sys.modules["gateway_policy"],
                                    project=projections._gateway)
    finally:
        for key, old in saved.items():
            if old is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = old


def endpoint(site, key, host):
    ep = site["endpoints"][key]
    url = urlsplit(ep["internalOrigin"])
    cert = site["pki"]["certificates"][key]
    ip = ip_address(ep["listenAddress"])
    require("publicOrigin" not in ep and ep["hostId"] == cert["hostId"] == host
            and not ip.is_unspecified and not ip.is_multicast and not ip.is_global
            and url.scheme == "https" and url.hostname == ep["tlsName"] in cert["sans"]
            and ep["internalOrigin"] == f"https://{url.hostname}:{ep['listenPort']}"
            and ep["caRef"] == site["pki"]["caRef"], TLS, "$.endpoints.*")
    return {"endpointId": key, **ep, "certRef": cert["certRef"], "keyRef": cert["keyRef"]}


def cluster_spec(site, host, members):
    """Member URLs are advertised names. The listen sockets use the allocated IPs."""
    require(isinstance(members, dict) and members, SCOPE)
    peers = {}
    for name, row in sorted(members.items()):
        require(re.fullmatch("[a-z][a-z0-9-]{0,62}", name)
                and set(row) == {"client", "peer", "volumeId", "container"}, SCOPE)
        peers[name] = {k: endpoint(site, row[k], host) for k in ("client", "peer")}
    urls = [e["internalOrigin"] for pair in peers.values() for e in pair.values()]
    require(len(set(urls)) == len(urls), TLS)
    installation = site["site"]["installationId"]
    identity = digest([installation, host, sorted(peers)])
    return {"token": identity, "prefix": "/ouf/" + identity + "/apisix",
            "members": peers, "quorum": len(peers) // 2 + 1,
            "initialCluster": ",".join(name + "=" + pair["peer"]["internalOrigin"]
                                       for name, pair in peers.items())}


def etcd_args(cluster, name, directory, client, peer):
    """Only paths cross the process boundary. Peer certificates also require client usage."""
    def listen(ep):
        return f"https://{ep['listenAddress']}:{ep['listenPort']}"

    pair = cluster["members"][name]
    return ["--name", name, "--data-dir", str(directory), "--initial-cluster-state", "new",
            "--initial-cluster-token", cluster["token"], "--initial-cluster", cluster["initialCluster"],
            "--listen-client-urls", listen(pair["client"]), "--listen-peer-urls", listen(pair["peer"]),
            "--advertise-client-urls", pair["client"]["internalOrigin"],
            "--initial-advertise-peer-urls", pair["peer"]["internalOrigin"],
            "--client-cert-auth=true", "--trusted-ca-file", str(client / "ca.pem"),
            "--cert-file", str(client / "server.pem"), "--key-file", str(client / "server.key"),
            "--peer-client-cert-auth=true", "--peer-trusted-ca-file", str(peer / "ca.pem"),
            "--peer-cert-file", str(peer / "server.pem"), "--peer-key-file", str(peer / "server.key")]


class Etcd:
    """Bounded v3 calls. No redirects, retries, arbitrary key writes or prefix deletes."""
    def __init__(self, cluster, tls_dir, timeout):
        self.cluster, self.timeout = cluster, timeout
        self.context = ssl.create_default_context(cafile=str(tls_dir / "ca.pem"))
        self.context.load_cert_chain(tls_dir / "client.pem", tls_dir / "client.key")
        self.key = b64encode((cluster["prefix"] + "/.ouf-install").encode()).decode()
        self.value = b64encode(digest(cluster).encode()).decode()

    def post(self, name, method, data):
        ep = self.cluster["members"][name]["client"]
        connection = http.client.HTTPSConnection(ep["tlsName"], ep["listenPort"],
                                                 context=self.context, timeout=self.timeout)
        try:
            connection.request("POST", "/v3/" + method, canonical(data), {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(65537)
            require(response.status == 200 and len(raw) <= 65536, QUORUM)
            return bootstrap.decode(raw)
        finally:
            connection.close()

    def mark(self, cluster_id, recheck):
        # The comparison is evaluated atomically. Never replace an existing marker.
        first = next(iter(self.cluster["members"]))
        require(self.read(False)["clusterId"] == cluster_id, DRIFT)
        body = {"compare": [{"target": "VERSION", "key": self.key, "version": "0", "result": "EQUAL"}],
                "success": [{"request_put": {"key": self.key, "value": self.value}}]}
        recheck()
        result = self.post(first, "kv/txn", body)
        require(result.get("succeeded") is True and result["header"]["cluster_id"] == cluster_id, RECONCILE)

    def read(self, marked):
        members = self.cluster["members"]
        listing = self.post(next(iter(members)), "cluster/member/list", {"linearizable": True})
        cluster_id = listing["header"]["cluster_id"]
        ids = {}
        require(re.fullmatch("[1-9][0-9]*", cluster_id) and len(listing["members"]) == len(members), QUORUM)
        for row in listing["members"]:
            name = row["name"]
            require(name in members and name not in ids and row.get("isLearner", False) is False
                    and row["peerURLs"] == [members[name]["peer"]["internalOrigin"]]
                    and row["clientURLs"] == [members[name]["client"]["internalOrigin"]]
                    and re.fullmatch("[1-9][0-9]*", row["ID"]), QUORUM)
            ids[name] = row["ID"]
        require(len(set(ids.values())) == len(members), QUORUM)
        leaders = set()
        for name in members:
            status = self.post(name, "maintenance/status", {})
            require(not status.get("errors") and not status.get("isLearner"), QUORUM)
            leaders.add(status["leader"])
            # A linearizable read must reach a quorum. Status alone can succeed in a partition.
            result = self.post(name, "kv/range", {"key": self.key, "serializable": False})
            for doc in (status, result):
                header = doc["header"]
                require(header["cluster_id"] == cluster_id and header["member_id"] == ids[name], QUORUM)
            rows = result.get("kvs", [])
            require(isinstance(rows, list) and not result.get("more")
                    and ("count" not in result or str(result["count"]) == str(len(rows))), DRIFT)
            if marked is None:
                # Recovery discovers the marker once. All members must agree.
                marked = bool(rows)
            require(len(rows) == int(marked) and (not marked or
                    (rows[0]["key"] == self.key and rows[0]["value"] == self.value
                     and rows[0]["version"] == "1")), DRIFT)
        require(len(leaders) == 1 and leaders <= set(ids.values()) and len(ids) >= self.cluster["quorum"], QUORUM)
        return {"clusterId": cluster_id, "memberIds": ids, "marked": marked}


def private_bytes(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == 1 and 0 < info.st_size <= limit, CUSTODY)
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), CUSTODY)
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size and os.path.samestat(info, path.lstat()), CUSTODY)
    return raw, [info.st_dev, info.st_ino]


def key_files(journal, refs):
    require(set(refs) == {"runtime", "admin"} and len(set(refs.values())) == 2, CUSTODY)
    keys, facts = {}, {}
    for kind, ref in refs.items():
        require(re.fullmatch(r"ref:[A-Za-z0-9._/-]+", ref), CUSTODY)
        raw, identity = private_bytes(journal / ("a2-ingress-key-" + digest(ref)), 256)
        key = raw.removesuffix(b"\n")
        require(re.fullmatch(rb"[0-9a-fA-F]{64}" if kind == "runtime" else rb"[!-~]+", key), CUSTODY)
        keys[kind] = key
        facts[kind] = {"identity": identity, "sha256": bootstrap.sha(raw)}
    require(keys["runtime"] != keys["admin"] and facts["runtime"]["identity"] != facts["admin"]["identity"],
            CUSTODY)
    return facts


# Same closed schema as tools/site_profile/generate.py (GATEWAY_CI_COORDINATES and
# valid_publisher); the A2 runtime only loads pinned blobs, so the rule is restated
# here and a test keeps the two in step.
GATEWAY_CI_COORDINATES = ("repository", "workflow", "pullRequest", "runId", "runAttempt", "artifactId",
                          "zipSha256", "sourceCommit")


def valid_publisher(contract, ci):
    return (contract.valid_repository(ci["repository"]) and contract.matches(contract.NAME, ci["workflow"])
            and all(type(ci[k]) is int and ci[k] > 0
                    for k in ("pullRequest", "runId", "runAttempt", "artifactId"))
            and contract.matches(contract.SHA, ci["zipSha256"])
            and contract.matches("[a-f0-9]{40}", ci["sourceCommit"]))


def gateway_source(distribution):
    contract = networks.contract
    require(isinstance(distribution, dict) and set(distribution) == {"source", "services", "placeholders"}, BUNDLE)
    source = distribution["source"]
    require(isinstance(source, dict) and source.keys() == set(GATEWAY_CI_COORDINATES)
            and valid_publisher(contract, source), BUNDLE, "$.manifest.gateways.*.source")
    return source


def release_plan(site, gateway, distribution, raw, policy, native):
    """Check all bytes. Never submit a subset under the digest of the whole ZIP."""
    active = {k: m for k, m in site["modules"].items() if m["enabled"]}
    mod = active[gateway]
    source = gateway_source(distribution)
    request = {"operation": "gateway-release", "phase": "plan", "sourceCommit": source["sourceCommit"],
               "sourcePr": str(source["pullRequest"]), "sourceRun": str(source["runId"]),
               "artifact": str(source["artifactId"])}
    require(native.policy.valid_request(request, {"phase"}) and source["runAttempt"] == 1
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/ouf-api-gateway", source["repository"])
            and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml", source["workflow"]), BUNDLE)
    projected = native.project(site, active, mod, distribution)
    values = projected["values"]
    # C1. The pending fields are binding names, never process environment values.
    bindings = policy["bindings"]
    require(projected["pending"].keys() == bindings.keys(), BUNDLE)
    for field, kind in projected["pending"].items():
        value = bindings[field]
        require(kind == "secret" and field.endswith("KeyEnv") and re.fullmatch(native.policy.ENV_NAME, value),
                BUNDLE)
        values[field] = value
    require(len(set(bindings.values())) == len(bindings), CUSTODY)
    for item in distribution["placeholders"]:
        if item["type"] == "secret" and item["name"] not in bindings:
            require(item["name"] == "gateway.oidcClientSecretRef"
                    and values[item["name"]].startswith("ref:"), CUSTODY)
    # APISIX HTTP upstreams terminate on distinct private relay sockets.
    relays, sockets = {}, set()
    require(policy["relays"].keys() == distribution["services"].keys(), BUNDLE)
    for service, instance in sorted(distribution["services"].items()):
        target = active[instance]
        upstream = endpoint(site, target["endpointIds"]["listen"], target["hostId"])
        relay = policy["relays"][service]
        require(set(relay) == {"endpointId", "path"}, SCOPE)
        listener = site["endpoints"][relay["endpointId"]]
        address = listener["listenAddress"], listener["listenPort"]
        require(listener["hostId"] == mod["hostId"] and "publicOrigin" not in listener
                and listener["internalOrigin"] == f"http://{listener['tlsName']}:{address[1]}"
                and not ip_address(address[0]).is_unspecified and not ip_address(address[0]).is_global
                and address not in sockets and re.fullmatch(r"/internal/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*",
                                                            relay["path"]), CLOSED)
        sockets.add(address)
        for group, val in (("bindings", listener["tlsName"]), ("ports", address[1])):
            key = f"services.{group}.{service}"
            require(key in values, BUNDLE)
            values[key] = val
        relays[service] = {"listen": listener, "upstream": upstream, "path": relay["path"],
                           "instanceId": instance, "verifyTls": True}
    try:
        verified = native.bundle.verify(raw, source, values)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            document = bootstrap.decode(archive.read("bundle.json"))
        require(document["schema"] == "ouf.gateway-release-bundle.v3", BUNDLE)
        matches(document["placeholders"], distribution["placeholders"], BUNDLE)
    except Exception:
        raise bootstrap.Invalid(BUNDLE, "$.manifest.gateways.*") from None
    candidates, selectors = {}, set()
    rows = {r["id"]: r["body"] for r in verified["resources"] if r["kind"] == "routes"}
    for key, service in sorted(policy["internalRoutes"].items()):
        body = rows[key]
        relay = relays[service]
        listener = relay["listen"]
        require(set(body) <= {"uri", "methods", "upstream", "plugins", "name", "desc", "labels"}
                and body["uri"] == relay["path"] and body["methods"]
                and isinstance(body["methods"], list), BUNDLE)
        for verb in body["methods"]:
            selector = body["uri"], verb
            require(verb in {"GET", "POST", "PUT", "DELETE", "PATCH"} and selector not in selectors, BUNDLE)
            selectors.add(selector)
        # No route plugin is authorized by the private relay contract.
        matches(body.get("plugins", {}), {}, BUNDLE)
        upstream = body.get("upstream")
        require(isinstance(upstream, dict), BUNDLE)
        node = {"host": listener["tlsName"], "port": listener["listenPort"], "weight": 1}
        matches({"scheme": "http", **upstream},
                {"scheme": "http", "type": "roundrobin", "nodes": [node]}, BUNDLE)
        candidates[key] = {"service": service, "bodySha256": digest(body)}
    require(candidates, BUNDLE)
    complete = len(candidates) == len(verified["resources"]) and not verified["retired"]
    return {"source": source, "candidates": candidates, "relays": relays, "valuesSha256": digest(values),
            "request": request if complete else {}, "bundleSha256": native.bundle.digest(document)}


def mcp_destinations(site, ci, host, gateway, reserved, relays):
    from tools.site_profile.validate import _networks, _listeners

    active = {k: m for k, m in site["modules"].items() if m["enabled"]}
    subnets, _, allocations = _networks(site, active)
    targets, _, owners = _listeners(site, active, subnets, allocations, ci["gateways"])
    reserved = reserved.union(owners)
    for kind in ("databases", "s3"):
        reserved.update(targets.get(row["endpointId"]) for row in site["storage"][kind].values())
    destinations, roles = {}, {}
    for key, mod in active.items():
        ids = mod["endpointIds"]
        if mod["module"] != "mcp" or owners.get(targets[ids["gateway"]]) != gateway:
            continue
        resolved = {}
        for role in ("gateway", "recovery", "authorizationBundle"):
            ref = ids[role]
            listener = targets[ref]
            if role != "gateway":
                require(listener not in reserved and roles.setdefault(listener, role) == role, SCOPE)
            ep = site["endpoints"][ref]
            require(ep["hostId"] == host and ep["internalOrigin"].startswith("https://")
                    and "publicOrigin" not in ep and "publicOrigin" not in site["endpoints"][listener], TLS)
            resolved[role] = {**ep, "endpointId": ref, "listenerId": listener}
        # Recovery is a declared dependency only. Its route is not supplied by 20.
        require(all(relay["path"] != resolved["recovery"]["path"] for relay in relays.values()), BUNDLE)
        destinations[key] = {k: resolved[k] for k in ("gateway", "authorizationBundle")}
    require(destinations, SCOPE)
    return destinations


def desired(site, ci, net, host, policy, native, raw):
    gateway = policy["gateway"]
    module = site["modules"][gateway]
    require(module["enabled"] and module["module"] == "gateway" and module["hostId"] == host
            and not any(site["features"].values()), SCOPE)
    refs = policy["keys"]
    used_refs = {b["secretRef"] for m in site["modules"].values() for b in m["binds"] if "secretRef" in b}
    for rows in (site["iam"]["clients"], site["storage"]["s3"], site["storage"]["databases"],
                 site["pki"]["certificates"]):
        used_refs.update(value for row in rows.values() for k, value in row.items() if k.endswith("Ref"))
    used_refs.update(val for k, val in site["pki"].items() if k.endswith("Ref"))
    require(set(refs) == {"runtime", "admin"} and len(set(refs.values())) == 2
            and used_refs.isdisjoint(refs.values()), CUSTODY)
    listener = module["endpointIds"]["listen"]
    public_closed = endpoint(site, listener, host)
    distribution = ci["gateways"][gateway]
    release = release_plan(site, gateway, distribution, raw, policy, native)
    cluster = cluster_spec(site, host, policy["members"])
    units, stores = {}, set()
    names = set(net["containerNames"].values())
    versions = site["release"]["versions"]

    def unit(role, row):
        volume_id = row["volumeId"]
        volume = net["volumes"][volume_id]
        require(volume_id not in stores and not volume["users"] and volume["mode"] == 0o700
                and volume["uid"] > 0 and volume["gid"] > 0, CUSTODY, "$.storage.volumes.*")
        name, image = row["container"], versions[role + "Image"]
        require(re.fullmatch("sha256:" + SHA, image) and re.fullmatch("[a-z][a-z0-9_.-]{1,62}", name)
                and name not in names, SCOPE)
        names.add(name)
        stores.add(volume_id)
        return {"role": role, "volumeId": volume_id, "volume": site["storage"]["volumes"][volume_id],
                "imageId": image, "container": name, "publish": []}

    for name in cluster["members"]:
        units["etcd:" + name] = {**unit("etcd", policy["members"][name]), "member": name, "cluster": cluster}
    require(set(policy["units"]) == set(ROLES), SCOPE)
    for role in ROLES:
        row = policy["units"][role]
        require(set(row) == {"endpointId", "volumeId", "container"}, SCOPE)
        units[role] = {**unit(role, row), "listener": endpoint(site, row["endpointId"], host)}
    require(units["caddy"]["listener"] == public_closed, CLOSED)
    endpoints = [u["listener"] for u in units.values() if "listener" in u]
    endpoints.extend(ep for pair in cluster["members"].values() for ep in pair.values())
    reserved = {ep["endpointId"] for ep in endpoints}
    require(len(reserved) == len(endpoints), SCOPE)
    reserved.update(r["endpointId"] for r in policy["relays"].values())
    destinations = mcp_destinations(site, ci, host, gateway, reserved, release["relays"])
    for ep in endpoints + [r["listen"] for r in release["relays"].values()]:
        require(any(ip_address(ep["listenAddress"]) in ip_network(net["subnets"][n])
                    for n in module["networkIds"]), SCOPE)
    units["owner"].update(collectorReadOnly=units["collector"]["volumeId"], tenants=sorted(module["tenantIds"]))
    units["apisix"].update(prefix=cluster["prefix"], verifyTls=True, keys=policy["keys"],
                           endpoints=[p["client"]["internalOrigin"] for p in cluster["members"].values()])
    units["caddy"].update(relays=release["relays"], destinations=destinations,
                          defaultDeny=True, recoveryEnabled=False)
    return {"units": units, "cluster": cluster, "release": release, "public": False,
            "sequence": [*("etcd:" + name for name in cluster["members"]), "marker", *ROLES, "gateway-plan"]}


def site_runtime(journal, site, cfg, policy, spec):
    try:
        receipt = spec["verifyIam"]()
    except Exception:
        raise bootstrap.Invalid(IAM, "$.iam") from None
    return ingress_runtime(journal, site, cfg, policy, spec), receipt


def ingress_runtime(journal, site, cfg, policy, spec):
    # The step-15 service owner is still a separate prerequisite.
    raise bootstrap.Invalid("INGRESS_RUNTIME_REQUIRED", "$.modules.*")


def inventory(adapter, runtime, spec, storage, sealed):
    """Use one Engine snapshot for unit proofs and step 10's volume checks."""
    live = adapter.inventory()
    require(isinstance(live["containers"], list), networks.INVENTORY)
    observed = runtime.inventory(live)
    units = observed["units"]
    require(isinstance(units, dict), networks.INVENTORY)
    names = {u["container"]: k for k, u in spec["units"].items()}
    cids = {row["cid"] for row in units.values()}
    require(len(cids) == len(units), DRIFT)
    seen, containers = set(), []
    for doc in live["containers"]:
        key = names.get(doc["name"])
        if key is None:
            require(doc["id"] not in cids, DRIFT)
            containers.append(doc)
            continue
        require(key in units and key not in seen and doc["id"] == units[key]["cid"]
                and doc["running"] is True, DRIFT)
        seen.add(key)
        unit = spec["units"][key]
        expected = {unit["volumeId"]: True}
        if "collectorReadOnly" in unit:
            expected[unit["collectorReadOnly"]] = False
        other = []
        for mount in doc["mounts"]:
            volume = mount.get("Name")
            if volume not in expected:
                other.append(mount)
                continue
            writable = expected.pop(volume)
            require(mount["Type"] == "volume" and mount["RW"] is writable
                    and mount["Source"] == sealed["volume:" + volume]["Mountpoint"]
                    and mount["Destination"] == storage["volumes"][volume]["path"], CUSTODY)
        require(not expected, CUSTODY)
        # Leave every other mount, including duplicates and bind aliases, to check_mounts.
        containers.append(dict(doc, mounts=other))
    require(seen == units.keys(), DRIFT)
    facts = {}
    require(not networks.storage_facts(storage, dict(live, containers=containers), adapter, facts), CUSTODY)
    matches(facts, sealed, DRIFT)
    return observed


def foundation(inst, args, source, cfg, book, native):
    host = cfg["hostId"]
    require(args.operation == OP and args.target_id == host and args.mode in ("plan", "apply")
            and promotion.RESERVED[OP] == ("15", "gateway", ("pki", "database", "iam"), ("plan", "apply")),
            SCOPE)
    prior = types.SimpleNamespace(**{**vars(args), "operation": pki.OP, "mode": "plan"})
    journal, cert_pins, grant, certificates, used = pki.authorize(inst, prior, source, cfg)
    material = pki.Material(inst, journal, certificates, grant, book)
    material.inputs("inspect")
    state = material.read()
    action, _, _, _, last = pki.history(inst.ROOT, journal, cert_pins, certificates, state, used, None)
    require(action in ("verify", "ready") and last and state["location"] == "installed", TLS)
    site = promotion.record(journal / "a2-site.json", SCOPE)
    ci = promotion.record(journal / "a2-site-ci.json", SCOPE)
    require(digest(site) == cfg["profileSha256"] and digest(ci) == cfg["manifestSha256"], DRIFT)
    scope = {"operation": OP, "targetId": host}
    path = journal / f"a2-mandate-{digest(scope)}.json"
    policy = promotion.record(path, promotion.MANDATE)
    identity = promotion.identity(cfg, site, host)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, **scope, "phase": "apply", "seedReceiptSha256": grant["seedReceiptSha256"],
                "pkiReceiptSha256": digest(last), "networksReceiptSha256": grant["networksReceiptSha256"],
                **{k: policy[k] for k in ("validFrom", "validUntil", "gateway", "members", "units", "keys",
                                          "internalRoutes", "relays", "bindings", "iamReceiptSha256",
                                          "databaseProofs")}}
    matches(policy, expected, promotion.MANDATE)
    promotion.current(policy, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))
    net = networks.desired(site, ci, host)
    artifact = gateway_source(ci["gateways"][policy["gateway"]])
    raw, file_id = private_bytes(journal / ("a2-ingress-" + artifact["zipSha256"] + ".zip"), native.bundle.LIMIT)
    spec = desired(site, ci, net, host, policy, native, raw)
    # 10's volume identities survive preparation. Recheck the selected stores only.
    network_args = types.SimpleNamespace(**{**vars(prior), "operation": networks.OP})
    _, _, _, socket_path, net_pins, _, _ = networks.authorize(inst, cfg, source, network_args)
    adapter = networks.Linux(socket_path)
    stores = {u["volumeId"]: net["volumes"][u["volumeId"]] for u in spec["units"].values()}
    storage = dict(net, volumes=stores)
    closed = promotion.record(sorted(journal.glob("site-networks-*.result.json"))[-1], DRIFT)
    require(digest(closed) == policy["networksReceiptSha256"], DRIFT)
    resources = {"volume:" + v for v in stores}
    resources.update("directory:" + d for d in networks.directory_specs(storage))
    volume_facts = {k: closed["resources"][k] for k in resources}
    for name, pair in spec["cluster"]["members"].items():
        unit = spec["units"]["etcd:" + name]
        base = Path(grant["bindRoot"]) / "pki"
        folders = []
        for ep in pair.values():
            key = ep["endpointId"]
            require(certificates["servers"][key]["owner"] == [unit["volume"]["uid"], unit["volume"]["gid"]],
                    CUSTODY)
            folders.append(pki.folder(base, "server", key))
        unit["arguments"] = etcd_args(spec["cluster"], name, unit["volume"]["path"], *folders)
    keys = key_files(journal, policy["keys"])
    proofs = {}
    for key in sorted({m["databaseId"] for m in site["modules"].values() if m["enabled"] and "databaseId" in m}):
        db = site["storage"]["databases"][key]
        subject = {"kind": "database", "resourceId": key, "hostId": site["endpoints"][db["endpointId"]]["hostId"]}
        fact = promotion.observation(journal, cfg, site, subject)
        promotion.verify_readback(journal, "database-check", subject, fact)
        promotion.current(fact, "observedAt", promotion.FACT, datetime.now(timezone.utc))
        proofs[key] = digest(fact)
        used.add((fact["runId"], fact["runAttempt"], fact["jobId"]))
    require(proofs and proofs == policy["databaseProofs"], promotion.FACT)

    # Replay against the same earlier jobs on each read. Reserve every job of 14 for 15.
    prior_jobs = used.copy()

    def verify_iam():
        checked = prior_jobs.copy()
        receipt = iam_owner.read_receipt(inst.ROOT, journal, site, cfg, policy, checked)
        used.update(checked)
        return receipt

    runtime_spec = dict(spec, verifyIam=verify_iam)
    runtime, iam = site_runtime(journal, site, cfg, policy, runtime_spec)
    require(iam and iam["step"] == "14" and iam["status"] == "READY"
            and iam["operation"] == {"keycloak-ouf": "iam-create", "existing-iam": "iam-check"}[site["iam"]["kind"]]
            and iam["iamSha256"] == digest(site["iam"]) and digest(iam) == policy["iamReceiptSha256"], IAM)
    matches({k: iam[k] for k in identity}, identity, IAM)
    live = inventory(adapter, runtime, spec, storage, volume_facts)
    used.update(promotion.review_keys(iam))
    pins = {**identity, **scope, "step": "15", "instanceId": policy["gateway"], "seedRef": cfg["seedRef"],
            "configSha256": digest(cfg), "mandateSha256": digest(policy), "desiredSha256": digest(spec),
            "pkiReceiptSha256": digest(last), "iamReceiptSha256": digest(iam),
            "bindingsSha256": digest([volume_facts, keys, file_id, proofs, state]),
            "artifacts": [artifact]}

    def recheck():
        matches(networks.authorize(inst, cfg, source, network_args)[4], net_pins, DRIFT)
        matches(material.read(), state, TLS)
        matches(inventory(adapter, runtime, spec, storage, volume_facts), live, DRIFT)
        matches(promotion.record(path, promotion.MANDATE), policy, promotion.MANDATE)
        cert_scope = dict(scope, operation=pki.OP)
        matches(promotion.record(journal / f"a2-mandate-{digest(cert_scope)}.json", promotion.MANDATE),
                grant, promotion.MANDATE)
        matches(key_files(journal, policy["keys"]), keys, CUSTODY)
        current, current_id = private_bytes(journal / ("a2-ingress-" + artifact["zipSha256"] + ".zip"),
                                            native.bundle.LIMIT)
        require(current_id == file_id and bootstrap.sha(current) == artifact["zipSha256"], DRIFT)
        for key, expected_hash in proofs.items():
            db = site["storage"]["databases"][key]
            subject = {"kind": "database", "resourceId": key,
                       "hostId": site["endpoints"][db["endpointId"]]["hostId"]}
            fact = promotion.observation(journal, cfg, site, subject)
            require(digest(fact) == expected_hash, DRIFT)
            promotion.verify_readback(journal, "database-check", subject, fact)
            promotion.current(fact, "observedAt", promotion.FACT, datetime.now(timezone.utc))
        matches(site_runtime(journal, site, cfg, policy, runtime_spec)[1], iam, IAM)
        now = datetime.now(timezone.utc)
        for doc in (policy, grant):
            promotion.current(doc, "validFrom", promotion.MANDATE, now)

    return pins, used, spec, runtime, keys, recheck, live


def binding_path(journal, key):
    return journal / ("a2-ingress-binding-" + digest(key) + ".json")


def binding(spec, key, plan_sha):
    return {"contract": "ouf.site-ingress-binding.v1", "operation": OP, "unit": key,
            "planSha256": plan_sha, "configuration": spec["units"][key]}


def observe(journal, spec, runtime, keys, completed, origins, live, recovering=None):
    """An explicit empty inventory is required on first installation. No adoption."""
    began = time.monotonic_ns()
    require(live["public"] is False and live["publishedPorts"] == [] and live["routes"] == [], CLOSED)
    if recovering is not None and recovering in live["units"]:
        completed = [*completed, recovering]
    expected = [k for k in completed if k in spec["units"]]
    require(set(live["units"]) == set(expected), DRIFT)
    files = set(journal.glob("a2-ingress-binding-*"))
    bound = None
    if recovering in spec["units"] and recovering not in expected:
        path = binding_path(journal, recovering)
        if path in files:
            document = promotion.record(path, CUSTODY)
            matches(document, binding(spec, recovering, origins[recovering]), DRIFT)
            bound = digest(document)
            files.remove(path)
    require(files == {binding_path(journal, k) for k in expected}, DRIFT)
    resources = {"public": False, "units": {}}
    seen = set()
    for key in expected:
        unit = spec["units"][key]
        row = live["units"][key]
        document = promotion.record(binding_path(journal, key), CUSTODY)
        matches(document, binding(spec, key, origins[key]), DRIFT)
        require(row["planSha256"] == origins[key], DRIFT)
        require(row["healthy"] is True and row["verifiedTls"] is True
                and row["configSha256"] == digest(unit) and row["imageId"] == unit["imageId"]
                and row["volumeId"] == unit["volumeId"] and re.fullmatch(SHA, row["cid"])
                and row["cid"] not in seen and re.fullmatch(SHA, row["frameSha256"]), DRIFT)
        seen.add(row["cid"])
        resources["units"][key] = {k: row[k] for k in (
            "cid", "imageId", "frameSha256", "configSha256", "volumeId", "planSha256")}
        resources["units"][key]["bindingSha256"] = digest(document)
    if all("etcd:" + name in completed for name in spec["cluster"]["members"]):
        resources["etcd"] = runtime.etcd.read(None if recovering == "marker" else "marker" in completed)
    if "apisix" in completed:
        matches(live["keyProofs"], {k: v["sha256"] for k, v in keys.items()}, CUSTODY)
    if "caddy" in completed:
        # Only witnessed relay-to-service bindings may contribute route selectors.
        targets = spec["release"]["relays"]
        matches(live["listeners"], {k: digest(v) for k, v in targets.items()}, TLS)
        matches(live["destinations"], digest(spec["units"]["caddy"]["destinations"]), TLS)
        resources["listeners"] = live["listeners"]
        resources["destinations"] = live["destinations"]
        resources["upstreams"] = {}
        for service, target in targets.items():
            proof = runtime.probe(target)
            require(proof["verifiedTls"] is True and proof["ready"] is True
                    and proof["endpointSha256"] == digest(target["upstream"])
                    and proof["instanceId"] == target["instanceId"]
                    and re.fullmatch(SHA, proof["receiptSha256"]), TLS)
            resources["upstreams"][service] = proof["receiptSha256"]
    probes = [{"name": "private-ingress-readback", "status": "VERIFIED",
               "durationMs": (time.monotonic_ns() - began) // 1_000_000}]
    return resources, probes, bound


def transition(before, after, action):
    expected = {**before, "units": dict(before["units"])}
    if action.startswith("etcd:") and "etcd" in after:
        require("etcd" not in before and after["etcd"]["marked"] is False, DRIFT)
        expected["etcd"] = after["etcd"]
    if action == "marker":
        require(not before["etcd"]["marked"], DRIFT)
        expected["etcd"] = dict(before["etcd"], marked=True)
    elif action != "gateway-plan":
        require(action not in before["units"], DRIFT)
        expected["units"][action] = after["units"][action]
        if action == "caddy":
            for key in ("listeners", "destinations", "upstreams"):
                expected[key] = after[key]
    matches(after, expected, DRIFT)


def recovery_step(spec, action, prior, observed, recovery, bound):
    """Only proven absence permits a new effect. Confirmed effects are read-only."""
    if not recovery:
        matches(observed, prior, DRIFT)
        return action, {}
    effect = "UNCERTAIN"
    if canonical(observed) == canonical(prior) and action != "gateway-plan":
        if "confirmedSha256" not in recovery:
            effect = "ABSENT"
    else:
        transition(prior, observed, action)
        if "confirmedSha256" not in recovery or digest(observed) == recovery["confirmedSha256"]:
            effect = "CONFIRMED"
    require(effect != "UNCERTAIN", RECONCILE)
    details = dict(recovery, effect=effect)
    if effect == "ABSENT" and action in spec["units"]:
        expected = digest(binding(spec, action, recovery["resume_plan"]))
        require(bound == expected or (bound is None and not recovery.get("bindingRequired")), RECONCILE)
        details["bindingSha256"] = bound
    else:
        require(bound is None, RECONCILE)
    return ("retry:" if effect == "ABSENT" else "reconcile:") + action, details


def proposal(pins, spec, before, action, attempt, previous, recovery):
    doc = {"contract": "ouf.site-ingress-plan.v1", **pins, "status": "PLANNED", "phase": "plan",
           "action": action, "factsSha256": digest(before), "before": before, **recovery}
    if action.removeprefix("reconcile:") == "gateway-plan":
        require(before["upstreams"] and before["etcd"]["marked"], SCOPE)
        doc["internalRoutes"] = spec["release"]["candidates"]
        doc["gatewayRequest"] = spec["release"]["request"]
    return bootstrap.bind_attempt(doc, attempt, previous)


def reviewed(journal, plan, used):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(review, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(review)), REVIEW)
    return review


def receipt(intent, observed, probes, finished, duration, uncertain):
    plan = intent["plan"]
    return {**{k: v for k, v in plan.items() if k != "before"},
            **{k: intent["review"][k] for k in ("runId", "runAttempt", "jobId", "reviewRef")},
            "contract": "ouf.install-receipt.v1", "phase": "apply",
            "status": "UNCERTAIN" if uncertain else "ISOLATED",
            "reasonCode": RECONCILE if uncertain else "INGRESS_PUBLIC_CLOSED",
            "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": duration,
            "intentSha256": digest(intent), "readbackSha256": digest(observed),
            "resources": observed, "probes": probes, "migrations": []}


def paths(root, journal, index):
    name = f"site-ingress-{index:08d}"
    return (journal / (name + ".intent.json"), journal / (name + ".result.json"),
            root.with_name(root.name + "-" + name + ".closed.json"))


def history(root, journal, pins, spec, used, resume, pending=None):
    files = set(journal.glob("site-ingress-*")) | set(root.parent.glob(root.name + "-site-ingress-*"))
    done, recovery, previous, last = [], {}, None, None
    state = {"public": False, "units": {}}
    origins = {}
    attempt = 1

    def take(path):
        require(path in files, RECONCILE)
        files.remove(path)
        return promotion.record(path, RECONCILE)

    while files:
        start, end, seal = paths(root, journal, attempt)
        intent = take(start)
        if pending and not files:
            matches(intent, pending, RECONCILE)
            pending = None
            break
        require(set(intent) == {"plan", "review", "startedAt"} and len(done) < len(spec["sequence"]), RECONCILE)
        action = spec["sequence"][len(done)]
        before = intent["plan"]["before"]
        operation, details = recovery_step(spec, action, state, before, recovery,
                                           intent["plan"].get("bindingSha256"))
        proposed = proposal(pins, spec, before, operation, attempt, previous, details)
        matches(intent["plan"], proposed, RECONCILE)
        if not recovery and action in spec["units"]:
            origins[action] = proposed["planSha256"]
        approval = reviewed(journal, proposed, used)
        matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        result = take(end) if end in files else None
        uncertain = not result or result["status"] == "UNCERTAIN"
        if result is not None:
            matches(take(seal), bootstrap.closure(attempt, digest(result)), RECONCILE)
            elapsed, finished = result["durationMs"], result["finishedAt"]
            require(type(elapsed) is int and elapsed >= 0 and bootstrap.utc_timestamp(finished) >= started, RECONCILE)
            observed = result["resources"]
            probes = []
            if uncertain:
                matches(observed, before, RECONCILE)
            else:
                duration = result["probes"][0]["durationMs"]
                require(type(duration) is int and duration >= 0, RECONCILE)
                probes = [{"name": "private-ingress-readback", "status": "VERIFIED", "durationMs": duration}]
                transition(state, observed, action)
                if action in spec["units"]:
                    row = observed["units"][action]
                    require(row["planSha256"] == origins[action] and row["bindingSha256"] ==
                            digest(binding(spec, action, origins[action])), RECONCILE)
                if details.get("effect") == "CONFIRMED":
                    matches(observed, before, DRIFT)
                state = observed
            matches(result, receipt(intent, observed, probes, finished, elapsed, uncertain), RECONCILE)
            previous = digest(result)
        if uncertain:
            recovery = {"resume_plan": recovery.get("resume_plan", proposed["planSha256"]),
                        "previousIntentSha256": digest(intent)}
            if details.get("effect") == "CONFIRMED":
                recovery["confirmedSha256"] = digest(before)
            if details.get("bindingSha256"):
                recovery["bindingRequired"] = True
        else:
            done.append(action)
            last, recovery = result, {}
        attempt += 1
    require(pending is None and (resume == recovery.get("resume_plan") or
            (not recovery and last and resume == last.get("resume_plan"))), RECONCILE)
    return done, state, attempt, recovery, previous, last, origins


def execute(inst, args, source, cfg, book, native):
    journal = Path(cfg["paths"]["journal"])
    bootstrap.private_dir(journal, 0)

    def inspect(pending=None, after=False):
        pins, used, spec, runtime, keys, recheck, live = foundation(inst, args, source, cfg, book, native)
        done, prior, attempt, recovery, previous, last, origins = history(
            inst.ROOT, journal, pins, spec, used, args.resume_plan_sha256, pending)
        sequence = spec["sequence"]
        action = sequence[len(done)] if len(done) < len(sequence) else None
        if after and not recovery and action in spec["units"]:
            origins[action] = pending["plan"]["planSha256"]
        state, probes, bound = observe(journal, spec, runtime, keys, done + ([action] if after else []),
                                       origins, live, action if recovery and not after else None)
        recheck()
        if action is None:
            matches(state, prior, DRIFT)
            return None, last, runtime, state, probes, used, spec, recheck
        before = state
        if after:
            transition(prior, state, action)
            before = pending["plan"]["before"]
            bound = pending["plan"].get("bindingSha256")
            if pending["plan"].get("effect") == "CONFIRMED":
                matches(state, before, DRIFT)
        operation, details = recovery_step(spec, action, prior, before, recovery, bound)
        plan = proposal(pins, spec, before, operation, attempt, previous, details)
        return plan, last, runtime, state, probes, used, spec, recheck

    plan, last, _, state, _, used, spec, _ = inspect()
    retry = args.mode == "apply" and last and args.plan_sha256 == last["planSha256"]
    if not plan or (retry and "resume_plan" not in plan):
        require(args.mode == "plan" or retry, DRIFT)
        return {"status": "UNCHANGED", "planSha256": last["planSha256"],
                "previousReceiptSha256": digest(last), "readbackSha256": digest(state), "public": False}
    require(not args.resume_plan_sha256 or "resume_plan" in plan, RECONCILE)
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)
    attempt = plan["attempt"]
    start, end, seal = paths(inst.ROOT, journal, attempt)

    def verify(pending=None, after=False):
        fresh, _, client, observed, probes, seen, _, recheck = inspect(pending, after)
        matches(fresh, plan, DRIFT)
        matches(reviewed(journal, plan, seen), review, REVIEW)
        def guard():
            recheck()
            matches(reviewed(journal, plan, seen), review, REVIEW)
            matches(promotion.record(start, RECONCILE), pending, RECONCILE)

        return client, observed, probes, guard

    verify()
    clock = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}
    bootstrap.append_record(inst, start, intent)
    try:
        runtime, _, _, guard = verify(intent)
        action = plan["action"].removeprefix("retry:")
        if action == "marker":
            runtime.etcd.mark(state["etcd"]["clusterId"], guard)
        elif action in spec["units"]:
            # The installation adapter consumes only the sealed, private binding.
            origin = plan.get("resume_plan", plan["planSha256"])
            path = binding_path(journal, action)
            document = binding(spec, action, origin)
            if not plan.get("bindingSha256"):
                bootstrap.append_record(inst, path, document)
            guard()
            matches(promotion.record(path, CUSTODY), document, CUSTODY)
            runtime.prepare(action, origin)
        _, observed, probes, _ = verify(intent, True)
        uncertain = False
    except Exception:
        observed, probes, uncertain = state, [], True
    finished = datetime.now(timezone.utc)
    require(finished >= started, RECONCILE)
    result = receipt(intent, observed, probes, finished.isoformat(),
                     (time.monotonic_ns() - clock) // 1_000_000, uncertain)
    bootstrap.append_record(inst, end, result)
    bootstrap.root_tree(seal.parent)
    closure = bootstrap.closure(attempt, digest(result))
    pki.write_file(seal, canonical(closure))
    inst.sync_dir(seal.parent)
    matches(promotion.record(seal, RECONCILE), closure, RECONCILE)
    require(not uncertain, RECONCILE, "$.paths.journal")
    return result


def run(inst, args, source, cfg):
    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob", cfg["deployCommit"] + ":tools/" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        with networks.dependencies(inst, cfg), publisher(blob) as native, pki.renewal(
                inst.REPO / "tools/cert_autorenew", lambda name: blob("cert_autorenew/" + name)) as book:
            iam_owner.load(blob)
            result = execute(inst, args, source, cfg, book, native)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(SCOPE, "$.modules.*") from None
    print(canonical(result).decode())
