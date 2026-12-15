"""Step 13. Host-local SeaweedFS provisioning and confined, signed S3 probes."""
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
from ipaddress import ip_address
from pathlib import Path, PurePosixPath
import re
import socket
import ssl
import stat
import subprocess
import time
from types import SimpleNamespace
from urllib.parse import urlsplit
from xml.etree import ElementTree

if __name__ != "a2_site_seaweedfs":
    from . import site_pki as pki

networks, promotion, bootstrap = pki.networks, pki.promotion, pki.bootstrap
require, canonical, digest = bootstrap.require, bootstrap.canonical, promotion.digest
OP = "site-seaweedfs"
SCOPE = "S3_SCOPE"
CUSTODY = "S3_CUSTODY"
DRIFT = "S3_PLAN_DRIFT"
CONFLICT = "S3_FOREIGN_RESOURCE"
PROBE = "S3_PROOF_REQUIRED"
REVIEW = "S3_REVIEW_REQUIRED"
REVIEW_CONTRACT = "ouf.site-seaweedfs-review.v1"
RECONCILE = "S3_RECONCILIATION_REQUIRED"
ABSENT = {"status": "ABSENT"}


def fingerprint(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def one(items, field):
    values = list(items)
    require(len(values) == 1, SCOPE, field)
    return values[0]


def probe_key(host, profile, key):
    return "ouf-install-probe/" + digest([OP, host, profile, key])


def desired(site, host, policy):
    """Compile the local role assignments after the pinned 03/10/11 validators."""
    modules, storage = site["modules"], site["storage"]
    active = {i: m for i, m in modules.items() if m["enabled"]}
    version = site["release"]["versions"].get("seaweedfs", "")
    require("seaweedfs" in site["hosts"][host]["roles"]
            and re.fullmatch("sha256:[a-f0-9]{64}", version), SCOPE, "$.release.versions.seaweedfs")
    roles = policy["volumeIds"]
    require(set(roles) == {"master", "filer", "volume"} and len(set(roles.values())) == 3,
            SCOPE, "$.storage.volumes")
    volumes = {}
    for role, key in sorted(roles.items()):
        vol = storage["volumes"][key]
        require(vol["hostId"] == host and vol["uid"] > 0 and vol["mode"] == "0700"
                and not any(b.get("volumeId") == key for m in modules.values() for b in m["binds"]),
                CUSTODY, "$.storage.volumes.*")
        volumes[role] = {"volumeId": key, **vol}
    require(len({(v["uid"], v["gid"]) for v in volumes.values()}) == 1, CUSTODY)

    endpoints = site["endpoints"]
    endpoint_id = policy["endpointId"]
    endpoint = endpoints[endpoint_id]
    origin = urlsplit(endpoint["internalOrigin"])
    require(endpoint["hostId"] == host and origin.scheme == "https" and endpoint["path"] == "/"
            and "publicOrigin" not in endpoint and not ip_address(endpoint["listenAddress"]).is_unspecified
            and endpoint["caRef"] == site["pki"]["caRef"]
            and not any(m["endpointIds"]["listen"] == endpoint_id for m in active.values()),
            SCOPE, "$.endpoints.*")
    selected = {k: v for k, v in storage["s3"].items() if v["endpointId"] == endpoint_id}
    require(selected and set(selected) == set(policy["policies"]) == set(policy["caTargets"])
            and len({c["region"] for c in selected.values()}) == 1, SCOPE, "$.storage.s3")
    clients, staging, dependencies = {}, {}, {}
    secrets = [row["secretRef"] for row in storage["s3"].values()]
    reserved = {row.get(k) for group in (storage["databases"], site["iam"]["clients"])
                for row in group.values() for k in ("secretRef", "migrationSecretRef")}
    require(len(set(secrets)) == len(secrets) and reserved.isdisjoint(secrets), CUSTODY)
    for mod in modules.values():
        if mod["module"] == "onboarding":
            require("s3Id" not in mod and not any(b.get("secretRef") in secrets for b in mod["binds"]),
                    CUSTODY, "$.modules.*.binds")
    for key, row in sorted(selected.items()):
        bucket = row["bucket"]
        require(re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket)
                and re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", row["region"]), SCOPE, "$.storage.s3.*")
        instance, bind = one(((i, b) for i, m in modules.items() for b in m["binds"]
                              if b.get("secretRef") == row["secretRef"]), "$.modules.*.binds")
        require(instance in active, SCOPE, "$.modules.*.enabled")
        client = active[instance]
        service = client["module"]
        tenant = one(client["tenantIds"], "$.modules.*.tenantIds")
        require(service in ("udp", "gateway") and client["hostId"] == host and bind["mode"] == "ro"
                and instance not in dependencies and client["uid"] > 0, CUSTODY, "$.modules.*.binds")
        users = [i for i, m in active.items() if m.get("s3Id") == key]
        require(users == ([instance] if service == "udp" else []), SCOPE)
        actions = ["GetObject", "PutObject"]
        if service == "udp":
            actions.append("ListBucket")
        else:
            staging[client["endpointIds"]["listen"]] = (instance, tenant)
        grant = {"instanceId": instance, "tenantId": tenant, "actions": sorted(actions),
                 "deleteOnly": probe_key(host, digest(site), key)}
        promotion.matches(policy["policies"][key], grant, SCOPE)
        destination = policy["caTargets"][key]
        target = networks.frame_spec.path(destination)
        require(networks.frame_spec.disjoint(target, [PurePosixPath(b["target"]) for b in client["binds"]]),
                CUSTODY)
        clients[key] = {**row, "service": service, "policy": grant, "container": client["container"],
                        "owner": [client["uid"], client["gid"]], "target": bind["target"],
                        "caTarget": destination}
        if not row["pathStyle"]:
            name = bucket + "." + origin.hostname
            require(name in site["pki"]["certificates"][endpoint_id]["sans"], SCOPE, "$.pki.certificates.*")
        dependencies[instance] = {"step": "16" if service == "udp" else "20", "s3Id": key,
                                  "credentialsFile": bind["target"], "caRef": endpoint["caRef"],
                                  "caFile": destination}
        if service == "udp":
            dependencies[instance]["env"] = {
                "OUF_UDP_S3_ENDPOINT": endpoint["internalOrigin"] + endpoint["path"],
                "OUF_UDP_S3_BUCKET": bucket, "OUF_UDP_S3_REGION": row["region"],
                "OUF_UDP_S3_PATH_STYLE": row["pathStyle"], "OUF_UDP_TENANT_ID": tenant,
                "OUF_UDP_S3_CREDENTIALS_FILE": bind["target"], "OUF_UDP_S3_CA_FILE": destination}
    require(staging and any(c["service"] == "udp" for c in clients.values()), SCOPE)
    routes = set()
    for i, mod in active.items():
        if mod["module"] != "onboarding":
            continue
        route = endpoints[mod["endpointIds"]["staging"]]
        listeners = [k for k in staging if endpoints[k]["internalOrigin"] == route["internalOrigin"]]
        if not listeners:
            continue
        listener = one(listeners, "$.modules.*.endpointIds.staging")
        gateway, tenant = staging[listener]
        settings = mod["settings"]
        prefix = "ouf.onboarding.object-store."
        token = settings[prefix + "token-file"]
        bind = one((b for b in mod["binds"] if b["target"] == token), "$.modules.*.binds")
        require(route["internalOrigin"].startswith("https://") and route.get("hostId") == host
                and route["caRef"] == endpoint["caRef"] and route["path"] != "/"
                and mod["tenantIds"] == [tenant] and gateway in mod["dependsOn"]
                and bind["mode"] == "ro" and "secretRef" in bind, CUSTODY)
        routes.add(listener)
        dependencies[i] = {"step": "18", "gateway": gateway, "caRef": route["caRef"],
                           prefix + "gateway-base-url": route["internalOrigin"] + route["path"],
                           prefix + "read-path": settings[prefix + "read-path"], prefix + "token-file": token}
    require(routes == set(staging), SCOPE, "$.modules.*.endpointIds.staging")
    return {"installationId": site["site"]["installationId"], "hostId": host, "version": version,
            "endpointId": endpoint_id, "endpoint": endpoint, "volumes": volumes, "clients": clients,
            "dependencies": dependencies, "timeoutSeconds": site["release"]["timeoutSeconds"]}


def sign(method, path, headers, session, region):
    names = sorted(headers)
    signed = ";".join(names)
    fields = "".join(f"{h}:{headers[h]}\n" for h in names)
    request = "\n".join((method, path, "", fields, signed, headers["x-amz-content-sha256"]))
    stamp = headers["x-amz-date"]
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    algorithm = "AWS4-HMAC-SHA256"
    message = "\n".join((algorithm, stamp, scope, bootstrap.sha(request.encode())))
    key = ("AWS4" + session["secretAccessKey"]).encode()
    for part in scope.split("/"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.digest(key, message.encode(), "sha256").hex()
    return (f"{algorithm} Credential={session['accessKeyId']}/{scope},"
            f"SignedHeaders={signed},Signature={signature}")


class S3:
    """One bounded request, no redirect, fallback, proxy, ambient trust or retry."""
    def __init__(self, spec, ca, leaf, sessions):
        self.spec, self.ca, self.leaf, self.sessions = spec, ca, leaf, sessions

    def request(self, actor, target, method, key="", body=b"", extra=None):
        ep = self.spec["endpoint"]
        client, session = self.spec["clients"][target], self.sessions[actor]
        name = urlsplit(ep["internalOrigin"]).hostname
        port, bucket = ep["listenPort"], client["bucket"]
        path = "/" + key
        if client["pathStyle"]:
            path = "/" + bucket + (path if key else "")
        else:
            name = bucket + "." + name
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.hostname_checks_common_name = False
        context.load_verify_locations(cafile=str(self.ca))
        with socket.create_connection((ep["listenAddress"], port), self.spec["timeoutSeconds"]) as raw:
            with context.wrap_socket(raw, server_hostname=name) as peer:
                require(bootstrap.sha(peer.getpeercert(binary_form=True)) == self.leaf, PROBE)
                stamp = datetime.now(timezone.utc)
                require(stamp < bootstrap.utc_timestamp(session["expiresAt"]), CUSTODY)
                headers = {"host": f"{name}:{port}", "x-amz-date": stamp.strftime("%Y%m%dT%H%M%SZ"),
                           "x-amz-security-token": session["sessionToken"],
                           "x-amz-content-sha256": bootstrap.sha(body), **(extra or {})}
                headers["authorization"] = sign(method, path, headers, session, client["region"])
                connection = http.client.HTTPConnection(name, port)
                connection.sock = peer
                connection.request(method, path, body=body, headers=headers)
                with connection.getresponse() as response:
                    data = response.read(65537)
                    require(len(data) <= 65536 and response.length in (0, None), PROBE)
                    fields = {}
                    for header, value in response.getheaders():
                        field = header.lower()
                        if field in ("etag", "x-amz-bucket-region") or field.startswith("x-amz-meta-"):
                            require(field not in fields, PROBE)
                            fields[field] = value
                    return response.status, fields, data


def error_code(data):
    require(b"<!" not in data, PROBE)
    error = ElementTree.fromstring(data)
    require(error.tag == "Error" and len(error.findall("Code")) == 1, PROBE)
    return error.findtext("Code")


def sample(pins, key):
    owner = digest([OP, pins, key])
    body = ("ouf-install-probe-" + owner).encode()
    path = probe_key(pins["hostId"], pins["profileSha256"], key)
    return path, body, {"x-amz-meta-ouf-probe": owner, "x-amz-meta-sha256": bootstrap.sha(body)}


def read_sample(api, pins, key):
    path, body, meta = sample(pins, key)
    status, headers, data = api.request(key, key, "GET", path)
    if status == 404 and error_code(data) == "NoSuchKey":
        return ABSENT
    require(status == 200 and data == body and
            {k: v for k, v in headers.items() if k.startswith("x-amz-meta-")} == meta
            and re.fullmatch('"[a-fA-F0-9]{32,64}"', headers.get("etag", "")), CONFLICT)
    return {"status": "OWNED", "etag": headers["etag"], "sha256": bootstrap.sha(data),
            "metadataSha256": digest(meta)}


def sessions(spec, base):
    facts, private = {}, {}
    bootstrap.private_dir(base, 0)
    for key, client in spec["clients"].items():
        path = base / (digest(client["secretRef"]) + ".properties")
        identity = pki.metadata(path, 0o400, client["owner"])
        raw = path.read_bytes()
        rows = [line.partition("=") for line in raw.decode("ascii").replace("\r\n", "\n").removesuffix("\n").split("\n")]
        values = {k: v for k, sep, v in rows if sep == "=" and re.fullmatch(r"[!-~]+", v) and "\\" not in v}
        require(len(values) == len(rows) and set(values) == {
            "accessKeyId", "secretAccessKey", "sessionToken", "expiresAt"}
            and re.fullmatch("[A-Za-z0-9_-]+", values["accessKeyId"])
            and bootstrap.utc_timestamp(values["expiresAt"]) > datetime.now(timezone.utc), CUSTODY)
        facts[key] = {"file": identity, "sha256": bootstrap.sha(raw), "expiresAt": values["expiresAt"]}
        private[key] = values
    for field in ("accessKeyId", "secretAccessKey", "sessionToken"):
        require(len({r[field] for r in private.values()}) == len(private), CUSTODY)
    return facts, private


class Local:
    """The custodian owns the native service, S3 admin and exclusive provisioning lease."""
    def __init__(self, journal, spec, root, ca, leaf):
        self.socket = journal / "a2-seaweedfs.sock"
        self.spec = spec
        self.inputs, private = sessions(spec, root)
        self.inputs["socket"] = pki.metadata(self.socket, 0o600, kind=stat.S_ISSOCK)
        self.api = S3(spec, ca, leaf, private)

    def control(self, action, pins, intent=None, expected=None):
        # Same bounded AF_UNIX exchange and root peer checks as the PKI custodian.
        request = {"contract": "ouf.site-seaweedfs-control.v1", "action": action,
                   "pins": pins, "spec": self.spec}
        if intent is not None:
            request.update(intentSha256=digest(intent), planSha256=intent["plan"]["planSha256"],
                           ifStateSha256=digest(expected))
        reply = bootstrap.decode(pki.issuer(self.socket, request))
        require(set(reply) == {"requestSha256", "state"} and reply["requestSha256"] == digest(request),
                RECONCILE)
        return reply["state"]


def authorize(inst, args, source, cfg, book):
    host = cfg["hostId"]
    require(args.operation == OP and args.target_id == host and args.mode in ("plan", "apply")
            and promotion.RESERVED[OP] == ("13", "s3", ("networks", "pki"), ("plan", "apply")), SCOPE)
    prior = SimpleNamespace(**{**vars(args), "operation": pki.OP, "mode": "plan"})
    journal, tls_pins, grant, tls_spec, used = pki.authorize(inst, prior, source, cfg)
    material = pki.Material(inst, journal, tls_spec, grant, book)
    tls_inputs = material.inputs("inspect")
    tls = material.read()
    phase, _, _, recovery, closed = pki.history(inst.ROOT, journal, tls_pins, tls_spec, tls, used, None)
    # First boot publishes 11's files before any service can answer its listener checks.
    require(phase in ("verify", "ready") and not recovery and tls["location"] == "installed"
            and closed and closed["status"] in ("ISOLATED", "READY"), CUSTODY)
    publication = [promotion.record(path, CUSTODY) for path in journal.glob("site-pki-*.result.json")]
    installed = one((r for r in publication if r["action"].endswith("install")
                     and r["status"] == "ISOLATED"), "$.pki")
    require(installed["readbackSha256"] == digest(tls), CUSTODY)
    site = promotion.record(journal / "a2-site.json", DRIFT)
    ci = promotion.record(journal / "a2-site-ci.json", DRIFT)
    require(digest(site) == cfg["profileSha256"] and digest(ci) == cfg["manifestSha256"], DRIFT)
    scope = {"operation": OP, "targetId": host}
    path = journal / f"a2-mandate-{digest(scope)}.json"
    policy = promotion.record(path, promotion.MANDATE)
    identity = promotion.identity(cfg, site, host)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, **scope, "phase": "apply", "seedReceiptSha256": grant["seedReceiptSha256"],
                "networksReceiptSha256": grant["networksReceiptSha256"], "pkiReceiptSha256": digest(installed),
                **{k: policy[k] for k in ("validFrom", "validUntil", "endpointId", "policies",
                                          "volumeIds", "sessionRoot", "caTargets")}}
    promotion.matches(policy, expected, promotion.MANDATE)
    spec = desired(site, host, policy)
    endpoint = spec["endpointId"]
    server = tls["resources"]["server:" + endpoint]
    require(server["caSha256"] == grant["caSha256"] and fingerprint(server["leafSha256"])
            and grant["owners"][endpoint] == [spec["volumes"]["volume"][k] for k in ("uid", "gid")],
            CUSTODY)
    roots = site["hosts"][host]["paths"]["bindRoots"]
    root = policy["sessionRoot"]
    require(root in roots and root != grant["bindRoot"], CUSTODY)
    tree = networks.resolved(root, policy=CUSTODY)
    net = networks.desired(site, ci, host)
    require(all(tree not in PurePosixPath(v["path"]).parents for v in net["volumes"].values()), CUSTODY)
    prior.operation = networks.OP
    _, _, _, socket_path, net_pins, _, _ = networks.authorize(inst, cfg, source, prior)
    engine = networks.Linux(socket_path)
    live = engine.inventory()
    require(tls_pins["networkInputsSha256"] == digest([net_pins, live["socket"]]), DRIFT)
    previous = promotion.record(sorted(journal.glob("site-networks-*.result.json"))[-1], DRIFT)
    require(digest(previous) == grant["networksReceiptSha256"], DRIFT)
    # Native service owns dedicated directories. No Docker writer may share them.
    subset = {"volumes": {k: net["volumes"][k] for k in policy["volumeIds"].values()}}
    observed = {}
    require(not networks.storage_facts(subset, live, engine, observed), DRIFT)
    promotion.matches(observed, {k: previous["resources"][k] for k in observed}, DRIFT)
    files = {str(tree / (digest(c["secretRef"]) + ".properties")): c for c in spec["clients"].values()}
    bindings = {}
    for session_path, client in files.items():
        instance = client["policy"]["instanceId"]
        ca_path = pki.folder(PurePosixPath(grant["bindRoot"]) / "pki", "client", instance) / "ca.pem"
        require(instance in tls_spec["clients"], CUSTODY)
        mounts = {session_path: client["target"], str(ca_path): client["caTarget"]}
        bindings[client["container"]] = mounts
        spec["dependencies"][instance]["binds"] = [
            {"source": src, "target": target, "mode": "ro"} for src, target in sorted(mounts.items())]
    readonly = set()
    for doc in live["containers"]:
        allowed = bindings.get(doc["name"], {})
        mounted = set()
        for mount in doc["mounts"]:
            src = mount.get("Source")
            if src in files or src in allowed or mount.get("Destination") in allowed.values():
                require(src in allowed and src not in mounted and mount["Destination"] == allowed[src]
                        and mount["Type"] == "bind" and mount["RW"] is False, CUSTODY)
                mounted.add(src)
                readonly.add((doc["name"], src))
        require(mounted == set(allowed), CUSTODY)
    protected = engine.tree_identities(tree)
    networks.check_mounts(live, engine, [tree], protected, protected, readonly=readonly, denial=CUSTODY)
    spec.update(sessionRoot=root, pkiRoot=grant["bindRoot"], leafSha256=server["leafSha256"],
                caSha256=server["caSha256"], storageSha256=digest(observed))
    adapter = Local(journal, spec, Path(root), journal / "a2-pki-ca.pem", server["leafSha256"])
    pins = {**identity, **scope, "step": "13", "seedRef": cfg["seedRef"], "configSha256": digest(cfg),
            "mandateSha256": digest(policy), "desiredSha256": digest(spec),
            "pkiReceiptSha256": digest(installed), "networksReceiptSha256": digest(previous),
            "inputsSha256": digest([tls_pins, tls_inputs, adapter.inputs, live["socket"]])}
    promotion.matches(promotion.record(path, promotion.MANDATE), policy, promotion.MANDATE)
    promotion.current(policy, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))
    return journal, pins, spec, used, adapter


def claim(spec, key):
    client = spec["clients"][key]
    return digest([spec["installationId"], spec["hostId"], spec["endpointId"], key, client])


def control_state(spec, state):
    """No implicit absence. Check ownership before any data request or new creation."""
    require(set(state) == {"runtime", "buckets"} and state["buckets"].keys() == spec["clients"].keys(),
            CONFLICT)
    runtime = state["runtime"]
    if runtime != ABSENT:
        require(fingerprint(runtime["id"]) and fingerprint(runtime["createdBy"]), CONFLICT)
        promotion.matches(runtime, {"status": "RUNNING", "version": spec["version"],
                                    "configSha256": digest(spec), "id": runtime["id"],
                                    "createdBy": runtime["createdBy"]}, CONFLICT)
    seen = set()
    for key, row in state["buckets"].items():
        if row == ABSENT:
            continue
        require(runtime != ABSENT and fingerprint(row["id"]) and row["id"] not in seen
                and fingerprint(row["createdBy"]), CONFLICT)
        seen.add(row["id"])
        policy = row["policy"]
        if policy != ABSENT:
            require(fingerprint(policy["createdBy"]), CONFLICT)
            promotion.matches(policy, {"grant": spec["clients"][key]["policy"],
                                       "createdBy": policy["createdBy"]}, CONFLICT)
        promotion.matches(row, {"status": "OWNED", "id": row["id"], "claimSha256": claim(spec, key),
                                "policy": policy, "createdBy": row["createdBy"]}, CONFLICT)


def observe(adapter, spec, pins):
    state = adapter.control(["inspect"], pins)
    control_state(spec, state)
    objects = {}
    for key, row in sorted(state["buckets"].items()):
        if row == ABSENT or row["policy"] == ABSENT:
            continue
        if spec["clients"][key]["service"] == "udp":
            status, headers, _ = adapter.api.request(key, key, "HEAD")
            require(status == 200 and headers.get("x-amz-bucket-region") == spec["clients"][key]["region"],
                    PROBE)
        objects[key] = read_sample(adapter.api, pins, key)
    return {"control": state, "objects": objects}


def actions(state):
    control = state["control"]
    pending = [["start"]] if control["runtime"] == ABSENT else []
    for key, row in sorted(control["buckets"].items()):
        if row == ABSENT:
            pending.append(["create", key])
        if row == ABSENT or row["policy"] == ABSENT:
            pending.append(["policy", key])
    for key in sorted(control["buckets"]):
        pending.extend([["put", key], ["delete", key]])
    return pending


def check_transition(action, old, new, intent, spec):
    """Match exactly one authorized delta, including effects whose reply was lost."""
    op, *ids = action
    before, after = old["control"], new["control"]
    control_state(spec, after)
    objects = dict(old["objects"])
    control = {**before, "buckets": dict(before["buckets"])}
    if op == "start":
        require(before["runtime"] == ABSENT and after["runtime"].get("createdBy") == digest(intent), RECONCILE)
        control["runtime"] = after["runtime"]
    else:
        key, = ids
        bucket = after["buckets"][key]
        if op == "create":
            require(before["buckets"][key] == ABSENT and bucket.get("createdBy") == digest(intent)
                    and bucket["policy"] == ABSENT, RECONCILE)
            control["buckets"][key] = bucket
        elif op == "policy":
            require(before["buckets"][key]["policy"] == ABSENT
                    and bucket["policy"].get("createdBy") == digest(intent), RECONCILE)
            control["buckets"][key] = dict(before["buckets"][key], policy=bucket["policy"])
            objects[key] = ABSENT
        elif op == "put":
            require(objects[key] == ABSENT and new["objects"][key]["status"] == "OWNED", RECONCILE)
            objects[key] = new["objects"][key]
        else:
            require(op == "delete" and objects[key]["status"] == "OWNED", RECONCILE)
            objects[key] = ABSENT
    promotion.matches(new, {"control": control, "objects": objects}, RECONCILE)


def verify_object(api, spec, pins, key, expected):
    start = time.monotonic_ns()
    promotion.matches(read_sample(api, pins, key), expected, PROBE)
    path, body, meta = sample(pins, key)
    require(expected["status"] == "OWNED" and expected["sha256"] == bootstrap.sha(body)
            and expected["metadataSha256"] == digest(meta), PROBE)
    denied = sorted(set(spec["clients"]) - {key})
    require(denied, PROBE)
    for other in denied:
        status, _, data = api.request(other, key, "GET", path)
        require(status == 403 and error_code(data) == "AccessDenied", PROBE)
    return {"name": "s3-put-get-deny", "s3Id": key, "denied": denied, "status": "VERIFIED",
            "durationMs": (time.monotonic_ns() - start) // 1_000_000, "sha256": expected["sha256"],
            "metadataSha256": expected["metadataSha256"]}


def mutate(adapter, action, state, pins, intent):
    op, *ids = action
    if op in ("start", "create", "policy"):
        return adapter.control(action, pins, intent, state["control"])
    key, = ids
    path, body, meta = sample(pins, key)
    obj = state["objects"][key]
    if op == "put":
        require(obj == ABSENT, CONFLICT)
        status, _, _ = adapter.api.request(key, key, "PUT", path, body, {"if-none-match": "*", **meta})
        if status != 200:
            # Persist explicit rejection as a mismatched reply. Never adopt a collision as a lost PUT.
            return None
    else:
        require(op == "delete" and obj["status"] == "OWNED", CONFLICT)
        promotion.matches(read_sample(adapter.api, pins, key), obj, CONFLICT)
        status, _, _ = adapter.api.request(key, key, "DELETE", path, extra={"if-match": obj["etag"]})
        if status != 204:
            return None
    return state["control"]


def path_for(journal, attempt, kind):
    return journal / f"site-seaweedfs-{attempt:08d}.{kind}.json"


def seal_path(root, attempt):
    return root.with_name(f"{root.name}-site-seaweedfs-{attempt:08d}.closed.json")


def reviewed(journal, plan, used):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(review, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(review)), REVIEW)
    return review


def proposal(pins, state, pending, probes, attempt, previous, recovery):
    doc = {"contract": "ouf.site-seaweedfs-plan.v1", **pins, **recovery, "status": "PLANNED",
           "phase": "plan", "before": state, "pending": pending, "verified": probes,
           "factsSha256": digest([state, probes])}
    return bootstrap.bind_attempt(doc, attempt, previous)


def receipt(intent, spec, state, probes, status, finished, duration):
    plan = intent["plan"]
    result = {**{k: v for k, v in plan.items() if k not in ("before", "pending", "verified")},
              **{k: intent["review"][k] for k in ("reviewRef", "runId", "runAttempt", "jobId")},
              "contract": "ouf.install-receipt.v1", "phase": "apply", "status": status,
              "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": duration,
              "intentSha256": digest(intent), "readbackSha256": digest(state),
              "resources": state["control"], "probes": probes, "artifacts": [], "migrations": []}
    if status == "READY":
        require(len(probes) == len(spec["clients"]) and all(v == ABSENT for v in state["objects"].values())
                and state["objects"].keys() == spec["clients"].keys(), PROBE)
        result["dependencies"] = spec["dependencies"]
    else:
        result["reasonCode"] = RECONCILE
    return result


def history(root, journal, pins, spec, state, used, resume):
    """Replay the whole prefix. No marker means no dispatch, a marker needs its exact effect."""
    files = set(journal.glob(OP + "-*")) | set(root.parent.glob(root.name + "-" + OP + "-*"))
    previous, recovery, pending, probes, attempt = None, {}, None, [], 1
    expected = None

    def take(path):
        require(path in files, RECONCILE)
        files.remove(path)
        return promotion.record(path, RECONCILE)

    while files:
        intent = take(path_for(journal, attempt, "intent"))
        before = intent["plan"]["before"]
        if expected is None:
            control_state(spec, before["control"])
            require(all(o == ABSENT for o in before["objects"].values()), CONFLICT)
            pending = actions(before)
        else:
            promotion.matches(before, expected, RECONCILE)
        plan = proposal(pins, before, pending, probes, attempt, previous, recovery)
        promotion.matches(intent["plan"], plan, RECONCILE)
        review = reviewed(journal, plan, used)
        promotion.matches(intent, {"plan": plan, "review": review, "startedAt": intent["startedAt"]}, REVIEW)
        started = bootstrap.utc_timestamp(intent["startedAt"])
        used.update(promotion.review_keys(review))
        result_path = path_for(journal, attempt, "result")
        result = take(result_path) if result_path in files else None
        next_path = path_for(journal, attempt + 1, "intent")
        expected = promotion.record(next_path, RECONCILE)["plan"]["before"] if next_path in files else state
        current = before
        consumed = 0
        for i, action in enumerate(pending):
            marker_path = path_for(journal, attempt, f"effect-{i:08d}")
            if marker_path not in files:
                break
            marker = take(marker_path)
            record = {"intentSha256": digest(intent), "action": action, "before": current}
            if action[0] == "delete":
                key = action[1]
                obj, probe = current["objects"][key], marker["probe"]
                duration = probe["durationMs"]
                require(type(duration) is int and duration >= 0, PROBE)
                record["probe"] = {"name": "s3-put-get-deny", "s3Id": key, "status": "VERIFIED",
                                   "denied": sorted(set(spec["clients"]) - {key}), "durationMs": duration,
                                   "sha256": obj["sha256"], "metadataSha256": obj["metadataSha256"]}
                probes = [*probes, probe]
            promotion.matches(marker, record, RECONCILE)
            following = path_for(journal, attempt, f"effect-{i + 1:08d}")
            after = promotion.record(following, RECONCILE)["before"] if following in files else expected
            check_transition(action, current, after, intent, spec)
            returned = path_for(journal, attempt, f"returned-{i:08d}")
            if returned in files:
                promotion.matches(take(returned), {"markerSha256": digest(marker),
                                                   "stateSha256": digest(after["control"])}, RECONCILE)
            else:
                require(following not in files and (result is None or result["status"] == "UNCERTAIN"),
                        RECONCILE)
            current = after
            consumed += 1
        pending = pending[consumed:]
        promotion.matches(current, expected, RECONCILE)
        if result is not None:
            promotion.matches(take(seal_path(root, attempt)), bootstrap.closure(attempt, digest(result)), RECONCILE)
            duration, finished = result["durationMs"], result["finishedAt"]
            require(type(duration) is int and duration >= 0 and bootstrap.utc_timestamp(finished) >= started,
                    RECONCILE)
            if result["status"] == "READY":
                require(not pending and not files and resume in (None, plan.get("resume_plan")), RECONCILE)
                promotion.matches(result, receipt(intent, spec, expected, probes, "READY", finished, duration),
                                  RECONCILE)
                return None, result
            promotion.matches(result, receipt(intent, spec, before, [], "UNCERTAIN", finished, duration),
                              RECONCILE)
            previous = digest(result)
        recovery = {"resume_plan": recovery.get("resume_plan", plan["planSha256"]),
                    "previousIntentSha256": digest(intent)}
        attempt += 1
    require(resume == recovery.get("resume_plan"), RECONCILE)
    if pending is None:
        require(all(o == ABSENT for o in state["objects"].values()), CONFLICT)
        pending = actions(state)
    return proposal(pins, state, pending, probes, attempt, previous, recovery), None


def execute(inst, args, source, cfg, book):
    def authorized():
        return authorize(inst, args, source, cfg, book)

    journal, pins, spec, used, adapter = authorized()
    state = observe(adapter, spec, pins)
    plan, ready = history(inst.ROOT, journal, pins, spec, state, used, args.resume_plan_sha256)
    if ready:
        require(args.mode == "plan" or args.plan_sha256 == ready["planSha256"], DRIFT)
        promotion.matches(authorized()[1], pins, DRIFT)
        return {"status": "UNCHANGED", "planSha256": ready["planSha256"],
                "previousReceiptSha256": digest(ready), "readbackSha256": digest(state)}
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)
    attempt = plan["attempt"]

    def verify():
        _, current, _, predecessors, fresh = authorized()
        promotion.matches(current, pins, DRIFT)
        require(predecessors.isdisjoint(promotion.review_keys(review)), REVIEW)
        promotion.matches(observe(fresh, spec, pins), state, DRIFT)
        promotion.matches(reviewed(journal, plan, used), review, REVIEW)
        return fresh

    verify()
    clock = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}

    def append(kind, record):
        bootstrap.append_record(inst, path_for(journal, attempt, kind), record)

    def close(status, observed, probes):
        finished = datetime.now(timezone.utc)
        require(finished >= started, RECONCILE)
        result = receipt(intent, spec, observed, probes, status, finished.isoformat(),
                         (time.monotonic_ns() - clock) // 1_000_000)
        append("result", result)
        seal = seal_path(inst.ROOT, attempt)
        bootstrap.root_tree(seal.parent)
        record = bootstrap.closure(attempt, digest(result))
        pki.write_file(seal, canonical(record))
        inst.sync_dir(seal.parent)
        promotion.matches(promotion.record(seal, RECONCILE), record, RECONCILE)
        return result

    append("intent", intent)
    try:
        probes = list(plan["verified"])
        for i, action in enumerate(plan["pending"]):
            marker = {"intentSha256": digest(intent), "action": action, "before": state}
            if action[0] == "delete":
                key = action[1]
                marker["probe"] = verify_object(adapter.api, spec, pins, key, state["objects"][key])
                probes.append(marker["probe"])
            adapter = verify()
            append(f"effect-{i:08d}", marker)
            returned = mutate(adapter, action, state, pins, intent)
            append(f"returned-{i:08d}", {"markerSha256": digest(marker), "stateSha256": digest(returned)})
            after = observe(adapter, spec, pins)
            promotion.matches(returned, after["control"], RECONCILE)
            check_transition(action, state, after, intent, spec)
            state = after
        verify()
        _, final_pins, _, prior_reviews, _ = authorized()
        promotion.matches(final_pins, pins, DRIFT)
        resumed, _ = history(inst.ROOT, journal, pins, spec, state, prior_reviews,
                             plan.get("resume_plan", plan["planSha256"]))
        require(not resumed["pending"], RECONCILE)
        promotion.matches(resumed["verified"], probes, PROBE)
    except Exception:
        close("UNCERTAIN", plan["before"], [])
        raise bootstrap.Invalid(RECONCILE, "$.paths.journal") from None
    return close("READY", state, probes)


def run(inst, args, source, cfg):
    code = inst.REPO / "tools/cert_autorenew"

    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob",
             cfg["deployCommit"] + ":tools/cert_autorenew/" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        with networks.dependencies(inst, cfg), pki.renewal(code, blob) as book:
            result = execute(inst, args, source, cfg, book)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(PROBE, "$.storage.s3") from None
    print(canonical(result).decode())
