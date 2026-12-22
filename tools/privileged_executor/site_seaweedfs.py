"""Step 13. Host-local SeaweedFS provisioning and confined, signed S3 probes."""
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import select
import socket
import ssl
import stat
import struct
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
BODY_LIMIT = 64 * 1024 * 1024


def fingerprint(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def one(items, field):
    values = list(items)
    require(len(values) == 1, SCOPE, field)
    return values[0]


def probe_key(host, profile, key):
    return "ouf-install-probe/" + digest([OP, host, profile, key])


def desired(site, host, policy, gateways=None):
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
    require(len({c["bucket"] for c in clients.values()}) == len(clients), SCOPE)
    targets, _ = pki.listener_targets(site, active, gateways or {})
    routes = set()
    for i, mod in active.items():
        if mod["module"] != "onboarding":
            continue
        ref = mod["endpointIds"]["staging"]
        route = endpoints[ref]
        listener = targets.get(ref)
        if listener not in staging:
            continue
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


def sign(method, path, headers, session, region, query=""):
    names = sorted(headers)
    signed = ";".join(names)
    fields = "".join(f"{h}:{headers[h]}\n" for h in names)
    request = "\n".join((method, path, query, fields, signed, headers["x-amz-content-sha256"]))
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


def tls_peer(raw, name, ca, leaf):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.hostname_checks_common_name = False
    if isinstance(ca, bytes):
        context.load_verify_locations(cadata=ca.decode("ascii"))
    else:
        context.load_verify_locations(cafile=str(ca))
    peer = context.wrap_socket(raw, server_hostname=name)
    if bootstrap.sha(peer.getpeercert(binary_form=True)) != leaf:
        peer.close()
        raise bootstrap.Invalid(PROBE, "$.storage.s3")
    return peer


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
        with socket.create_connection((ep["listenAddress"], port), self.spec["timeoutSeconds"]) as raw:
            with tls_peer(raw, name, self.ca, self.leaf) as peer:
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
    owner = digest([OP, pins["profileSha256"], pins["hostId"], pins.get("desiredSha256"), key])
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


def native_policy(spec, key):
    """SeaweedFS IAM policyNames, never the coarse Write or List aliases."""
    client = spec["clients"][key]
    grant = client["policy"]
    arn = "arn:aws:s3:::" + client["bucket"]
    statements = []
    for action in grant["actions"] + ["DeleteObject"]:
        suffix = {"ListBucket": "", "GetObject": "/*", "PutObject": "/*",
                  "DeleteObject": "/" + grant["deleteOnly"]}[action]
        statements.append({"Effect": "Allow", "Action": ["s3:" + action], "Resource": [arn + suffix]})
    return {"name": claim(spec, key),
            "content": canonical({"Version": "2012-10-17", "Statement": statements}).decode()}


def static_key():
    return {"accessKeyId": secrets.token_hex(12), "secretAccessKey": secrets.token_hex(30)}


def backend_ports(address):
    # bind(0) can return a long sequence above 55535. Pick a dynamic port
    # with room for SeaweedFS's gRPC offset and probe both on loopback.
    first, offset = 49152, 10000
    ports = {}
    for role in ("master", "volume", "filer", "s3", "tls"):
        for _ in range(128):
            port = first + secrets.randbelow(65536 - offset - first)
            if any(abs(port - p) in (0, offset) for p in ports.values()):
                continue
            with socket.socket() as base, socket.socket() as grpc:
                try:
                    base.bind((address, port))
                    grpc.bind((address, port + offset))
                except OSError as exc:
                    if exc.errno in (errno.EADDRINUSE, errno.EACCES):
                        continue
                    raise
            ports[role] = port
            break
        require(role in ports, CUSTODY)
    return ports


class Weed:
    """Private, loopback-only backend. Only the session listener is exported."""
    def __init__(self, spec, work, binary, certificates):
        self.spec, self.work, self.binary = spec, work, binary
        ca, self.cert, self.key = certificates
        self.ca = ca.read_bytes()
        self.address = str(ip_address(socket.INADDR_LOOPBACK))
        self.admin = static_key()
        self.keys = {key: static_key() for key in spec["clients"]}
        self.process = None

    def configuration(self):
        def identity(name, secret, **rights):
            return {"name": name, "credentials": [{"accessKey": secret["accessKeyId"],
                                                   "secretKey": secret["secretAccessKey"]}], **rights}

        clients = self.spec["clients"]
        admin = identity("bootstrap", self.admin, actions=["Admin:" + c["bucket"] for c in clients.values()])
        identities, policies = [admin], []
        for key in sorted(clients):
            policy = native_policy(self.spec, key)
            policies.append(policy)
            identities.append(identity(policy["name"], self.keys[key], policyNames=[policy["name"]]))
        return canonical({"identities": identities, "policies": policies})

    def spawn(self, args):
        volume = self.spec["volumes"]["volume"]
        with self.binary.open("rb") as stream, self.cert.open("rb") as cert, self.key.open("rb") as key:
            require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == self.spec["version"],
                    CUSTODY)
            fd = stream.fileno()
            return subprocess.Popen(
                [f"/proc/self/fd/{fd}", *args, f"-s3.cert.file=/proc/self/fd/{cert.fileno()}",
                 f"-s3.key.file=/proc/self/fd/{key.fileno()}"],
                pass_fds=(fd, cert.fileno(), key.fileno()), cwd=self.work, user=volume["uid"],
                group=volume["gid"], extra_groups=[], umask=0o077,
                env={"PATH": "/usr/bin:/bin", "HOME": str(self.work)}, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def verify_config(self):
        require((self.work / "s3.json").read_bytes() == self.configuration(), CONFLICT)

    def start(self):
        """Allocate ports inside a fresh network namespace, including the gRPC offsets."""
        ports = backend_ports(self.address)
        self.port = ports.pop("tls")
        volumes = self.spec["volumes"]
        volume = volumes["volume"]
        config = self.work / "s3.json"
        filer = self.work / "filer.toml"
        data = self.configuration()
        if not config.exists():
            pki.write_file(config, data)
            os.chown(config, 0, volume["gid"])
            config.chmod(0o440)
            pki.write_file(filer, ('[leveldb2]\nenabled = true\ndir = ' +
                                   json.dumps(volumes["filer"]["path"]) + '\n').encode())
            filer.chmod(0o444)
        self.verify_config()
        args = ["server", "-ip=" + self.address, "-ip.bind=" + self.address,
                "-dir=" + volume["path"], "-master.dir=" + volumes["master"]["path"],
                "-filer", "-s3", "-s3.config=./s3.json", "-s3.port.iceberg=0", "-s3.port.lance=0",
                f"-s3.port.https={self.port}",
                *(f"-{k}.port={v}" for k, v in ports.items())]
        self.process = self.spawn(args)
        self.supervisor = os.getpid()
        deadline = time.monotonic() + self.spec["timeoutSeconds"]
        while time.monotonic() < deadline:
            require(self.process.poll() is None, CUSTODY)
            try:
                status, _, _ = self.request(None, next(iter(self.keys)), "HEAD")
                if status in (200, 404):
                    return
                require(status in (500, 502, 503, 504), PROBE)
            except ssl.SSLError:
                raise
            except (ConnectionRefusedError, ConnectionResetError, TimeoutError, http.client.RemoteDisconnected):
                pass
            time.sleep(0.1)
        raise bootstrap.Invalid(PROBE, "$.storage.s3")

    def request(self, actor, target, method, key="", body=b"", extra=None, query=""):
        if os.getpid() == self.supervisor:
            require(self.process.poll() is None, RECONCILE)
        client = self.spec["clients"][target]
        path = "/" + client["bucket"] + ("/" + key if key else "")
        name = urlsplit(self.spec["endpoint"]["internalOrigin"]).hostname
        headers = {"host": f"{name}:{self.port}", "x-amz-content-sha256": bootstrap.sha(body),
                   "x-amz-date": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), **(extra or {})}
        secret = self.admin if actor is None else self.keys[actor]
        headers["authorization"] = sign(method, path, headers, secret, client["region"], query)
        conn = http.client.HTTPConnection(name, self.port)
        try:
            with socket.create_connection((self.address, self.port), self.spec["timeoutSeconds"]) as raw:
                conn.sock = tls_peer(raw, name, self.ca, self.spec["leafSha256"])
            conn.request(method, path + ("?" + query if query else ""), body, headers)
            with conn.getresponse() as reply:
                fields = {k.lower(): v for k, v in reply.getheaders() if k.lower() in (
                    "etag", "content-type", "last-modified", "x-amz-bucket-region") or
                    k.lower().startswith("x-amz-meta-")}
                return reply.status, fields, reply.read()
        finally:
            conn.close()

    def exists(self, key):
        status, _, _ = self.request(None, key, "HEAD")
        require(status in (200, 404), PROBE)
        return status == 200


def initial_state(spec):
    return {"runtime": ABSENT, "buckets": dict.fromkeys(spec["clients"], ABSENT)}


class Custodian:
    """Single writer. No adoption of an existing bucket or replacement of a grant."""
    def __init__(self, spec, backend, persist):
        self.spec, self.backend, self.persist = spec, backend, persist
        self.state = initial_state(spec)

    def inspect(self):
        control_state(self.spec, self.state)
        if self.state["runtime"] != ABSENT:
            self.backend.verify_config()
            for key, row in self.state["buckets"].items():
                require(self.backend.exists(key) == (row != ABSENT), CONFLICT)
        return self.state

    def apply(self, action, owner, expected, authorize):
        before = self.inspect()
        require(digest(before) == expected and fingerprint(owner), DRIFT)
        buckets = dict(before["buckets"])
        after = dict(before, buckets=buckets)
        if action == ["start"]:
            require(before["runtime"] == ABSENT, CONFLICT)
            authorize()
            self.backend.start()
            after["runtime"] = {"status": "RUNNING", "version": self.spec["version"],
                                "configSha256": digest(self.spec), "id": secrets.token_hex(32),
                                "createdBy": owner}
        else:
            op, key = action
            require(before["runtime"] != ABSENT, CONFLICT)
            row = buckets[key]
            if op == "create":
                require(row == ABSENT, CONFLICT)
                authorize()
                require(self.backend.request(None, key, "PUT")[0] == 200 and self.backend.exists(key),
                        RECONCILE)
                buckets[key] = {"status": "OWNED", "id": secrets.token_hex(32), "createdBy": owner,
                                "claimSha256": claim(self.spec, key), "policy": ABSENT}
            else:
                require(op == "policy" and row != ABSENT and row["policy"] == ABSENT, CONFLICT)
                authorize()
                # Only this transition enables the session -> native principal binding.
                buckets[key] = dict(row, policy={"grant": self.spec["clients"][key]["policy"],
                                                 "createdBy": owner})
        control_state(self.spec, after)
        self.persist(action, after)
        self.state = after
        return self.inspect()


class SessionRequest(BaseHTTPRequestHandler):
    """Terminate temporary SigV4 sessions. Rebuild, never tunnel, the native request."""
    unread = 0

    def log_message(self, *args):
        pass

    def parse_request(self):
        valid = super().parse_request()
        self.unread = self.declared() if valid else BODY_LIMIT
        return valid

    def declared(self):
        """Bytes that may still follow the headers. An unclear length counts as the limit."""
        sizes = self.headers.get_all("Content-Length", [])
        if not sizes and "Transfer-Encoding" not in self.headers:
            return 0
        if len(sizes) != 1 or "Transfer-Encoding" in self.headers or not re.fullmatch("[0-9]{1,18}", sizes[0]):
            return BODY_LIMIT
        return min(int(sizes[0]), BODY_LIMIT)

    def finish(self):
        """Discard a refused body after the reply: closing on unread input resets the
        connection and can erase the reply. Bounded in memory, bytes and total time.
        """
        deadline = time.monotonic() + self.server[0]["timeoutSeconds"]
        try:
            while self.unread and (left := deadline - time.monotonic()) > 0:
                self.connection.settimeout(left)
                chunk = self.rfile.read1(min(self.unread, 65536))
                if not chunk:
                    break
                self.unread -= len(chunk)
        except (OSError, ValueError):
            pass  # The peer left or the time is over. The refusal was already sent.
        super().finish()

    def forward(self):
        spec, buckets, private, backend = self.server
        fields = {k.lower(): v for k, v in self.headers.items()}
        require(len(fields) == len(self.headers) and "transfer-encoding" not in fields, CUSTODY)
        name = urlsplit(spec["endpoint"]["internalOrigin"]).hostname
        port = spec["endpoint"]["listenPort"]
        path, _, query = self.path.partition("?")
        require(re.fullmatch(r"/[A-Za-z0-9._~/-]*", path) and "//" not in path
                and not {".", ".."}.intersection(path.split("/")), CUSTODY)
        if query:
            parts = query.split("&")
            require(self.command == "GET" and parts == sorted(parts)
                    and all(re.fullmatch(r"(?:list-type|prefix|delimiter|max-keys|continuation-token|"
                                         r"start-after|encoding-type)=[A-Za-z0-9._~%-]*", p)
                            for p in parts), CUSTODY)
        actor = one((k for k, s in private.items() if hmac.compare_digest(
            fields["x-amz-security-token"], s["sessionToken"])), "$.storage.s3")
        session = private[actor]
        client = spec["clients"][actor]
        grant = buckets[actor]["policy"]["grant"]
        now = datetime.now(timezone.utc)
        stamp = datetime.strptime(fields["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        require(now < bootstrap.utc_timestamp(session["expiresAt"]) and abs((now - stamp).total_seconds()) <= 300,
                CUSTODY)
        auth = fields["authorization"]
        signed = re.search(r"SignedHeaders=([a-z0-9;-]+),", auth)[1].split(";")
        require({"host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"} <= set(signed)
                and all(k in signed for k in fields if k.startswith("x-amz-") or k.startswith("if-")),
                CUSTODY)
        signature = sign(self.command, path, {k: fields[k] for k in signed}, session, client["region"], query)
        require(hmac.compare_digest(auth.replace(", ", ","), signature), CUSTODY)
        bucket = client["bucket"]
        if client["pathStyle"]:
            head, _, key = path[1:].partition("/")
            require(head == bucket, CUSTODY)
        else:
            name, key = bucket + "." + name, path[1:]
        require(fields["host"] in ({name, name + ":443"} if port == 443 else {f"{name}:{port}"}), CUSTODY)
        if key:
            op = {"GET": "GetObject", "HEAD": "GetObject", "PUT": "PutObject", "DELETE": "DeleteObject"}
            require(not query and (key == grant["deleteOnly"] if self.command == "DELETE"
                                   else op[self.command] in grant["actions"]), CUSTODY)
            if key == grant["deleteOnly"]:
                require(self.command != "PUT" or fields.get("if-none-match") == "*", CUSTODY)
                require(self.command != "DELETE" or re.fullmatch('"[a-fA-F0-9]{32,64}"', fields["if-match"]),
                        CUSTODY)
        else:
            require(self.command in ("HEAD", "GET") and "ListBucket" in grant["actions"], CUSTODY)
        size = int(fields.get("content-length", "0"))
        require(0 <= size <= BODY_LIMIT and (self.command == "PUT" or not size), CUSTODY)
        self.unread = 0  # Authorized. This read owns the whole body, even if it fails.
        body = self.rfile.read(size)
        require(len(body) == size and bootstrap.sha(body) == fields["x-amz-content-sha256"], CUSTODY)
        forwarded = {k: fields[k] for k in signed if k.startswith("x-amz-meta-")
                     or k in ("if-match", "if-none-match", "content-type")}
        status, headers, data = backend.request(actor, actor, self.command, key, body, forwarded, query)
        if self.command == "HEAD" and not key and status == 200:
            headers["x-amz-bucket-region"] = client["region"]
        return status, headers, data

    def serve(self):
        try:
            status, headers, data = self.forward()
        except (ValueError, KeyError, TypeError, UnicodeError):
            status, headers, data = 403, {}, b"<Error><Code>AccessDenied</Code></Error>"
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET = do_PUT = do_DELETE = serve


def check_dispatch(journal, request):
    """Bind the Unix peer's CAS to the current grant and last durable dispatch marker."""
    pins = request["pins"]
    scope = {"operation": OP, "targetId": pins["hostId"]}
    mandate = promotion.record(journal / f"a2-mandate-{digest(scope)}.json", promotion.MANDATE)
    require(digest(mandate) == pins["mandateSha256"], promotion.MANDATE)
    path = sorted(journal.glob(OP + "-*.intent.json"))[-1]
    intent = promotion.record(path, RECONCILE)
    plan = intent["plan"]
    require(digest(intent) == request["intentSha256"] and plan["planSha256"] == request["planSha256"]
            and all(plan[k] == v for k, v in pins.items())
            and not path_for(journal, plan["attempt"], "result").exists(), REVIEW)
    promotion.matches(reviewed(journal, plan, set()), intent["review"], REVIEW)
    marker = promotion.record(sorted(journal.glob(path.name.split(".")[0] + ".effect-*.json"))[-1], RECONCILE)
    require(marker["intentSha256"] == digest(intent) and marker["action"] == request["action"]
            and digest(marker["before"]["control"]) == request["ifStateSha256"], RECONCILE)
    promotion.current(mandate, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))


def respond(custodian, journal, request):
    require(request["contract"] == "ouf.site-seaweedfs-control.v1"
            and request["pins"]["desiredSha256"] == digest(custodian.spec), SCOPE)
    promotion.matches(request["spec"], custodian.spec, DRIFT)
    if request["action"] == ["inspect"]:
        state = custodian.inspect()
    else:
        def verify():
            inputs, _ = sessions(custodian.spec, Path(custodian.spec["sessionRoot"]))
            require(digest(inputs) == request["pins"]["sessionsSha256"], DRIFT)
            check_dispatch(journal, request)
        state = custodian.apply(request["action"], request["intentSha256"], request["ifStateSha256"], verify)
    return canonical({"requestSha256": digest(request), "state": state})


def serve_private(journal, spec, channel, listener, tls, backend):
    """Root sees local control messages only. Read network input after dropping privileges."""
    def persist(action, state):
        path = journal / ("a2-seaweedfs-" + digest(action) + ".json")
        pki.write_file(path, canonical(state))
        promotion.matches(promotion.record(path, RECONCILE), state, RECONCILE)
        fd = os.open(journal, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    service = Custodian(spec, backend, persist)
    socket_path = journal / "a2-seaweedfs.sock"
    identity = pki.metadata(socket_path, 0o600, kind=stat.S_ISSOCK)
    children = set()
    while True:
        ready, _, _ = select.select([channel, listener], [], [], 1)
        for pid in tuple(children):
            if os.waitpid(pid, os.WNOHANG)[0]:
                children.remove(pid)
        for source in ready:
            conn, peer = source.accept()
            with conn:
                conn.settimeout(spec["timeoutSeconds"])
                try:
                    if source == channel:
                        require(identity == pki.metadata(socket_path, 0o600, kind=stat.S_ISSOCK), DRIFT)
                        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        require(uid == 0, CUSTODY)
                        with conn.makefile("rb") as stream:
                            raw = stream.read(65537)
                        require(0 < len(raw) <= 65536, CUSTODY)
                        conn.sendall(respond(service, journal, bootstrap.decode(raw)))
                    elif service.state["runtime"] != ABSENT and len(children) < 16:
                        _, private = sessions(spec, Path(spec["sessionRoot"]))
                        pid = os.fork()
                        if pid:
                            children.add(pid)
                            continue
                        try:
                            channel.close()
                            listener.close()
                            volume = spec["volumes"]["volume"]
                            os.setgroups([])
                            os.setgid(volume["gid"])
                            os.setuid(volume["uid"])
                            backend.admin = None
                            with tls.wrap_socket(conn, server_side=True) as secure:
                                SessionRequest(secure, peer, (spec, service.state["buckets"], private, backend))
                        finally:
                            os._exit(0)
                except Exception:
                    # A lost reply is reconciled from native facts, never retried here.
                    continue


def attachment(spec, net):
    """10 reserves listener IPs outside the bridge gateway and all module allocations."""
    address = ip_address(spec["endpoint"]["listenAddress"])
    network = one((row for row in net["networks"].values()
                   if address in ip_network(row["IPAM"]["Config"][0]["Subnet"])), "$.networks")
    pool, = network["IPAM"]["Config"]
    require(str(address) != pool["Gateway"], CONFLICT)
    return {"bridge": network["Options"]["com.docker.network.bridge.name"],
            "link": "sw-" + digest([spec["installationId"], spec["hostId"], spec["endpointId"]])[:12],
            "prefix": ip_network(pool["Subnet"]).prefixlen, "gateway": pool["Gateway"]}


def listener_socket(spec, verify):
    """Only the S3 TLS descriptor crosses into the isolated backend namespace.

    Create the pair from the new namespace. The last socket close tears down
    the namespace and both ends, including on an incomplete launch.
    """
    ep, link = spec["endpoint"], spec["attachment"]

    def ip(*args):
        verify()
        subprocess.run(["/usr/sbin/ip", *args], check=True, timeout=10,
                       env={"PATH": "/usr/sbin:/usr/bin:/bin"})

    host = os.getpid()
    parent, child = socket.socketpair()
    with parent, child:
        pid = os.fork()
        if not pid:
            status = 1
            try:
                parent.close()
                os.unshare(os.CLONE_NEWNET)
                device = "ep-" + link["link"][3:]
                ip("link", "add", device, "type", "veth", "peer", "name", link["link"], "netns", str(host))
                ip("address", "add", f'{ep["listenAddress"]}/{link["prefix"]}', "dev", device)
                ip("link", "set", "dev", device, "up")
                ip("route", "add", "default", "via", link["gateway"])
                with socket.socket() as listener:
                    listener.bind((ep["listenAddress"], ep["listenPort"]))
                    listener.listen()
                    require(socket.send_fds(child, [b"S"], [listener.fileno()]) == 1, CUSTODY)
                status = 0
            finally:
                # _exit bypasses context manager cleanup in the namespace child.
                child.close()
                os._exit(status)
        child.close()
        _, status = os.waitpid(pid, 0)
        require(status == 0, CUSTODY)
        msg, fds, flags, _ = socket.recv_fds(parent, 1, 1)
        try:
            require(msg == b"S" and len(fds) == 1 and not flags & getattr(socket, "MSG_CTRUNC", 0), CUSTODY)
            listener = socket.socket(fileno=fds[0])
        except BaseException:
            for fd in fds:
                socket.close(fd)
            raise
        try:
            ip("link", "set", "dev", link["link"], "master", link["bridge"], "up")
            return listener
        except BaseException:
            listener.close()
            raise


def launch(journal, spec, path, binary, request):
    """Keep the TLS listener and backend in separate namespaces. Never inherit the installer lock."""
    work = binary.parent / "a2-seaweedfs-private"
    work.mkdir(mode=0o700)
    os.chown(work, 0, spec["volumes"]["volume"]["gid"])
    work.chmod(0o750)
    if os.fork() == 0:
        try:
            os.setsid()
            os.umask(0o077)
            os.chdir("/")
            for name in os.listdir("/proc/self/fd"):
                try:
                    os.close(int(name))
                except OSError:
                    pass
            for _ in range(3):
                os.open(os.devnull, os.O_RDWR)
            with socket.socket(socket.AF_UNIX) as channel:
                channel.bind(str(path))
                path.chmod(0o600)
                with listener_socket(spec, lambda: check_dispatch(journal, request)) as listener:
                    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    directory = pki.folder(Path(spec["pkiRoot"]) / "pki", "server", spec["endpointId"])
                    tls.load_cert_chain(directory / "server.pem", directory / "server.key")
                    os.unshare(os.CLONE_NEWNET)
                    subprocess.run(["/usr/sbin/ip", "link", "set", "lo", "up"], check=True,
                                   env={"PATH": "/usr/sbin:/usr/bin:/bin"})
                    backend = Weed(spec, work, binary, (directory / "ca.pem", directory / "server.pem",
                                                        directory / "server.key"))
                    channel.listen()
                    serve_private(journal, spec, channel, listener, tls, backend)
        finally:
            os._exit(1)
    deadline = time.monotonic() + spec["timeoutSeconds"]
    while time.monotonic() < deadline:
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.connect(str(path))
                return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.05)
    raise bootstrap.Invalid(RECONCILE, "$.storage.s3")


class Local:
    """The custodian owns the native service, S3 admin and exclusive provisioning lease."""
    def __init__(self, journal, spec, root, ca, leaf):
        self.socket = journal / "a2-seaweedfs.sock"
        self.binary = root / "weed"
        self.spec = spec
        self.inputs, private = sessions(spec, root)
        self.api = S3(spec, ca, leaf, private)

    def check_binary(self):
        bootstrap.root_tree(self.binary)
        info = self.binary.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o555,
                CUSTODY)
        with self.binary.open("rb") as stream:
            require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == self.spec["version"],
                    CUSTODY)

    def control(self, action, pins, intent=None, expected=None):
        # Same bounded AF_UNIX exchange and root peer checks as the PKI custodian.
        request = {"contract": "ouf.site-seaweedfs-control.v1", "action": action,
                   "pins": pins, "spec": self.spec}
        if intent is not None:
            request.update(intentSha256=digest(intent), planSha256=intent["plan"]["planSha256"],
                           ifStateSha256=digest(expected))
        if not self.socket.exists():
            require(action in (["inspect"], ["start"]) and not self.socket.is_symlink()
                    and not (self.binary.parent / "a2-seaweedfs-private").exists()
                    and not any(any(Path(v["path"]).iterdir()) for v in self.spec["volumes"].values()), CONFLICT)
            self.check_binary()
            if action == ["inspect"]:
                return initial_state(self.spec)
            promotion.matches(expected, initial_state(self.spec), DRIFT)
            check_dispatch(self.socket.parent, request)
            launch(self.socket.parent, self.spec, self.socket, self.binary, request)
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
    spec = desired(site, host, policy, ci["gateways"])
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
    spec["attachment"] = attachment(spec, net)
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
            "inputsSha256": digest([tls_pins, tls_inputs, live["socket"]]),
            "sessionsSha256": digest(adapter.inputs)}
    pki.recheck_mandate(path, policy)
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


def observe(adapter, spec, pins, partial=None):
    state = adapter.control(["inspect"], pins)
    control_state(spec, state)
    if partial is not None:
        partial.update(control=state, objects={})
    objects = {}
    for key, row in sorted(state["buckets"].items()):
        if row == ABSENT or row["policy"] == ABSENT:
            continue
        if spec["clients"][key]["service"] == "udp":
            status, headers, _ = adapter.api.request(key, key, "HEAD")
            require(status == 200 and headers.get("x-amz-bucket-region") == spec["clients"][key]["region"],
                    PROBE)
        objects[key] = read_sample(adapter.api, pins, key)
        if partial is not None:
            # Record each confirmed object at once: a later failure must not erase it.
            partial["objects"][key] = objects[key]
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


def mutate(adapter, action, state, pins, intent, dispatch=lambda: None):
    op, *ids = action
    if op in ("start", "create", "policy"):
        dispatch()
        return adapter.control(action, pins, intent, state["control"])
    key, = ids
    path, body, meta = sample(pins, key)
    obj = state["objects"][key]
    if op == "put":
        require(obj == ABSENT, CONFLICT)
        dispatch()
        status, _, _ = adapter.api.request(key, key, "PUT", path, body, {"if-none-match": "*", **meta})
        if status != 200:
            # Persist explicit rejection as a mismatched reply. Never adopt a collision as a lost PUT.
            return None
    else:
        require(op == "delete" and obj["status"] == "OWNED", CONFLICT)
        promotion.matches(read_sample(adapter.api, pins, key), obj, CONFLICT)
        dispatch()
        status, _, _ = adapter.api.request(key, key, "DELETE", path, extra={"if-match": obj["etag"]})
        if status != 204:
            return None
    return state["control"]


def path_for(journal, attempt, kind):
    return journal / f"site-seaweedfs-{attempt:08d}.{kind}.json"


def seal_path(root, attempt):
    return root.with_name(f"{root.name}-site-seaweedfs-{attempt:08d}.closed.json")


def reviewed(journal, plan, used):
    return pki.reviewed(journal, plan, used, contract=REVIEW_CONTRACT, denial=REVIEW)


def proposal(pins, state, pending, probes, attempt, previous, recovery):
    doc = {"contract": "ouf.site-seaweedfs-plan.v1", **pins, **recovery, "status": "PLANNED",
           "phase": "plan", "before": state, "pending": pending, "verified": probes,
           "factsSha256": digest([state, probes])}
    return bootstrap.bind_attempt(doc, attempt, previous)


def receipt(intent, spec, state, probes, status, finished, duration, observation=None):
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
        require(status == "UNCERTAIN" and observation in ("READBACK", "CONTROL_ONLY", "LAST_CONFIRMED"),
                RECONCILE)
        result.update(reasonCode=RECONCILE, observation=observation)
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
        # Replay against the reviewed session digest for this attempt only.
        # Everything else, including the stable resource/mandate pins, must still match.
        historical = intent["plan"]["sessionsSha256"]
        require(fingerprint(historical), RECONCILE)
        plan = proposal(dict(pins, sessionsSha256=historical), before, pending, probes, attempt, previous, recovery)
        promotion.matches(intent["plan"], plan, RECONCILE)
        review = reviewed(journal, plan, used)
        promotion.matches(intent, {"plan": plan, "review": review, "startedAt": intent["startedAt"]}, REVIEW)
        started = bootstrap.utc_timestamp(intent["startedAt"])
        used.update(promotion.review_keys(review))
        result_path = path_for(journal, attempt, "result")
        result = take(result_path) if result_path in files else None
        next_path = path_for(journal, attempt + 1, "intent")
        expected = promotion.record(next_path, RECONCILE)["plan"]["before"] if next_path in files else state
        current = last_before = before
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
            last_before, current = current, after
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
            observation = result["observation"]
            snapshot = current
            if observation == "CONTROL_ONLY":
                snapshot = {"control": current["control"], "objects": {}}
            if observation == "LAST_CONFIRMED" and result["readbackSha256"] != digest(current):
                # The administrative reply can precede some object reads. observe() records
                # objects one by one in key order, so a confirmed state is a prefix of them.
                keys = sorted(current["objects"])
                prefixes = [{"control": current["control"], "objects": {k: current["objects"][k] for k in keys[:n]}}
                            for n in range(len(keys))]
                snapshot = next((p for p in prefixes if digest(p) == result["readbackSha256"]), last_before)
            promotion.matches(result, receipt(intent, spec, snapshot, probes, "UNCERTAIN", finished, duration,
                                               observation),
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
    promotion.matches(authorized()[1], pins, DRIFT)
    plan, ready = history(inst.ROOT, journal, pins, spec, state, used, args.resume_plan_sha256)
    if ready:
        require(args.mode == "plan" or args.plan_sha256 == ready["planSha256"], DRIFT)
        return {"status": "UNCHANGED", "planSha256": ready["planSha256"],
                "previousReceiptSha256": digest(ready), "readbackSha256": digest(state)}
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)
    attempt = plan["attempt"]

    def recheck():
        promotion.matches(reviewed(journal, plan, used), review, REVIEW)
        _, current, _, predecessors, fresh = authorized()
        promotion.matches(current, pins, DRIFT)
        require(predecessors.isdisjoint(promotion.review_keys(review)), REVIEW)
        return fresh

    def verify():
        promotion.matches(observe(adapter, spec, pins), state, DRIFT)
        return recheck()

    verify()
    clock = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}

    def append(kind, record):
        bootstrap.append_record(inst, path_for(journal, attempt, kind), record)

    def close(status, observed, probes, observation=None):
        finished = datetime.now(timezone.utc)
        require(finished >= started, RECONCILE)
        result = receipt(intent, spec, observed, probes, status, finished.isoformat(),
                         (time.monotonic_ns() - clock) // 1_000_000, observation)
        pki.seal_result(inst, path_for(journal, attempt, "result"), seal_path(inst.ROOT, attempt),
                        attempt, result, RECONCILE)
        return result

    def dispatch():
        if action[0] == "delete":
            # mutate re-read the object after verify() to establish the DELETE precondition.
            recheck()
        append(f"effect-{i:08d}", marker)
        if "probe" in marker:
            probes.append(marker["probe"])
        if action[0] in ("put", "delete"):
            check_dispatch(journal, {"pins": pins, "intentSha256": digest(intent), "action": action,
                                     "planSha256": plan["planSha256"], "ifStateSha256": digest(state["control"])})

    append("intent", intent)
    probes = list(plan["verified"])
    confirmed = {}
    try:
        for i, action in enumerate(plan["pending"]):
            marker = {"intentSha256": digest(intent), "action": action, "before": state}
            if action[0] == "delete":
                key = action[1]
                marker["probe"] = verify_object(adapter.api, spec, pins, key, state["objects"][key])
            adapter = verify()
            returned = mutate(adapter, action, state, pins, intent, dispatch)
            try:
                if action[0] in ("start", "create", "policy"):
                    control_state(spec, returned)
                    confirmed.update(control=returned, objects={})
            finally:
                # Preserve even an incompatible reply so replay cannot treat it as lost.
                append(f"returned-{i:08d}", {"markerSha256": digest(marker), "stateSha256": digest(returned)})
            after = observe(adapter, spec, pins, confirmed)
            promotion.matches(returned, after["control"], RECONCILE)
            check_transition(action, state, after, intent, spec)
            state = after
            confirmed.clear()
        verify()
        _, final_pins, _, prior_reviews, _ = authorized()
        promotion.matches(final_pins, pins, DRIFT)
        resumed, _ = history(inst.ROOT, journal, pins, spec, state, prior_reviews,
                             plan.get("resume_plan", plan["planSha256"]))
        require(not resumed["pending"], RECONCILE)
        promotion.matches(resumed["verified"], probes, PROBE)
    except Exception:
        partial = {}
        try:
            observed = observe(adapter, spec, pins, partial)
        except Exception:
            close("UNCERTAIN", partial or confirmed or state, probes,
                  "CONTROL_ONLY" if partial else "LAST_CONFIRMED")
        else:
            close("UNCERTAIN", observed, probes, "READBACK")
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
