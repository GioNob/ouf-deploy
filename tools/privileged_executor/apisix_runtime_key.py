"""Add one D-129 signing key to a retained, Docker-run APISIX generation."""

from copy import deepcopy
import hashlib
import hmac
import http.client
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import tempfile

from gateway_admin import AdminRequestError, connect
from gateway_policy import DELEGATION_ENV, KINDS, START_ENV, START_FILE
from mandate import Held, canonical, digest, intent, need
from module_release import frame
from module_release.contract import Held as FrameHeld, IMAGE, SHA, matches
from module_release.docker import Docker
from store import Journal, read, save, save_bytes, sync_dir, trusted


CONFIG = PurePosixPath("/usr/local/apisix/conf/config.yaml")
PROOF_SOCKET = PurePosixPath("/tmp/ouf-a2-apisix-runtime-key.sock")
CONFIG_LIMIT = 4 << 20
ATTEMPTS = 30

# No TCP listener and no store resource. The live worker answers with status only.
PROOF = """
server {
    listen unix:@SOCKET@;
    access_log off;
    error_log stderr crit;
    location = /verify {
        content_by_lua_block {
            local key = os.getenv("@NAME@")
            local nonce = ngx.req.get_headers()["x-ouf-probe"]
            local expected = ngx.req.get_headers()["x-ouf-proof"]
            if not key or #key ~= 64 or type(nonce) ~= "string" or #nonce ~= 64
                or type(expected) ~= "string" or #expected ~= 64 then
                return ngx.exit(503)
            end
            local mac = require("resty.openssl.hmac").new(key, "sha256")
            local actual = mac and mac:final("ouf-apisix-runtime-key-v1." .. nonce)
            if not actual then return ngx.exit(503) end
            local hex = require("resty.string").to_hex(actual)
            local bit = require("bit")
            local diff = 0
            for i = 1, 64 do diff = bit.bor(diff, bit.bxor(hex:byte(i), expected:byte(i))) end
            return ngx.exit(diff == 0 and 204 or 503)
        }
    }
}
"""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def key_bytes(path):
    path = trusted(path, private=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
             "APISIX_KEY_FILE_MODE")
        raw = stream.read(67)
        need(info.st_ctime_ns == os.fstat(stream.fileno()).st_ctime_ns, "APISIX_KEY_FILE_DRIFT")
    # The published signer uses the hex text as its HMAC key. A final LF on
    # disk is permitted, and the digest binds it too.
    key = raw.removesuffix(b"\n")
    need(re.fullmatch(rb"[0-9a-fA-F]{64}", key), "APISIX_KEY_FILE_FORMAT")
    return key, sha(raw)


def candidate_yaml(raw, name):
    # Parse nodes without constructing YAML values. Keep existing scalar tags,
    # ordering, aliases and values. Copy the nodes on the edited path so an
    # alias to nginx_config or envs elsewhere keeps its original meaning.
    try:
        import yaml
    except ImportError:
        raise Held("APISIX_PYYAML_REQUIRED") from None
    from yaml.nodes import MappingNode, ScalarNode, SequenceNode

    def scalar(value):
        return ScalarNode("tag:yaml.org,2002:str", value)

    def fields(node):
        need(isinstance(node, MappingNode) and node.tag == "tag:yaml.org,2002:map", "APISIX_CONFIG_MAPPING")
        keys = [key.value for key, _ in node.value if isinstance(key, ScalarNode)
                and key.tag == "tag:yaml.org,2002:str"]
        need(len(keys) == len(set(keys)) == len(node.value), "APISIX_CONFIG_MAPPING")
        return dict(zip(keys, (value for _, value in node.value)))

    def put(node, key, value):
        pairs = [(old_key, old_value) for old_key, old_value in node.value if old_key.value != key]
        return MappingNode(node.tag, [*pairs, (scalar(key), value)], flow_style=node.flow_style)

    try:
        root = yaml.compose(raw, Loader=yaml.SafeLoader)
        nginx = fields(root).get("nginx_config", MappingNode("tag:yaml.org,2002:map", []))
        settings = fields(nginx)
        envs = settings.get("envs", SequenceNode("tag:yaml.org,2002:seq", []))
        snippet = settings.get("http_configuration_snippet", scalar(""))
        need(isinstance(envs, SequenceNode) and envs.tag == "tag:yaml.org,2002:seq"
             and all(isinstance(item, ScalarNode) and item.tag == scalar("").tag for item in envs.value)
             and isinstance(snippet, ScalarNode) and snippet.tag == scalar("").tag
             and str(PROOF_SOCKET) not in raw.decode("utf-8"), "APISIX_CONFIG_UNSUPPORTED")
        entries = [item.value for item in envs.value]
        need(all(not entry.startswith(name + "=") for entry in entries) and entries.count(name) <= 1
             and name not in ("APISIX_PROFILE", "APISIX_DEPLOYMENT_ETCD_HOST", "GCP_SERVICE_ACCOUNT")
             and ("$ENV://" + name).encode() not in raw, "APISIX_KEY_ENV_IN_USE")
        if name not in entries:
            nginx = put(nginx, "envs", SequenceNode(envs.tag, [*envs.value, scalar(name)]))
        proof = PROOF.replace("@SOCKET@", str(PROOF_SOCKET)).replace("@NAME@", name)
        new_snippet = ScalarNode(snippet.tag, snippet.value + "\n" + proof, style="|")
        return yaml.serialize(put(root, "nginx_config", put(nginx, "http_configuration_snippet", new_snippet))).encode()
    except (yaml.YAMLError, UnicodeError, RecursionError):
        raise Held("APISIX_CONFIG_UNSUPPORTED") from None


def config_file(doc):
    mounts = [(PurePosixPath(m["Destination"]), m) for m in doc["Mounts"]]
    need(not any(PROOF_SOCKET.is_relative_to(target) or target.is_relative_to(PROOF_SOCKET)
                 for target, _ in mounts), "APISIX_PROOF_SOCKET_NOT_PRIVATE")
    covering = [(target, m) for target, m in mounts if CONFIG.is_relative_to(target)]
    need(covering, "APISIX_CONFIG_BIND_REQUIRED")
    target, mount = max(covering, key=lambda row: len(row[0].parts))
    path = trusted(Path(mount["Source"]) / CONFIG.relative_to(target))
    info = path.stat()
    need(mount["Type"] == "bind" and info.st_nlink == 1 and info.st_size <= CONFIG_LIMIT,
         "APISIX_CONFIG_BIND_REQUIRED")
    return path


def replace_config(path, expected, raw):
    need(sha(path.read_bytes()) == expected, "APISIX_CONFIG_DRIFT")
    info = path.stat()
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    staged = Path(stream.name)
    try:
        with stream:
            stream.write(raw)
            stream.flush()
            os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            shutil.copystat(path, staged)
            os.fsync(stream.fileno())
        need(sha(path.read_bytes()) == expected, "APISIX_CONFIG_DRIFT")
        os.replace(staged, path)
        sync_dir(path.parent)
    finally:
        staged.unlink(missing_ok=True)


def worker_status(doc, key):
    class UnixConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.settimeout(self.timeout)
            self.sock.connect(f"/proc/{doc['State']['Pid']}/root{PROOF_SOCKET}")

    nonce = os.urandom(32).hex()
    proof = hmac.new(key, b"ouf-apisix-runtime-key-v1." + nonce.encode(), "sha256").hexdigest()
    conn = UnixConnection("localhost", timeout=2)
    try:
        conn.request("GET", "/verify", headers={"X-OUF-Probe": nonce, "X-OUF-Proof": proof})
        return conn.getresponse().status
    finally:
        conn.close()


def environment(doc):
    items = doc["Config"].get("Env") or []
    out = dict(entry.split("=", 1) for entry in items)
    need(len(out) == len(items), "APISIX_ENV_AMBIGUOUS")
    return out


def body(doc, name=None):
    cfg = frame.configuration(doc)
    if name is not None:
        cfg["Env"] = [entry for entry in cfg["Env"] if entry.partition("=")[0] != name]
    # Docker records the old tag and the new immutable image ID in Config.Image.
    cfg["Image"] = doc["Image"]
    host = dict(doc["HostConfig"])
    if host.get("OomKillDisable") is None:
        host["OomKillDisable"] = False
    return [cfg, host, sorted(doc["Mounts"], key=lambda m: m["Destination"]), doc["Path"], doc["Args"]]


def networks(doc):
    return doc["NetworkSettings"]["Networks"]


def bindings(doc):
    short_id = doc["Id"][:12]
    return {name: {"id": ep["NetworkID"],
                   "settings": dict(frame.endpoint(ep), Aliases=sorted(set(ep.get("Aliases") or ()) - {short_id}))}
            for name, ep in networks(doc).items()}


def live_bindings(doc):
    live = bindings(doc)
    fields = ("IPAddress", "IPPrefixLen", "Gateway", "GlobalIPv6Address", "GlobalIPv6PrefixLen", "IPv6Gateway")
    for name, ep in networks(doc).items():
        live[name]["addresses"] = {field: ep.get(field) for field in fields}
    return [live, doc["NetworkSettings"]["Ports"]]


class RuntimeKey:
    def __init__(self, profile, state, req):
        self.p, self.req = profile, req
        self.rt = Docker(profile)
        self.name = profile["container"]
        self.env = profile["values"][START_ENV]
        self.run = req.get("releaseRun", req["run"])
        self.root = state / self.run
        self.retained = "ouf-apisix-before-" + self.run
        self.staged = "ouf-apisix-candidate-" + self.run
        self.retired = "ouf-apisix-returned-" + self.run
        self.plan_path = self.root / "apisix-key.plan"
        # Anchor fingerprints of existing config and environment in the
        # already-custodied Admin key. No inspect or resource JSON is stored.
        self.fingerprint_key = trusted(profile["keyFile"], private=True).read_bytes()

    def mac(self, domain, value):
        return hmac.new(self.fingerprint_key, canonical([self.run, domain, value]), "sha256").hexdigest()

    def key(self):
        return key_bytes(self.p["values"][START_FILE])

    def routes(self, doc):
        with connect(self.p) as (admin, identity):
            need(identity["cid"] == doc["Id"] and identity["started"] == doc["State"]["StartedAt"]
                 and identity["pid"] == doc["State"]["Pid"], "APISIX_GENERATION_CHANGED")
            resources = {kind: admin.list_resources(kind) for kind in KINDS}
        return self.mac("admin", resources), len(resources["routes"])

    def mount_digest(self, doc, expected):
        self.rt.verify_mounted_bind(doc, {"target": str(CONFIG), "sha256": expected})

    def observe(self):
        doc = self.rt.inspect(self.name)
        _, host, mounts, _, _ = body(doc)
        need(doc["Name"] == "/" + self.name and doc["State"]["Running"] and matches(SHA, doc["Id"])
             and matches(IMAGE, doc["Image"]) and not host["AutoRemove"] and not host.get("VolumesFrom")
             and not host.get("PublishAllPorts") and host["RestartPolicy"]["Name"] in ("", "no")
             and all(row.get("HostPort") not in (None, "", "0")
                     for rows in (host.get("PortBindings") or {}).values() for row in (rows or ()))
             and host["NetworkMode"] not in ("default", "bridge", "host", "none")
             and not host["NetworkMode"].startswith("container:")
             and all(m["Type"] == "bind" for m in mounts) and networks(doc)
             and all(ep["IPAddress"] and matches(SHA, ep["NetworkID"]) for ep in networks(doc).values()),
             "APISIX_RETENTION_PROFILE_UNSUPPORTED")
        need(self.env not in environment(doc), "APISIX_KEY_ENV_PRESENT")
        need(all(self.rt.inspect(name, missing=True) is None for name in (self.retained, self.staged, self.retired)),
             "APISIX_CUSTODY_NAME_OCCUPIED")
        need((doc["State"].get("Health") or {}).get("Status", "healthy") == "healthy", "APISIX_UNHEALTHY")
        path = config_file(doc)
        raw = path.read_bytes()
        new = candidate_yaml(raw, self.env)
        key, key_sha = self.key()
        delegation = environment(doc).get(self.p["values"][DELEGATION_ENV], "").encode()
        need(key not in raw and not hmac.compare_digest(key, delegation)
             and not hmac.compare_digest(key, self.fingerprint_key.rstrip(b"\r\n")), "APISIX_KEY_NOT_DISTINCT")
        self.mount_digest(doc, sha(raw))
        routes, count = self.routes(doc)
        seen = self.rt.inspect(self.name)
        need(frame.epoch(seen) == frame.epoch(doc) and live_bindings(seen) == live_bindings(doc)
             and body(seen) == body(doc) and sha(path.read_bytes()) == sha(raw), "APISIX_GENERATION_CHANGED")
        plan = {"request": intent(self.req), "profile": self.mac("profile", self.p),
                "predecessor": doc["Id"], "epoch": frame.epoch(doc), "image": doc["Image"],
                "env": sorted(environment(doc)), "newEnv": self.env,
                "body": self.mac("body", body(doc)), "liveNetwork": self.mac("network", live_bindings(doc)),
                "bindings": bindings(doc), "routes": routes, "routeCount": count,
                "configBefore": sha(raw), "configAfter": sha(new), "keySha256": key_sha}
        return plan, doc, path, raw, new

    def check_body(self, plan, doc, *, candidate=False):
        env = self.env if candidate else None
        need(doc["Image"] == plan["image"]
             and self.mac("body", body(doc, env)) == plan["body"], "APISIX_FRAME_DELTA")
        names = set(plan["env"]) | ({self.env} if candidate else set())
        need(set(environment(doc)) == names, "APISIX_ENV_DELTA")

    def readback(self, plan, cid, *, candidate, key=None):
        config = plan["configAfter" if candidate else "configBefore"]
        for _ in range(ATTEMPTS):
            doc = self.rt.inspect(self.name)
            need(doc["Id"] == cid and doc["Name"] == "/" + self.name, "APISIX_GENERATION_CHANGED")
            self.check_body(plan, doc, candidate=candidate)
            if doc["State"]["Running"] and (doc["State"].get("Health") or {}).get("Status", "healthy") == "healthy":
                need(self.mac("network", live_bindings(doc)) == plan["liveNetwork"], "APISIX_NETWORK_DELTA")
                need(sha(config_file(doc).read_bytes()) == config, "APISIX_CONFIG_DRIFT")
                self.mount_digest(doc, config)
                try:
                    if candidate and worker_status(doc, key) != 204:
                        self.rt.pause()
                        continue
                    routes = self.routes(doc)
                except (OSError, AdminRequestError, http.client.HTTPException):
                    self.rt.pause()
                    continue
                need(routes == (plan["routes"], plan["routeCount"]), "APISIX_ADMIN_DRIFT")
                after = self.rt.inspect(self.name)
                need(frame.epoch(doc) == frame.epoch(after)
                     and self.mac("network", live_bindings(after)) == plan["liveNetwork"], "APISIX_GENERATION_CHANGED")
                return
            self.rt.pause()
        raise Held("APISIX_READINESS_UNPROVEN")

    def detach(self, doc, plan):
        need(not doc["State"]["Running"], "APISIX_DETACH_REQUIRES_STOP")
        known = plan["bindings"]
        need(all(name in known and ep["NetworkID"] in ("", known[name]["id"])
                 for name, ep in networks(doc).items()), "APISIX_NETWORK_DELTA")
        for name in networks(doc):
            self.rt.disconnect(doc["Id"], known[name]["id"])

    def apply(self, plan):
        live, old, path, raw, new = self.observe()
        need(live == plan, "APISIX_PLAN_DRIFT")
        save_bytes(self.root / "apisix-config.before", raw)

        def switch():
            key, stamp = self.key()
            need(stamp == plan["keySha256"], "APISIX_KEY_FILE_DRIFT")
            request = frame.request(old, old["Image"])
            request["Env"].append(self.env + "=" + key.decode("ascii"))
            request["NetworkingConfig"]["EndpointsConfig"] = {
                name: binding["settings"] for name, binding in plan["bindings"].items()}
            cid = self.rt.create(self.staged, request)
            need(matches(SHA, cid) and cid != old["Id"], "APISIX_CANDIDATE_ID")
            save(self.root / "apisix-key.candidate", cid)
            candidate = self.rt.inspect(cid)
            self.check_body(plan, candidate, candidate=True)
            need(candidate["Name"] == "/" + self.staged and not candidate["State"]["Running"]
                 and hmac.compare_digest(environment(candidate)[self.env], key.decode("ascii")),
                 "APISIX_CANDIDATE_DRIFT")
            expected_endpoints = {name: dict(ep, Aliases=plan["bindings"][name]["settings"]["Aliases"])
                                  for name, ep in networks(old).items()}
            try:
                frame.check_created_networks({"NetworkSettings": {"Networks": expected_endpoints}}, candidate)
            except FrameHeld:
                raise Held("APISIX_CREATED_NETWORK_DELTA") from None
            latest = self.rt.inspect(self.name)
            need(frame.epoch(latest) == plan["epoch"] and live_bindings(latest) == live_bindings(old)
                 and body(latest) == body(old) and sha(path.read_bytes()) == plan["configBefore"],
                 "APISIX_PLAN_DRIFT")
            self.rt.stop(old["Id"])
            self.detach(self.rt.inspect(old["Id"]), plan)
            self.rt.rename(old["Id"], self.retained)
            replace_config(path, plan["configBefore"], new)
            self.rt.rename(cid, self.name)
            need(self.key()[1] == stamp, "APISIX_KEY_FILE_DRIFT")
            self.rt.start(cid)
            return cid

        Journal(self.root).effect("apisix-key.apply", plan, switch)

    def restore(self, plan):
        old = self.rt.inspect(plan["predecessor"])
        self.check_body(plan, old)
        path = config_file(old)
        raw = trusted(self.root / "apisix-config.before", private=True).read_bytes()
        current = sha(path.read_bytes())
        need(sha(raw) == plan["configBefore"] and current in (plan["configBefore"], plan["configAfter"])
             and old["Name"] in ("/" + self.retained, "/" + self.name), "APISIX_RETURN_DRIFT")
        if old["State"]["Running"]:
            need(old["Name"] == "/" + self.name and current == plan["configBefore"], "APISIX_RETURN_DRIFT")
        active = self.rt.inspect(self.name, missing=True)
        candidate_file = self.root / "apisix-key.candidate"
        candidate = self.rt.inspect(read(candidate_file)) if candidate_file.is_file() else None
        allowed = {old["Id"]}
        if candidate:
            allowed.add(candidate["Id"])
            need(candidate["Name"] in ("/" + self.name, "/" + self.staged, "/" + self.retired), "APISIX_RETURN_DRIFT")
            if candidate["Name"] == "/" + self.retired:
                need(not candidate["State"]["Running"] and not networks(candidate), "APISIX_RETURN_DRIFT")
        need(active is None or active["Id"] in allowed, "APISIX_RETURN_DRIFT")
        retired = self.rt.inspect(self.retired, missing=True)
        need(retired is None or (candidate and retired["Id"] == candidate["Id"]), "APISIX_RETURN_DRIFT")
        staged = self.rt.inspect(self.staged, missing=True)
        need(staged is None or (candidate and staged["Id"] == candidate["Id"]), "APISIX_RETURN_DRIFT")

        if candidate and candidate["Name"] != "/" + self.retired:
            if candidate["State"]["Running"]:
                self.rt.stop(candidate["Id"])
            self.detach(self.rt.inspect(candidate["Id"]), plan)
            self.rt.rename(candidate["Id"], self.retired)
        if current == plan["configAfter"]:
            need(not old["State"]["Running"], "APISIX_RETURN_DRIFT")
            replace_config(path, current, raw)
        if not old["State"]["Running"]:
            # An interrupted STOP or DETACH can leave a subset of old
            # attachments. Rebuild the pinned bindings before starting.
            self.detach(old, plan)
            if old["Name"] == "/" + self.retained:
                self.rt.rename(old["Id"], self.name)
            for item in plan["bindings"].values():
                self.rt.connect(old["Id"], item["id"], item["settings"])
            self.rt.start(old["Id"])
        self.readback(plan, old["Id"], candidate=False)

    def execute(self, review):
        phase = self.req["phase"]
        if phase == "plan":
            plan, _, _, _, _ = self.observe()
            save(self.plan_path, plan)
            return {"status": "PLANNED", "digest": digest(plan), "env": self.env, "routes": plan["routeCount"]}
        plan = read(self.plan_path)
        stamp = digest(plan)
        need(stamp == self.req["digest"] and plan["profile"] == self.mac("profile", self.p), "APISIX_PLAN_DRIFT")
        if phase == "apply":
            need(plan["request"] == intent(self.req), "APISIX_PLAN_DRIFT")
            self.apply(plan)
        elif phase == "verify":
            need(plan["request"] == intent(self.req), "APISIX_PLAN_DRIFT")
            row = read(self.root / "apisix-key.apply.receipt")
            need(row["planSha256"] == stamp, "APISIX_APPLY_UNPROVEN")
            predecessor = self.rt.inspect(plan["predecessor"])
            need(predecessor["Name"] == "/" + self.retained and not predecessor["State"]["Running"]
                 and not networks(predecessor) and predecessor["State"]["StartedAt"] == plan["epoch"][1]
                 and predecessor["RestartCount"] == plan["epoch"][3], "APISIX_CUSTODY_UNPROVEN")
            self.check_body(plan, predecessor)
            key, key_sha = self.key()
            need(key_sha == plan["keySha256"], "APISIX_KEY_FILE_DRIFT")
            self.readback(plan, row["result"], candidate=True, key=key)
            save(self.root / "apisix-key.verified", {"digest": stamp, "review": review})
        else:
            need(read(self.root / "apisix-key.apply.claim") == plan
                 and not (self.root / "apisix-key.returned").exists(), "APISIX_RETURN_SCOPE")
            Journal(self.root.parent / self.req["run"]).effect(
                "apisix-key.return", {"digest": stamp, "review": review}, lambda: self.restore(plan))
            save(self.root / "apisix-key.returned", {"digest": stamp, "review": review})
        return {"status": {"apply": "APPLIED", "verify": "VERIFIED", "return": "RETURNED"}[phase], "digest": stamp}

