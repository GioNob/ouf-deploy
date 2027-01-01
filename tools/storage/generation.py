"""D-213. Linux/root, local Engine and pinned images only. No import from the old store."""
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import sys
import tempfile
from urllib.parse import quote

CERT = Path(__file__).resolve().parents[1] / "cert_autorenew"
sys.path.insert(0, str(CERT))
import certs
import common
import rotation
import s3get
import site_profile as site
import stores

ROLES = ("onboarding", "udp")
STATE = {"journal": "ingestion", "authority": "ingestion", "index": "udp", "exports": "udp",
         "probes": "mcp"}
LABEL = "ouf.storage.generation"


class Wait(Exception):
    pass


def check(ok, code):
    if not ok:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def probe(generation, role):
    return encode({"storageProbe": generation, "client": role})


def separate(root, previous, *, resume=False):
    check(previous, "PREVIOUS_INVENTORY_REQUIRED")
    check_paths(root, previous, resume=resume)


def check_paths(root, previous, *, resume):
    check(root.is_absolute() and ".." not in root.parts, "SYMLINK_OR_INVALID_PATH")
    for path in (root, *previous):
        check(path.is_absolute() and ".." not in path.parts and path.resolve() == path
              and not any(p.is_symlink() for p in (path, *path.parents)), "SYMLINK_OR_INVALID_PATH")
    for old in previous:
        check(not (root.is_relative_to(old) or old.is_relative_to(root)), "SHARED_PATH")
        # A bind mount can alias a parent even when the path strings differ.
        if old.exists():
            check(not any(p.exists() and p.samefile(old) for p in (root, *root.parents)),
                  "SHARED_INODE")
            if root.exists():
                check(not any(p.samefile(root) for p in (old, *old.parents)), "SHARED_INODE")
    if not resume and root.exists():
        check(root.is_dir() and not any(root.iterdir()), "GENERATION_DIRECTORY_NOT_EMPTY")


def backing(path, mounts):
    """Translate Linux bind aliases to (device, path inside filesystem)."""
    target, device, base = max((m for m in mounts if path.is_relative_to(m[0])),
                               key=lambda m: len(m[0].parts))
    return device, base / path.relative_to(target)


def inventory(root, previous):
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        _, _, device, base, target, *_ = line.split()
        def decode(value):
            return Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value))
        target = decode(target)
        check(not target.is_relative_to(root), "SHARED_MOUNT")
        mounts.append((target, device, decode(base)))
    device, path = backing(root, mounts)
    for old in previous:
        other, source = backing(old, mounts)
        check(other != device or not (source.is_relative_to(path) or path.is_relative_to(source)),
              "SHARED_BACKING")


def peers(cfg):
    """Include stopped reservations. Project only storage and endpoint metadata."""
    data = cfg["renewal"]
    names = {row["name"].lower() for row in (data["server"], *data["clients"].values())}
    names.add(data["host"].lower())
    fmt = '[{{json .Name}},{{json .Mounts}},{{json .NetworkSettings.Networks}}]'
    paths = []
    for cid in docker("ps", "-aq", "--no-trunc").splitlines():
        name, mounts, networks = json.loads(docker("inspect", "--type", "container", "--format", fmt, cid))
        endpoint = networks.get(data["network"]) or {}
        aliases = {a.lower() for a in endpoint.get("Aliases") or []}
        check(name.lstrip("/").lower() not in names and aliases.isdisjoint(names)
              and cfg["ip"] not in (endpoint.get("IPAddress"), (endpoint.get("IPAMConfig") or {}).get("IPv4Address")),
              "STORAGE_ENDPOINT_OCCUPIED")
        paths.extend(Path(m["Source"]) for m in mounts if m.get("Source", "").startswith("/"))
    return paths


def component(name):
    check(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name), "INVALID_NAME")
    return name


def layout(cfg):
    """Flat leaves under a root-only parent meet frame_spec.bind_facts custody."""
    rows = cfg["spaces"]
    modules = cfg["modules"]
    check(set(STATE.values()) | set(ROLES) <= modules.keys(), "MODULES_REQUIRED")
    wanted = {**STATE, **{f"{m}.{kind}": m for m in modules for kind in ("tokens", "config")}}
    check(rows.keys() == wanted.keys(), "INCOMPLETE_SPACES")
    leaves = {}
    for key, module in wanted.items():
        row = rows[key]
        uid = site.integer(modules[module], 1, 2**31 - 1)
        # Root produces tokens/configuration, only the module group can read them.
        leaves[key] = (component(row["name"]), uid if key in STATE else 0, uid,
                       0o700 if key in STATE else 0o750)
    return leaves


def bindings(cfg, root, path=None):
    path = path or site.path
    result = {module: [] for module in cfg["modules"]}
    for key, (name, _, _, _) in layout(cfg).items():
        module = STATE.get(key, key.split(".")[0])
        target = path(cfg["spaces"][key]["target"])
        result[module].append(dict(source=str(root / name), target=str(target),
                                   mode="rw" if key in STATE else "dirRo"))
    for label, row in renewal(cfg, root)["clients"].items():
        result[label].append(dict(source=row["source"], target=row["destination"], mode="dirRo"))
    for rows in result.values():
        targets = [path(row["target"]) for row in rows]
        for i, t in enumerate(targets):
            check(all(not (t.is_relative_to(u) or u.is_relative_to(t)) for u in targets[:i]),
                  "MOUNT_TARGET_OVERLAP")
    return result


def renewal(cfg, root):
    data = copy.deepcopy(cfg["renewal"])
    data.update(workRoot=str(root / "work"), issuerKey=str(root / "issuer" / "issuer.key"))
    data["server"]["source"] = str(root / component(cfg["configDir"]))
    for label in ROLES:
        row = data["clients"][label]
        check(row["uid"] == cfg["modules"][label], "CLIENT_OWNER_MISMATCH")
        check(row["credentialFormat"] == ("split" if label == "onboarding" else "aws-ini"),
              "CREDENTIAL_LAYOUT")
        row.update(source=str(root / component(cfg["clientDirs"][label])),
                   knownSha256=sha(probe(cfg["generation"], label)))
    return data


def predecessor(cfg):
    value = cfg.get("previous")
    check(isinstance(value, dict), "PREVIOUS_INVENTORY_REQUIRED")
    if value.keys() == {"absent"} and value["absent"] is True:
        return None
    fields = {"paths", "identities", "names", "hosts", "ips", "buckets"}
    check(value.keys() == fields | {"generation"} and component(value["generation"])
          and all(isinstance(value[k], list) and value[k]
                  and all(isinstance(v, str) and v for v in value[k]) for k in fields),
          "PREVIOUS_INVENTORY_REQUIRED")
    return value


def verify_empty(root):
    # Dedicated engine, before the first database, IAM or module. Include stopped containers.
    check(not os.path.lexists(root) and not docker("ps", "-aq", "--no-trunc")
          and not docker("volume", "ls", "-q"), "HOST_NOT_EMPTY")
    check(not any(p.is_dir() and (p / "owner.json").exists() for p in root.parent.iterdir()),
          "HOST_NOT_EMPTY")


def validate(cfg, path=None):
    path = path or site.path
    root = path(cfg["root"])
    check(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)) and not str(root).startswith("//"), "UNSAFE_ROOT")
    component(cfg["generation"])
    ids = {component(cfg["identities"][r]) for r in (*ROLES, "bootstrap")}
    old = predecessor(cfg)
    check(len(ids) == 3 and (old is None or ids.isdisjoint(old["identities"])), "SHARED_IDENTITY")
    check(component(cfg["writeProbe"]) != component(cfg["deniedProbe"]), "PROBE_COLLISION")
    data = renewal(cfg, root)
    bindings(cfg, root, path)
    names = [data["server"]["name"], *(data["clients"][r]["name"] for r in ROLES)]
    buckets = [data["clients"][r]["bucket"] for r in ROLES]
    check(len(set(buckets)) == 2 and (old is None or set(buckets).isdisjoint(old["buckets"]))
          and all(re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", b) for b in buckets),
          "SHARED_OR_INVALID_BUCKET")
    ip = str(ipaddress.IPv4Address(cfg["ip"]))
    if old is not None:
        check(not {n.lower() for n in names + [data["host"]]}.intersection(
                  n.lower() for n in old["names"] + old["hosts"])
              and ip not in old["ips"] and cfg["generation"] != old["generation"],
              "SHARED_GENERATION_IDENTITY")
    check(cfg["bindIp"] == cfg["advertiseIp"] == "127.0.0.1", "STORAGE_LOCAL_BIND")
    for key in ("memoryBytes", "pids", "tmpBytes", "volumeMB", "maxVolumes", "cpus", "timeout"):
        site.integer(cfg[key], 1, 2**63 - 1)
    ports = [site.integer(p, 1, 65535) for p in (cfg["master"], cfg["volume"], cfg["filer"], data["port"])]
    check(len(set(ports)) == 4, "PORT_COLLISION")
    targets = [path(p) for p in (cfg["dataTarget"], cfg["tmpTarget"], data["server"]["destination"])]
    for i, t in enumerate(targets):
        check(all(not (t.is_relative_to(u) or u.is_relative_to(t)) for u in targets[:i]),
              "MOUNT_TARGET_OVERLAP")
    leaves = [component(cfg["dataDir"]), cfg["configDir"], *(cfg["clientDirs"][r] for r in ROLES),
              *(v[0] for v in layout(cfg).values()), "work", "issuer", "state", "site.json",
              "owner.json", "cid", "ready", "final.json"]
    check(len(leaves) == len(set(leaves)), "SHARED_PATH")
    for role in ROLES:
        key = data["clients"][role]["knownKey"]
        check(re.fullmatch(r"[A-Za-z0-9_./-]+", key) and ".." not in key.split("/")
              and not key.startswith("/") and not key.endswith("/"), "INVALID_PROBE_KEY")
        check(key not in {cfg["prefixes"][role] + cfg[k] for k in ("writeProbe", "deniedProbe")},
              "PROBE_COLLISION")
    site.integer(cfg["renewSeconds"], 1, 86400)
    return root


def publish(path, raw, uid=0, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(raw)
            out.flush()
            os.fchown(out.fileno(), uid, uid)
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(out.name, path)
            common.sync_dir(path.parent)
        finally:
            Path(out.name).unlink(missing_ok=True)


def policy(row, prefix):
    arn = "arn:aws:s3:::" + row["bucket"]
    staging = row["label"] == "onboarding"
    actions = ["s3:GetObject", "s3:PutObject"]
    actions += (["s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"] if staging
                else ["s3:DeleteObject"])
    location = ["s3:GetBucketLocation"] + ([] if staging else ["s3:ListBucket"])
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": ["s3:PutObject", "s3:DeleteObject"],
         "Resource": [arn + "/" + row["knownKey"]]},
        {"Effect": "Allow", "Action": actions, "Resource": [arn + "/" + prefix + "*"]},
        {"Effect": "Allow", "Action": location, "Resource": [arn]},
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": [arn + "/" + row["knownKey"]]}]}


def identity(name):
    return {"name": name, "credentials": [{"accessKey": secrets.token_hex(10),
                                           "secretKey": secrets.token_hex(24)}]}


def credentials(entry):
    pair = entry["credentials"][0]
    return pair["accessKey"], pair["secretKey"]


def provision(cfg, root, final):
    for name in ("work", "issuer", "state"):
        (root / name).mkdir()
    (root / "state").chmod(0o755)
    for name, uid, gid, mode in layout(cfg).values():
        path = root / name
        path.mkdir()
        os.chown(path, uid, gid)
        path.chmod(mode)
    for name in (cfg["configDir"], *(cfg["clientDirs"][r] for r in ROLES)):
        (root / name).mkdir()
    publish(root / "site.json", encode(renewal(cfg, root)))
    site.configure(root / "site.json")
    server = site.SERVER
    uid = server["uid"]
    data = root / cfg["dataDir"]
    data.mkdir()
    os.chown(data, uid, uid)
    config = server["source"]
    tls = config / server["tlsDir"]
    tls.mkdir()
    os.chown(tls, uid, uid)
    os.chown(config, uid, uid)
    filer = '[leveldb2]\nenabled = true\ndir = ' + json.dumps(cfg["dataTarget"] + "/metadata") + '\n'
    publish(config / "filer.toml", filer.encode(), uid)
    iam = {"identities": [], "policies": []}
    with tempfile.TemporaryDirectory(dir=root / "work") as window:
        window = Path(window)
        certs.prepare_pair(window, True)
        for row in site.CLIENTS:
            label = row["label"]
            prefix = cfg["prefixes"][label]
            check(re.fullmatch(r"(?:[a-zA-Z0-9_.-]+/)*", prefix) and (prefix or label == "udp"),
                  "INVALID_S3_PREFIX")
            entry = identity(component(cfg["identities"][label]))
            entry["policyNames"] = [entry["name"]]
            iam["identities"].append(entry)
            iam["policies"].append({"name": entry["name"], "content": json.dumps(policy(row, prefix))})
            access, secret = credentials(entry)
            values = [access, secret] if label == "onboarding" else [
                f"[default]\naws_access_key_id = {access}\naws_secret_access_key = {secret}"]
            os.chown(row["source"], row["uid"], row["uid"])
            for (_, file), value in zip(row["credentialFiles"], values, strict=True):
                publish(row["source"] / file, (value + "\n").encode(), row["uid"], 0o400)
            stores.assemble(window, row)
        for name, (path, owner) in site.TARGETS.items():
            publish(path, (window / name).read_bytes(), owner, rotation.target_mode(name))
    final_iam = encode(iam)
    publish(root / "final.json", final_iam, uid)
    bootstrap = identity(component(cfg["identities"]["bootstrap"]))
    bootstrap["actions"] = ["Admin:" + row["bucket"] for row in site.CLIENTS]
    iam["identities"].append(bootstrap)
    publish(config / "s3.json", encode(iam), uid)
    publish(root / "site.json", encode(renewal(cfg, final)))
    publish(root / "owner.json", encode({"digest": sha(encode(cfg)), "nonce": secrets.token_hex(16),
            "initial": sha(encode(iam)), "final": sha(final_iam), "directories": directories(root)}))
    common.sync_dir(tls)
    for directory in root.iterdir():
        if directory.is_dir():
            common.sync_dir(directory)
    common.sync_dir(root)


def directories(root):
    return {p.name: [s.st_dev, s.st_ino, s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)]
            for p in root.iterdir() if stat.S_ISDIR((s := p.lstat()).st_mode)}


def docker(*args):
    return common.docker("STORAGE_ENGINE_" + args[0].upper(), *args).stdout.decode().strip()


# One weed server, including its auxiliary RPC listeners, on loopback.
# Forward only the TLS stream inside this namespace. The A5 Docker archive
# already supplies the static TCP proxy. No host listener or published port.
# The certificate renewal compares the whole process tree before and after its
# checks: once ready, this shell waits on a pipe and never forks a helper.
BUSYBOX = "/usr/bin/busybox"
PROXY = "/usr/bin/docker-proxy"
SUPERVISE = """set -eu
address=$1
port=$2
pipe=$3/ouf-wait
shift 3
/busybox rm -f "$pipe"
/busybox mkfifo "$pipe"
exec 9<>"$pipe"
/usr/local/bin/weed "$@" 9>&- &
backend=$!
trap 'kill "$backend" 2>/dev/null || :; wait "$backend" || :; exit 0' TERM INT
hex=$(printf '%04X' "$port")
until /busybox grep -q "0100007F:$hex 00000000:0000 0A " /proc/net/tcp; do
    kill -0 "$backend" 2>/dev/null || exit 1
    /busybox sleep 1
done
# fd 3 carries the proxy startup notification, not application data.
/docker-proxy -proto tcp -host-ip "$address" -host-port "$port" -container-ip 127.0.0.1 -container-port "$port" 3>/dev/null 9>&- &
frontend=$!
stop() {
    trap '' TERM INT
    kill "$frontend" 2>/dev/null || :
    wait "$frontend" || :
    kill "$backend" 2>/dev/null || :
    wait "$backend" || :
}
trap 'stop; exit 0' TERM INT
while kill -0 "$frontend" 2>/dev/null && kill -0 "$backend" 2>/dev/null; do
    read -t 1 -r _ <&9 || :
done
stop
exit 1
"""


def command(cfg, server, port):
    target = server["destination"]
    tls = target + "/" + server["tlsDir"]
    return ["sh", "-c", SUPERVISE, "storage", cfg["ip"], str(port), cfg["tmpTarget"],
            "-logtostderr=true", "server", "-ip=127.0.0.1", "-ip.bind=127.0.0.1",
            "-dir=" + cfg["dataTarget"], f"-master.port={cfg['master']}",
            f"-master.volumeSizeLimitMB={cfg['volumeMB']}", f"-volume.port={cfg['volume']}",
            f"-volume.max={cfg['maxVolumes']}", "-filer", f"-filer.port={cfg['filer']}",
            "-s3", f"-s3.port={port}", "-s3.port.https=0", "-s3.port.iceberg=0",
            "-s3.port.lance=0", "-s3.config=" + target + "/s3.json",
            "-s3.key.file=" + tls + "/server.key", "-s3.cert.file=" + tls + "/server.pem"]


def launch(cfg, root, owner):
    from tools.module_release import protections
    spec = protections.host("storage", cfg["memoryBytes"])
    check(cfg["cpus"] * 10**9 == spec["NanoCpus"] and cfg["pids"] == spec["PidsLimit"], "STORAGE_LIMITS")
    server = site.SERVER
    if "networkId" in cfg:
        fmt = "[{{json .Id}},{{json .Internal}},{{json .Driver}},{{json .IPAM.Config}},{{json .Containers}}]"
        ident, internal, driver, subnets, peers = json.loads(docker("network", "inspect", "-f", fmt, site.NETWORK))
        allowed = {server["name"], *(row["name"] for row in cfg["renewal"]["clients"].values())}
        check(ident == cfg["networkId"] and internal is True and driver == "bridge"
              and [s["Subnet"] for s in subnets] == [cfg["subnet"]]
              and all(row["Name"] in allowed for row in (peers or {}).values()), "STORAGE_NETWORK_DRIFT")
    uid, target = server["uid"], server["destination"]
    cmd = command(cfg, server, site.PORT)
    mounts = {(str(root / cfg["dataDir"]), cfg["dataTarget"], True),
              (str(server["source"]), target, False), (BUSYBOX, "/busybox", False),
              (PROXY, "/docker-proxy", False)}
    path = root / "cid"
    if not path.exists():
        found = docker("ps", "-aq", "--no-trunc", "--filter", "name=^/" + re.escape(server["name"]) + "$")
        if not found:
            check(not any((root / cfg["dataDir"]).iterdir()), "DATA_NOT_EMPTY")
            found = docker("create", "--name", server["name"], "--network", site.NETWORK,
                           "--ip", cfg["ip"], "--network-alias", site.HOST, "--pull=never",
                           "--label", LABEL + "=" + owner["nonce"], "--restart=no", "--read-only",
                           "--user", f"{uid}:{uid}", *protections.cli("storage", cfg["memoryBytes"]), "--workdir", target,
                           "--tmpfs", cfg["tmpTarget"] + ":rw,noexec,nosuid,nodev,size=" + str(cfg["tmpBytes"]) + ",mode=1777",
                           "--mount", f"type=bind,src={root / cfg['dataDir']},dst={cfg['dataTarget']}",
                           "--mount", f"type=bind,src={server['source']},dst={target},readonly",
                           "--mount", f"type=bind,src={BUSYBOX},dst=/busybox,readonly",
                           "--mount", f"type=bind,src={PROXY},dst=/docker-proxy,readonly",
                           "--entrypoint", "/busybox", server["image"], *cmd)
    else:
        found = path.read_text()
    check(site.HEX.fullmatch(found), "INVALID_STORAGE_CID")
    fields = ("Id", "Name", "Image", "Config.User", "Config.Labels", "Config.Cmd", "Mounts",
              "NetworkSettings.Networks", "State.Running", "HostConfig.PortBindings",
              "HostConfig.PublishAllPorts", "Config.Entrypoint")
    fmt = "[" + ",".join("{{json ." + field + "}}" for field in fields) + "]"
    cid, name, image, user, labels, args, actual, nets, running, ports, publish_all, entry = json.loads(
        docker("inspect", "--type", "container", "--format", fmt, found))
    check((cid, name, image, user, args) == (found, "/" + server["name"], server["image"], f"{uid}:{uid}", cmd)
          and labels.get(LABEL) == owner["nonce"] and not ports and not publish_all
          and entry == ["/busybox"] and len(actual) == len(mounts)
          and {(m["Source"], m["Destination"], m["RW"]) for m in actual if m["Type"] == "bind"} == mounts
          and set(nets) == {site.NETWORK}, "STORAGE_OWNER_DRIFT")
    endpoint = nets[site.NETWORK]
    check((endpoint.get("IPAMConfig") or {}).get("IPv4Address") == cfg["ip"]
          and site.HOST in (endpoint.get("Aliases") or [])
            and (not running or endpoint["IPAddress"] == cfg["ip"]
                 and ("networkId" not in cfg or endpoint["NetworkID"] == cfg["networkId"])), "STORAGE_ENDPOINT_DRIFT")
    protections.inspect(docker, "storage", cfg["memoryBytes"], cid)
    if not path.exists():
        publish(path, cid.encode())
    if not running:
        docker("start", cid)
    return cid


def request(cfg, auth, method, bucket, key="", body=b"", *, limit=None):
    path = "/" + bucket + ("/" + quote(key, safe="/") if key else "")
    headers = {"host": f"{site.HOST}:{site.PORT}", "x-amz-content-sha256": sha(body),
               "x-amz-date": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}
    if auth is None:
        check(method == "GET" and not body, "ANONYMOUS_READ_ONLY")
    else:
        headers["authorization"] = s3get.authorization(*auth, site.REGION, path, headers, method)
    ctx = ssl.create_default_context(cafile=str(site.TARGETS["ca.pem"][0]))
    with socket.create_connection((cfg["ip"], site.PORT), timeout=cfg["timeout"]) as raw:
        with ctx.wrap_socket(raw, server_hostname=site.HOST) as peer:
            check(sha(peer.getpeercert(binary_form=True)) ==
                  certs.fingerprint(site.TARGETS["server.pem"][0].read_bytes()), "TLS_LEAF_DRIFT")
            conn = http.client.HTTPConnection(site.HOST, site.PORT)
            conn.sock = peer
            conn.request(method, path, body, headers)
            with conn.getresponse() as result:
                if result.status >= 500 or result.status in (408, 425, 429):
                    raise Wait("S3_UNAVAILABLE")
                if limit is None:
                    return result.status, result.read(8192)
                data = result.read(limit+1)
                check(len(data) <= limit and not result.length, "INCOMPLETE_READ")
                return result.status, data


def seed(cfg, auth, row):
    bucket, key = row["bucket"], row["knownKey"]
    status, _ = request(cfg, auth, "HEAD", bucket)
    if status == 404:
        code, _ = request(cfg, auth, "PUT", bucket)
        if code == 409:
            raise Wait("BUCKET_CREATING")
        check(code == 200, "BUCKET_CREATION_DENIED")
    else:
        check(status == 200, "BUCKET_CHECK_DENIED")
    status, body = request(cfg, auth, "GET", bucket, key)
    if status == 404:
        value = probe(cfg["generation"], row["label"])
        check(request(cfg, auth, "PUT", bucket, key, value)[0] == 200, "PROBE_CREATION_DENIED")
    else:
        check(status == 200 and sha(body) == row["knownSha256"], "PROBE_CONFLICT")


def verify(cfg, iam, first):
    for row, other, entry in zip(site.CLIENTS, reversed(site.CLIENTS), iam["identities"], strict=True):
        auth = credentials(entry)
        bucket, key = row["bucket"], row["knownKey"]
        code, body = request(cfg, auth, "GET", bucket, key)
        if code == 404:
            raise Wait("PROBE_NOT_VISIBLE")
        check(code == 200 and sha(body) == row["knownSha256"], "PROBE_READ_FAILED")
        check(request(cfg, auth, "GET", other["bucket"], other["knownKey"])[0] == 403,
              "CROSS_READ_NOT_DENIED")
        if first:
            # Only synthetic keys under the new generation, never a business object.
            write_key = cfg["prefixes"][row["label"]] + cfg["writeProbe"]
            code, previous = request(cfg, auth, "GET", bucket, write_key)
            if code == 404:
                check(request(cfg, auth, "PUT", bucket, write_key, body)[0] == 200, "PUT_DENIED")
            else:
                check(code == 200 and previous == body, "WRITE_PROBE_CONFLICT")
            check(request(cfg, auth, "GET", bucket, write_key) == (200, body), "PUT_NOT_VERIFIED")
            denied = cfg["prefixes"][other["label"]] + cfg["deniedProbe"]
            check(request(cfg, auth, "PUT", other["bucket"], denied, body)[0] == 403,
                  "CROSS_WRITE_NOT_DENIED")


def reconcile(cfg, root):
    common.private_dir(root)
    owner = json.loads(common.file(root / "owner.json").read_bytes())
    check(owner["digest"] == sha(encode(cfg)) and directories(root) == owner["directories"],
          "GENERATION_OR_DIRECTORY_DRIFT")
    check(common.file(root / "site.json").read_bytes() == encode(renewal(cfg, root)), "PROFILE_DRIFT")
    site.configure(root / "site.json")
    if (root / "state" / "pending.json").exists():
        raise Wait("RENEWAL_PENDING")
    if not (root / "ready").exists():
        for name, *_ in layout(cfg).values():
            check(not any((root / name).iterdir()), "MODULE_DIRECTORY_NOT_EMPTY")
    current = site.SERVER["source"] / "s3.json"
    raw = common.file(current).read_bytes()
    initial = (root / "final.json").exists()
    check(sha(raw) == owner["initial" if initial else "final"], "S3_POLICY_DRIFT")
    iam = json.loads(raw)
    cid = launch(cfg, root, owner)
    if initial:
        check(common.sha(root / "final.json") == owner["final"], "S3_POLICY_DRIFT")
        for row in site.CLIENTS:
            seed(cfg, credentials(iam["identities"][-1]), row)
        # Revoke the bootstrap principal before declaring the server usable.
        docker("stop", cid)
        os.replace(root / "final.json", current)
        common.sync_dir(current.parent)
        common.sync_dir(root)
        raise Wait("RESTART_WITH_CLIENT_POLICIES")
    ready = root / "ready"
    verify(cfg, iam, not ready.exists())
    if not ready.exists():
        publish(ready, cid.encode())
    check(ready.read_text() == cid, "STORAGE_CID_CHANGED")
    return {"status": "READY", "cid": cid, "site": str(root / "site.json"), "binds": bindings(cfg, root)}


def apply(cfg):
    import fcntl

    root = validate(cfg)
    site.secure_directory(root.parent)
    fd = os.open(root.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = predecessor(cfg)
        previous = [Path(p) for p in old["paths"]] if old else []
        check_paths(root, previous, resume=True)
        inventory(root, previous)
        if root.exists():
            common.private_dir(root)
        resume = (root / "owner.json").is_file()
        if not resume:
            if old is None:
                verify_empty(root)
            else:
                separate(root, previous)
            inventory(root, peers(cfg))
            with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
                stage = Path(tmp) / "generation"
                stage.mkdir(mode=0o700)
                provision(cfg, stage, root)
                if old is None:
                    verify_empty(root)
                # After a power cut the new name can survive without the contents: put them on disk first.
                os.sync()
                stage.rename(root)
                common.sync_dir(root.parent)
        import main as job
        with job.locked(root / "state"):
            return reconcile(cfg, root)
    finally:
        os.close(fd)


def stopped():
    """Started and already gone: waiting alone will not help, its log says why."""
    try:
        return docker("inspect", "--type", "container", "--format", "{{.State.Status}}",
                      site.SERVER["name"]) == "exited"
    except (OSError, common.Held):
        return False


def run(cfg):
    try:
        return apply(cfg)
    except ssl.SSLCertVerificationError:
        return {"status": "REFUSED", "reason": "TLS_VERIFICATION"}
    except ConnectionError as exc:
        return {"status": "RETRY", "reason": "STORAGE_STOPPED" if stopped() else type(exc).__name__}
    except (OSError, http.client.HTTPException, Wait) as exc:
        return {"status": "RETRY", "reason": str(exc) if isinstance(exc, Wait) else type(exc).__name__}
    except common.Held as exc:
        transient = any(code in str(exc) for code in ("_EXIT_", "_TIMEOUT", "_EXEC", "RENEWAL_BUSY"))
        return {"status": "RETRY" if transient else "REFUSED", "reason": str(exc)}
    except (ValueError, KeyError, TypeError) as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch("[A-Z_]+", str(exc)) else "INVALID_PROFILE"
        return {"status": "REFUSED", "reason": reason}


def renew(root, check_only):
    # Reuse the installed algorithm in a separate process with its own status, lock and pending.
    import main as job
    site.secure_directory(root)
    common.private_dir(root)
    common.file(root / "ready")
    job.STATE = root / "state"
    sys.argv = [sys.argv[0], "--config", str(root / "site.json")] + (["--check"] if check_only else [])
    return job.main()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("prepare", "check", "renew"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if os.geteuid() != 0:
        parser.error("ROOT_REQUIRED")
    if args.action != "prepare":
        return renew(args.path, args.action == "check")
    site.secure_directory(args.path.parent)
    info = common.file(args.path).stat()
    common.need(info.st_uid == 0 and not info.st_mode & 0o022, "PROFILE_CUSTODY")
    result = run(json.loads(args.path.read_bytes()))
    print(json.dumps(result))
    return {"READY": 0, "RETRY": 75, "REFUSED": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
