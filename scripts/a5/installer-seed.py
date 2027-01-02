"""Compile one private NoCloud projection. No host discovery or credential resolver."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from tools.module_release.contract import inline_secret
from tools.privileged_executor.bootstrap import initial_profile
from tools.site_profile.generate import build, canonical, _json, read_profile, normalize, digest as profile_digest
from tools.site_profile.runner import binding as runner_binding


GITHUB_TOKEN = re.compile(rb"(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{36}")


def require(ok):
    if not ok:
        raise ValueError("SEED_BINDING")


def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()))


def public_key(value):
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", value))
    raw = base64.b64decode(value.split()[1], validate=True)
    require(raw[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20")


def validate(binding, policy, cfg):
    fields(binding, "hostId seedRef switchName runRoot imagePath imageSha512 custodian custodianKey "
           "sshPort seedRoot cidr address networkAuthorized protected environment environmentId "
           "reviewerId reviewKey validFrom validUntil cloneUrl dockerUrl dockerSha256 "
           "containerdUrl containerdSha256")
    b = binding
    require(not any(inline_secret(value) for value in b.values() if isinstance(value, str)))
    # Include nested profile paths and tokens embedded in otherwise valid names or URLs.
    require(not GITHUB_TOKEN.search(canonical([b, cfg])))
    require(b["hostId"] == cfg["hostId"] and b["seedRef"] == cfg["seedRef"])
    require(b["networkAuthorized"] is True and b["protected"] is True)
    for k in ("validFrom", "validUntil", "sshPort", "environmentId", "reviewerId"):
        require(type(b[k]) is int and b[k] > 0)
    require(b["validFrom"] <= time.time() < b["validUntil"] and b["sshPort"] <= 65535)
    for k in ("environment", "switchName"):
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,99}", b[k]))
    for k in ("runRoot", "imagePath"):
        require(isinstance(b[k], str) and b[k].isascii() and b[k].isprintable()
                and Path(b[k]).is_absolute() and not b[k].startswith(("\\\\", "//")))
    net = ipaddress.IPv4Network(b["cidr"])
    addr = ipaddress.IPv4Address(b["address"])
    require(str(addr) == b["address"] and addr in net and not addr.is_loopback
            and not addr.is_multicast and addr not in (net.network_address, net.broadcast_address))
    for k in ("custodianKey", "reviewKey"):
        public_key(b[k])
    require(b["custodianKey"] != b["reviewKey"] and b["custodian"] != cfg["runnerAccount"])
    for name in (b["custodian"], cfg["runnerAccount"]):
        require(re.fullmatch("[a-z_][a-z0-9_-]{0,30}", name) and name not in ("root", "nobody"))
    require(len(cfg["dnsName"]) <= 64 and cfg["dnsName"].isascii())
    root = PurePosixPath(b["seedRoot"])
    require(re.fullmatch("/opt/[a-zA-Z0-9_-]+", b["seedRoot"]) and root.name != "ouf-a2")
    reserved = [root, PurePosixPath("/opt/ouf-a2"), PurePosixPath("/usr/local/sbin/ouf-a2"),
                PurePosixPath("/etc/sudoers.d/ouf-a2")]
    for raw in (*cfg["paths"].values(), *policy["host"]["paths"]["bindRoots"]):
        path = PurePosixPath(raw)
        require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in reserved))
    for k in ("dockerUrl", "containerdUrl", "cloneUrl"):
        require(re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9_./+-]+", b[k]))
        url = urlsplit(b[k])
        require(url.hostname and url.port != 0 and ".." not in url.path.split("/"))
    require(urlsplit(b["cloneUrl"]).path.removesuffix(".git") == "/" + cfg["runnerRepository"])
    require(re.fullmatch("[0-9a-f]{128}", b["imageSha512"]))
    for k in ("dockerSha256", "containerdSha256"):
        require(re.fullmatch("[0-9a-f]{64}", b[k]))
    versions = policy["release"]["versions"]
    pins = {k: versions[k] for k in ("python", "git", "gh", "openssl", "sudo", "util-linux",
                                     "docker", "containerd")}
    require(all(re.fullmatch(r"[0-9][0-9A-Za-z.:+-]*", v) for v in pins.values()))
    require(re.fullmatch(r"3\.13\.[0-9]+", pins["python"]))
    for k in ("docker", "containerd"):
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pins[k]))
    return pins


def approved_scripts(commit):
    require(re.fullmatch("[0-9a-f]{40}", commit))
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}

    def cat(kind, ref):
        return subprocess.check_output(["git", "--no-replace-objects", "cat-file", kind, ref],
                                       cwd=REPO, env=env, stdin=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)

    require(cat("-t", commit).strip() == b"commit")
    scripts = {}
    for name in ("installer-seed.guest.py", "install-docker.sh"):
        blob = cat("blob", f"{commit}:scripts/a5/{name}")
        require(blob and (HERE / name).read_bytes().replace(b"\r\n", b"\n") == blob)
        scripts[name] = blob
    return scripts


def public_names(profile, host_id):
    # A site domain can denote a zone. Only concrete public origins are hostnames.
    origins = {row["publicOrigin"] for row in profile["endpoints"].values()
               if row.get("hostId") == host_id and row.get("publicOrigin")}
    if profile.get("openData") and any(m["enabled"] and m["module"] == "gateway"
                                      and m["hostId"] == host_id for m in profile["modules"].values()):
        origins.add(profile["openData"]["publicOrigin"])
    return sorted({urlsplit(origin).hostname for origin in origins})


def render(batch, host_id, binding, public=()):
    cfg = initial_profile(batch, host_id)
    runner_binding(cfg)
    policy = batch["hosts"][host_id]["policy"]
    pins = validate(binding, policy, cfg)
    vm = {k: binding[k] for k in ("switchName", "runRoot", "imagePath", "imageSha512")}
    cap = policy["host"]["capacity"]
    for k, name, scale, low, high in (("cpuMillis", "cpuCount", 1000, 1, 64),
                                     ("memoryBytes", "memoryGiB", 1 << 30, 2, 256),
                                     ("diskBytes", "diskGiB", 1 << 30, 16, 16384)):
        vm[name], remainder = divmod(cap[k], scale)
        require(not remainder and low <= vm[name] <= high)
    short_name = cfg["dnsName"].split(".")[0].lower()
    require(re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", short_name))
    require(sum(item["policy"]["host"]["dnsName"].split(".")[0].lower() == short_name
                for item in batch["hosts"].values()) == 1)
    vm["vmName"] = short_name
    guest = {k: v for k, v in binding.items() if k not in vm}
    scripts = approved_scripts(cfg["deployCommit"])
    guest.update(initial=cfg, publicNames=list(public), pins=pins, bindingSha256=hashlib.sha256(canonical(binding)).hexdigest(),
                 scriptSha256={k: hashlib.sha256(v).hexdigest() for k, v in scripts.items()})
    root = binding["seedRoot"]

    def file(name, data):
        return {"path": root + "/" + name, "permissions": "0600", "owner": "root:root",
                "encoding": "b64", "content": base64.b64encode(data).decode("ascii")}

    files = [file("seed.json", canonical(guest))]
    files.extend(file(name, data) for name, data in scripts.items())
    cloud = {
        "fqdn": cfg["dnsName"], "prefer_fqdn_over_hostname": True,
        "disable_root": True, "ssh_pwauth": False, "ssh_deletekeys": True,
        "allow_public_ssh_keys": False,
        "users": [{"name": binding["custodian"], "shell": "/bin/bash", "lock_passwd": True,
                   "sudo": "ALL=(ALL) NOPASSWD:ALL", "ssh_authorized_keys": [binding["custodianKey"]]}],
        "write_files": files,
        "runcmd": [["/usr/bin/python3", "-I", "-B", root + "/installer-seed.guest.py", "boot"]],
    }
    data = b"#cloud-config\n" + canonical(cloud) + b"\n"
    return {**vm, "userData": base64.b64encode(data).decode("ascii"),
            "userDataSha256": hashlib.sha256(data).hexdigest()}


def compile_host(path, pin, host_id):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin)
    ctx = _json(raw, "$")
    fields(ctx, "contract profile profileSha256 manifest facts binding" + (" t2" if "t2" in ctx else ""))
    require(ctx["contract"] == "ouf.a5-seed.v1" and isinstance(ctx["facts"], list))
    for row in ctx["facts"]:
        fields(row, "path sha256")
    base = path.parent
    t2 = None
    if "t2" in ctx:
        require(isinstance(ctx["t2"], list))
        ref, source, digest, bindings, bindings_digest = ctx["t2"]
        t2 = ref, base / source, digest, base / bindings, bindings_digest
    batch = build(base / ctx["profile"], base / ctx["manifest"],
                  [(base / r["path"], r["sha256"]) for r in ctx["facts"]], t2=t2)
    require(batch["plan"]["inputs"]["profileSha256"] == ctx["profileSha256"])
    profile = normalize(read_profile(base / ctx["profile"]))
    require(profile_digest(profile) == ctx["profileSha256"])
    return render(batch, host_id, ctx["binding"], public_names(profile, host_id))


if __name__ == "__main__":
    try:
        context, digest, host = sys.argv[1:]
        sys.stdout.buffer.write(canonical(compile_host(Path(context), digest, host)))
    except Exception:
        sys.exit('{"status":"HELD","code":"SEED_INPUT","field":"$"}')
