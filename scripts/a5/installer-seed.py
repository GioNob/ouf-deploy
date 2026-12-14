"""Compile one private NoCloud projection. No host discovery or credential resolver."""
import base64
from contextlib import contextmanager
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
from tools.privileged_executor.bootstrap import Invalid as InitialInvalid, initial_profile
from tools.site_profile.schema import Invalid, SCHEMA, _check
from tools.site_profile.generate import build, canonical, _json
from tools.site_profile.runner import binding as runner_binding


GITHUB_TOKEN = re.compile(rb"(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{36}")
PIN_NAMES = ("python", "git", "gh", "openssl", "sudo", "util-linux", "docker", "containerd")


class SeedError(ValueError):
    def __init__(self, field, code="SEED_BINDING"):
        super().__init__(code)
        self.code, self.field = code, field


def require(ok, field="$", code="SEED_BINDING"):
    if not ok:
        raise SeedError(field, code)


@contextmanager
def at(field):
    """Replace parser exceptions (which may contain private values) with a public path."""
    try:
        yield
    except (ValueError, TypeError):
        raise SeedError(field) from None


def fields(obj, names, field):
    require(isinstance(obj, dict), field)
    expected = names.split()
    for name in expected:
        require(name in obj, field + "." + name)
    require(len(obj) == len(expected), field)


def public_key(value):
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", value))
    raw = base64.b64decode(value.split()[1], validate=True)
    require(raw[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20")


def valid_mac(value):
    return (isinstance(value, str) and re.fullmatch(r"[0-9a-f][02468ace](?::[0-9a-f]{2}){5}", value)
            and value != "00:00:00:00:00:00")


def validate(binding, policy, cfg):
    fields(binding, "hostId seedRef switchName runRoot imagePath imageSha512 custodian custodianKey "
           "sshPort seedRoot cidr address macAddress timeSyncSeconds networkAuthorized protected "
           "environment environmentId reviewerId reviewKey validFrom validUntil cloneUrl dockerUrl "
           "dockerSha256 containerdUrl containerdSha256", "$.binding")
    b = binding
    numbers = ("validFrom", "validUntil", "sshPort", "environmentId", "reviewerId", "timeSyncSeconds")
    for k, value in b.items():
        field = "$.binding." + k  # closed set checked above
        if k in numbers:
            require(type(value) is int and value > 0, field)
        elif k in ("networkAuthorized", "protected"):
            require(value is True, field)
        else:
            require(isinstance(value, str) and not inline_secret(value)
                    and not GITHUB_TOKEN.search(canonical(value)), field)
    require(not GITHUB_TOKEN.search(canonical(cfg)), "$.hosts.*")
    for k in ("hostId", "seedRef"):
        require(b[k] == cfg[k], "$.binding." + k)
    now = time.time()
    require(b["validFrom"] <= now, "$.binding.validFrom")
    require(now < b["validUntil"], "$.binding.validUntil")
    require(b["sshPort"] <= 65535, "$.binding.sshPort")
    require(b["timeSyncSeconds"] <= 600, "$.binding.timeSyncSeconds")
    require(valid_mac(b["macAddress"]), "$.binding.macAddress")
    for k in ("environment", "switchName"):
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,99}", b[k]), "$.binding." + k)
    for k in ("runRoot", "imagePath"):
        require(b[k].isascii() and b[k].isprintable() and Path(b[k]).is_absolute()
                and not b[k].startswith(("\\\\", "//")), "$.binding." + k)
    with at("$.binding.cidr"):
        net = ipaddress.IPv4Network(b["cidr"])
    with at("$.binding.address"):
        addr = ipaddress.IPv4Address(b["address"])
        require(str(addr) == b["address"] and addr in net and not addr.is_loopback
                and not addr.is_multicast and addr not in (net.network_address, net.broadcast_address))
    for k in ("custodianKey", "reviewKey"):
        with at("$.binding." + k):
            public_key(b[k])
    require(b["custodianKey"] != b["reviewKey"], "$.binding.reviewKey")
    require(b["custodian"] != cfg["runnerAccount"] and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", b["custodian"])
            and b["custodian"] not in ("root", "nobody"), "$.binding.custodian")
    require(len(cfg["dnsName"]) <= 64 and cfg["dnsName"].isascii(), "$.hosts.*.dnsName")
    root = PurePosixPath(b["seedRoot"])
    require(re.fullmatch("/opt/[a-zA-Z0-9_-]+", b["seedRoot"]) and root.name != "ouf-a2",
            "$.binding.seedRoot")
    reserved = [root, PurePosixPath("/opt/ouf-a2"), PurePosixPath("/usr/local/sbin/ouf-a2"),
                PurePosixPath("/etc/sudoers.d/ouf-a2")]
    for raw in (*cfg["paths"].values(), *policy["host"]["paths"]["bindRoots"]):
        path = PurePosixPath(raw)
        require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in reserved),
                "$.binding.seedRoot")
    for k in ("dockerUrl", "containerdUrl", "cloneUrl"):
        with at("$.binding." + k):
            require(re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9_./+-]+", b[k]))
            url = urlsplit(b[k])
            require(url.hostname and url.port != 0 and ".." not in url.path.split("/"))
    require(urlsplit(b["cloneUrl"]).path.removesuffix(".git") == "/" + cfg["runnerRepository"],
            "$.binding.cloneUrl")
    require(re.fullmatch("[0-9a-f]{128}", b["imageSha512"]), "$.binding.imageSha512")
    for k in ("dockerSha256", "containerdSha256"):
        require(re.fullmatch("[0-9a-f]{64}", b[k]), "$.binding." + k)
    versions = policy["release"]["versions"]
    pins = {}
    for k in PIN_NAMES:
        field = "$.release.versions." + k
        require(k in versions, field, "MISSING_FIELD")
        pattern = r"[0-9][0-9A-Za-z.:+~-]*"
        if k == "python":
            pattern = r"3\.13\.[0-9]+"
        elif k in ("docker", "containerd"):
            pattern = r"[0-9]+\.[0-9]+\.[0-9]+"
        require(re.fullmatch(pattern, versions[k]), field)
        pins[k] = versions[k]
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


def render(batch, host_id, binding, macs):
    cfg = initial_profile(batch, host_id)
    runner_binding(cfg)
    policy = batch["hosts"][host_id]["policy"]
    pins = validate(binding, policy, cfg)
    require(isinstance(macs, dict) and macs.keys() == batch["hosts"].keys()
            and all(valid_mac(mac) for mac in macs.values())
            and len(set(macs.values())) == len(macs), "$.macAddresses")
    require(macs[host_id] == binding["macAddress"], "$.binding.macAddress")
    vm = {k: binding[k] for k in ("switchName", "runRoot", "imagePath", "imageSha512")}
    cap = policy["host"]["capacity"]
    for k, name, scale, low, high in (("cpuMillis", "cpuCount", 1000, 1, 64),
                                     ("memoryBytes", "memoryGiB", 1 << 30, 2, 256),
                                     ("diskBytes", "diskGiB", 1 << 30, 16, 16384)):
        vm[name], remainder = divmod(cap[k], scale)
        require(not remainder and low <= vm[name] <= high, "$.hosts.*.capacity." + k)
    short_name = cfg["dnsName"].split(".")[0].lower()
    require(re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", short_name), "$.hosts.*.dnsName")
    require(sum(item["policy"]["host"]["dnsName"].split(".")[0].lower() == short_name
                for item in batch["hosts"].values()) == 1, "$.hosts.*.dnsName")
    vm["vmName"] = short_name
    guest = {k: v for k, v in binding.items() if k not in vm}
    vm["macAddress"] = binding["macAddress"]
    try:
        scripts = approved_scripts(cfg["deployCommit"])
    except (ValueError, OSError, subprocess.SubprocessError):
        raise SeedError("$.release.deployCommit", "SEED_SCRIPT") from None
    guest.update(initial=cfg, pins=pins, bindingSha256=hashlib.sha256(canonical(binding)).hexdigest(),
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


def build_batch(profile, manifest, facts, t2):
    try:
        return build(profile, manifest, facts, t2=t2)
    except Invalid as error:
        # C1 masks arbitrary map keys. Refine only known package names on rejection.
        if error.field == "$.release.versions.*" and error.code in ("INVALID_FORMAT", "WRONG_TYPE"):
            rule = SCHEMA["$defs"]["release"]["properties"]["versions"]["additionalProperties"]
            versions = _json(profile.read_bytes(), "$")["release"]["versions"]
            for name in PIN_NAMES:
                if name in versions:
                    _check(versions[name], rule, "$.release.versions." + name)
        raise


def compile_host(path, pin, host_id):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, "$", "SEED_INPUT")
    ctx = _json(raw, "$")
    require(isinstance(ctx, dict), "$", "SEED_INPUT")
    names = "contract profile profileSha256 manifest facts binding"
    fields(ctx, names + "".join(" " + k for k in ("t2", "macAddresses") if k in ctx), "$")
    require(ctx["contract"] == "ouf.a5-seed.v1", "$.contract")
    require(isinstance(ctx["facts"], list), "$.facts")
    for i, row in enumerate(ctx["facts"]):
        fields(row, "path sha256", f"$.facts[{i}]")
        require(isinstance(row["path"], str), f"$.facts[{i}].path")
    base = path.parent
    t2 = None
    if "t2" in ctx:
        with at("$.t2"):
            require(isinstance(ctx["t2"], list))
            ref, source, digest, bindings, bindings_digest = ctx["t2"]
            t2 = ref, base / source, digest, base / bindings, bindings_digest
    for name in ("profile", "manifest"):
        require(isinstance(ctx[name], str), "$." + name)
    batch = build_batch(base / ctx["profile"], base / ctx["manifest"],
                        [(base / r["path"], r["sha256"]) for r in ctx["facts"]], t2)
    require(batch["plan"]["inputs"]["profileSha256"] == ctx["profileSha256"], "$.profileSha256")
    binding = ctx["binding"]
    require(isinstance(binding, dict), "$.binding")
    macs = ctx.get("macAddresses", {host_id: binding.get("macAddress")})
    return render(batch, host_id, binding, macs)


if __name__ == "__main__":
    try:
        context, digest, host = sys.argv[1:]
        sys.stdout.buffer.write(canonical(compile_host(Path(context), digest, host)))
    except (Invalid, InitialInvalid, SeedError) as error:
        sys.exit(json.dumps({"status": "HELD", "code": error.code, "field": error.field}))
    except Exception:
        sys.exit('{"status":"HELD","code":"SEED_INPUT","field":"$"}')
