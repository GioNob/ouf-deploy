"""Root-only NoCloud entry point. The boot command never accepts an approval."""
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).absolute().parent
PACKAGES = ("git", "gh", "openssl", "sudo", "util-linux")
RUNTIME_MANIFEST = Path("/etc/a5-runtime.sha256")
RUNTIME_BINARIES = (
    *(Path("/usr/bin") / name for name in ("docker", "dockerd", "docker-init", "docker-proxy", "runc")),
    *(Path("/usr/local/bin") / name for name in ("containerd", "containerd-shim-runc-v2", "ctr")),
)
ENV = {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
       "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


class Held(Exception):
    pass


def check(ok, code):
    if not ok:
        raise Held(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    value = json.loads(raw.decode("utf-8"))
    check(canonical(value) == raw, "SEED_ENCODING")
    return value


def run(*args, data=b"", timeout=None):
    return subprocess.run(args, check=True, input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV, cwd="/", timeout=timeout).stdout


def trusted(path):
    for node in (*reversed(path.parents), path):
        info = node.lstat()
        check(info.st_uid == 0 and not stat.S_ISLNK(info.st_mode)
              and not info.st_mode & 0o022, "SEED_OWNER")


def private_record(path):
    trusted(path)
    check(path.is_file() and path.stat().st_nlink == 1
          and stat.S_IMODE(path.stat().st_mode) == 0o600, "SEED_MODE")
    return decode(path.read_bytes())


def read(name):
    return private_record(ROOT / name)


def record(name, value, directory=None):
    # Reserve once, sync before the next effect. Even a torn file blocks replay.
    # A record attests every earlier effect (clone, checkout, SSH host keys from
    # cloud-init, runtime files): make them all durable first, or a forced reset
    # can leave a valid record over empty files (banco 15/12, R1 and R2).
    os.sync()
    directory = directory or ROOT
    with (directory / name).open("xb") as stream:
        stream.write(canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(directory)


def sync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked():
    import fcntl
    trusted(ROOT)
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def check_network(seed, uplink):
    net = ipaddress.IPv4Network(seed["cidr"])
    interfaces = json.loads(run("ip", "-j", "-d", "-4", "addr", "show", "up", "scope", "global"))
    active = [i for i in interfaces if i["addr_info"]]

    def addresses(interface):
        return [(a["local"], a["prefixlen"]) for a in interface["addr_info"]]

    external = [i for i in active if addresses(i) == [(seed["address"], net.prefixlen)]]
    check(len(external) == 1 and ipaddress.IPv4Address(seed["address"]) in net, "SEED_NETWORK")
    name = external[0]["ifname"]
    check(name and (uplink is None or name == uplink), "SEED_NETWORK")
    # ip -4 may omit link-layer attributes. Query the selected device explicitly.
    links = json.loads(run("ip", "-j", "link", "show", "dev", name))
    check(len(links) == 1 and links[0].get("ifname") == name
          and links[0].get("address") == seed["macAddress"], "SEED_MAC")
    active.remove(external[0])
    if active:
        # A5 starts a fresh daemon. No user-defined networks exist at this step.
        check(uplink is not None and len(active) == 1 and active[0]["ifname"] != name
              and active[0].get("linkinfo", {}).get("info_kind") == "bridge", "SEED_NETWORK")
        observed = json.loads(run("docker", "network", "inspect", "bridge"))
        check(len(observed) == 1, "SEED_NETWORK")
        bridge = observed[0]
        options = bridge["Options"]
        check(bridge["Name"] == bridge["Driver"] == "bridge" and bridge["Scope"] == "local"
              and options.get("com.docker.network.bridge.default_bridge") == "true"
              and options.get("com.docker.network.bridge.name") == active[0]["ifname"]
              and len(bridge["IPAM"]["Config"]) == 1, "SEED_NETWORK")
        config = bridge["IPAM"]["Config"][0]
        subnet = ipaddress.IPv4Network(config["Subnet"])
        check(not subnet.overlaps(net) and ipaddress.IPv4Address(config["Gateway"]) in subnet
              and addresses(active[0]) == [(config["Gateway"], subnet.prefixlen)], "SEED_NETWORK")
    return name


def wait_for_sync(seconds):
    check(type(seconds) is int and 1 <= seconds <= 600, "SEED_TIME")
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        check(remaining > 0, "SEED_TIME")
        try:
            state = run("timedatectl", "show", "-p", "NTPSynchronized", "--value",
                        timeout=remaining).strip()
        except (OSError, subprocess.SubprocessError):
            raise Held("SEED_TIME") from None
        remaining = deadline - time.monotonic()
        check(remaining >= 0, "SEED_TIME")
        if state == b"yes":
            return
        check(state == b"no", "SEED_TIME")
        time.sleep(min(1, remaining))


def dns_remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def local_addresses(deadline):
    # Include down interfaces, bridges and all scopes. Compare IPv6 without zone IDs.
    try:
        interfaces = json.loads(run("ip", "-j", "addr", "show", timeout=dns_remaining(deadline)))
        addresses = set()
        for interface in interfaces:
            for entry in interface["addr_info"]:
                ip = ipaddress.ip_address(entry["local"])
                if isinstance(ip, ipaddress.IPv6Address):
                    ip = ip.ipv4_mapped or ipaddress.IPv6Address(ip.packed)
                addresses.add(ip)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        raise Held("SEED_DNS") from None
    check(addresses, "SEED_DNS")
    return addresses


def dns_servers(uplink, deadline):
    # Only use resolved for link configuration. An empty link list is definitive.
    try:
        raw = run("resolvectl", "dns", uplink, timeout=dns_remaining(deadline))
        tokens = raw.decode("ascii", "replace").partition(":")[2].split()
    except (OSError, subprocess.SubprocessError):
        try:
            config = Path("/run/systemd/resolve/resolv.conf").read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return []
        tokens = [parts[1] for line in config.splitlines()
                  if len(parts := line.split()) >= 2 and parts[0] == "nameserver"]
    servers = []
    for token in tokens:
        try:
            ip = ipaddress.ip_address(token)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            check(not ip.is_loopback, "SEED_DNS")
            if ip.is_unspecified or ip.is_multicast:
                continue
            if ip.version == 4:
                server = (socket.AF_INET, (str(ip), 53))
            else:
                scope = socket.if_nametoindex(uplink) if ip.is_link_local or ip.scope_id else 0
                if ip.scope_id and ip.scope_id not in (uplink, str(scope)):
                    continue
                server = (socket.AF_INET6, (str(ip).split("%")[0], 53, 0, scope))
        except (ValueError, OSError):
            continue
        servers.append(server)
    if servers:
        local = local_addresses(deadline)
        check(all(ipaddress.ip_address(endpoint[0]) not in local for _, endpoint in servers),
              "SEED_DNS")
    return list(dict.fromkeys(servers))


def dns_exchange(server, query, deadline, *, tcp=False):
    family, endpoint = server
    # A connected UDP socket only receives datagrams from the selected peer.
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(dns_remaining(deadline))
        sock.connect(endpoint)
        sock.settimeout(dns_remaining(deadline))
        sock.sendall(struct.pack("!H", len(query)) + query if tcp else query)
        if not tcp:
            sock.settimeout(dns_remaining(deadline))
            return sock.recv(65535)

        def exact(size):
            data = bytearray()
            while len(data) < size:
                sock.settimeout(dns_remaining(deadline))
                part = sock.recv(size - len(data))
                check(part, "SEED_DNS")
                data.extend(part)
            return bytes(data)

        length = int.from_bytes(exact(2), "big")
        return exact(length)


def dns_name(packet, offset, limit, suffixes):
    # Only completed names publish suffixes. A pointer can reuse a previous
    # suffix (even a compressed one) but cannot enter this name or a fixed field.
    start = offset
    prefix = []
    while True:
        check(offset < limit, "SEED_DNS")
        length = packet[offset]
        if length == 0:
            labels, size = (), 1
            end = offset + 1
            break
        if length >= 192:
            check(offset + 2 <= limit, "SEED_DNS")
            target = ((length & 63) << 8) | packet[offset + 1]
            check(target < offset and target in suffixes, "SEED_DNS")
            labels, size = suffixes[target]
            end = offset + 2
            break
        end = offset + 1 + length
        check(length <= 63 and end <= limit and end - start < 255, "SEED_DNS")
        prefix.append((offset, packet[offset + 1:end].lower()))
        offset = end

    check(offset - start + size <= 255, "SEED_DNS")
    suffixes[offset] = labels, size
    for position, label in reversed(prefix):
        labels = (label,) + labels
        size += 1 + len(label)
        suffixes[position] = labels, size
    return labels, end


def check_dns_rdata(packet, kind, offset, end, suffixes):
    check(end <= len(packet), "SEED_DNS")
    if kind in (1, 28):  # A, AAAA
        check(end - offset == (4 if kind == 1 else 16), "SEED_DNS")
    elif kind in (2, 5, 12):  # NS, CNAME, PTR
        _, offset = dns_name(packet, offset, end, suffixes)
        check(offset == end, "SEED_DNS")
    elif kind == 6:  # SOA: MNAME, RNAME and five unsigned 32-bit fields
        _, offset = dns_name(packet, offset, end, suffixes)
        _, offset = dns_name(packet, offset, end, suffixes)
        check(end - offset == struct.calcsize("!5I"), "SEED_DNS")
    elif kind == 41:  # OPT
        while offset < end:
            check(offset + 4 <= end, "SEED_DNS")
            _, length = struct.unpack_from("!HH", packet, offset)
            offset += 4 + length
            check(offset <= end, "SEED_DNS")
    else:  # Allowlist: an address answer needs no other record type.
        check(False, "SEED_DNS")


def dns_answers(packet, query, labels):
    check(len(packet) >= len(query) >= 17, "SEED_DNS")
    ident, flags, questions, answers, authority, additional = struct.unpack_from("!6H", packet)
    # Require QR, standard opcode, zero reserved bit and NOERROR. AA is optional
    # because the link DNS can be a recursive resolver.
    check(ident == int.from_bytes(query[:2], "big") and flags & 0xF840 == 0x8000
          and flags & 0x000F == 0 and questions == 1, "SEED_DNS")
    suffixes = {}
    labels = tuple(labels)
    question, offset = dns_name(packet, 12, len(query), suffixes)
    check(question == labels and offset + 4 == len(query)
          and struct.unpack_from("!HH", packet, offset) == (1, 1)
          and packet[12:len(query)] == query[12:], "SEED_DNS")
    offset += 4
    addresses = set()
    seen_opt = False
    for index in range(answers + authority + additional):
        owner, offset = dns_name(packet, offset, len(packet), suffixes)
        check(offset + 10 <= len(packet), "SEED_DNS")
        kind, cls, ttl, size = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        end = offset + size
        check(kind == 41 or cls == 1, "SEED_DNS")  # IN only; OPT carries the UDP size.
        check_dns_rdata(packet, kind, offset, end, suffixes)
        check(kind != 5, "SEED_DNS")  # Seed policy forbids even well-formed aliases.
        if kind == 41:  # EDNS OPT carries the upper RCODE bits in the TTL field.
            check(index >= answers + authority and not owner and not seen_opt
                  and ttl >> 24 == 0, "SEED_DNS")
            seen_opt = True
        if index < answers:
            check(owner == labels and kind == cls == 1, "SEED_DNS")
        if kind == 1 and owner == labels:
            check(cls == 1, "SEED_DNS")
            addresses.add(str(ipaddress.IPv4Address(packet[offset:end])))
        offset = end
    check(offset == len(packet) and len(addresses) <= 1, "SEED_DNS")
    if flags & 0x0200:
        return None
    check(answers > 0, "SEED_DNS")
    return addresses


def check_dns(name, address, uplink, seconds):
    deadline = time.monotonic() + seconds
    labels = name.lower().encode("ascii").split(b".")
    check(all(1 <= len(label) <= 63 for label in labels), "SEED_DNS")
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    check(len(qname) <= 255, "SEED_DNS")
    question = qname + struct.pack("!HH", 1, 1)  # A, IN
    servers = dns_servers(uplink, deadline)
    for index, server in enumerate(servers):
        # One attempt per distinct server. Reserve time for subsequent servers.
        now = time.monotonic()
        if now >= deadline:
            break
        until = now + (deadline - now) / (len(servers) - index)
        query = secrets.token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question
        try:
            records = dns_answers(dns_exchange(server, query, until), query, labels)
            if records is None:
                records = dns_answers(dns_exchange(server, query, until, tcp=True), query, labels)
            check(records == {address}, "SEED_DNS")
            dns_remaining(until)
            return
        except OSError:
            continue
    raise Held("SEED_DNS_UNAVAILABLE")


def preflight(seed, uplink=None):
    cfg = seed["initial"]
    check(sys.platform == "linux" and sys.version_info[:2] == (3, 13)
          and ".".join(map(str, sys.version_info[:3])) == seed["pins"]["python"], "SEED_PYTHON")
    os.close(os.pidfd_open(os.getpid()))
    check(os.uname().nodename == cfg["dnsName"], "SEED_HOST")
    wait_for_sync(seed["timeSyncSeconds"])
    check(seed["validFrom"] <= time.time() < seed["validUntil"], "SEED_TIME")
    check(seed["networkAuthorized"] is True and seed["protected"] is True, "SEED_AUTHORITY")
    interface = check_network(seed, uplink)
    check_dns(cfg["dnsName"], seed["address"], interface, seed["timeSyncSeconds"])
    check(seed["validFrom"] <= time.time() < seed["validUntil"], "SEED_TIME")
    return interface


def tools(seed):
    pins = seed["pins"]
    for name in PACKAGES:
        check(run("dpkg-query", "-W", "-f=${Version}", name).decode() == pins[name],
              "SEED_PACKAGE")
    for binary in ("git", "gh", "openssl", "sudo", "visudo", "nsenter"):
        run(binary, "version" if binary == "openssl" else "--version")
    run("visudo", "-c")
    run("systemctl", "is-active", "--quiet", "docker.service")
    run("systemctl", "is-active", "--quiet", "containerd.service")
    info = json.loads(run("docker", "version", "--format", "{{json .}}"))
    runtime = [part["Version"].removeprefix("v") for part in info["Server"]["Components"]
               if part["Name"] == "containerd"]
    check(info["Server"]["Version"] == info["Client"]["Version"] == pins["docker"]
          and runtime == [pins["containerd"]], "SEED_RUNTIME")


def verify_runtime(pin):
    # Reconstruct the entire manifest from fixed paths. Never let a damaged
    # manifest select which files to check, or supply paths to a root process.
    code = "SEED_RUNTIME_DIGEST"
    try:
        trusted(RUNTIME_MANIFEST)
        expected = RUNTIME_MANIFEST.read_bytes()
        check(digest(expected) == pin, code)
        observed = bytearray()
        for path in RUNTIME_BINARIES:
            trusted(path)
            check(path.is_file(), code)
            with path.open("rb") as binary:
                sha = hashlib.file_digest(binary, "sha256").hexdigest()
            observed.extend(f"{sha}  {path.as_posix()}\n".encode())
        check(observed == expected, code)
    except (OSError, Held):
        raise Held(code) from None


def prepare(seed):
    import pwd
    cfg, pins = seed["initial"], seed["pins"]
    paths = {k: Path(v) for k, v in cfg["paths"].items()}
    for path in paths.values():
        for parent in reversed(path.parents):
            if not parent.exists():
                parent.mkdir(mode=0o755)
                parent.chmod(0o755)
            trusted(parent)
        check(not os.path.lexists(path), "SEED_OCCUPIED")
    trusted(ROOT / "install-docker.sh")
    try:
        output = run("/bin/sh", ROOT / "install-docker.sh", pins["docker"], seed["dockerUrl"],
                     seed["dockerSha256"], pins["containerd"], seed["containerdUrl"],
                     seed["containerdSha256"], *(pins[k] for k in PACKAGES))
    except subprocess.CalledProcessError as error:
        if error.returncode == 65:
            raise Held("SEED_RUNTIME_DIGEST") from None
        raise
    pin = output.removesuffix(b"\n").rpartition(b"\n")[2]
    check(re.fullmatch(b"[0-9a-f]{64}", pin), "SEED_RUNTIME_DIGEST")
    tools(seed)
    ssh = Path("/etc/ssh/sshd_config.d/00-ouf-seed.conf")
    trusted(ssh.parent)
    with ssh.open("x") as stream:
        stream.write(f"Port {seed['sshPort']}\n")
    check([s for s in run("/usr/sbin/sshd", "-T").decode().splitlines() if s.startswith("port ")]
          == [f"port {seed['sshPort']}"], "SEED_SSH")
    run("systemctl", "restart", "ssh.service")
    run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", paths["runner"],
        "--shell", "/usr/sbin/nologin", cfg["runnerAccount"])
    runner = pwd.getpwnam(cfg["runnerAccount"])
    check(runner.pw_uid > 0 and runner.pw_uid != pwd.getpwnam(seed["custodian"]).pw_uid,
          "SEED_ACCOUNT")
    for name in ("runner", "inbox", "journal"):
        paths[name].mkdir(mode=0o700)
        if name != "journal":
            os.chown(paths[name], runner.pw_uid, runner.pw_gid)
    clone = paths["rootClone"]
    run("/usr/bin/git", "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
        "clone", "--no-checkout", "--", seed["cloneUrl"], clone)
    run("/usr/bin/git", "-C", clone, "checkout", "--detach", cfg["deployCommit"])
    record("initial.json", cfg)
    return pin.decode("ascii")


def verify_clone(seed):
    cfg = seed["initial"]
    clone = Path(cfg["paths"]["rootClone"])
    trusted(clone / ".git")
    installer = "scripts/install-ouf-a2.py"
    trusted(clone / installer)
    git = ("/usr/bin/git", "-C", clone)
    commit = cfg["deployCommit"]
    check((clone / ".git").is_dir() and run(*git, "rev-parse", "HEAD").strip() == commit.encode()
          and run(*git, "remote", "get-url", "origin").strip() == seed["cloneUrl"].encode()
          and (clone / installer).read_bytes() == run(*git, "cat-file", "blob", commit + ":" + installer)
          and not run(*git, "status", "--porcelain", "--untracked-files=all"), "SEED_CLONE")
    check(read("initial.json") == cfg, "SEED_PROFILE")


def native(seed, phase, approved=None):
    clone = Path(seed["initial"]["paths"]["rootClone"])
    cmd = ["/usr/bin/python3", "-I", "-B", clone / "scripts/install-ouf-a2.py",
           phase, ROOT / "initial.json", "--profile-kind", "initial"]
    if approved:
        cmd.extend(["--plan-sha256", approved])
    return decode(run(*cmd).removesuffix(b"\n"))


def validate_plan(cfg, plan):
    check(isinstance(plan, dict), "SEED_PLAN")
    details = {k: v for k, v in plan.items() if k != "planSha256"}
    expected = {k: cfg[k] for k in ("installationId", "revision", "hostId", "a2Ref", "seedRef",
                                   "profileSha256", "manifestSha256", "factsSha256",
                                   "deployCommit", "runnerName")}
    expected.update(step="06", operation="a2-initial", phase="plan", status="PLANNED",
                    operations=["bootstrap-check"], configSha256=digest(canonical(cfg)))
    expected.update(attempt=1, root={"path": "/opt/ouf-a2", "action": "create", "before": None,
                                    "after": {"uid": 0, "mode": "0o700"}})
    modes = {"/opt/ouf-a2/lock": "0o600", "/opt/ouf-a2/profile.json": "0o600",
             "/usr/local/sbin/ouf-a2": "0o755", "/etc/sudoers.d/ouf-a2": "0o440"}
    files = details.get("files")
    check(isinstance(files, dict) and set(files) == set(modes)
          and isinstance(details.get("preconditionsSha256"), str)
          and re.fullmatch("[0-9a-f]{64}", details["preconditionsSha256"]), "SEED_PLAN")
    for path, mode in modes.items():
        spec = files[path]
        check(isinstance(spec, dict) and isinstance(spec.get("after"), dict), "SEED_PLAN")
        sha = spec["after"].get("sha256")
        check(isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha)
              and spec == {"action": "create", "before": None, "after": {"sha256": sha, "mode": mode}},
              "SEED_PLAN")
    expected.update(files=files, preconditionsSha256=details["preconditionsSha256"])
    check(canonical(details) == canonical(expected)
          and plan.get("planSha256") == digest(canonical(details)), "SEED_PLAN")


def review(seed, planned, raw, *, historical=False):
    envelope = decode(raw)
    check(set(envelope) == {"review", "signature"}, "SEED_REVIEW")
    proof = envelope["review"]
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        allowed, signature = Path(folder) / "allowed", Path(folder) / "signature"
        allowed.write_text("review " + seed["reviewKey"] + "\n", encoding="ascii")
        signature.write_bytes(base64.b64decode(envelope["signature"], validate=True))
        run("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "review", "-n", "ouf-a2-initial",
            "-s", signature, data=canonical(proof))
    expected = {**planned, "phase": "apply", "decision": "approved", "runAttempt": 1,
                "repository": seed["initial"]["runnerRepository"], "protected": True,
                **{k: seed[k] for k in ("environmentId", "environment", "reviewerId")}}
    for key in ("runId", "jobId", "approvedAt", "expiresAt"):
        check(type(proof[key]) is int and proof[key] > 0, "SEED_REVIEW")
        expected[key] = proof[key]
    check(canonical(proof) == canonical(expected)
          and planned["plannedAt"] <= proof["approvedAt"] < proof["expiresAt"] <= seed["validUntil"]
          and (historical or proof["approvedAt"] <= time.time() < proof["expiresAt"]), "SEED_REVIEW")
    return envelope


def private_journal(journal):
    trusted(journal)
    check(journal.is_dir() and stat.S_IMODE(journal.stat().st_mode) == 0o700, "SEED_JOURNAL")


def review_receipt(plan, proof):
    return {"contract": "ouf.a2-initial-review.v1", "decision": "APPROVED",
            "reviewRef": "ref:review/" + digest(canonical(proof)),
            **{k: plan[k] for k in ("hostId", "deployCommit", "planSha256")},
            **{k: proof["review"][k] for k in ("runId", "runAttempt", "jobId")}}


def publish_review(cfg, plan, proof):
    journal = Path(cfg["paths"]["journal"])
    private_journal(journal)
    receipt = review_receipt(plan, proof)
    name = "a2-review-" + plan["planSha256"] + ".json"
    record(name, receipt, journal)
    check(canonical(private_record(journal / name)) == canonical(receipt), "SEED_JOURNAL")
    return receipt


@contextmanager
def after_intent():
    try:
        yield
    except (Held, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        raise Held("SEED_UNCERTAIN") from None


def verify_result(cfg, plan, receipt, result):
    with after_intent():
        validate_plan(cfg, plan)
        journal = Path(cfg["paths"]["journal"])
        private_journal(journal)
        published = private_record(journal / f"a2-review-{plan['planSha256']}.json")
        intent = private_record(journal / "a2-initial-00000001.intent.json")
        observed = private_record(journal / "a2-initial-00000001.result.json")
        # A2 seals the attempt outside the journal, under the root pinned by validate_plan.
        root = Path(plan["root"]["path"])
        private_journal(root)
        closed = private_record(root / "a2-initial-00000001.closed.json")
        check(canonical(closed) == canonical({"attempt": plan["attempt"],
                                              "receiptSha256": digest(canonical(observed))}),
              "SEED_UNCERTAIN")
        check(canonical(published) == canonical(receipt)
              and canonical(intent) == canonical({"plan": plan, "review": receipt,
                                                   "startedAt": result["startedAt"]})
              and canonical(result) == canonical(observed) and type(result["durationMs"]) is int
              and result["durationMs"] >= 0, "SEED_UNCERTAIN")
        start, finish = (datetime.fromisoformat(result[k]) for k in ("startedAt", "finishedAt"))
        check(start.utcoffset() == finish.utcoffset() == timedelta(0) and start <= finish,
              "SEED_UNCERTAIN")
        expected = {k: v for k, v in plan.items() if k not in ("files", "root", "phase", "status")}
        expected.update(phase="apply", readback="VERIFIED", status="VERIFIED",
                        intentSha256=digest(canonical(intent)),
                        **{k: result[k] for k in ("startedAt", "finishedAt", "durationMs")},
                        **{k: receipt[k] for k in ("reviewRef", "runId", "runAttempt", "jobId")})
        check(canonical(result) == canonical(expected), "SEED_UNCERTAIN")


def check_boot_cloud():
    # runcmd is itself part of cloud-init. Never wait for boot-finished here.
    try:
        state = json.loads(run("cloud-init", "status", "--format", "json"))
    except (OSError, subprocess.SubprocessError, ValueError):
        raise Held("SEED_CLOUD") from None
    check(isinstance(state, dict) and state.get("status") in ("running", "done")
          and not state.get("errors") and not state.get("recoverable_errors"), "SEED_CLOUD")


def cloud_ready():
    check(Path("/var/lib/cloud/instance/boot-finished").is_file(), "SEED_CLOUD")
    status = json.loads(run("cloud-init", "status", "--format", "json"))
    check(status["status"] == "done" and status["errors"] == []
          and not status.get("recoverable_errors"), "SEED_CLOUD")


def generation():
    value = Path("/var/lib/cloud/data/instance-id").read_text().strip()
    check(re.fullmatch("[a-f0-9]{32}", value), "SEED_INSTANCE")
    return value


def saved_plan(cfg, identity):
    plan = read("plan.json")
    validate_plan(cfg, plan)
    planned = read("planned.json")
    check(isinstance(planned, dict) and isinstance(planned.get("uplink"), str) and planned["uplink"]
          and type(planned.get("plannedAt")) is int
          and canonical(planned) == canonical({**identity, "phase": "plan", "planSha256": plan["planSha256"],
                                              "plannedAt": planned["plannedAt"], "uplink": planned["uplink"]}),
          "SEED_DRIFT")
    return plan, planned


def final_record(intent, receipt, result):
    return {"native": result, "reviewRef": receipt["reviewRef"],
            "previousReceiptSha256": digest(canonical(intent))}


def boot_pin(identity):
    check(canonical(read("reserved.json")) == canonical(identity), "SEED_DRIFT")
    boot = read("boot.json")
    check(isinstance(boot, dict), "SEED_DRIFT")
    pin = boot.pop("runtimeSha256", None)
    check(canonical(boot) == canonical(identity), "SEED_DRIFT")
    return pin


def verify_completed_seed(seed, identity):
    # Historical verification never authorizes another apply, even after expiry.
    with after_intent():
        pin = boot_pin(identity)
        cfg = seed["initial"]
        plan, planned = saved_plan(cfg, identity)
        intent = read("intent.json")
        verified = read("verified.json")
        check(isinstance(intent, dict) and set(intent) == {"reviewProof", "previousReceiptSha256"}
              and intent["previousReceiptSha256"] == digest(canonical(planned)), "SEED_UNCERTAIN")
        proof = review(seed, planned, canonical(intent["reviewProof"]), historical=True)
        receipt = review_receipt(plan, proof)
        result = verified["native"]
        check(canonical(verified) == canonical(final_record(intent, receipt, result)), "SEED_UNCERTAIN")
        verify_result(cfg, plan, receipt, result)
    verify_runtime(pin)


def seed_identity(seed):
    cfg = seed["initial"]
    return {"instanceId": generation(), "seedSha256": digest(canonical(seed)),
            "scriptSha256": seed.get("scriptSha256"),
            **{k: cfg[k] for k in ("installationId", "revision", "hostId", "seedRef", "deployCommit")}}


def verify_scripts(seed):
    scripts = {}
    for name in ("installer-seed.guest.py", "install-docker.sh"):
        trusted(ROOT / name)
        scripts[name] = digest((ROOT / name).read_bytes())
    check(seed.get("scriptSha256") == scripts, "SEED_SCRIPT")


def execute(mode, raw=b""):
    # Effects before the seed (cloud-init SSH host keys) must survive a reset during
    # the preflight, which can wait for NTP before the first record (banco R2b).
    os.sync()
    with locked():
        if mode == "boot":
            check_boot_cloud()
        seed = read("seed.json")
        cfg = seed["initial"]
        check(str(ROOT) == seed["seedRoot"], "SEED_ROOT")
        identity = seed_identity(seed)
        if os.path.lexists(ROOT / "intent.json") or os.path.lexists(ROOT / "verified.json"):
            verify_completed_seed(seed, identity)
            raise Held("SEED_CONSUMED")
        verify_scripts(seed)
        new = not any(os.path.lexists(ROOT / name) for name in
                      ("reserved.json", "boot.json", "plan.json", "planned.json"))
        check(not new or mode == "boot", "SEED_NOT_PLANNED")
        if new:
            uplink = preflight(seed)
            ROOT.chmod(0o700)
            record("reserved.json", identity)
            check(canonical(read("reserved.json")) == canonical(identity), "SEED_DRIFT")
            pin = prepare(seed)
            verify_runtime(pin)
            record("boot.json", {**identity, "runtimeSha256": pin})
            check(boot_pin(identity) == pin, "SEED_DRIFT")
            check_network(seed, uplink)
        else:
            check((ROOT / "boot.json").is_file(), "SEED_INCOMPLETE")
            verify_runtime(boot_pin(identity))
            check((ROOT / "plan.json").is_file() and (ROOT / "planned.json").is_file(),
                  "SEED_INCOMPLETE")
            plan, planned = saved_plan(cfg, identity)
            preflight(seed, planned["uplink"])
            tools(seed)
        verify_clone(seed)
        if new:
            plan = native(seed, "plan")
            validate_plan(cfg, plan)
            record("plan.json", plan)
            record("planned.json", {**identity, "phase": "plan", "planSha256": plan["planSha256"],
                                    "plannedAt": int(time.time()), "uplink": uplink})
            plan, planned = saved_plan(cfg, identity)
        if mode == "boot":
            return {"status": "AWAITING_REVIEW"}
        cloud_ready()
        if mode == "status":
            return planned
        check(mode == "apply" and raw, "SEED_REVIEW")
        proof = review(seed, planned, raw)
        intent = {"reviewProof": proof, "previousReceiptSha256": digest(canonical(planned))}
        record("intent.json", intent)
        with after_intent():
            check(canonical(read("intent.json")) == canonical(intent), "SEED_UNCERTAIN")
            receipt = publish_review(cfg, plan, proof)
            result = native(seed, "apply", plan["planSha256"])
            verify_result(cfg, plan, receipt, result)
            final = final_record(intent, receipt, result)
            check(canonical(read("intent.json")) == canonical(intent), "SEED_UNCERTAIN")
            record("verified.json", final)
            check(canonical(read("verified.json")) == canonical(final), "SEED_UNCERTAIN")
        return {"readback": "VERIFIED"}


def start_runner(archive):
    """Custodian handoff after verified seed. No token in cloud-init or argv."""
    import pwd
    with locked():
        seed = read("seed.json")
        cfg = seed["initial"]
        check(str(ROOT) == seed["seedRoot"] and os.uname().nodename == cfg["dnsName"], "SEED_HOST")
        verify_scripts(seed)
        verify_completed_seed(seed, seed_identity(seed))
        verify_clone(seed)
        account = pwd.getpwnam(cfg["runnerAccount"])
        directory = Path(cfg["paths"]["runner"])
        trusted(directory.parent)
        info = directory.lstat()
        check(account.pw_uid > 0 and account.pw_shell == "/usr/sbin/nologin"
              and account.pw_dir == str(directory) and stat.S_ISDIR(info.st_mode)
              and info.st_uid == account.pw_uid and stat.S_IMODE(info.st_mode) == 0o700
              and re.fullmatch(r"/[A-Za-z0-9_./@+-]+", str(directory)) and not any(directory.iterdir()),
              "RUNNER_HOME")
        trusted(archive)
        check(archive.is_absolute() and archive.is_file() and str(archive).isprintable(), "RUNNER_ARCHIVE")
        script = Path(cfg["paths"]["rootClone"]) / "scripts/bootstrap-runner.sh"
        trusted(script)
        body = script.read_bytes()
        check(body == run("/usr/bin/git", "-C", cfg["paths"]["rootClone"], "cat-file", "blob",
                          cfg["deployCommit"] + ":scripts/bootstrap-runner.sh"), "SEED_CLONE")
        # A fresh mount namespace per job, including HOME, _diag and the checkout.
        cmd = ["/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--expand-environment=no",
               "--unit=" + cfg["runnerUnit"], "--uid=" + cfg["runnerAccount"],
               "--working-directory=" + str(directory), "--property=LimitCORE=0",
               "--property=PrivateTmp=yes", "--property=UMask=0077",
               f"--property=TemporaryFileSystem={directory}:rw,noswap,mode=0700,uid={account.pw_uid}",
               "/bin/bash", "-c", body.decode(), "bootstrap-runner",
               *(cfg[k] for k in ("runnerAccount", "runnerRepository", "runnerUnit", "runnerName", "runnerLabel")),
               str(directory), str(archive)]
    subprocess.run(cmd, check=True, env=ENV, cwd="/", stdin=sys.stdin.buffer,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {"status": "RUNNER_EXITED"}


def main():
    try:
        check(sys.flags.isolated and os.geteuid() == 0, "SEED_ROOT")
        os.umask(0o077)
        if len(sys.argv) == 3 and sys.argv[1] == "runner":
            print(canonical(start_runner(Path(sys.argv[2]))).decode())
            return
        mode, = sys.argv[1:]
        check(mode in ("boot", "status", "apply"), "SEED_MODE")
        raw = sys.stdin.buffer.read(16385) if mode == "apply" else b""
        check(len(raw) <= 16384, "SEED_REVIEW")
        print(canonical(execute(mode, raw)).decode())
    except Exception as error:
        code = str(error) if isinstance(error, Held) else "SEED_HELD"
        sys.exit(json.dumps({"status": "HELD", "code": code, "field": "$"}))


if __name__ == "__main__":
    main()
