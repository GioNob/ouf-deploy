"""Root-only NoCloud entry point. The boot command never accepts an approval."""
import base64
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).absolute().parent
PACKAGES = ("git", "gh", "openssl", "sudo", "util-linux")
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


def run(*args, data=b""):
    return subprocess.run(args, check=True, input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV, cwd="/").stdout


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


def preflight(seed):
    cfg = seed["initial"]
    check(sys.platform == "linux" and sys.version_info[:2] == (3, 13)
          and ".".join(map(str, sys.version_info[:3])) == seed["pins"]["python"], "SEED_PYTHON")
    os.close(os.pidfd_open(os.getpid()))
    check(os.uname().nodename == cfg["dnsName"], "SEED_HOST")
    check(run("timedatectl", "show", "-p", "NTPSynchronized", "--value").strip() == b"yes"
          and seed["validFrom"] <= time.time() < seed["validUntil"], "SEED_TIME")
    check(seed["networkAuthorized"] is True and seed["protected"] is True, "SEED_AUTHORITY")
    net = ipaddress.IPv4Network(seed["cidr"])
    interfaces = json.loads(run("ip", "-j", "-4", "addr", "show", "up", "scope", "global"))
    local = [(a["local"], a["prefixlen"]) for i in interfaces for a in i["addr_info"]]
    check((seed["address"], net.prefixlen) in local
          and all(ipaddress.IPv4Address(ip) in net for ip, _ in local), "SEED_NETWORK")
    answers = socket.getaddrinfo(cfg["dnsName"], None, socket.AF_INET)
    check({a[4][0] for a in answers} == {seed["address"]}, "SEED_DNS")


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
    run("/bin/sh", ROOT / "install-docker.sh", pins["docker"], seed["dockerUrl"],
        seed["dockerSha256"], pins["containerd"], seed["containerdUrl"], seed["containerdSha256"],
        *(pins[k] for k in PACKAGES))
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
    details = {k: v for k, v in plan.items() if k != "planSha256"}
    expected = {k: cfg[k] for k in ("installationId", "revision", "hostId", "a2Ref", "seedRef",
                                   "profileSha256", "manifestSha256", "factsSha256",
                                   "deployCommit", "runnerName")}
    expected.update(step="06", operation="a2-initial", phase="plan", status="PLANNED",
                    operations=["bootstrap-check"], configSha256=digest(canonical(cfg)))
    if "root" in details or "attempt" in details:
        check(type(details["attempt"]) is int and details["attempt"] == 1
              and details["root"]["action"] == "create" and "previousReceiptSha256" not in details,
              "SEED_PLAN")
    check(plan["planSha256"] == digest(canonical(details))
          and all(details[k] == v for k, v in expected.items())
          and re.fullmatch("[0-9a-f]{64}", details["preconditionsSha256"])
          and details["files"] and all(f["action"] == "create" for f in details["files"].values()),
          "SEED_PLAN")


def review(seed, planned, raw):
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
          and planned["plannedAt"] <= proof["approvedAt"] <= time.time() < proof["expiresAt"]
          <= seed["validUntil"], "SEED_REVIEW")
    return envelope


def private_journal(journal):
    trusted(journal)
    check(journal.is_dir() and stat.S_IMODE(journal.stat().st_mode) == 0o700, "SEED_JOURNAL")


def publish_review(cfg, plan, proof):
    journal = Path(cfg["paths"]["journal"])
    private_journal(journal)
    receipt = {"contract": "ouf.a2-initial-review.v1", "decision": "APPROVED",
               "reviewRef": "ref:review/" + digest(canonical(proof)),
               **{k: plan[k] for k in ("hostId", "deployCommit", "planSha256")},
               **{k: proof["review"][k] for k in ("runId", "runAttempt", "jobId")}}
    name = "a2-review-" + plan["planSha256"] + ".json"
    record(name, receipt, journal)
    check(private_record(journal / name) == receipt, "SEED_JOURNAL")
    return receipt


def verify_result(cfg, plan, receipt, result):
    expected = {k: v for k, v in plan.items() if k not in ("files", "root", "phase", "status")}
    expected.update(phase="apply", readback="VERIFIED")
    if "attempt" in plan:
        journal = Path(cfg["paths"]["journal"])
        intent = private_record(journal / "a2-initial-00000001.intent.json")
        observed = private_record(journal / "a2-initial-00000001.result.json")
        check(intent == {"plan": plan, "review": receipt, "startedAt": result["startedAt"]}
              and canonical(result) == canonical(observed) and type(result["durationMs"]) is int
              and result["durationMs"] >= 0, "SEED_UNCERTAIN")
        expected.update(status="VERIFIED", intentSha256=digest(canonical(intent)),
                        **{k: result[k] for k in ("startedAt", "finishedAt", "durationMs")},
                        **{k: receipt[k] for k in ("reviewRef", "runId", "runAttempt", "jobId")})
    check(canonical(result) == canonical(expected), "SEED_UNCERTAIN")


def cloud_ready():
    check(Path("/var/lib/cloud/instance/boot-finished").is_file(), "SEED_CLOUD")
    status = json.loads(run("cloud-init", "status", "--format", "json"))
    check(status["status"] == "done" and status["errors"] == []
          and not status.get("recoverable_errors"), "SEED_CLOUD")


def generation():
    value = Path("/var/lib/cloud/data/instance-id").read_text().strip()
    check(re.fullmatch("[a-f0-9]{32}", value), "SEED_INSTANCE")
    return value


def execute(mode, raw=b""):
    with locked():
        seed = read("seed.json")
        cfg = seed["initial"]
        check(str(ROOT) == seed["seedRoot"], "SEED_ROOT")
        identity = {"instanceId": generation(), "seedSha256": digest(canonical(seed)),
                    **{k: cfg[k] for k in ("installationId", "revision", "hostId", "seedRef", "deployCommit")}}
        if os.path.lexists(ROOT / "intent.json"):
            raise Held("SEED_CONSUMED" if (ROOT / "verified.json").exists() else "SEED_UNCERTAIN")
        new = not os.path.lexists(ROOT / "boot.json")
        check(not new or mode == "boot", "SEED_NOT_PLANNED")
        if new:
            ROOT.chmod(0o700)
            record("boot.json", identity)
        check(read("boot.json") == identity, "SEED_DRIFT")
        preflight(seed)
        if new:
            prepare(seed)
        else:
            tools(seed)
        verify_clone(seed)
        if new:
            plan = native(seed, "plan")
            validate_plan(cfg, plan)
            record("plan.json", plan)
            record("planned.json", {**identity, "phase": "plan", "planSha256": plan["planSha256"],
                                    "plannedAt": int(time.time())})
        plan = read("plan.json")
        validate_plan(cfg, plan)
        planned = read("planned.json")
        check(planned == {**identity, "phase": "plan", "planSha256": plan["planSha256"],
                          "plannedAt": planned["plannedAt"]}, "SEED_DRIFT")
        if mode == "boot":
            return {"status": "AWAITING_REVIEW"}
        cloud_ready()
        if mode == "status":
            return planned
        check(mode == "apply" and raw, "SEED_REVIEW")
        proof = review(seed, planned, raw)
        record("intent.json", {"reviewProof": proof, "previousReceiptSha256": digest(canonical(planned))})
        receipt = publish_review(cfg, plan, proof)
        result = native(seed, "apply", plan["planSha256"])
        verify_result(cfg, plan, receipt, result)
        record("verified.json", {"native": result, "reviewRef": receipt["reviewRef"],
                                 "previousReceiptSha256": digest(canonical(read("intent.json")))})
        return {"readback": "VERIFIED"}


def start_runner(archive):
    """Custodian handoff after verified seed. No token in cloud-init or argv."""
    import pwd
    with locked():
        seed = read("seed.json")
        cfg = seed["initial"]
        boot = read("boot.json")
        check(str(ROOT) == seed["seedRoot"] and boot["instanceId"] == generation()
              and boot["seedSha256"] == digest(canonical(seed))
              and os.uname().nodename == cfg["dnsName"], "SEED_HOST")
        verify_clone(seed)
        plan = read("plan.json")
        validate_plan(cfg, plan)
        verified = read("verified.json")
        planned, intent = read("planned.json"), read("intent.json")
        receipt = private_record(Path(cfg["paths"]["journal"]) / ("a2-review-" + plan["planSha256"] + ".json"))
        check(all(planned[k] == v for k, v in boot.items())
              and planned["planSha256"] == receipt["planSha256"] == plan["planSha256"]
              and intent["previousReceiptSha256"] == digest(canonical(planned))
              and verified["previousReceiptSha256"] == digest(canonical(intent))
              and verified["reviewRef"] == receipt["reviewRef"] == "ref:review/" + digest(canonical(intent["reviewProof"])),
              "SEED_UNCERTAIN")
        verify_result(cfg, plan, receipt, verified["native"])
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
