"""Initial A2 policy, installed without the full executor or its dependencies."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


CONTRACT = "ouf.a2-initial.v1"
OPERATIONS = ("bootstrap-check",)
IDENTITY = ("installationId", "revision", "hostId", "a2Ref", "seedRef")
PINS = ("profileSha256", "manifestSha256", "factsSha256")
RUNNER = ("dnsName", "runnerName", "runnerAccount", "runnerLabel", "runnerUnit", "runnerRepository")
PATHS = ("rootClone", "runner", "inbox", "journal")


class Invalid(ValueError):
    def __init__(self, code, field):
        super().__init__(code)
        self.code, self.field = code, field
        self.initial_error = {"status": "HELD", "code": code, "field": field}


def require(ok, code, field="$"):
    if not ok:
        raise Invalid(code, field)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "INITIAL_DUPLICATE_KEY")
        return dict(pairs)

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def initial_profile(batch, host_id):
    """Project only a verified 03 build, before any installation on this host."""
    require(host_id in batch["hosts"], "INITIAL_SOURCE", "$.hostId")
    plan = batch["plan"]
    local = batch["hosts"][host_id]
    policy = local["policy"]
    host = policy["host"]
    require("seedRef" in host, "INITIAL_SEED_REQUIRED", "$.hosts.*.seedRef")
    inputs = plan["inputs"]
    hashes = plan["projectionsSha256"][host_id]
    require(plan["contract"] == "ouf.site-plan.v1" and plan["status"] == "PLANNED"
            and plan["applicable"] is False and sha(canonical(plan)) == batch["preliminarySha256"]
            and policy["hostId"] == host_id and sha(canonical(policy)) == hashes["policy"]
            and policy["release"]["deployCommit"] == inputs["deployCommit"]
            and {"runner", "a2"} <= set(host["roles"]), "INITIAL_SOURCE")
    require(not local["restart"] and not local["release"]
            and hashes["modules"] == {k: sha(canonical(v)) for k, v in local["modules"].items()}
            and all(m["predecessor"] == "ABSENT" for m in local["modules"].values()),
            "INITIAL_PREDECESSOR", "$.facts.instances.*")
    return {
        "contract": CONTRACT, "hostId": host_id, "predecessor": "ABSENT",
        "installationId": policy["site"]["installationId"], "revision": policy["site"]["revision"],
        **{k: host[k] for k in (*RUNNER, "a2Ref", "seedRef")},
        "paths": {k: host["paths"][k] for k in PATHS},
        "deployCommit": inputs["deployCommit"], "profileSha256": inputs["profileSha256"],
        "manifestSha256": inputs["manifestSha256"], "factsSha256": inputs["factsSha256"][host_id],
    }


def validate(cfg):
    require(isinstance(cfg, dict) and set(cfg) == {
        "contract", "predecessor", "deployCommit", "paths", *IDENTITY, *RUNNER, *PINS}
        and cfg["contract"] == CONTRACT and cfg["predecessor"] == "ABSENT"
        and type(cfg["revision"]) is int and cfg["revision"] > 0
        and all(isinstance(v, str) and v.strip() == v and v and v.isprintable()
                for k, v in cfg.items() if k not in ("revision", "paths")), "INITIAL_PROFILE_FIELDS")
    require(re.fullmatch("[0-9a-f]{40}", cfg["deployCommit"]), "INITIAL_PINS", "$.deployCommit")
    for key in PINS:
        require(re.fullmatch("[0-9a-f]{64}", cfg[key]), "INITIAL_PINS", "$." + key)
    require(all(re.fullmatch(r"ref:[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*", cfg[k])
                for k in ("seedRef", "a2Ref"))
            and all(re.fullmatch(r"(?!ref:)[A-Za-z0-9][A-Za-z0-9_.:-]*", cfg[k])
                    for k in ("installationId", "hostId"))
            and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", cfg["runnerAccount"])
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", cfg["runnerRepository"])
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", cfg["dnsName"]),
            "INITIAL_HOST_BINDING")
    paths = cfg["paths"]
    require(isinstance(paths, dict) and set(paths) == set(PATHS) and all(
        isinstance(v, str) and v.isprintable() and Path(v).is_absolute()
        and Path(v).name and ".." not in Path(v).parts and str(Path(v)) == v
        and not v.startswith("//") for v in paths.values()), "INITIAL_PATHS", "$.paths")


def root_tree(path):
    for node in (path, *path.parents):
        info = node.lstat()
        require(info.st_uid == 0 and not stat.S_ISLNK(info.st_mode)
                and not info.st_mode & 0o022, "ROOT_TREE_REQUIRED")


def private_dir(path, uid):
    root_tree(path.parent)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == 0o700, "INITIAL_DIRECTORY")


def observe(cfg, root, entry):
    import pwd
    validate(cfg)
    uid = pwd.getpwnam(cfg["runnerAccount"]).pw_uid
    require(uid > 0 and os.uname().nodename == cfg["dnsName"], "INITIAL_HOST_DRIFT")
    paths = {k: Path(v) for k, v in cfg["paths"].items()}
    reserved = [root, entry]
    for path in paths.values():
        require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in reserved),
                "INITIAL_PATH_OVERLAP", "$.paths")
        reserved.append(path)
    for key in ("runner", "inbox", "journal"):
        private_dir(paths[key], 0 if key == "journal" else uid)
    clone = paths["rootClone"]
    root_tree(clone / ".git")
    require((clone / ".git").is_dir(), "ROOT_OWNED_CLONE_REQUIRED")
    return {"runnerUid": uid, "dnsName": cfg["dnsName"], "deployCommit": cfg["deployCommit"],
            "paths": cfg["paths"], "runnerName": cfg["runnerName"]}


def dispatch(raw, cfg, root, entry, preconditions_sha):
    request = decode(raw)
    require(isinstance(request, dict) and set(request) == {"operation", "hostId", "runnerName"}
            and request["operation"] in OPERATIONS and request["hostId"] == cfg["hostId"]
            and request["runnerName"] == cfg["runnerName"], "INITIAL_REQUEST")
    facts = observe(cfg, root, entry)
    require(sha(canonical(facts)) == preconditions_sha, "INITIAL_PRECONDITIONS_DRIFT")
    require(os.environ.get("SUDO_USER") == cfg["runnerAccount"]
            and os.environ.get("SUDO_UID") == str(facts["runnerUid"]), "INITIAL_RUNNER")
    head = subprocess.check_output(
        ["/usr/bin/git", "-C", cfg["paths"]["rootClone"], "rev-parse", "HEAD"],
        env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(head.strip() == cfg["deployCommit"].encode("ascii"), "CHECKOUT_COMMIT_DRIFT")
    return {"operation": request["operation"], "status": "VERIFIED",
            "preconditionsSha256": preconditions_sha}


def entrypoint(root, config_sha, preconditions_sha):
    import fcntl
    try:
        require(sys.flags.isolated and os.geteuid() == 0 and len(sys.argv) == 1, "INITIAL_ENTRY")
        root_tree(root.parent)
        parent = os.open(root.parent, os.O_DIRECTORY)  # Hold through process exit.
        fcntl.flock(parent, fcntl.LOCK_SH | fcntl.LOCK_NB)
        entry = Path(sys.argv[0])
        root_tree(entry)
        require(entry.is_file() and stat.S_IMODE(entry.stat().st_mode) == 0o755, "INITIAL_ENTRY")
        private_dir(root, 0)
        for path in (root / "lock", root / "profile.json"):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                    and stat.S_IMODE(info.st_mode) == 0o600, "INITIAL_PRIVATE_FILE")
        with (root / "lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            policy = (root / "profile.json").read_bytes()
            require(sha(policy) == config_sha, "INITIAL_POLICY_DRIFT")
            raw = sys.stdin.buffer.read(8193)
            require(0 < len(raw) <= 8192, "REQUEST_LIMIT")
            print(canonical(dispatch(raw, decode(policy), root, entry, preconditions_sha)).decode())
    except Exception:
        sys.exit("INITIAL_REQUEST_DENIED")


def plan(inst, profile, source, raw):
    cfg = decode(raw)
    facts = observe(cfg, inst.ROOT, inst.ENTRY)
    require(Path(cfg["paths"]["rootClone"]) == inst.REPO, "CHECKOUT_PATH_DRIFT", "$.paths.rootClone")
    require(stat.S_IMODE(profile.stat().st_mode) == 0o600, "PRIVATE_PROFILE_REQUIRED")
    for parent in (inst.ROOT.parent, inst.ENTRY.parent, inst.RULE.parent):
        root_tree(parent)
        require(parent.is_dir(), "INSTALL_PARENT_REQUIRED")
    config = canonical(cfg)
    preconditions_sha = sha(canonical(facts))
    # The executable is the verified, self-contained module plus a fixed invocation.
    # No imports from the clone, runner directory or full installation.
    call = ('\nif __name__ == "__main__":\n'
            f'    entrypoint(Path({str(inst.ROOT)!r}), {sha(config)!r}, {preconditions_sha!r})\n')
    files = {
        inst.ROOT / "lock": (b"", 0o600),
        inst.ROOT / "profile.json": (config, 0o600),
        inst.ENTRY: (b"#!/usr/bin/python3 -I\n" + source + call.encode(), 0o755),
        inst.RULE: (f'{cfg["runnerAccount"]} ALL=(root) NOPASSWD: NOSETENV: {inst.ENTRY} ""\n'.encode(), 0o440),
    }
    spec = inventory(inst, files)
    details = {**{k: cfg[k] for k in (*IDENTITY, *PINS, "deployCommit", "runnerName")},
               "step": "06", "operation": "a2-initial", "phase": "plan", "status": "PLANNED",
               "preconditionsSha256": preconditions_sha, "configSha256": sha(config),
               "operations": list(OPERATIONS), "files": spec}
    return files, {**details, "planSha256": sha(canonical(details))}


def inventory(inst, files):
    # Never adopt, update, repair or downgrade another installation in this phase.
    if os.path.lexists(inst.ROOT):
        private_dir(inst.ROOT, 0)
        require(set(inst.ROOT.iterdir()) <= set(files), "INITIAL_ROOT_OCCUPIED")
    spec = {}
    for path, (data, mode) in files.items():
        exists = inst.existing(path)
        after = inst.fingerprint(data, mode)
        if exists:
            require(path.read_bytes() == data and stat.S_IMODE(path.stat().st_mode) == mode,
                    "INITIAL_INSTALL_DRIFT")
        spec[str(path)] = {"action": "unchanged" if exists else "create",
                           "before": after if exists else None, "after": after}
    require(len({row["action"] for row in spec.values()}) == 1, "INITIAL_PARTIAL_INSTALL")
    return spec


def run(inst, args, source, raw):
    require(args.mode in ("plan", "apply"), "INSTALL_ARGUMENTS_REQUIRED")
    _, proposed = plan(inst, args.profile, source, raw)
    if args.mode == "plan":
        print(canonical(proposed).decode())
        return
    require(args.plan_sha256 == proposed["planSha256"], "INSTALL_PLAN_DRIFT", "$.planSha256")
    with inst.installation_lock(nonblocking=True):
        current, raw = inst.inspect(args.profile, initial=True)
        files, approved = plan(inst, args.profile, current, raw)
        require(approved == proposed and approved["planSha256"] == args.plan_sha256,
                "INSTALL_PLAN_DRIFT", "$.planSha256")

        def readback(target):
            final_source, final_raw = inst.inspect(args.profile, initial=True)
            actual, result = plan(inst, args.profile, final_source, final_raw)
            require(actual == target, "INITIAL_INSTALL_DRIFT")
            return result["files"]

        inst.install(files, approved["files"], directories=(inst.ROOT,), readback=readback)
    # Native evidence for the seed owner. Job, review and attempt belong to that owner.
    evidence = {k: v for k, v in approved.items() if k not in ("files", "phase", "status")}
    print(canonical({**evidence, "phase": "apply", "readback": "VERIFIED"}).decode())
