#!/usr/bin/python3 -I
"""Install or update from a private root-owned checkout of the reviewed commit."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import types
from uuid import uuid4

ROOT = Path("/opt/ouf-a2")
ENTRY = Path("/usr/local/sbin/ouf-a2")
RULE = Path("/etc/sudoers.d/ouf-a2")
REPO = Path(__file__).resolve().parents[1]
LIB = ("mandate", "store", "queue_inventory", "runbooks", "semantic", "ingress", "pipeline", "module_operation", "successor_image")
LIB += ("gateway_policy", "gateway_bundle", "gateway_admin", "gateway_operation", "semantic_database", "module_receipt")
LIB += ("semantic_dns_policy", "vertical_mock_admin", "source_api_quota", "r3_namespace_recovery")
MODELS = ("transition_journal", "gated_creation_plan", "gated_process_observation")
QUOTA_DB_FIELDS = {"postgresCid": "postgresCid", "socket": "socket", "user": "adminUser", "database": "database", "schema": "ownerRole"}

def library_sources():
    for directory, modules in (("privileged_executor", LIB), ("semantic_application_cutover", MODELS),
                               ("semantic_provider_r3", ("semantic_identity_v25",))):
        for module in modules:
            name = f"{module}.py"
            yield name, f"tools/{directory}/{name}"
    for name in ("discovery-queue.sql", "source-api-rate-quota.sql"):
        yield name, f"tools/privileged_executor/{name}"
    release_modules = ("__init__ contract docker flyway frame mcp_artifact operation postgres provenance recovery retention return_operation "
                       "transport frame_spec install_contract install_operation persistent_paths profile_options config_delta reviewed public_output fingerprints")
    for module in release_modules.split():
        name = f"module_release/{module}.py"
        yield name, f"tools/{name}"


def check(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe(path):
    check(path.is_absolute() and path.resolve() == path, "ROOT_TREE_REQUIRED")
    for p in (path, *path.parents):
        s = p.lstat()
        check(s.st_uid == 0 and not s.st_mode & 0o022, "ROOT_TREE_REQUIRED")


def inspect(profile):
    safe(profile)
    check(profile.is_file() and not profile.stat().st_mode & 0o077, "PRIVATE_PROFILE_REQUIRED")
    raw = profile.read_bytes()
    cfg = json.loads(raw); check(not (isinstance(cfg, dict) and isinstance(cfg.get("modules"), dict) and any(isinstance(p, dict) and "configDelta" in p and not (isinstance(p["configDelta"], dict) and p["configDelta"]) for p in cfg["modules"].values())), "INVALID_DELTA")
    required = {"runner", "repository", "repositoryId", "environmentId", "reviewerIds", "branch", "commit",
                "environment", "installRoot", "leaseJournal", "socket", "roleCids", "roleTables", "originalProfile",
                "retainedName", "failedName", "readinessPort", "runbooks", "probe", "queue", "modules"}
    optional = {"successorImage", "nextSuccessorImage", "gateway", "runnerName", "semanticDatabase",
                "semanticBackendAliases", "fingerprintKeyFile", "sourceApiQuota", "semanticT2Base"}
    check(required <= set(cfg) <= required | optional and all(type(cfg[k]) is int and cfg[k] > 0 for k in ("repositoryId","environmentId"))
          and type(cfg["readinessPort"]) is int and 0 < cfg["readinessPort"] < 65536, "INSTALL_PROFILE_FIELDS")
    check(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", cfg["repository"]) and cfg["branch"]
          and all(Path(cfg[k]).is_absolute() for k in ("installRoot","leaseJournal","socket")),
          "INSTALL_PROFILE_BINDINGS")
    queue = cfg["queue"]
    required_queue = {"container", "socket", "role", "database", "subjectTenants"}
    check(set(queue) in (required_queue, required_queue | {"proof", "proofWaitSeconds"})
          and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", queue[k]) for k in ("container", "role", "database"))
          and re.fullmatch(r"/[A-Za-z0-9_./-]+", queue["socket"]) and ".." not in Path(queue["socket"]).parts
          and isinstance(queue["subjectTenants"], dict)
          and all(isinstance(v, str) and v for v in queue["subjectTenants"].values()), "QUEUE_PROFILE")
    if "proof" in queue:
        proof = queue["proof"]
        check(type(queue["proofWaitSeconds"]) is int and queue["proofWaitSeconds"] > 0
              and set(proof) == {"subject","keyHash","fingerprint","provider","uri"}
              and proof["subject"] in queue["subjectTenants"] and all(isinstance(v,str) and v for v in proof.values())
              and all(re.fullmatch("[0-9a-f]{64}", proof[k]) for k in ("keyHash","fingerprint")),
              "WORKER_PROOF_PROFILE")
    check(set(cfg["probe"]) == {"C_R3_INPUTS","C_R3_INPUTS_SHA256","C_INSTALLATION_PROFILE",
                                "C_INSTALLATION_PROFILE_SHA256"}, "PROBE_BINDINGS")
    import pwd
    user = cfg["runner"]
    check(re.fullmatch("[a-z_][a-z0-9_-]{0,30}", user) and pwd.getpwnam(user).pw_uid != 0, "RUNNER_ACCOUNT")
    check(isinstance(cfg.get("runnerName", user), str) and cfg.get("runnerName", user).strip(), "RUNNER_NAME")
    check(cfg["environment"] == "ouf-vps-privileged" and isinstance(cfg["reviewerIds"], list)
          and cfg["reviewerIds"] and all(type(i) is int and i > 0 for i in cfg["reviewerIds"]),
          "REVIEW_POLICY")
    check(re.fullmatch("[0-9a-f]{40}", cfg["commit"]), "COMMIT_REQUIRED")
    # Read blobs from the trusted commit, including on hosts with checkout filters.
    safe(REPO)
    safe(REPO / ".git")
    check((REPO / ".git").is_dir(), "ROOT_OWNED_CLONE_REQUIRED")
    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", str(REPO), *args], stderr=subprocess.DEVNULL,
                                       env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1"})
    check(git("rev-parse", "HEAD").decode().strip() == cfg["commit"], "CHECKOUT_COMMIT_DRIFT")
    def blob(name):
        return git("cat-file", "blob", cfg["commit"] + ":" + name)
    safe(Path(__file__).absolute())
    check(Path(__file__).read_bytes() == blob("scripts/install-ouf-a2.py"), "BOOTSTRAP_DRIFT")
    files = {ROOT / "lock": (b"", 0o600),
             ENTRY: (blob("scripts/ouf-a2-executor"), 0o755),
             RULE: (f'{user} ALL=(root) NOPASSWD: NOSETENV: {ENTRY} ""\n'.encode(), 0o440)}
    ops = ("start", "stop", "issue", "upgrade", "probe")
    roles = set(cfg["runbooks"])
    last = max((int(role.removeprefix("start-")) for role in roles
                if re.fullmatch(r"start-[1-9][0-9]{1,2}", role)), default=0)
    check(29 <= last <= 256, "RUNBOOK_SET_REQUIRED")  # R3 authorization.MAX_CHAIN
    if "semanticT2Base" in cfg:
        base = cfg["semanticT2Base"]
        receipts = {"wrapper", "upgradeReceipt", "startReceipt", "d042"}
        stamps = {"authoritySha256", "returnArchiveSha256"}
        check(isinstance(base, dict) and set(base) - {"books"} == receipts | stamps | {"volatileSource"}
              and "nextSuccessorImage" in cfg and last in (42, 43), "SEMANTIC_T2_PROFILE")
        check(all(isinstance(base[key], str) and re.fullmatch("[0-9a-f]{64}", base[key])
                  for key in stamps), "SEMANTIC_T2_PROFILE")
        for key in receipts:
            binding = base[key]
            check(isinstance(binding, dict) and set(binding) == {"path", "sha256"}
                  and isinstance(binding["path"], str) and Path(binding["path"]).is_absolute()
                  and isinstance(binding["sha256"], str)
                  and re.fullmatch("[0-9a-f]{64}", binding["sha256"]), "SEMANTIC_T2_PROFILE")
            path = Path(binding["path"])
            safe(path)
            check(path.is_file() and sha(path.read_bytes()) == binding["sha256"], "SEMANTIC_T2_FILE_DRIFT")
        check(isinstance(base["volatileSource"], str), "SEMANTIC_T2_VOLATILE_SOURCE")
        source = Path(base["volatileSource"])
        check(source.is_absolute() and source.is_dir(), "SEMANTIC_T2_VOLATILE_SOURCE")
        safe(source)
        if "books" in base:
            books = base["books"]
            check(isinstance(books, dict) and set(books) == {"site", "python", "delivery"}, "SEMANTIC_T2_BOOKS")
            delivery = Path(books["delivery"])
            check(delivery.is_absolute() and delivery.is_dir(), "SEMANTIC_T2_BOOK_DELIVERY")
            safe(delivery)
            for name in ("site", "python"):
                item = books[name]
                check(isinstance(item, dict) and set(item) == {"path", "sha256"} and
                      isinstance(item["sha256"], str) and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                      "SEMANTIC_T2_BOOK_BINDING")
                path = Path(item["path"])
                check(path.is_absolute() and path.is_file(), "SEMANTIC_T2_BOOK_BINDING")
                safe(path)
                check(sha(path.read_bytes()) == item["sha256"], "SEMANTIC_T2_BOOK_FILE_DRIFT")
    issue_end = 42 if "semanticT2Base" in cfg and last == 43 else last + 1
    expected = {f"{op}-{version}" for op in ops
                for version in (range(28, issue_end) if op in ("issue", "upgrade") else range(27, last + 1))}
    check(roles == expected, "RUNBOOK_SET_REQUIRED")
    for role in sorted(roles):
        op, version = role.split("-")
        spec = cfg["runbooks"][role]
        check(set(spec) == {"artifactCommit", "sourceCommit", "sha256"} and
              all(re.fullmatch("[0-9a-f]{40}", spec[k]) for k in ("artifactCommit","sourceCommit")),
              "RUNBOOK_BINDING_REQUIRED")
        name = {"start":"r3-operate.sh", "stop":"r3-operate.sh", "probe":"c-probe.sh"}.get(op, f"r3-{op}-v{version}.sh")
        raw_book = git("cat-file", "blob", spec["artifactCommit"] + ":ops/vps/" + name)
        if b'Generated by gen_r3_runbook_delivery.py --semantic-t2.' in raw_book:
            books = cfg.get("semanticT2Base", {}).get("books")
            pin = re.findall(rb"^manifest=([0-9a-f]{64})$", raw_book, re.M)
            check(books and len(pin) == 1, "SEMANTIC_T2_BOOK_BINDINGS_REQUIRED")
            closure = Path(books["delivery"]) / "SHA256SUMS"
            safe(closure)
            check(closure.is_file() and sha(closure.read_bytes()) == pin[0].decode("ascii"),
                  "SEMANTIC_T2_BOOK_DELIVERY_DRIFT")
        check(sha(raw_book) == spec["sha256"] and
              re.findall(rb"^C=([0-9a-f]{40})$", raw_book, re.M) == [spec["sourceCommit"].encode()]
              and spec["sourceCommit"] != "0"*40, "RUNBOOK_PIN_DRIFT")
        book = ROOT / "books" / role
        spec["path"] = str(book)
        files[book] = (raw_book, 0o600)
    files[ROOT / "profile.json"] = (json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode(), 0o600)
    files.update({ROOT / "lib" / target: (blob(source), 0o600) for target, source in library_sources()})
    renewal = ROOT / "books" / "seaweedfs-cert-renewal" / cfg["commit"]
    for directory, names in (
            ("ops/vps", ("seaweedfs-cert-renewal-install.sh",)),
            ("ops/systemd", ("ouf-seaweedfs-cert-renewal.service", "ouf-seaweedfs-cert-renewal.timer")),
            ("tools/cert_autorenew", ("main.py", "change.py", "rotation.py", "common.py", "certs.py",
                                     "site_profile.py", "probes.py", "java_tls.py", "stores.py", "s3get.py",
                                     "TlsProbe.class"))):
        files.update({renewal / name: (blob(f"{directory}/{name}"), 0o600) for name in names})
    package = ROOT / "lib" / "module_release"
    contract = types.ModuleType("release_contract")  # Use the same validated commit bytes as the executor.
    exec(compile(files[package / "contract.py"][0], "contract.py", "exec"), vars(contract))
    check("semanticDatabase" not in cfg or contract.valid_semantic_database(cfg["semanticDatabase"]), "SEMANTIC_DATABASE_PROFILE_REQUIRED")
    check("sourceApiQuota" not in cfg or (isinstance(quota := cfg["sourceApiQuota"], dict) and quota.keys() == {*QUOTA_DB_FIELDS.values(), "adapterRole"}
          and contract.valid_semantic_database({key: quota[field] for key, field in QUOTA_DB_FIELDS.items()})
          and contract.matches(r"[a-z_][a-z0-9_]{0,62}", quota["adapterRole"])), "SOURCE_API_QUOTA_PROFILE_REQUIRED")
    for spec in (cfg[k] for k in ("successorImage", "nextSuccessorImage") if k in cfg):
        check(set(spec) == {"ci", "inbox", "migrationsField", "predecessorMigrations"}
              and set(spec["ci"]) == set(contract.CI_COORDINATES)
              and Path(spec["inbox"]).is_absolute() and isinstance(spec["predecessorMigrations"], list)
              and contract.matches(contract.NAME, spec["migrationsField"]), "SUCCESSOR_IMAGE_PROFILE")
        contract.validate_ci(spec["ci"])
    if "gateway" in cfg:
        gateway = types.ModuleType("gateway_policy")
        exec(compile(files[ROOT / "lib/gateway_policy.py"][0], "gateway_policy.py", "exec"), gateway.__dict__)
        check(gateway.valid_profile(cfg["gateway"]), "GATEWAY_INSTALL_PROFILE")
    if "semanticBackendAliases" in cfg:
        dns = types.ModuleType("semantic_dns_policy")
        exec(compile(files[ROOT / "lib/semantic_dns_policy.py"][0], "semantic_dns_policy.py", "exec"), dns.__dict__)
        dns.profile_binding(cfg)
    check(isinstance(cfg["modules"], dict) and "onboarding" in cfg["modules"], "MODULE_PROFILE_REQUIRED")
    if any("install" in profile or "configDelta" in profile for profile in cfg["modules"].values()):
        # Resolve relative imports exclusively from the same pinned Git blobs.
        with tempfile.TemporaryDirectory() as tmp:
            grammar = Path(tmp) / "a2_install_validation"
            grammar.mkdir()
            for unit in ("__init__", "contract", "frame_spec", "install_contract", "profile_options"):
                (grammar / (unit + ".py")).write_bytes(files[package / (unit + ".py")][0])
            sys.path.insert(0, tmp)
            try:
                from a2_install_validation import install_contract, profile_options
                for module_profile in cfg["modules"].values():
                    if "configDelta" in module_profile: profile_options.validate_profile_options(module_profile, check=check)
                    if "install" in module_profile: install_contract.validate(module_profile)
            finally:
                sys.path.remove(tmp)
                for key in tuple(sys.modules):
                    if key.split(".")[0] == grammar.name:
                        del sys.modules[key]
    for name, module_profile in cfg["modules"].items():
        if "install" not in module_profile or "oldImage" in module_profile:
            contract.validate(module_profile)
        check(module_profile["module"] == name and "fingerprintKeyFile" not in module_profile, "MODULE_ID_DRIFT")
        journal = Path(module_profile["journal"])
        safe(journal.parent)
        check(journal != Path(module_profile["inbox"]) and not journal.is_relative_to(Path(module_profile["inbox"])),
              "PRIVATE_MODULE_JOURNAL")
        if os.path.lexists(journal):
            safe(journal)
            check(journal.is_dir() and stat.S_IMODE(journal.stat().st_mode) == 0o700, "PRIVATE_MODULE_JOURNAL")
        safe(Path(module_profile["nsenter"]))
    check(len({cfg["retainedName"], cfg["failedName"], cfg["originalProfile"]["containerName"]}) == 3
          and len(set(cfg["roleCids"])) == len(set(cfg["roleTables"])) == 2, "INSTALLATION_IDENTITIES")
    if "nextSuccessorImage" in cfg:
        check(all(f"{cfg['retainedName']}-v{head}" not in (cfg["failedName"], cfg["originalProfile"]["containerName"])
                  for head in (28, *range(29, last - 1))),
              "INSTALLATION_IDENTITIES")
    # Older installers delivered these same lib/books paths without an inventory.
    # Adopt only the reviewed paths on the first upgrade, never scan the tree.
    owned = sorted(p.relative_to(ROOT).as_posix() for p in files
                   if p.is_relative_to(ROOT / "lib") or p.is_relative_to(ROOT / "books"))
    files[ROOT / "managed-files.json"] = (json.dumps(owned).encode(), 0o600)
    return files


def existing(path):
    parent = path.parent
    while not os.path.lexists(parent):
        parent = parent.parent
    safe(parent)
    check(parent.is_dir(), "INSTALL_PARENT_REQUIRED")
    if os.path.lexists(path):
        safe(path)
        check(path.is_file(), "REGULAR_FILE_REQUIRED")
        return True
    return False


def fingerprint(data, mode):
    return {"sha256": sha(data), "mode": oct(mode)}


def journals(profile_bytes):
    return {Path(m["journal"]) for m in json.loads(profile_bytes).get("modules", {}).values()}


def manifest(files):
    inventory = ROOT / "managed-files.json"
    paths = set(files)
    if existing(inventory):
        names = json.loads(inventory.read_bytes())
        check(isinstance(names, list), "INVALID_INSTALL_INVENTORY")
        for name in names:
            rel = Path(name)
            check(len(rel.parts) >= 2 and rel.parts[0] in ("lib", "books")
                  and rel.as_posix() == name and ".." not in rel.parts, "INVALID_INSTALL_INVENTORY")
            paths.add(ROOT / rel)
    profile = ROOT / "profile.json"
    new_journals = journals(files[profile][0])
    protected = {ROOT / "state"} | new_journals
    previous = profile.read_bytes() if existing(profile) else None
    protected.update(journals(previous) if previous is not None else ())
    check(all(d.exists() or not any(p in d.parents for p in protected) for d in new_journals), "PROTECTED_INSTALL_STATE")
    helper = types.ModuleType("release_fingerprints")
    exec(files[ROOT / "lib/module_release/fingerprints.py"][0], helper.__dict__)
    spec, bind = {}, helper.manifest_binding(ROOT, files, fingerprint, protected, previous)
    for path in sorted(paths):
        check(not any(path.is_relative_to(p) for p in protected), "PROTECTED_INSTALL_STATE")
        before = bind(path, path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) if existing(path) else None
        after = bind(path, *files[path]) if path in files else None
        if before is None and after is None:
            continue
        if before == after:
            action = "unchanged"
        elif before is None:
            action = "create"
        elif after is None:
            action = "delete"
        else:
            action = "replace"
        spec[str(path)] = {"action": action, "before": before, "after": after}
    return spec


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage(path, data, mode, cleanup):
    # sudo skips names containing a dot in an @includedir.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ouf-a2-", delete=False) as stream:
        tmp = Path(stream.name)
        cleanup.callback(tmp.unlink, missing_ok=True)
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    return tmp


def visudo(*args):
    subprocess.run(["/usr/sbin/visudo", "-c", *args], check=True, stdout=subprocess.DEVNULL)


def install(files, spec):
    changed = [Path(p) for p, row in spec.items() if row["action"] != "unchanged"]
    changed.sort(key=lambda p: p == RULE)
    visudo()
    with ExitStack() as cleanup:
        staged = {}
        if RULE in changed:
            staged[RULE] = stage(RULE, *files[RULE], cleanup)
            visudo("-f", str(staged[RULE]))
        profile = files[ROOT / "profile.json"][0]
        renewal = ROOT / "books" / "seaweedfs-cert-renewal"
        for directory in (ROOT, ROOT / "lib", ROOT / "lib/module_release", ROOT / "books",
                          renewal, renewal / json.loads(profile)["commit"], ROOT / "state", *journals(profile)):
            if not directory.exists():
                directory.mkdir(mode=0o700)
                sync_dir(directory.parent)
            safe(directory)
            check(directory.is_dir() and stat.S_IMODE(directory.stat().st_mode) == 0o700,
                  "PRIVATE_DIRECTORY_REQUIRED")
        backups = {}
        published = []
        try:
            for path in changed:
                if path in files and path != RULE:
                    staged[path] = stage(path, *files[path], cleanup)
                if spec[str(path)]["before"] is not None:
                    backup = path.with_name(".ouf-a2-old-" + uuid4().hex)
                    os.link(path, backup)
                    backups[path] = backup
            for path in changed:
                if path in staged:
                    os.replace(staged[path], path)
                else:
                    path.unlink()
                published.append(path)
                sync_dir(path.parent)
            visudo()
            check(all(row["action"] == "unchanged" for row in manifest(files).values()), "INSTALL_READBACK")
        except BaseException:
            while published:
                path = published[-1]
                if path in backups:
                    os.replace(backups[path], path)
                else:
                    path.unlink()
                published.pop()
                sync_dir(path.parent)
            raise
        else:
            published.clear()
        finally:
            # Preserve remaining originals if even the rollback encounters an I/O error.
            for path, backup in backups.items():
                if path not in published:
                    backup.unlink(missing_ok=True)


@contextmanager
def installation_lock():
    import fcntl
    fd = os.open(ROOT.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with ExitStack() as locks:
            # Older installed executors hold only the per-run lock.
            if existing(ROOT / "lock"):
                active = locks.enter_context((ROOT / "lock").open("rb"))
                fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
    finally:
        os.close(fd)


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("INSTALL_ARGUMENTS_REQUIRED")


def main(argv=None):
    parser = Arguments(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("bootstrap", "plan", "apply"))
    parser.add_argument("profile")
    parser.add_argument("--plan-sha256")
    args = parser.parse_args(argv)
    check(args.profile, "INSTALL_ARGUMENTS_REQUIRED")
    check(args.mode == "plan" or re.fullmatch("[0-9a-f]{64}", args.plan_sha256 or ""), "INSTALL_PLAN_SHA256_REQUIRED")
    check(hasattr(os, "geteuid") and os.geteuid() == 0 and sys.flags.isolated, "ROOT_ISOLATED_REQUIRED")
    os.umask(0o077)
    files = inspect(Path(args.profile))
    spec = manifest(files)
    stamp = sha(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode())
    print(json.dumps({"files": spec, "planSha256": stamp}, indent=2))
    if args.mode == "plan":
        return
    check(args.plan_sha256 == stamp, "INSTALL_PLAN_DRIFT")
    with installation_lock():
        files = inspect(Path(args.profile))
        check(manifest(files) == spec, "INSTALL_PLAN_DRIFT")
        install(files, spec)
    print("OUF_A2_INSTALLED")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        reason = str(error) if isinstance(error, ValueError) else ""
        reason = reason if re.fullmatch("[A-Z][A-Z0-9_]+", reason) else "INSTALL_INPUT_OR_IO_UNPROVEN"
        usage = {"INSTALL_ARGUMENTS_REQUIRED": "ARGUMENTS_REQUIRED_OR_INVALID", "INSTALL_PLAN_SHA256_REQUIRED": "APPROVED_PLAN_SHA256_REQUIRED"}
        print(json.dumps({"state" if reason in usage else "status": "HELD", "reason": usage.get(reason, reason)}))
        sys.exit(2)
