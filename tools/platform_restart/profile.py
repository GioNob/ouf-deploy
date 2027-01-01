"""Closed installation contract and custody primitives."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile

HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
PATH = re.compile(r"(?:/[a-zA-Z0-9_.-]+)+")
SCHEMA = "ouf.platform-restart-profile.v1"
GATE_LOOP = ('OUF_APPLICATION_GATE=0; trap "OUF_APPLICATION_GATE=1" USR1; '
             'while [ "$OUF_APPLICATION_GATE" = 0 ]; do sleep 1 & wait "$!"; done; exec "$@"')


class Held(Exception):
    """Only stable, non-sensitive reason codes cross the CLI boundary."""


def require(value, reason):
    if not value:
        raise Held(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, state, *, exclusive=False):
    """Publish only fsynced bytes. Concurrent requests must never replace a peer."""
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(canonical(state))
            out.flush()
            os.fsync(out.fileno())
        if exclusive:
            os.link(tmp, path)
        else:
            os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    sync_dir(path.parent)


def sync_dir(path):
    if os.name == "posix":
        fd = os.open(path, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# Seal the location and custody, never the contents of a live worker's journal.
WAIT_DIRS = {"mcp": ("/var/lib/ouf-mcp", 10005), "gateway": ("/var/lib/ouf-oidc", 636)}


def wait_mount(role, source, mounts):
    target, uid = WAIT_DIRS[role]
    matches = [m for m in mounts if m["Destination"] == target or m.get("Source") == source]
    require(len(matches) == 1 and matches[0]["Type"] == "bind" and matches[0]["RW"] is True
            and matches[0]["Destination"] == target and matches[0]["Source"] == source, "WAIT_BIND_DRIFT")
    path = Path(source)
    custody(path.parent, stat.S_ISDIR)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            == (uid, uid, 0o700), "WAIT_DIRECTORY_DRIFT")


def safe_path(value):
    require(isinstance(value, str) and PATH.fullmatch(value)
            and not {".", ".."}.intersection(value.split("/")), "INVALID_PATH")
    return Path(value)


def publication_temp(path, pin):
    return path.with_name("." + path.name + "." + pin)


def custody(path, kind=stat.S_ISREG, *, publishing=None):
    path = Path(path)
    for entry in [*reversed(path.parents), path]:
        info = entry.lstat()
        check = kind if entry == path else stat.S_ISDIR
        require(check(info.st_mode) and info.st_uid == 0, "ROOT_CUSTODY_REQUIRED")
        if check == stat.S_ISSOCK:
            require(not info.st_mode & 0o002, "SOCKET_CUSTODY_REQUIRED")
        else:
            require(not info.st_mode & 0o022, "ROOT_CUSTODY_REQUIRED")
        if check == stat.S_ISREG and info.st_nlink != 1:
            # Read-only install planning can encounter the exact pair left by
            # publish_unit. All ordinary readers still require a single link.
            require(info.st_nlink == 2 and publishing is not None and HEX.fullmatch(publishing),
                    "ROOT_CUSTODY_REQUIRED")
            tmp = publication_temp(path, publishing)
            require(tmp.is_file() and not tmp.is_symlink() and tmp.samefile(path)
                    and info.st_gid == 0 and sha(path.read_bytes()) == publishing, "ROOT_CUSTODY_REQUIRED")


# Vendored from site_profile/detach_guard.py for the isolated A2 finish
# delivery, which excludes the guard and its imports. Only the local names
# of need and operation.sync_dir differ. test_staged_finish_uses_the_guard_source
# checks these functions against the owner on every change.
def unit_custody(path):
    custody(path)
    require(path.stat().st_gid == 0, "UNIT_CUSTODY")


def capture(path, limit=65536):
    unit_custody(path)
    info = path.stat()
    require(info.st_size <= limit, "UNIT_CUSTODY")
    return dict(mode=stat.S_IMODE(info.st_mode), content=path.read_bytes().hex())


def publish_unit(path, entry, pin, limit=65536):
    """Only complete the hard link of this exact plan in the root-owned directory."""
    tmp = path.with_name("." + path.name + "." + pin)
    if os.path.lexists(tmp):
        info = tmp.lstat()
        require(stat.S_ISREG(info.st_mode), "FOREIGN_UNIT_PRESERVED")
        if os.path.lexists(path):
            require(stat.S_ISREG(path.lstat().st_mode) and info.st_nlink == 2 and tmp.samefile(path)
                 and tmp.read_bytes().hex() == entry["content"] and stat.S_IMODE(info.st_mode) == entry["mode"],
                 "FOREIGN_UNIT_PRESERVED")
        else:
            require(info.st_nlink == 1, "FOREIGN_UNIT_PRESERVED")
            unit_custody(tmp)
            require(info.st_size <= limit and bytes.fromhex(entry["content"]).startswith(tmp.read_bytes()),
                 "FOREIGN_UNIT_PRESERVED")
        tmp.unlink()
    if not os.path.lexists(path):
        with tmp.open("xb") as stream:
            stream.write(bytes.fromhex(entry["content"]))
            stream.flush()
            tmp.chmod(entry["mode"])
            os.fsync(stream.fileno())
        os.link(tmp, path)
        tmp.unlink()
    sync_dir(path.parent)
    require(path.lstat().st_nlink == 1 and capture(path, limit) == entry, "FOREIGN_UNIT_PRESERVED")


def safe_socket(value):
    # The A2 policy may use the conventional /var/run -> /run alias.
    if value == "/var/run/docker.sock" and Path("/var/run").is_symlink():
        custody("/var", stat.S_ISDIR)
        require(Path("/var/run").resolve(strict=True) == Path("/run"), "SOCKET_CUSTODY_REQUIRED")
        return "/run/docker.sock"
    return value


def private_dir(path):
    custody(path, stat.S_ISDIR)
    require(not Path(path).stat().st_mode & 0o077, "PRIVATE_DIRECTORY_REQUIRED")


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "DUPLICATE_FIELD")
    return result


def fields(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()), "INVALID_FIELDS")


def integer(value, maximum=86400):
    require(type(value) is int and 1 <= value <= maximum, "INVALID_INTEGER")


def name(value):
    require(isinstance(value, str) and NAME.fullmatch(value), "INVALID_NAME")


def validate_command(cmd):
    require(isinstance(cmd, list) and cmd and all(isinstance(v, str) and v and "\0" not in v for v in cmd),
            "INVALID_GATE_COMMAND")
    if cmd[0].startswith("/"):
        safe_path(cmd[0])
    else:
        name(cmd[0])


def validate_gate(gate, probe, level_timeout):
    require(type(gate) is dict, "INVALID_GATE")
    if "identity" in gate:
        fields(gate, "entrypoint identity")
        identity = gate["identity"]
        require(type(identity) is dict, "INVALID_IDENTITY")
        if identity.get("source") in ("module-release", "module-install"):
            keys = "source executorRoot module journalRoot"
            if "receiptSigning" in identity:
                require(identity["source"] == "module-release", "INVALID_IDENTITY")
                keys += " receiptSigning"
                signer = identity["receiptSigning"]
                fields(signer, "publicKey openssl")
                for binding in signer.values():
                    fields(binding, "path sha256")
                    safe_path(binding["path"])
                    require(isinstance(binding["sha256"], str) and HEX.fullmatch(binding["sha256"]), "INVALID_HASH")
            fields(identity, keys)
            name(identity["module"])
            safe_path(identity["journalRoot"])
        else:
            fields(identity, "source executorRoot")
            require(identity["source"] == "semantic-a2", "INVALID_IDENTITY")
        safe_path(identity["executorRoot"])
    else:
        fields(gate, "imageId entrypoint command")
        require(isinstance(gate["imageId"], str) and re.fullmatch(r"sha256:[0-9a-f]{64}", gate["imageId"]),
                "INVALID_IMAGE_ID")
        validate_command(gate["command"])
    entry = gate["entrypoint"]
    require(isinstance(entry, list) and len(entry) == 4 and safe_path(entry[0]).name == "sh"
            and (entry[1:] == ["-c", GATE_LOOP, "ouf-gated-application"] or supervised_gate.is_supervised(entry)), "INVALID_GATE_ENTRYPOINT")
    required = "type address port path timeoutSeconds budgetSeconds acceptStatus"
    if "tls" in probe:
        required += " tls"
        tls = probe["tls"]
        fields(tls, "address serverName caFile")
        safe_path(tls["caFile"])
        name(tls["serverName"])
        try:
            require(str(ipaddress.IPv4Address(tls["address"])) == tls["address"], "INVALID_TLS_ADDRESS")
        except ValueError:
            raise Held("INVALID_TLS_ADDRESS") from None
    fields(probe, required + " jsonStatus" if "jsonStatus" in probe else required)
    codes = probe["acceptStatus"]
    require(type(codes) is list and codes and all(type(code) is int and 100 <= code <= 599 for code in codes)
            and len(codes) == len(set(codes)), "INVALID_HTTP_STATUS_CODES")
    if "jsonStatus" in probe:
        require(isinstance(probe["jsonStatus"], str) and probe["jsonStatus"], "INVALID_JSON_STATUS")
    require(probe["type"] == "actuator", "GATE_REQUIRES_ACTUATOR")
    try:
        loopback = isinstance(probe["address"], str) and ipaddress.IPv4Address(probe["address"]).is_loopback
    except ValueError:
        loopback = False
    require(loopback, "LOOPBACK_REQUIRED")
    safe_path(probe["path"])
    integer(probe["port"], 65535)
    integer(probe["timeoutSeconds"])
    integer(probe["budgetSeconds"])
    require(probe["timeoutSeconds"] <= probe["budgetSeconds"] <= level_timeout, "INVALID_READINESS_BUDGET")


READERS = ("ingestion-acquisition-reader", "udp-acquisition-reader")
ORDER = (("postgres",), ("storage",), ("etcd",), ("iam",), ("onboarding",), ("semantic",),
         ("udp", "ingestion"), ("gateway",), ("control",), READERS, ("mcp",), ("m8",), ("public",), ("caddy",))
OPTIONAL = {"etcd", "public", "caddy"}
GATED = ("onboarding", "semantic", "udp", "ingestion", "mcp")


def validate_generation(cfg):
    """D-213 cold boot uses the installed identities and a disjoint parked set."""
    g = cfg["generation"]
    external = g.get("externalIam") is True
    fields(g, "strategy roles active retained" + (" externalIam" if external else ""))
    optional = OPTIONAL | ({"iam"} if external else set())
    if not set(READERS).intersection(g["roles"]):
        optional = optional.union(READERS)  # Generazioni precedenti già sigillate.
    if "control" not in g["roles"]:
        optional = optional | {"control"}  # Profiles sealed before the control service.
    roles, active, retained = g["roles"], g["active"], g["retained"]
    fields(roles, " ".join(role for group in ORDER for role in group if role not in optional))
    require(g["strategy"] == "D-213" and type(active) is dict and type(retained) is dict
            and set(retained) <= set(cfg["governedElsewhere"]), "GENERATION_SCOPE")
    levels = {m["containerName"]: i for i, level in enumerate(cfg["levels"]) for m in level["containers"]}
    require(set(active) == levels.keys() and set(active).isdisjoint(retained)
            and all(isinstance(v, str) and HEX.fullmatch(v) for v in [*active.values(), *retained.values()])
            and len(set(active.values()) | set(retained.values())) == len(active) + len(retained),
            "GENERATION_IDENTITY")
    last = -1
    for group in ORDER:
        if group[0] in optional:
            continue
        require(all(isinstance(roles[r], str) and roles[r] in levels and levels[roles[r]] > last for r in group),
                "GENERATION_ORDER")
        last = max(levels[roles[r]] for r in group)
    require(len(set(roles.values())) == len(roles), "GENERATION_ROLE_COLLISION")
    for level in cfg["levels"]:
        for item in level["containers"]:
            for module in GATED:
                if item["containerName"] == roles[module]:
                    source = item.get("gate", {}).get("identity", {})
                    require(source.get("source") == "module-install" and source.get("module") == module,
                            "GENERATION_GATE")


def load_profile(raw, expected):
    require(sha(raw) == expected, "PROFILE_HASH_CHANGED")
    try:
        cfg = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise Held("INVALID_JSON") from None
    fields(cfg, "schema levels governedElsewhere docker dockerSocket inventoryTimeoutSeconds stopTimeoutSeconds receipts incidents bootRetryDelaysSeconds"
           + (" generation" if "generation" in cfg else "") + (" recovery" if "recovery" in cfg else ""))
    require(cfg["schema"] == SCHEMA, "INVALID_SCHEMA")
    fields(cfg["docker"], "path sha256")
    require(isinstance(cfg["docker"]["sha256"], str) and HEX.fullmatch(cfg["docker"]["sha256"]), "INVALID_HASH")
    for value in [cfg["docker"]["path"], cfg["dockerSocket"], cfg["receipts"], cfg["incidents"]]:
        safe_path(value)
    require(cfg["receipts"] != cfg["incidents"], "DISTINCT_DIRECTORIES_REQUIRED")
    integer(cfg["stopTimeoutSeconds"])
    integer(cfg["inventoryTimeoutSeconds"])
    delays = cfg["bootRetryDelaysSeconds"]
    require(type(delays) is list and 1 <= len(delays) <= 5, "INVALID_BACKOFF")
    for delay in delays:
        integer(delay, 3600)
    require(delays == sorted(set(delays)), "INVALID_BACKOFF")
    excluded = cfg["governedElsewhere"]
    require(type(excluded) is list and (len(excluded) >= 2 or
            not excluded and cfg.get("generation", {}).get("retained") == {}), "INVALID_EXCLUSIONS")
    for item in excluded:
        name(item)
    names = set(excluded)
    require(len(names) == len(excluded), "DUPLICATE_NAME")
    levels = cfg["levels"]
    require(type(levels) is list and levels, "EMPTY_LEVELS")
    for level in levels:
        fields(level, "containers timeoutSeconds")
        integer(level["timeoutSeconds"])
        require(type(level["containers"]) is list and level["containers"], "EMPTY_LEVEL")
        for item in level["containers"]:
            gated = isinstance(item, dict) and "gate" in item
            fields(item, "containerName readiness gate" if gated else "containerName readiness")
            target = item["containerName"]
            name(target)
            require(target not in names, "DUPLICATE_OR_EXCLUDED_NAME")
            require(not any(token in target.lower() for token in ("retained", "retired", "before-")),
                    "RETAINED_NAME")
            names.add(target)
            probe = item["readiness"]
            require(type(probe) is dict, "INVALID_PROBE")
            kind = probe.get("type")
            if gated:
                validate_gate(item["gate"], probe, level["timeoutSeconds"])
            elif kind == "tcp":
                fields(probe, "type network port timeoutSeconds")
                name(probe["network"])
                integer(probe["port"], 65535)
                integer(probe["timeoutSeconds"])
            elif kind == "running":
                fields(probe, "type stableSeconds")
                integer(probe["stableSeconds"])
                require(probe["stableSeconds"] < level["timeoutSeconds"], "INVALID_STABILITY_WINDOW")
            else:
                fields(probe, "type")
                require(kind == "healthy", "INVALID_PROBE")
    if "generation" in cfg:
        validate_generation(cfg)
    if "recovery" in cfg:
        limits = cfg["recovery"]
        fields(limits, "reserveMiB memoryBytes" + (" ontopia" if "ontopia" in limits else "")
               + (" waitSources" if "waitSources" in limits else ""))
        if "waitSources" in limits:
            sources = limits["waitSources"]
            require(isinstance(sources, dict) and sources.keys() == WAIT_DIRS.keys()
                    and len({safe_path(v) for v in sources.values()}) == len(WAIT_DIRS), "INVALID_WAIT_SOURCES")
        if "ontopia" in limits:
            binding = limits["ontopia"]
            fields(binding, "root batchSha256")
            safe_path(binding["root"])
            require(HEX.fullmatch(binding["batchSha256"]), "INVALID_MIRROR_BINDING")
        integer(limits["reserveMiB"], 1 << 30)
        require("generation" in cfg and isinstance(limits["memoryBytes"], dict)
                and limits["memoryBytes"].keys() == cfg["generation"]["active"].keys()
                and all(type(n) is int and 32 << 20 <= n <= 1 << 50 for n in limits["memoryBytes"].values()),
                "INVALID_MEMORY_LIMITS")
        require(all(supervised_gate.is_supervised(m["gate"]["entrypoint"]) and "identity" in m["gate"]
                    for level in levels for m in level["containers"] if "gate" in m), "INVALID_GATE")
    return cfg


if __package__ == "platform_restart":  # Installed archive or staged operator entry point.
    from module_release import supervised_gate
else:
    from ..module_release import supervised_gate
