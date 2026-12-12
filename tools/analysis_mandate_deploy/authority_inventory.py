"""Root-only, read-only inventory of a D-104 laboratory node."""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

from .profile import unique_object


HOST_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
ROLES = {"authority", "analysis-batch", "mcp", "apisix", "other"}
PIN = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
AUTHORITY = re.compile(
    rb"(?<![\w.-])(?:gateway-authority|ouf-gateway-authority)(?![\w.-])"
    rb"|entrypoint\.py[\s\x22',\[\]]+authority(?![\w.-])"
    rb"|(?<![\w])OUF_ANALYSIS_CONFIG(?![\w])"
    rb"|[\x22']?dispatchEnabled[\x22']?\s*[:=]", re.I,
)
MCP_IMAGE = re.compile(r"(?:^|/)(?:ouf-mcp-server|ouf-mcp|mcp)(?=$|[:@])", re.I)
STARTUP_ROOTS = (
    "/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient",
    "/etc/systemd/system.control", "/run/systemd/system.control",
    "/etc/systemd/system.attached", "/run/systemd/system.attached",
    "/run/systemd/generator", "/run/systemd/generator.early", "/run/systemd/generator.late",
    "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
    "/etc/systemd/user", "/etc/systemd/user.conf", "/etc/systemd/user.conf.d",
    "/etc/systemd/system.conf", "/etc/systemd/system.conf.d", "/run/systemd/user",
    "/usr/local/lib/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user",
    "/etc/crontab", "/etc/anacrontab", "/etc/cron.d", "/etc/cron.hourly",
    "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron",
    "/var/spool/at", "/var/spool/atjobs", "/var/lib/systemd/linger", "/etc/init.d",
    "/etc/rc.local", "/etc/rcS.d", *(f"/etc/rc{i}.d" for i in range(7)),
    "/etc/docker/daemon.json", "/etc/containers/systemd",
)
MAX_BYTES = 16 * 1024 * 1024


class Denied(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Denied(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def decode(raw):
    require(len(raw) <= MAX_BYTES, "INPUT_LIMIT")
    return json.loads(raw, object_pairs_hook=unique_object)


def read(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "NOT_REGULAR")
        raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, "INPUT_LIMIT")
        after = os.fstat(fd)
        require((before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns), "FILE_DRIFT")
    return raw


def command(*argv, data=None, timeout=12, statuses=(0,), lock_fd=None):
    env = {"PATH": HOST_PATH, "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
    descriptors = {}
    if lock_fd is not None:
        env["D104_WINDOW_LOCK_FD"] = str(lock_fd)
        descriptors["pass_fds"] = (lock_fd,)
    result = subprocess.run(
        argv, input=data, stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        env=env, **descriptors,
    )
    if result.returncode not in statuses:
        result.check_returncode()
    require(len(result.stdout) <= MAX_BYTES, "INPUT_LIMIT")
    return result.stdout


def docker_ids(*ls_args):
    ids = command(*DOCKER, *ls_args, "--no-trunc", "--quiet").decode("ascii").splitlines()
    require(len(ids) == len(set(ids)) and all(PIN.fullmatch(cid) for cid in ids), "DOCKER_LIST")
    return sorted(ids)


def container_inspects():
    ids = docker_ids("container", "ls", "--all")
    rows = []
    for offset in range(0, len(ids), 16):
        batch = ids[offset:offset + 16]
        found = decode(command(*DOCKER, "container", "inspect", *batch))
        require(isinstance(found, list) and sorted(row["Id"] for row in found) == batch, "DOCKER_INSPECT")
        rows.extend(found)
    require(ids == docker_ids("container", "ls", "--all"), "DOCKER_DRIFT")
    return rows


def env_values(env, name):
    require(isinstance(env, list) and all(isinstance(item, str) for item in env), "DOCKER_ENV")
    return [value if sep else None for key, sep, value in (item.partition("=") for item in env) if key == name]


def mounted(row, target, *, readonly=False, since_start=False):
    require(isinstance(target, str) and target.startswith("/") and ".." not in PurePosixPath(target).parts,
            "MOUNT_TARGET")
    path = PurePosixPath(target)
    matches = []
    for mount in row["Mounts"]:
        destination = PurePosixPath(mount["Destination"])
        if destination == path or destination in path.parents:
            matches.append((len(destination.parts), destination, mount))
    require(bool(matches), "MOUNT_MISSING")
    matches.sort(key=lambda entry: entry[0], reverse=True)
    require(len(matches) == 1 or matches[0][0] != matches[1][0], "MOUNT_AMBIGUOUS")
    _, destination, mount = matches[0]
    require(mount["Type"] == "bind" and (not readonly or mount["RW"] is False), "MOUNT_CUSTODY")
    source = Path(mount["Source"]).joinpath(*path.relative_to(destination).parts)
    require(source.is_absolute() and source.resolve(strict=True) == source, "MOUNT_SOURCE")
    # A running container may still have the old inode after a replacement on the host.
    state = row["State"]
    if state["Running"]:
        require(type(state["Pid"]) is int and state["Pid"] > 0, "CONTAINER_PID")
        effective = Path(f"/proc/{state['Pid']}/root").joinpath(*path.parts[1:])
        metadata = source.stat()
        require(os.path.samestat(effective.stat(), metadata), "MOUNT_DRIFT")
        if since_start:
            started = datetime.fromisoformat(state["StartedAt"])
            require(started.tzinfo is not None
                    and max(metadata.st_mtime_ns, metadata.st_ctime_ns) < int(started.timestamp() * 1_000_000_000),
                    "LOADED_CONFIG_UNPROVEN")
        raw = read(source)
        observed = source.stat()
        require(os.path.samestat(observed, metadata) and observed.st_ctime_ns == metadata.st_ctime_ns,
                "MOUNT_DRIFT")
        return raw
    return read(source)


def role_for(row):
    argv = [row["Path"], *row["Args"]]
    require(all(isinstance(arg, str) for arg in argv), "DOCKER_COMMAND")
    env = row["Config"]["Env"] or []
    if env_values(env, "OUF_ANALYSIS_CONFIG") or AUTHORITY.search(" ".join(argv).encode()):
        return "authority"
    if len(argv) >= 3 and argv[-2].endswith("/entrypoint.py") and argv[-1] == "analysis-batch":
        return "analysis-batch"
    config = row["Config"]
    labels = config.get("Labels") or {}
    if (env_values(env, "OUF_ANALYSIS_RUN_ENABLED") or MCP_IMAGE.search(config["Image"])
            or MCP_IMAGE.search(labels.get("org.opencontainers.image.source", ""))):
        return "mcp"
    images = (config["Image"], row["Path"], *row["Args"])
    if any(re.search(r"(?:^|[/_.-])apisix(?:$|[/:_.-])", value, re.I) for value in images):
        return "apisix"
    return "other"


def inspect_inventory(node, rows):
    expected = node["containers"]
    retained = {name: cid for cid, name in node.get("retainedPredecessors", {}).items()}
    by_name = {}
    found_authority = {}
    mcp = {}
    for row in rows:
        name = row["Name"].removeprefix("/")
        require(name in expected and name not in by_name, "CONTAINER_COVERAGE")
        role = role_for(row)
        want = expected[name]
        # Images with a site-specific tag are bound by approved argv and image ID.
        # Their effective MCP flag or APISIX routing is checked separately.
        if role == "other" and want["role"] in {"mcp", "apisix"}:
            role = want["role"]
        require(want == {"role": role, "imageId": row["Image"],
                         "commandSha256": digest([row["Path"], *row["Args"]])}, "CONTAINER_ROLE_OR_COMMAND")
        by_name[name] = row
        if name in retained:
            require(row["Id"] == retained[name], "RETAINED_PREDECESSOR_ID")
            state = row["State"]
            require(state["Status"] in {"created", "exited"}
                    and state["Running"] is False and state["Restarting"] is False
                    and type(state["Pid"]) is int and state["Pid"] == 0
                    and row["NetworkSettings"]["Networks"] == {}
                    and row["HostConfig"]["RestartPolicy"]["Name"] == "no", "RETAINED_PREDECESSOR_NOT_PARKED")
            continue
        if role == "mcp":
            env = row["Config"]["Env"] or []
            require(env_values(env, "OUF_ANALYSIS_RUN_ENABLED") == ["false"], "MCP_RUN_NOT_DISABLED")
            require(row["State"]["Running"] is True and row["State"]["Status"] == "running", "MCP_NOT_RUNNING")
            mcp[row["Id"]] = digest(env)
        if role == "authority":
            values = env_values(row["Config"]["Env"], "OUF_ANALYSIS_CONFIG")
            require(len(values) == 1 and values[0] is not None, "AUTHORITY_CONFIG_MOUNT")
            raw = mounted(row, values[0], readonly=True, since_start=True)
            settings = decode(raw)
            require(isinstance(settings, dict) and settings.get("dispatchEnabled") is False,
                    "AUTHORITY_DISPATCH_NOT_DISABLED")
            found_authority[row["Id"]] = sha(raw)
    require(set(by_name) == set(expected), "CONTAINER_COVERAGE")
    return by_name, mcp, found_authority


def batch_env_pins(rows, replicas):
    from .profile import MCP_PREFIX

    return {row["Id"]: digest(sorted(entry for entry in row["Config"]["Env"]
                                     if entry.partition("=")[0].startswith(MCP_PREFIX)))
            for row in rows if row["Id"] in replicas}


def systemd():
    common = ("systemctl", "--no-legend", "--no-pager", "--plain")
    files = command(*common, "list-unit-files").decode("utf-8").splitlines()
    loaded = command(*common, "list-units", "--all").decode("utf-8").splitlines()
    suffixes = (".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount", ".scope")
    installed = {line.split()[0] for line in files if line.strip()}
    active = {line.split()[0] for line in loaded if line.strip()}
    names = {name for name in installed | active if name.endswith(suffixes)}
    require(names and all(not name.startswith("-") for name in names), "SYSTEMD_INVENTORY")
    properties = (
        "Id", "LoadState", "UnitFileState", "FragmentPath", "DropInPaths", "NeedDaemonReload",
        "WorkingDirectory", "RootDirectory", "RootImage", "ExecSearchPath",
        "PassEnvironment", "LoadCredential", "LoadCredentialEncrypted", "BindPaths", "BindReadOnlyPaths",
        "ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition",
        "ExecReload", "ExecStop", "ExecStopPost", "Environment", "EnvironmentFiles", "Triggers", "OnFailure", "OnSuccess",
    )
    effective = []
    for name in sorted(names):
        if "@." in name:  # Instantiated templates are read as units; templates themselves are read on disk.
            continue
        raw = command(*common, "show", *(f"--property={key}" for key in properties), "--", name)
        observed = dict(line.split("=", 1) for line in raw.decode("utf-8").splitlines())
        require(observed.get("Id") and observed.get("LoadState") in {"loaded", "masked", "not-found"}
                and observed.get("NeedDaemonReload") == "no", "SYSTEMD_UNIT_UNPROVEN")
        require(observed["LoadState"] != "not-found" or name not in installed,
                "SYSTEMD_UNIT_UNPROVEN")
        # Exec* carries timestamps, PIDs and exit status after execution. Keep the loaded argv
        # and execution options, while the unit files below bind the persistent definitions.
        for key in properties:
            if key.startswith("Exec") and key in observed:
                observed[key] = re.sub(r"; (?:start_time|stop_time|pid|code|status)=[^;{}]*", "", observed[key])
        effective.append((name, json.dumps(observed, sort_keys=True).encode("utf-8")))
    return effective


def persistent_files(roots, *, defaults=STARTUP_ROOTS):
    def scan(path):
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            target = os.readlink(path)
            yield (str(path), b"link\0" + os.fsencode(target))
            if path.resolve(strict=True) == Path("/dev/null"):
                return
            resolved = path.resolve(strict=True)
            require(resolved.is_file(), "PERSISTENT_LINK_UNPROVEN")
            yield (str(path), read(resolved))
        elif stat.S_ISDIR(mode):
            for entry in sorted(path.iterdir()):
                yield from scan(entry)
        else:
            require(stat.S_ISREG(mode), "PERSISTENT_FILE_UNPROVEN")
            yield (str(path), read(path))

    for root in sorted(set(roots) | set(defaults)):
        path = Path(root)
        try:
            path.lstat()
        except FileNotFoundError:
            require(root not in roots, "PERSISTENT_ROOT_MISSING")
            continue
        if path.is_symlink() and path.resolve(strict=True).is_dir() and root in defaults:
            path = path.resolve(strict=True)  # Distribution aliases, e.g. merged /usr.
        yield from scan(path)


def startup_inventory(node, containers=None):
    from .startup_references import Startup

    try:
        material = [*systemd(), *persistent_files(node["startupPaths"])]
        scanner = Startup(containers or {}, {Path(name).name for name, _ in material})
        for name, raw in material:
            if not name.startswith("/"):
                scanner.marker(os.fsencode(name) + b"\n" + raw)
                scanner.loaded(decode(raw))
            else:
                scanner.persistent(name, raw)
        for name in node["a2Profiles"]:
            scanner.file(name, Path("/"), "profile")
    except Denied:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RuntimeError):
        raise Denied("STARTUP_REFERENCE_UNRESOLVED") from None
    return digest([[(name, sha(raw)) for name, raw in material], sorted(scanner.files.items())]), scanner.authority


def docker_generation(rows):
    def fields(row):
        config = {key: row["Config"].get(key) for key in
                  ("Image", "Env", "Entrypoint", "Cmd", "Labels", "WorkingDir", "User")}
        return [row["Id"], row["Name"], row["Image"], row["Path"], row["Args"], config,
                row["Mounts"], row["HostConfig"]["RestartPolicy"], row["RestartCount"],
                {key: row["State"][key] for key in ("Status", "Pid", "StartedAt", "FinishedAt")},
                # Identity and resolver inputs exclude Docker-allocated MACs.
                {name: {key: network.get(key) for key in
                        ("NetworkID", "IPAddress", "GlobalIPv6Address", "Aliases", "DNSNames")}
                 for name, network in row["NetworkSettings"]["Networks"].items()}]
    return digest(sorted((fields(row) for row in rows), key=lambda row: row[0]))


def live_processes(rows, authorities):
    host_namespace = os.readlink("/proc/1/ns/pid")
    namespaces = set()
    for row in rows:
        if row["Id"] in authorities and row["State"]["Running"]:
            namespace = os.readlink(f"/proc/{row['State']['Pid']}/ns/pid")
            require(namespace != host_namespace, "AUTHORITY_SHARED_PID_NAMESPACE")
            namespaces.add(namespace)
    authority_present = False
    engines = 0
    for pid in Path("/proc").iterdir():
        if not pid.name.isdecimal():
            continue
        try:
            argv = read(pid / "cmdline").rstrip(b"\0").split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        process = argv[0].rsplit(b"/", 1)[-1]
        require(process not in {b"kubelet", b"conmon", b"rootlesskit"}, "OTHER_RUNTIME_UNSUPPORTED")
        engines += (process == b"dockerd")
        if AUTHORITY.search(b" ".join(argv)):
            try:
                namespace = os.readlink(pid / "ns/pid")
            except FileNotFoundError:
                continue
            require(namespace in namespaces, "UNBOUND_AUTHORITY_PROCESS")
            authority_present = True
    require(engines == 1, "DOCKER_DAEMON_COVERAGE")
    return authority_present


def collect_node(node, *, review=False):
    from .authority_routes import routing_inventory

    require(sys.platform == "linux" and os.geteuid() == 0, "ROOT_LINUX_REQUIRED")
    machine = sha(read("/etc/machine-id").strip())
    boot = sha(read("/proc/sys/kernel/random/boot_id").strip())
    require(machine == node["machineSha256"], "NODE_IDENTITY")
    # The boundary names one rootful Engine and one systemd manager per node.
    require(command(*DOCKER, "info", "--format", "{{.Swarm.LocalNodeState}}").strip() == b"inactive",
            "DOCKER_SWARM_UNSUPPORTED")
    rows = container_inspects()
    containers, mcp, authority = inspect_inventory(node, rows)
    startup, startup_authority = startup_inventory(node, containers)
    startup_authority |= live_processes(rows, authority)
    routing = routing_inventory(node, containers)
    bundle = digest([(path, sha(raw)) for path, raw in persistent_files(node["bundlePaths"], defaults=())])
    generation = docker_generation(rows)
    final_rows = container_inspects()
    require(generation == docker_generation(final_rows), "DOCKER_DRIFT")
    _, final_mcp, final_authority = inspect_inventory(node, final_rows)
    require(final_mcp == mcp and final_authority == authority, "CONTAINER_CONFIG_DRIFT")
    if not review:
        require(startup == node["startupSha256"], "STARTUP_DRIFT")
        require(bundle == node["bundleSha256"], "BUNDLE_DRIFT")
        require(routing == {name: spec["routingSha256"] for name, spec in node["apisix"].items()},
                "APISIX_DRIFT")
    return {"machineSha256": machine, "bootSha256": boot, "dockerSha256": generation,
            "startupSha256": startup, "routingSha256": digest(routing), "bundleSha256": bundle, "mcp": mcp,
            "mcpBatch": batch_env_pins(final_rows, mcp),
            "authority": authority, "startupAuthority": startup_authority}, routing
