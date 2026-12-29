"""Local, projected Engine reads. No container environment or inspect payload is logged."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess

from .contract import CHUNK, Held, custody, digest_file, require

DB_LIST = (
    "SELECT json_agg(json_build_array(datname, datallowconn, pg_database_size(oid)) "
    "ORDER BY datname) FROM pg_catalog.pg_database"
)
CONTAINER = (
    '[{{json .Id}},{{json .Name}},{{json .Image}},{{json .Mounts}}]'
    '{{range $n,$e := .NetworkSettings.Networks}}{{println}}'
    '[{{json $n}},{{if $e.IPAddress}}{{json $e.IPAddress}}{{else if $e.IPAMConfig}}'
    '{{json (index $e.IPAMConfig "IPv4Address")}}{{else}}""{{end}},{{json (index $e "Aliases")}}]{{end}}'
)
# The container owns its etcdctl authentication settings. Reject the username-only form
# before etcdctl can try to prompt for a password.
ETCD_AUTH = """
case "${ETCDCTL_USER-}" in
    ''|*:*) ;;
    *) test -n "${ETCDCTL_PASSWORD-}" || exit 2 ;;
esac
"""
ETCD_STATUS = ETCD_AUTH + 'exec etcdctl endpoint status -w json\n'

# Keep the snapshot on tmpfs.
# The fixed directory is exclusively reserved to capture on this member.
SNAP_DIR = "/dev/shm/.ouf-capture-etcd-v1"
SNAPSHOT = ETCD_AUTH + """
set -eu
umask 077
d="$1"
test "$(stat -f -c %T /dev/shm)" = tmpfs
exec 9< /dev/shm
flock -w 30 9
test ! -e "$d"
mkdir -m 700 "$d"
trap 'rm -f "$d/db" "$d/db.part"; rmdir "$d"' EXIT
ulimit -f "$2"
etcdctl snapshot save "$d/db" >&2
cat "$d/db"
"""
CLEAN = """
set -eu
d="$1"
exec 9< /dev/shm
flock -w 30 9
if test -d "$d" && test ! -L "$d"; then
    rm -f "$d/db" "$d/db.part"
    rmdir "$d"
    printf cleaned
fi
"""


class Host:
    unit_dirs = tuple(Path(p) for p in ("/etc/systemd/system", "/run/systemd/system",
                                        "/usr/local/lib/systemd/system", "/usr/lib/systemd/system"))
    sudoers = Path("/etc/sudoers.d")

    def __init__(self, cfg):
        self.cfg = cfg
        self.direct_etcd = set()
        self.reviewed_decisions = {}

    def origin(self, run):
        from .contract import sha
        machine = Path("/etc/machine-id").read_bytes().strip()
        require(len(machine) == 32, "MACHINE_ID_REQUIRED")
        return sha(run.encode() + machine)

    def boot_id(self):
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def binary(self, key):
        binding = self.cfg[key]
        path = Path(binding["path"])
        custody(path)
        require(os.access(path, os.X_OK) and digest_file(path) == binding["sha256"],
                "EXECUTABLE_PIN_CHANGED")
        return str(path)

    def args(self, key, args):
        argv = [self.binary("nice"), "-n", "19", self.binary(key)]
        if key == "docker":
            custody(self.cfg["dockerSocket"], stat.S_ISSOCK)
            argv += ["--host", "unix://" + self.cfg["dockerSocket"]]
        return argv + list(args)

    def process(self, key, args, **streams):
        return subprocess.Popen(self.args(key, args), stderr=subprocess.DEVNULL,
                                env={"LC_ALL": "C", "PATH": os.defpath, "HOME": "/nonexistent",
                                     "DOCKER_CONFIG": "/nonexistent"}, **streams)

    def read(self, *args):
        with self.process("docker", args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as p:
            try:
                raw = p.communicate(timeout=120)[0]
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            require(p.returncode == 0, f"DOCKER_READ_FAILED {args[0]} {p.returncode}")
            return raw.decode("utf-8")

    def ids(self, *args):
        return sorted(self.read(*args).splitlines())

    def engine_inventory(self):
        volumes = []
        for name in self.ids("volume", "ls", "--format", "{{.Name}}"):
            volumes.append(json.loads(self.read("volume", "inspect", "--format",
                           '[{{json .Name}},{{json .Driver}},{{json .Scope}},{{json .Mountpoint}}]', name)))
        networks = []
        for nid in self.ids("network", "ls", "--no-trunc", "--format", "{{.ID}}"):
            networks.append(json.loads(self.read("network", "inspect", "--format",
                '[{{json .Id}},{{json .Name}},{{json .Driver}},{{json .IPAM.Config}},{{json .Internal}}]', nid)))
        containers, images = [], {}
        parameters = {}
        for cid in self.ids("ps", "-a", "--no-trunc", "--format", "{{.ID}}"):
            if "survey" in self.cfg:
                raw, = json.loads(self.read("container", "inspect", "--size", cid))
                found, name, image, mounts = (raw[k] for k in ("Id", "Name", "Image", "Mounts"))
                nets = raw["NetworkSettings"].get("Networks") or {}
                endpoints = [(n, v.get("IPAddress") or (v.get("IPAMConfig") or {}).get("IPv4Address", ""),
                              v.get("Aliases")) for n, v in nets.items()]
            else:
                lines = self.read("container", "inspect", "--format", CONTAINER, cid).splitlines()
                header, *endpoints = map(json.loads, lines)
                found, name, image, mounts = header
            require(found == cid, "INVENTORY_CHANGED")
            mounts = sorted(([m["Type"], m.get("Name") or m.get("Source"), m["Destination"],
                              m["RW"]] for m in mounts), key=lambda m: m[2])
            containers.append(dict(cid=cid, name=name.lstrip("/"), image=image, mounts=mounts,
                networks={n: [ip, aliases] for n, ip, aliases in endpoints}))
            if "survey" in self.cfg:
                require(type(raw.get("SizeRw")) is int and raw["SizeRw"] >= 0, "LAYER_SIZE_REQUIRED")
                containers[-1]["rwBytes"] = raw["SizeRw"]
                config = raw["Config"]
                env = {}
                for pair in config.get("Env") or []:
                    key, _, value = pair.partition("=")
                    env.setdefault(key, []).append(value)
                config["Env"] = env
                config.pop("MacAddress", None)
                for endpoint in nets.values():
                    endpoint.pop("MacAddress", None)
                parameters[name.lstrip("/")] = dict(Config=config, HostConfig=raw["HostConfig"],
                    Networks=nets, Mounts=sorted(raw["Mounts"], key=lambda m: m["Destination"]), Path=raw["Path"], Args=raw["Args"],
                    State=raw["State"]["Status"])
            if image not in images:
                ident, size, digests = json.loads(self.read("image", "inspect", "--format",
                    '[{{json .Id}},{{json .Size}},{{json .RepoDigests}}]', image))
                require(ident == image and type(size) is int and size >= 0, "INVALID_IMAGE")
                images[image] = dict(size=size, digests=sorted(digests or []))
        if "survey" in self.cfg:
            for image in self.ids("image", "ls", "-a", "--no-trunc", "--format", "{{.ID}}"):
                if image not in images:
                    doc, = json.loads(self.read("image", "inspect", image))
                    require(doc["Id"] == image, "INVENTORY_CHANGED")
                    images[image] = dict(size=doc["Size"], digests=sorted(doc.get("RepoDigests") or []),
                                         tags=sorted(doc.get("RepoTags") or []))
        return dict(parameters=parameters, volumes=volumes, networks=networks,
                    containers=containers, images=images)

    def database_list(self, cid):
        pg = self.cfg["postgres"]
        return json.loads(self.read("exec", "-e", "PGOPTIONS=-c default_transaction_read_only=on",
            cid, "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-U", pg["user"],
            "-d", pg["database"], "-c", DB_LIST))

    def inventory(self):
        inv = self.engine_inventory()
        self.direct_etcd.clear()
        cids = {c["name"]: c["cid"] for c in inv["containers"]}
        failures = []
        for name in ("postgres", "etcd"):
            try:
                cid = cids[self.cfg[name]["container"]]
                if name == "postgres":
                    inv["databases"] = self.database_list(cid)
                else:
                    if "survey" in self.cfg:
                        env = inv["parameters"][self.cfg[name]["container"]]["Config"]["Env"]
                        if not env.get("ETCDCTL_USER"):
                            self.direct_etcd.add(cid)
                    if cid in self.direct_etcd:
                        status = json.loads(self.read("exec", cid, "etcdctl", "endpoint", "status", "-w", "json"))
                    else:
                        status = json.loads(self.read("exec", cid, "sh", "-c", ETCD_STATUS))
                    require(len(status) == 1 and type(status[0]["Status"]["dbSize"]) is int,
                            "INVALID_ETCD_STATUS")
                    inv["etcdBytes"] = status[0]["Status"]["dbSize"]
            except (KeyError, ValueError, IndexError, TypeError, OSError, subprocess.SubprocessError, Held):
                if "survey" not in self.cfg:
                    raise
                failures.append(name)
        if failures:
            inv.update(unavailable=failures)
            inv.setdefault("databases", [])
            inv.setdefault("etcdBytes", 0)
        return inv

    def clean_snapshot(self, cid, digest):
        return bool(self.read("exec", cid, "sh", "-c", CLEAN, "cleanup", SNAP_DIR + "-" + digest))

    def stream(self, args, sink):
        with self.process("docker", args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as p:
            try:
                while chunk := p.stdout.read(CHUNK):
                    sink.write(chunk)
                require(p.wait() == 0, "DOCKER_STREAM_FAILED")
            finally:
                p.stdout.close()
                if p.poll() is None:
                    p.kill()

    @contextmanager
    def lock(self, output):
        import fcntl
        from platform_restart.identity import maintenance_lock
        fd = os.open(output, os.O_DIRECTORY)
        try:
            with maintenance_lock():
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield
        finally:
            os.close(fd)
