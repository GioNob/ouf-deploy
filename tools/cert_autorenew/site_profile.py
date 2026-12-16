import hashlib
import ipaddress
import json
import re
import stat
from pathlib import Path

from common import canonical, docker, inode, need, private_dir, regular

HERE = Path(__file__).resolve().parent
# Root custody of the module-release executor: installed profile and shared run lock.
A2 = Path("/opt/ouf-a2")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*", re.ASCII)
DNS = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII)
HEX = re.compile(r"[a-f0-9]{64}", re.ASCII)
ENV = re.compile(r"[A-Z_][A-Z0-9_]*", re.ASCII)
FIELDS = (".Id", ".Image", ".Config.User", ".State.Pid", ".State.Running", ".Mounts",
          ".NetworkSettings.Networks", ".Config.Env", ".Name")
FORMAT = "[" + ",".join("{{json " + field + "}}" for field in FIELDS) + "]"


def matches(value, pattern):
    need(isinstance(value, str) and pattern.fullmatch(value), "PROFILE_FORMAT")
    return value


def integer(value, low, high):
    need(type(value) is int and low <= value <= high, "PROFILE_RANGE")
    return value


def path(value):
    result = Path(value)
    need(result.is_absolute() and result != Path("/") and str(result) == value
         and ".." not in result.parts
         and not any(char in value for char in ",\n\r\x00"), "PROFILE_PATH")
    return result


def secure_directory(directory):
    for parent in (directory, *directory.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             "UNSAFE_PROFILE_DIRECTORY")


def base(row, label):
    return dict(label=label, name=matches(row["name"], LABEL),
                image=matches(row["image"], re.compile("sha256:" + HEX.pattern)),
                uid=integer(row["uid"], 1, 2**31 - 1), source=canonical(path(row["source"])),
                destination=str(path(row["destination"])))


def client(row, label):
    layout = row["credentialFormat"]
    need(layout in ("split", "aws-ini"), "PROFILE_CREDENTIAL_FORMAT")
    files = [(matches(entry["env"], ENV), matches(entry["file"], LABEL))
             for entry in row["credentialFiles"]]
    need(len(files) == len(set(files)) == (2 if layout == "split" else 1)
         and len({env for env, _ in files}) == len({name for _, name in files}) == len(files),
         "PROFILE_CREDENTIAL_FILES")
    result = base(row, label)
    result.update(java=str(path(row["java"])), keytool=str(path(row["keytool"])),
                  cacerts=str(path(row["cacerts"])), store=matches(row["truststore"], LABEL),
                  application=matches(row["application"], LABEL), credentialFormat=layout,
                  credentialFiles=files, bucket=matches(row["bucket"], LABEL),
                  knownSha256=matches(row["knownSha256"], HEX))
    key = row["knownKey"]
    need(isinstance(key, str) and 0 < len(key.encode()) <= 1024
         and all(ord(ch) >= 32 for ch in key), "PROFILE_OBJECT_KEY")
    need(all(name != result["store"] for _, name in files), "PROFILE_CREDENTIAL_FILES")
    result["knownKey"] = key
    result["trust"] = result["destination"] + "/" + result["store"]
    return result


def release_journal(row):
    """The private directory where the release executor records this client's releases."""
    try:
        raw = (A2 / "profile.json").read_bytes()
    except FileNotFoundError:
        return None
    secure_directory(A2)
    module = json.loads(raw).get("modules", {}).get(row["label"], {})
    return path(module["journal"]) if module.get("container") == row["name"] else None


def open_release(row):
    """A release of this client is under way, awaits a review or was interrupted."""
    return bool(row.get("journal")) and (row["journal"] / (row["label"] + ".lock")).exists()


def release_plan(row, stamp):
    """The approved plan, authenticated by the digest that names its directory."""
    plan = json.loads((row["journal"] / matches(stamp, HEX) / "plan.json").read_bytes())
    raw = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    need(hashlib.sha256(raw).hexdigest() == stamp and plan["module"] == row["label"],
         "RELEASE_RECEIPT_DRIFT_" + row["label"])
    return plan


def verified_image(row, cid):
    """Image approved for this exact container, or None. The profile only covers the time before releases."""
    journal, opened = row["journal"], open_release(row)
    if journal.exists():
        secure_directory(journal)
        for name in ("receipt.json", "return-receipt.json"):
            for file in journal.glob("*/" + name):
                receipt = json.loads(file.read_bytes())
                installed = receipt.get("status") == "READY" and receipt.get("successorCid") == cid
                if installed or receipt.get("restoredCid") == cid:
                    need(receipt.get("planSha256") == file.parent.name, "RELEASE_RECEIPT_DRIFT_" + row["label"])
                    plan = release_plan(row, file.parent.name)
                    return plan["ci"]["imageId"] if installed else plan["oldImage"]
    if not opened:
        return row["image"]
    # An open release vouches for the predecessor it will retain, never for its candidate.
    owner = journal / (row["label"] + ".lock") / "owner.json"
    if owner.exists():
        plan = release_plan(row, json.loads(owner.read_bytes())["planSha256"])
        if plan["oldCid"] == cid:
            return plan["oldImage"]
    return None


def configure(profile):
    global SERVER, CLIENTS, TARGETS, WORK, HOST, PORT, REGION, NETWORK, LEAF_DAYS, CA_DAYS
    global LEAF_THRESHOLD, CA_THRESHOLD, CA_NAME

    secure_directory(profile.parent)
    info = regular(canonical(profile))
    need(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
         "PROFILE_CUSTODY")
    raw = profile.read_bytes()
    data = json.loads(raw)
    need(data["schema"] == "ouf.seaweedfs.cert-renewal.site.v1", "PROFILE_SCHEMA")
    host = data["host"]
    need(isinstance(host, str) and len(host) <= 64
         and all(DNS.fullmatch(label) for label in host.split(".")), "PROFILE_SNI")
    HOST, PORT = host, integer(data["port"], 1, 65535)
    REGION, NETWORK = matches(data["region"], LABEL), matches(data["network"], LABEL)
    CA_NAME = data.get("caCommonName", "OUF SeaweedFS Stage CA")
    matches(CA_NAME, re.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}"))
    LEAF_DAYS = integer(data.get("leafDays", 30), 2, 365)
    CA_DAYS = integer(data.get("caDays", 365), 3, 3650)
    LEAF_THRESHOLD = integer(data.get("leafThresholdDays", 10), 1, LEAF_DAYS - 1)
    CA_THRESHOLD = integer(data.get("caThresholdDays", 60), LEAF_DAYS + 1, CA_DAYS - 1)

    WORK = path(data["workRoot"])
    secure_directory(WORK)
    private_dir(WORK)
    issuer = path(data["issuerKey"])
    secure_directory(issuer.parent)
    private_dir(issuer.parent)
    SERVER = base(data["server"], "seaweedfs")
    SERVER["tlsDir"] = matches(data["server"]["tlsDir"], LABEL)
    need(set(data["clients"]) == {"onboarding", "udp"}, "PROFILE_CLIENT_ROLES")
    CLIENTS = [client(data["clients"][label], label) for label in ("onboarding", "udp")]
    for row in CLIENTS:
        row["journal"] = release_journal(row)
    need(len({row["name"] for row in (SERVER, *CLIENTS)}) == 3, "PROFILE_CONTAINER_NAMES")
    tls = SERVER["source"] / SERVER["tlsDir"]
    TARGETS = {name: (tls / name, SERVER["uid"]) for name in ("server.key", "server.pem", "ca.pem")}
    TARGETS.update({row["label"] + ".p12": (row["source"] / row["store"], row["uid"])
                    for row in CLIENTS})
    TARGETS["issuer.key"] = (issuer, 0)
    paths = {target for target, _ in TARGETS.values()}
    need(len(paths) == len(TARGETS) and profile not in paths
         and all(WORK not in target.parents for target in paths), "PROFILE_TARGET_PATHS")
    for row in (SERVER, *CLIENTS):
        source = row["source"]
        need(all(source != directory and source not in directory.parents
                 for directory in (issuer.parent, WORK)), "PRIVATE_WORK_IN_CONTAINER_BIND")
    return hashlib.sha256(raw).hexdigest()


def inspect(row, running=True, deadline=None):
    label = row["label"]
    result = docker("INSPECT_" + label, "inspect", "--type", "container", "--format", FORMAT,
                    row["name"], deadline=deadline)
    cid, image, user, pid, active, mounts, networks, env, actual = json.loads(result.stdout)
    uid = row["uid"]
    if "cid" not in row and row.get("journal"):
        need(verified_image(row, cid) == image, "CONTAINER_NOT_FROM_VERIFIED_RELEASE_" + label)
        row["image"] = image
    need(HEX.fullmatch(cid) and cid == row.get("cid", cid)
         and (image, user, actual) == (row["image"], f"{uid}:{uid}", "/" + row["name"]),
         "CONTAINER_ID_IMAGE_OR_USER_" + label)
    need(not running or (active is True and pid > 0), "CONTAINER_NOT_RUNNING_" + label)
    dest = row["destination"]
    selected = [mount for mount in mounts if mount["Destination"] == dest]
    need(len(selected) == 1 and selected[0]["Type"] == "bind" and selected[0]["RW"] is False
         and selected[0]["Source"] == str(row["source"]), "DIRECTORY_BIND_" + label)
    need(not any(m["Destination"].startswith(dest + "/") for m in mounts),
         "NESTED_BIND_" + label)
    issuer = TARGETS["issuer.key"][0]
    for mount in mounts:
        if mount["Type"] == "bind":
            source = Path(mount["Source"])
            need(source != issuer and source not in issuer.parents
                 and source != WORK and source not in WORK.parents, "PRIVATE_WORK_IN_CONTAINER_BIND")
    row["cid"] = cid
    return pid, networks.get(NETWORK) or {}, dict(v.split("=", 1) for v in env or [])


def touched(state):
    """Clients that this rotation may probe and, when their truststore changes, restart."""
    return [row for row in CLIENTS if row["label"] in state["clients"]]


def mounted(pid, destination, source):
    live = Path(f"/proc/{pid}/root") / destination.lstrip("/")
    need(inode(live.stat()) == inode(source.stat()), "LIVE_BIND_INODE_DRIFT")
    return live


def server_ip(network):
    return str(ipaddress.IPv4Address(network["IPAddress"]))


def route(row, deadline=None):
    pid, client_net, env = inspect(row, deadline=deadline)
    _, server_net, _ = inspect(SERVER, deadline=deadline)
    need(client_net.get("NetworkID") and client_net["NetworkID"] == server_net.get("NetworkID"),
         "STAGE_NETWORK_" + row["label"])
    return pid, server_ip(server_net), env
