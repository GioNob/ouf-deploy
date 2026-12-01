"""Read the VM's live kernel, units, Engine and custody files without reading phase receipts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path("/var/lib/g3-vm")
TABLE = "ouf_g3_vm"
FAMILIES = ("inet", "bridge")
ROLES = ("adapter", "southbound")
GUARD = "g3-vm-guard.service"
SUPERVISOR = "g3-vm-supervisor.service"
# systemd creates this directory for the supervisor instance of the current boot.
STATUS = Path("/run/g3-vm-supervisor/state")
BOOT_OK = "LEASE_KERNEL_BOOT=EMPTY START_AUTHORIZED=false LEASE_AUTHORIZED=false"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True, timeout=30, **kwargs).stdout.strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def load(path):
    return json.loads(path.read_bytes())


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def unit(name):
    fields = ("ActiveState", "SubState", "Result", "ExecMainStartTimestampMonotonic")
    return dict(line.split("=", 1) for line in command(
        "systemctl", "show", name, *(f"--property={field}" for field in fields)).splitlines())


def invocations(name):
    return command("journalctl", "--boot", "--unit", name, "--output=cat", "--no-pager").splitlines().count(BOOT_OK)


def nft_state():
    inventory = json.loads(command("nft", "-j", "list", "tables"))["nftables"]
    names = {(row["table"]["family"], row["table"]["name"]) for row in inventory if "table" in row}
    result = {}
    for family in FAMILIES:
        if (family, TABLE) not in names:
            continue
        rows = json.loads(command("nft", "-j", "list", "table", family, TABLE))["nftables"][1:]
        handles, members = [], {}
        for row in rows:
            kind, value = next(iter(row.items()))
            handles.append([kind, value.get("handle")])
            if kind == "set":
                # Expiry decreases between samples. Record the admitted addresses.
                members[value["name"]] = sorted(elem["elem"]["val"] for elem in value.get("elem", []))
        result[family] = {"handles": sorted(handles), "members": members}
    return result


def cohort():
    cids = load(ROOT / "cids.json")
    rows = json.loads(command("docker", "inspect", *(cids[role] for role in ROLES)))
    return {role: {"id": row["Id"], "running": row["State"]["Running"], "pid": row["State"]["Pid"],
                   "startedAt": row["State"]["StartedAt"], "runtime": row["HostConfig"]["Runtime"],
                   "restart": row["HostConfig"]["RestartPolicy"]["Name"]}
            for role, row in zip(ROLES, rows, strict=True)}


def snapshot():
    boot = boot_id()
    archive = ROOT / "receipts" / boot
    docker = unit("docker.service")
    return {"bootId": boot, "journal": load(ROOT / "journal"), "nft": nft_state(),
            "docker": docker, "guard": unit(GUARD), "supervisor": unit(SUPERVISOR),
            "invocations": {"guard": invocations(GUARD), "docker": invocations("docker.service")},
            "supervisorState": STATUS.read_text(),
            "cohort": cohort() if docker["ActiveState"] == "active" else {},
            "authority": (ROOT / "head-current").read_text().strip(),
            "digests": {name: sha(path) for name, path in {
                "pointer": ROOT / "pointer", "generation": ROOT / "generation",
                "journal": ROOT / "journal", "previous": archive / "previous.json",
                "claim": archive / "claim.json", "guard": archive / "guard.json",
                "seal": ROOT / "seals" / (boot + ".json"),
                "reconciled": archive / "reconcile" / "receipt.json",
                "denial": archive.with_name(boot + ".tick-denied.json"),
                "admission": ROOT / "admission", "shutdown": ROOT / "shutdown.json",
                "orderlyStop": ROOT / "stop.json",
            }.items()}}


def versions():
    return {"kernel": command("uname", "-r"), "systemd": command("systemctl", "--version").splitlines()[0],
            "docker": command("docker", "version", "--format", "{{.Server.Version}}"),
            "nft": command("nft", "--version"), "python": sys.version.split()[0]}


if __name__ == "__main__":
    print(json.dumps(snapshot()))
