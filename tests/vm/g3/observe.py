"""Read the VM's live kernel, units, Engine and custody files without reading phase receipts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path("/var/lib/g3-vm")
TABLE = "ouf_g3_vm"
G2, G3 = f"{TABLE}_g2", f"{TABLE}_g2_g3"
OLD, NEXT, CLAIM, R3 = (ROOT / name for name in ("g2", "g3", "migration", "migration-r3"))
FAMILIES = ("inet", "bridge")
ROLES = ("adapter", "southbound")
GUARD = "g3-vm-guard.service"
SUPERVISOR = "g3-vm-supervisor.service"
STATUS = Path("/run/g3-vm-supervisor/state")
G3_STATUS = ROOT / "supervisor-state/status.json"
BOOT_OK = "LEASE_KERNEL_BOOT=EMPTY START_AUTHORIZED=false LEASE_AUTHORIZED=false"


class CommandFailed(subprocess.CalledProcessError):
    def __str__(self):
        return f"{super().__str__()} stderr: {(self.stderr or '').strip() or '(empty)'}"


def command(*args, **kwargs):
    kwargs.setdefault("stderr", subprocess.PIPE)
    kwargs.setdefault("errors", "replace")
    try:
        return subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True, timeout=30, **kwargs).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise CommandFailed(error.returncode, error.cmd, output=error.output, stderr=error.stderr) from None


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


def nft_states(*tables):
    inventory = json.loads(command("nft", "-j", "list", "tables"))["nftables"]
    names = {(row["table"]["family"], row["table"]["name"]) for row in inventory if "table" in row}
    result = {name: {} for name in tables}
    for name in tables:
        for family in FAMILIES:
            if (family, name) not in names:
                continue
            rows = json.loads(command("nft", "-j", "list", "table", family, name))["nftables"][1:]
            handles, members = [], {}
            for row in rows:
                kind, value = next(iter(row.items()))
                handles.append([kind, value.get("handle")])
                if kind == "set":
                    # Expiry decreases between samples. Record the admitted addresses.
                    members[value["name"]] = sorted(elem["elem"]["val"] for elem in value.get("elem", []))
            result[name][family] = {"handles": sorted(handles), "members": members}
    return result


def cohort():
    cids = load(ROOT / "cids.json")
    fields = ("id", "status", "running", "pid", "startedAt", "runtime", "restart")
    template = ('[{{json .Id}},{{json .State.Status}},{{json .State.Running}},{{json .State.Pid}},'
                '{{json .State.StartedAt}},{{json .HostConfig.Runtime}},{{json .HostConfig.RestartPolicy.Name}}]')
    rows = command("docker", "inspect", "--type", "container", "--format", template,
                   *(cids[role] for role in ROLES)).splitlines()
    return {role: dict(zip(fields, json.loads(row), strict=True)) for role, row in zip(ROLES, rows, strict=True)}


def supervisor_state():
    if R3.is_dir():
        return STATUS.read_text() if STATUS.is_file() else None
    return load(G3_STATUS)["state"] if G3_STATUS.is_file() else None


def runtime_state():
    docker = unit("docker.service")
    return {"docker": docker, "guard": unit(GUARD), "supervisor": unit(SUPERVISOR),
            "invocations": {"guard": invocations(GUARD), "docker": invocations("docker.service")},
            "supervisorState": supervisor_state(),
            "cohort": cohort() if docker["ActiveState"] == "active" else {}}


def migration_snapshot():
    boot = boot_id()
    pointer = load(ROOT / "pointer")
    selected = load(Path(pointer["receiptFile"]))
    archive = NEXT / "receipts" / boot
    g3_journal = NEXT / "coordination-journal.json"
    generation = NEXT / "generation-receipt.json"
    candidate = load(generation) if generation.is_file() else None
    chain = {file.name: sha(file) for file in sorted((R3 / "authorization").iterdir())}
    return {"bootId": boot, **runtime_state(), "selected": selected["generation"], "pointer": pointer,
            "nftPairs": nft_states(G2, G3), "g2Journal": load(OLD / "journal.json"),
            "g3Journal": load(g3_journal) if g3_journal.is_file() else None, "chain": chain,
            "runtimeSequence": int((R3 / "active").read_text()),
            "digests": {name: sha(path) for name, path in {
                "pointer": ROOT / "pointer", "fence": ROOT / "pointer.migration.json",
                "plan": CLAIM / "plan.json", "staged": CLAIM / "staged.json",
                "receipt": generation, "g3Journal": g3_journal,
                "initialSeal": NEXT / candidate["initialSeal"] if candidate else NEXT / "absent",
                "instance": CLAIM / f"instance-{boot}.json",
                "retiring": CLAIM / f"retiring-g2-{boot}.json",
                "previous": archive / "previous.json", "guardClaim": archive / "claim.json",
                "guardReceipt": archive / "guard.json",
                "seal": NEXT / "seals" / f"{boot}.json",
                "reconciled": archive / "reconcile" / "receipt.json",
                "finalized": CLAIM / "finalize-receipt.json",
            }.items()}}


def snapshot():
    if R3.is_dir():
        return migration_snapshot()
    boot = boot_id()
    archive = ROOT / "receipts" / boot
    return {"bootId": boot, **runtime_state(), "journal": load(ROOT / "journal"),
            "nft": nft_states(TABLE)[TABLE],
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
