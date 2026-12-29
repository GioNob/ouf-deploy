"""Read systemd state and control only the photographed Actions runners."""
from pathlib import Path

from .power_r3 import SYSTEMCTL, command
from .profile import require


def runner(name):
    return name.startswith("actions.runner.") and name.endswith(".service")


class SystemUnits:
    def __init__(self, cgroups=Path("/sys/fs/cgroup"), proc=Path("/proc")):
        self.cgroups, self.proc = cgroups, proc
        self.groups = {}

    def snapshot(self):
        result = command([SYSTEMCTL, "show", "--all", "--no-pager",
                          "--property=Id,ActiveState,UnitFileState,ControlGroup",
                          "ouf-*.service", "ouf-*.timer", "docker.service", "containerd.service",
                          "actions.runner.*.service"], 10)
        require(result.returncode == 0, "Lettura delle unità systemd fallita")
        units = {}
        self.groups.clear()
        for block in result.stdout.decode().strip().split("\n\n"):
            fields = dict(line.split("=", 1) for line in block.splitlines())
            name = fields["Id"]
            if runner(name):
                self.groups[name] = fields.get("ControlGroup", "")
            elif name not in ("docker.service", "containerd.service") and not (
                    name.startswith("ouf-") and name.endswith((".service", ".timer"))):
                continue
            units[name] = dict(active=fields["ActiveState"], enabled=fields["UnitFileState"])
        return units

    def busy(self, name):
        group = self.groups[name]
        require(group.startswith("/") and group != "/" and ".." not in group.split("/"),
                f"Cgroup non verificabile per {name}")
        root = self.cgroups / group.lstrip("/")
        # Unified cgroup v2. Read process names only, never arguments or environment.
        for directory in [root, *(p for p in root.rglob("*") if p.is_dir())]:
            for pid in (directory / "cgroup.procs").read_text().split():
                try:
                    if (self.proc / pid / "comm").read_bytes().strip() == b"Runner.Worker":
                        return True
                except FileNotFoundError:
                    continue  # process exited between the two reads
        return False

    def change(self, action, name):
        require(runner(name) and action in ("start", "stop"), "Operazione systemd non ammessa")
        result = command([SYSTEMCTL, "--no-ask-password", action, name], 60)
        require(result.returncode == 0, f"systemd ha rifiutato {action} per {name}")
