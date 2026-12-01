"""Read current-boot evidence. Never contact Docker's activation socket."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def prop(unit, key):
    return output("systemctl", "show", unit, "--property", key, "--value")


def observe(phase, case):
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    state, writer = Path("/var/lib/g3-vm/state").read_text().split()
    docker = "docker.service"
    guard = "guard-fake.service"
    tables = json.loads(output("nft", "-j", "list", "tables"))["nftables"]
    marker = any(t.get("table", {}).get("name") == "g3_vm_probe"
                 and t["table"].get("family") == "inet" for t in tables)
    docker_state = prop(docker, "ActiveState")
    guard_state = prop(guard, "ActiveState")
    guard_result = prop(guard, "Result")
    started = int(prop(docker, "ExecMainStartTimestampMonotonic"))
    requires = prop(docker, "Requires").split()
    after = prop(docker, "After").split()
    os_release = platform.freedesktop_os_release()
    init = Path("/proc/1/comm").read_text().strip()
    denied = phase == "post" and case == "b"
    recovered = phase == "post" and case == "c"
    expected_state = {"a": "quiescent", "b": "active", "c": "active"}[case]
    expected_writer = boot
    if phase == "post":
        expected_writer = json.loads(Path("pre.json").read_text())["bootId"]
    if recovered:
        expected_state, expected_writer = "blocked", boot

    checks = {
        "A3-VM-ENV": init == "systemd" and os_release.get("ID") == "debian"
                     and os_release.get("VERSION_CODENAME") == "trixie",
        "A3-VM-NFT": marker == (phase == "pre"),
        "A3-VM-UNITS": guard in requires and guard in after,
        "A3-VM-STATE": (state, writer) == (expected_state, expected_writer),
        "A3-VM-DOCKER": (docker_state == "inactive" and started == 0) if denied
                        else (docker_state == "active" and started > 0),
        "A3-VM-GUARD": (guard_state, guard_result) ==
                       (("failed", "exit-code") if denied else ("active", "success")),
    }
    jobs = []
    if phase == "post":
        lines = output("journalctl", "--boot=0", "--quiet", "--no-pager", "-o", "json",
                       "_PID=1", "UNIT=docker.service", "JOB_TYPE=start")
        for line in lines.splitlines():
            event = json.loads(line)
            jobs.append({k: event.get(k) for k in ("_BOOT_ID", "UNIT", "JOB_TYPE",
                                                    "JOB_RESULT", "MESSAGE")})
        expected = "dependency" if denied else "done"
        checks["A3-VM-JOB"] = any(j["_BOOT_ID"] == boot.replace("-", "")
                                   and j["JOB_RESULT"] == expected for j in jobs)
    return {
        "scenario": f"r058/{case}", "phase": phase, "bootId": boot,
        "versions": {"kernel": platform.release(), "systemd": output("systemctl", "--version").splitlines()[0],
                     "docker": output("dockerd", "--version"), "nft": output("nft", "--version"),
                     "python": platform.python_version()},
        "checks": checks,
        "observed": {"pid1": init, "release": os_release["PRETTY_NAME"], "marker": marker,
                     "state": state, "writerBootId": writer, "requires": requires, "after": after,
                     "docker": docker_state, "dockerStartMonotonic": started, "guard": guard_state,
                     "guardResult": guard_result, "dockerJobs": jobs},
    }


if __name__ == "__main__":
    os.environ["LC_ALL"] = "C"
    print(json.dumps(observe(*sys.argv[1:]), indent=2))
