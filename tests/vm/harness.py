"""Launch a disposable QEMU guest and run one two-boot scenario."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from receipts import boot_id, contract, receipt


def wait_boot(probe, previous, timeout, clock=time.monotonic, sleep=time.sleep):
    deadline = clock() + timeout
    while (remaining := deadline - clock()) > 0:
        current = probe(min(8, remaining))
        if current and current != previous and clock() < deadline:
            return boot_id(current)
        sleep(max(0, min(2, deadline - clock())))
    raise TimeoutError("SSH did not return the required boot ID before the deadline")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


@contextmanager
def guest(work, results):
    key = work / "identity"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "g3-vm", "-f", key)
    config = (ROOT / "cloud-init.yml").read_text()
    (work / "user-data").write_text(config.replace("@PUBLIC_KEY@", Path(str(key) + ".pub").read_text().strip()))
    (work / "meta-data").write_text("instance-id: g3-vm\nlocal-hostname: vmtest\n")
    run("cloud-localds", "seed.img", "user-data", "meta-data", cwd=work)
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
        "debian-13-generic-amd64.qcow2", "guest.qcow2", "10G", cwd=work)
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm else "tcg"
    boot_timeout = 150 if kvm else 330
    provenance = {"accelerator": accel, "bootTimeoutSeconds": boot_timeout,
                  "qemu": run("qemu-system-x86_64", "--version", capture_output=True,
                              text=True).stdout.splitlines()[0],
                  "imageSha512": (work / "image.sha512").read_text().split()[0],
                  "revision": os.environ.get("GITHUB_SHA"), "runId": os.environ.get("GITHUB_RUN_ID"),
                  "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    vm_receipt = results / "vm.json"
    vm_receipt.write_text(json.dumps(provenance, indent=2) + "\n")
    start = time.monotonic()
    print(f"QEMU {accel}, SSH boot timeout {boot_timeout}s", flush=True)
    args = ["qemu-system-x86_64", "-accel", accel, "-cpu", "host" if kvm else "max",
            "-smp", "2", "-m", "2048", "-display", "none", "-monitor", "none",
            "-qmp", "unix:monitor.sock,server=on,wait=off",
            "-serial", "file:serial.log",
            "-drive", "file=guest.qcow2,if=virtio,format=qcow2",
            "-drive", "file=seed.img,if=virtio,format=raw,readonly=on",
            "-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22"]
    with subprocess.Popen(args, cwd=work) as vm:
        try:
            yield vm, boot_timeout
        finally:
            vm.terminate()
            try:
                vm.wait(timeout=8)
            except subprocess.TimeoutExpired:
                vm.kill()
            provenance["elapsedSeconds"] = round(time.monotonic() - start, 1)
            vm_receipt.write_text(json.dumps(provenance, indent=2) + "\n")


def hard_reset(work):
    with socket.socket(socket.AF_UNIX) as monitor:
        monitor.settimeout(10)
        monitor.connect(str(work / "monitor.sock"))
        with monitor.makefile("rwb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("missing QMP greeting")
            for command in ("qmp_capabilities", "system_reset"):
                stream.write(json.dumps({"execute": command}).encode() + b"\n")
                stream.flush()
                message = json.loads(stream.readline())
                while "event" in message:
                    message = json.loads(stream.readline())
                if "return" not in message:
                    raise RuntimeError(f"QMP {command} failed: {message}")


def scenario_run(scenario, work, results):
    suite, spec = contract(scenario)
    case = scenario.split("/")[1]
    ssh = ["ssh", "-F", "/dev/null", "-T", "-p", "2222", "-i", str(work / "identity"),
           "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "IdentitiesOnly=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={work}/known_hosts",
           "vmtest@127.0.0.1"]
    with guest(work, results) as (vm, boot_timeout):
        def probe(limit):
            if vm.poll() is not None:
                raise RuntimeError(f"QEMU exited with status {vm.returncode}")
            try:
                reply = subprocess.run([*ssh, "cat /proc/sys/kernel/random/boot_id"],
                                       capture_output=True, text=True, timeout=limit)
            except subprocess.TimeoutExpired:
                return None
            return reply.stdout.strip() if reply.returncode == 0 else None

        first = wait_boot(probe, None, boot_timeout)
        observations = {"pre": first}
        boot_path = results / "ssh-boots.json"
        boot_path.write_text(json.dumps(observations) + "\n")
        run(*ssh, "sudo cloud-init status --wait --long", timeout=540)
        # tar preserves a future closure's directory layout. Hash each file relative to the suite.
        files = sorted(p for p in suite.rglob("*") if p.is_file())
        manifest = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(suite).as_posix()}\n"
                           for p in files)
        data = run("tar", "-C", suite, "-cf", "-", ".", capture_output=True).stdout
        run(*ssh, "mkdir scenario && cd scenario && tar -xf -", input=data, timeout=60)
        run(*ssh, "cd scenario && sha256sum --strict -c -", input=manifest.encode(), timeout=30)
        (results / "scenario.sha256").write_text(manifest)

        def phase(name, expected_boot):
            run(*ssh, f"cd scenario && sudo bash {name}.sh {case}", timeout=140)
            path = results / f"{name}.json"
            path.write_bytes(run(*ssh, f"cd scenario && sudo cat {name}.json",
                                 capture_output=True, timeout=15).stdout)
            record = receipt(path, name, scenario, spec)
            if record["bootId"] != expected_boot:
                raise ValueError(f"{name}: guest receipt differs from SSH boot observation")
            return record

        pre = phase("pre", first)
        if not all(pre["checks"].values()):
            raise RuntimeError("failed preconditions, see pre.json")
        mode = spec["cases"][case]
        if mode == "reset":
            hard_reset(work)
        else:
            reply = subprocess.run([*ssh, "sudo systemctl --no-block reboot"], timeout=30)
            if reply.returncode not in (0, 255):
                raise RuntimeError(f"guest reboot command exited {reply.returncode}")
        second = wait_boot(probe, first, boot_timeout)
        observations["post"] = second
        boot_path.write_text(json.dumps(observations) + "\n")
        phase("post", second)


if __name__ == "__main__":
    scenario_run(sys.argv[1], Path(os.environ["VM_WORK"]), Path(os.environ["VM_RESULTS"]))
