"""Launch a disposable QEMU guest and run one two-boot scenario."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from receipts import boot_id, contract, receipt


FUNCTIONAL_RETURN_CASES = {"g3/window-native-signed", "g3/window-reboot-post-cas"}
DELIVERY_CASES = {"g3/nft-before-pointer-cas", "g3/window-native-stage"} | FUNCTIONAL_RETURN_CASES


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


def stage_delivery_checkout(destination):
    repo = ROOT.parents[1]
    checkout = destination / "delivery-checkout"
    pin = run("git", "-C", repo, "rev-parse", "HEAD", capture_output=True).stdout
    run("git", "clone", "--no-local", "--depth=1", "--no-tags", "--no-checkout", repo, checkout,
        env={**os.environ, "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1"}, timeout=90)
    if run("git", "-C", checkout, "rev-parse", "HEAD", capture_output=True).stdout != pin:
        raise ValueError("delivery checkout differs from the runner commit")
    run("git", "-C", checkout, "config", "--remove-section", "remote.origin")
    (destination / "delivery-pin").write_bytes(pin)


def stage_suite(suite, destination, *, deliver_g3=False, window_inputs=False):
    shutil.copytree(suite, destination, ignore=shutil.ignore_patterns("__pycache__"))
    sources = suite / "sources.txt"
    if sources.is_file():
        repo = ROOT.parents[1]
        for line in sources.read_text().splitlines():
            path = Path(line)
            if not line or path.is_absolute() or ".." in path.parts or path.anchor:
                raise ValueError(f"invalid scenario source: {line!r}")
            target = destination / "source" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / path, target)
    if deliver_g3:
        stage_delivery_checkout(destination)
    if window_inputs:
        sys.path[:0] = [str(ROOT.parents[1]), str(ROOT.parent)]
        try:
            from test_semantic_provider_r3_v12 import fixture as retained_g2
            from test_semantic_provider_r3_v25 import fixture as r3_inputs
            inputs, _, _ = r3_inputs()
            _, _, retained_sources, _ = retained_g2()
        finally:
            del sys.path[:2]
        for folder, files in (("window-inputs", inputs["files"]), ("window-g2-sources", retained_sources)):
            for name, raw in files.items():
                path = destination / folder / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
    files = sorted(p for p in destination.rglob("*") if p.is_file())
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  "
                   f"{p.relative_to(destination).as_posix()}\n" for p in files)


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
        with TemporaryDirectory(dir=work) as staged:
            payload = Path(staged) / "scenario"
            manifest = stage_suite(suite, payload, deliver_g3=scenario in DELIVERY_CASES,
                                   window_inputs=scenario in FUNCTIONAL_RETURN_CASES)
            data = run("tar", "-C", payload, "-cf", "-", ".", capture_output=True).stdout
        run(*ssh, "mkdir scenario && cd scenario && tar -xf -", input=data, timeout=60)
        run(*ssh, "cd scenario && sha256sum --strict -c -", input=manifest.encode(), timeout=30)
        (results / "scenario.sha256").write_text(manifest)

        state = {}

        def observe(name):
            if spec.get("observe"):
                state[name] = json.loads(run(*ssh, "cd scenario && sudo bash probe.sh",
                                             capture_output=True, timeout=90).stdout)
                (results / "ssh-state.json").write_text(json.dumps(state, indent=2) + "\n")

        def save_receipt(name):
            path = results / f"{name}.json"
            path.write_bytes(run(*ssh, f"cd scenario && sudo cat {name}.json",
                                 capture_output=True, timeout=15).stdout)
            return path

        def phase(name, expected_boot):
            kwargs = {}
            if name == "post" and scenario in DELIVERY_CASES:
                # The host already has the pre-reset observation. Its guest copy
                # need not be made durable on the disk under test.
                kwargs["input"] = (results / "pre.json").read_bytes()
            try:
                timeout = 300 if scenario in FUNCTIONAL_RETURN_CASES else 140
                run(*ssh, f"cd scenario && sudo bash {name}.sh {case}", timeout=timeout, **kwargs)
            except subprocess.SubprocessError as exc:
                try:
                    save_receipt(name)
                except (OSError, subprocess.SubprocessError) as read_error:
                    exc.add_note(f"Could not retrieve {name}.json: {read_error}")
                raise
            path = save_receipt(name)
            record = receipt(path, name, scenario, spec)
            if record["bootId"] != expected_boot:
                raise ValueError(f"{name}: guest receipt differs from SSH boot observation")
            return record

        pre = phase("pre", first)
        observe("pre")
        if spec.get("observe") and pre.get("observation") != state["pre"]:
            raise ValueError("pre: guest receipt differs from SSH state observation")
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
        observe("boot")
        try:
            phase("post", second)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            try:
                observe("post")
            except (OSError, ValueError, subprocess.SubprocessError) as read_error:
                exc.add_note(f"Could not read post state over SSH: {read_error}")
            raise
        observe("post")


if __name__ == "__main__":
    scenario_run(sys.argv[1], Path(os.environ["VM_WORK"]), Path(os.environ["VM_RESULTS"]))
