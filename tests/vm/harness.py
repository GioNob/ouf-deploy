"""Launch a disposable QEMU guest and run one two-boot scenario."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from receipts import boot_id, contract, receipt


R2_FINALIZE_CASES = {"g3/window-native-signed", "g3/window-reboot-post-cas"}
LIVE_LIFECYCLE = "g3/window-live-lifecycle"
MOUNTPOINTS = "g3/adapter-switch-mountpoints"
SEMANTIC_T2 = "g3/adapter-switch-semantic-t2"
PINNED_ENGINE_CASES = {MOUNTPOINTS, SEMANTIC_T2}
DOCKER_29_SHA256 = "d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70"
CONTAINERD_ARCHIVE = "containerd-static-2.3.5-linux-amd64.tar.gz"
CONTAINERD_CHECKSUM = f"{CONTAINERD_ARCHIVE}.sha256sum"
OFFLINE_CASES = {LIVE_LIFECYCLE, *PINNED_ENGINE_CASES}
DELIVERY_CASES = {"g3/nft-before-pointer-cas", "g3/window-native-stage", LIVE_LIFECYCLE} | R2_FINALIZE_CASES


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


def checked_archive(path, expected, error):
    archive = Path(path).resolve(strict=True)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(error)
    return archive


def offline_base():
    path = os.environ.get("VM_LIFECYCLE_IMAGE")
    expected = os.environ.get("VM_LIFECYCLE_IMAGE_SHA256")
    if not path or not expected:
        raise ValueError("VM_LIVE_FIXTURE_REQUIRED: set VM_LIFECYCLE_IMAGE and VM_LIFECYCLE_IMAGE_SHA256")
    image = Path(path).resolve(strict=True)
    with image.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise ValueError("VM_LIVE_FIXTURE_IMAGE_HASH")
    info = json.loads(run("qemu-img", "info", "--output=json", image, capture_output=True, timeout=30).stdout)
    if (info["format"] != "qcow2" or "backing-filename" in info
            or "data-file" in info.get("format-specific", {}).get("data", {})):
        raise ValueError("VM_LIVE_FIXTURE_IMAGE_MUST_BE_STANDALONE_QCOW2")
    return image, actual


@contextmanager
def guest(work, results, *, offline=None, pinned_engine=False):
    key = work / "identity"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "g3-vm", "-f", key)
    config = (ROOT / "cloud-init.yml").read_text()
    if offline is not None:
        # The offline base contains its own Engine and guest packages.
        config = config.split("package_update:", 1)[0]
    elif pinned_engine:
        # Install the pinned static Engine after SSH staging.
        config = config.replace("  - docker.io\n", "  - iproute2\n")
    (work / "user-data").write_text(config.replace("@PUBLIC_KEY@", Path(str(key) + ".pub").read_text().strip()))
    (work / "meta-data").write_text("instance-id: g3-vm\nlocal-hostname: vmtest\n")
    run("cloud-localds", "seed.img", "user-data", "meta-data", cwd=work)
    base = ("debian-13-generic-amd64.qcow2", "10G") if offline is None else (offline[0],)
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
        base[0], "guest.qcow2", *base[1:], cwd=work)
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm else "tcg"
    boot_timeout = 150 if kvm else 330
    provenance = {"accelerator": accel, "bootTimeoutSeconds": boot_timeout,
                  "qemu": run("qemu-system-x86_64", "--version", capture_output=True,
                              text=True).stdout.splitlines()[0],
                  "revision": os.environ.get("GITHUB_SHA"), "runId": os.environ.get("GITHUB_RUN_ID"),
                  "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if offline is None:
        provenance["imageSha512"] = (work / "image.sha512").read_text().split()[0]
    else:
        provenance["fixtureImageSha256"] = offline[1]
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
            "-nic", ("user,model=virtio-net-pci," + ("restrict=on," if offline else "")
                     + "hostfwd=tcp:127.0.0.1:2222-:22")]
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


def stage_adapter_switch(destination, *, quota):
    repo = ROOT.parents[1]
    sys.path[:0] = [str(repo), str(ROOT.parent)]
    try:
        import test_semantic_provider_r3_adapter_transition as fixture
        from test_semantic_provider_r3_v12 import fixture as retained_g2

        fixture.setUpModule()
        # Use the same checkout-based v25 inputs as the native window cases.
        _, _, baseline = fixture.fixture(quota, sealed=False)
        _, _, retained_sources, _ = retained_g2()
    finally:
        del sys.path[:2]
    stage = runpy.run_path(str(repo / "scripts/stage-r3-v40-adapter-controllers.py"))
    delivery = destination / "adapter-switch-controllers"
    # Copy the ordinary R3 delivery closure. The four variant controllers
    # come exclusively from the hash-checked D-115 preparer.
    roots = ("scripts/upgrade-semantic-provider-r3.py", "scripts/prepare-semantic-provider-b1-rootfs.py",
             "scripts/prepare-r3-v40-window.py", "tools/semantic_application_cutover",
             "scripts/prepare-semantic-provider-b1-rootfs-v3.py", "tools/semantic_provider_r3",
             "tools/semantic_provider_operation", "tools/semantic_provider_routes", "tools/semantic_frame_compiler",
             "tools/semantic_runtime_v51", "tools/semantic_runtime_v51_install", "tools/semantic_runtime_v52",
             "tools/semantic_b1_acceptance", "tools/semantic_acceptance_v51", "tools/semantic_provider_config",
             "tools/semantic_successor_recipes",
             "tools/semantic_b1b2_authority", "tools/semantic_b1b2_custody", "tools/semantic_authority_mandates",
             "tools/semantic_transaction_profiles", "tools/semantic_lease_kernel_migration",
             "tools/semantic_provider_admission_v2", "tools/semantic_cohort_admission/cohort-draft",
             "tools/semantic_image_rootfs", "tools/semantic_stopped_rootfs", "tools/semantic_lease_recovery")
    tracked = run("git", "-C", repo, "ls-files", "-z", "--", *roots, capture_output=True).stdout
    sources = {name: (repo / name).read_bytes().replace(b"\r\n", b"\n")
               for name in tracked.decode().split("\0") if name.endswith((".py", "/sources.json"))}
    sources.update(stage["candidate_sources"]())
    stage["write_sources"](delivery, sources)
    pin = run("git", "-C", repo, "rev-parse", "HEAD", capture_output=True).stdout.strip()
    (destination / "adapter-switch-commit").write_bytes(pin)
    stage["write_sources"](destination / "adapter-switch-inputs", baseline["files"])
    stage["write_sources"](destination / "adapter-switch-sources", baseline["sources"])
    stage["write_sources"](destination / "adapter-switch-g2-sources", retained_sources)


def stage_semantic_t2_executor(destination):
    repo = ROOT.parents[1]
    installer = runpy.run_path(str(repo / 'scripts/install-ouf-a2.py'))
    for name, source in installer['library_sources']():
        target = destination / 'semantic-t2-executor' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / source, target)


def stage_semantic_t2(destination):
    repo = ROOT.parents[1]
    entry = runpy.run_path(str(repo / 'scripts/gen_r3_runbook_delivery.py'))
    sample = (repo / 'ops/vps/r3-issue-v41.sh').read_bytes().replace(b'\r\n', b'\n')
    pin, = entry['PIN'].findall(sample.decode('ascii'))
    with entry['git_sources'](pin) as sources:
        books, delivery = entry['semantic_t2_books'](sources)
    for folder, files in (('semantic-t2-books', books), ('semantic-t2-delivery', delivery)):
        for name, raw in files.items():
            if folder == 'semantic-t2-books' and (repo / 'ops/vps' / name).read_bytes().replace(b'\r\n', b'\n') != raw:
                raise ValueError(f'Semantic T2 book digest drift: {name}')
            target = destination / folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
    stage_semantic_t2_executor(destination)


def stage_suite(suite, destination, *, deliver_g3=False, window_inputs=False, adapter_switch=None):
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
    if adapter_switch is not None:
        stage_adapter_switch(destination, quota=adapter_switch == "adapter-switch-quota")
    if adapter_switch == SEMANTIC_T2.split('/')[1]:
        stage_semantic_t2(destination)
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


def g3_engine_payload(scenario, work):
    archive = os.environ.get("VM_D042_ENGINE_ARCHIVE")
    if not archive:
        if scenario in OFFLINE_CASES:
            return []
        raise ValueError("VM_G3_ENGINE_ARCHIVE_REQUIRED")
    engine = checked_archive(archive, DOCKER_29_SHA256, "VM_D042_ENGINE_ARCHIVE_HASH")
    containerd_sha256 = os.environ["VM_D042_CONTAINERD_SHA256"]
    containerd = checked_archive(os.environ["VM_D042_CONTAINERD_ARCHIVE"], containerd_sha256,
                                 "VM_D042_CONTAINERD_ARCHIVE_HASH")
    checksum = work / CONTAINERD_CHECKSUM
    checksum.write_text(f"{containerd_sha256}  {CONTAINERD_ARCHIVE}\n", encoding="ascii", newline="\n")
    files = [(engine, "docker-29.8.1.tgz"), (containerd, CONTAINERD_ARCHIVE), (checksum, CONTAINERD_CHECKSUM)]
    if scenario in PINNED_ENGINE_CASES:
        files.append((Path(os.environ["VM_D042_INITLAYER"]).resolve(strict=True), "docker-initlayer"))
    return files


def scenario_run(scenario, work, results):
    suite, spec = contract(scenario)
    case = scenario.split("/")[1]
    adapter_switch = case if case.startswith("adapter-switch-") else None
    ssh = ["ssh", "-F", "/dev/null", "-T", "-p", "2222", "-i", str(work / "identity"),
           "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "IdentitiesOnly=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={work}/known_hosts",
           "vmtest@127.0.0.1"]
    is_g3 = scenario.startswith("g3/")
    engine_files = g3_engine_payload(scenario, work) if is_g3 else []
    kwargs = {"offline": offline_base()} if scenario in OFFLINE_CASES and not engine_files else {}
    if engine_files:
        kwargs["pinned_engine"] = True
    with guest(work, results, **kwargs) as (vm, boot_timeout):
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
            stage_options = {"adapter_switch": adapter_switch} if adapter_switch else {}
            manifest = stage_suite(suite, payload, deliver_g3=scenario in DELIVERY_CASES,
                                   window_inputs=scenario in R2_FINALIZE_CASES, **stage_options)
            data = run("tar", "-C", payload, "-cf", "-", ".", capture_output=True).stdout
        run(*ssh, "mkdir scenario && cd scenario && tar -xf -", input=data, timeout=60)
        run(*ssh, "cd scenario && sha256sum --strict -c -", input=manifest.encode(), timeout=30)
        (results / "scenario.sha256").write_text(manifest)
        for path, target in engine_files:
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                stream.seek(0)
                run(*ssh, f"cd scenario && cat > {target} && echo '{digest}  {target}' | sha256sum -c -",
                    stdin=stream, timeout=120)
            with (results / "scenario.sha256").open("a") as hashes:
                hashes.write(f"{digest}  {target}\n")
        if engine_files:
            classic_store = adapter_switch and scenario not in PINNED_ENGINE_CASES
            backend = "overlay2" if classic_store else "containerd"
            run(*ssh, f"cd scenario && sudo -n bash mountpoints-engine.sh {backend}", timeout=120)

        def verify_engine(name, expected_boot):
            if not is_g3:
                return
            if name == "post":
                run(*ssh, "status=$(systemctl is-system-running --wait) || test \"$status\" = degraded",
                    timeout=90)
            reply = subprocess.run([*ssh, "cd scenario && sudo -n python3 -I -B check-engine.py"],
                                   capture_output=True, timeout=60)
            (results / f"engine-{name}.json").write_bytes(reply.stdout)
            if not reply.stdout:
                raise ValueError("G3_ENGINE_OBSERVATION_UNPROVEN")
            record = json.loads(reply.stdout)
            if reply.returncode or record["state"] != "CHECKED":
                raise ValueError(record.get("reason", "G3_ENGINE_OBSERVATION_UNPROVEN"))
            if record["bootId"] != expected_boot:
                raise ValueError("G3_ENGINE_BOOT_MISMATCH")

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
                timeout = 420 if adapter_switch else 300 if scenario in R2_FINALIZE_CASES | {LIVE_LIFECYCLE} else 140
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

        verify_engine("pre", first)
        pre = phase("pre", first)
        observe("pre")
        if spec.get("observe") and pre.get("observation") != state["pre"]:
            raise ValueError("pre: guest receipt differs from SSH state observation")
        if not all(pre["checks"].values()):
            raise RuntimeError("failed preconditions, see pre.json")
        mode = spec["cases"][case]
        if mode == "same-boot":
            second = wait_boot(probe, None, boot_timeout)
            if second != first:
                raise RuntimeError("guest rebooted during a same-boot scenario")
        elif mode == "reset":
            hard_reset(work)
        else:
            reply = subprocess.run([*ssh, "sudo systemctl --no-block reboot"], timeout=30)
            if reply.returncode not in (0, 255):
                raise RuntimeError(f"guest reboot command exited {reply.returncode}")
        if mode != "same-boot":
            second = wait_boot(probe, first, boot_timeout)
        observations["post"] = second
        boot_path.write_text(json.dumps(observations) + "\n")
        verify_engine("post", second)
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
    try:
        scenario_run(sys.argv[1], Path(os.environ["VM_WORK"]), Path(os.environ["VM_RESULTS"]))
    except (IndexError, KeyError, OSError, ValueError) as exc:
        print(json.dumps({"state": "HELD", "reason": str(exc)}), file=sys.stderr)
        sys.exit(2)
