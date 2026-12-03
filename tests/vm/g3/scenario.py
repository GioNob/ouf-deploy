"""Disposable systemd/Docker adapter for the real g3 boot and runtime APIs."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import (BOOT_OK, FAMILIES, G3_STATUS, GUARD, R3, ROLES, ROOT, STATUS, SUPERVISOR, TABLE, boot_id,
                     cohort, command, load, nft_states, snapshot, supervisor_state, versions)

sys.path.insert(0, str(ROOT / "source"))
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_lease_kernel_migration import g3_contract as g, g3_journal as j, g3_reconcile
from tools.semantic_provider_operation import authorization, lease_supervisor_g3
from tools.semantic_provider_r3 import lease_transition_overlay, lease_transition_runtime, operate
from tools.semantic_provider_r3 import lease_kernel_g3 as runtime

POINTER = ROOT / "pointer"
JOURNAL = ROOT / "journal"
AUTHORITY = ROOT / "head-current"
ADDRESS = "198.51.100.10"
IMAGE = "g3-vm-fixture:local"


def put(path, obj):
    raw = api.canonical(obj)
    api.write_once(path, raw)
    return api.sha(raw)


def compiler_inputs():
    root = ROOT / "source/tools/semantic_cohort_admission/cohort-draft"
    paths = ("tools/materialize_southbound_kernel.py", "tools/materialize_southbound_kernel_v2.py")
    hashes = {name: api.sha((root / name).read_bytes()) for name in paths}
    return root, hashes


def materializer():
    _, hashes = compiler_inputs()
    return api.compiler(ROOT / "sealed/source", hashes)


def rules(kernel):
    return materializer().materialize(kernel, empty_provider_sets=True)["nftRules"]


def load_context():
    pointer = load(POINTER)
    receipt = load(Path(pointer["receiptFile"]))
    profile = load(Path(receipt["bootProfile"]["path"]))
    owner_path = Path(profile["coordinatedConfiguration"])
    owner = load(owner_path)
    coordinator = {"ownerConfiguration": {"path": str(owner_path), "sha256": receipt["configurationHash"]},
                   "journalPath": owner["journalFile"], "commonLockPath": owner["commonLockFile"],
                   "bootPointer": str(POINTER)}
    return coordinator, owner


def head():
    if (ROOT / "live-observer.json").is_file():
        import live_observer

        return live_observer.head()
    selected = api.private(AUTHORITY).decode("ascii")
    api.need(re.fullmatch("[0-9a-f]{64}", selected), g.BINDING)
    record = api.document(api.private(ROOT / "issuer" / selected, selected))
    if record["supersedes"] is not None:
        api.private(ROOT / "issuer" / record["supersedes"], record["supersedes"])
    return {"sha256": selected, **record}


def publish_head(lease, decision, supersedes, c_bindings=None):
    config = api.private(ROOT / "cids.json")
    roles = {role: {"containerId": cid, "admissionConfigurationSha256": lease["ownerConfigurationSha256"]}
             for role, cid in api.document(config).items()}
    body = {"authorization": {"lease": lease, "runtimeConfigurationSha256": api.sha(config), "roles": roles},
            "decision": decision, "supersedes": supersedes}
    if c_bindings is not None:
        body["sequence"] = 27
        body["authorization"]["lease"] = {**lease, "generation": 3}
        body["authorization"]["acceptanceSha256"] = c_bindings["acceptance"]["sha256"]
        roles["southbound"]["transportSha256"] = c_bindings["transport"]["sha256"]
    digest = api.digest(body)
    put(ROOT / "issuer" / digest, body)
    if supersedes is None:
        api.write_once(AUTHORITY, digest.encode("ascii"))
    else:
        api.cas(AUTHORITY, supersedes.encode("ascii"), digest.encode("ascii"))
    return digest


def create_cohort(*, runtime_name="vm-g3", runtime_path=None, docker=("docker",)):
    # Build the image solely from the APT-authenticated guest binary.
    daemon = Path("/etc/docker/daemon.json")
    daemon.parent.mkdir(exist_ok=True)
    config = load(daemon) if daemon.is_file() else {}
    runtimes = config.setdefault("runtimes", {})
    api.need(runtime_name not in runtimes, "VM_RUNTIME_COLLISION")
    runtimes[runtime_name] = {"path": str(runtime_path or ROOT / "runtime.sh")}
    daemon.write_text(json.dumps(config))
    command("systemctl", "restart", "docker.service")
    rootfs = ROOT / "rootfs"
    rootfs.mkdir()
    shutil.copyfile(shutil.which("busybox"), rootfs / "busybox")
    (rootfs / "busybox").chmod(0o755)
    (rootfs / "www").mkdir()
    (rootfs / "www/index.html").write_text("ready\n")
    image = subprocess.check_output(["tar", "-C", rootfs, "-cf", "-", "busybox", "www"], timeout=10)
    subprocess.run([*docker, "import", "-", IMAGE], input=image, stdout=subprocess.DEVNULL,
                   check=True, timeout=30)
    cids = {r: command(*docker, "create", "--pull", "never", "--name", f"g3-vm-{r}", "--network", "none",
                       "--restart", "no", "--runtime", runtime_name, IMAGE, "/busybox", "sleep", "3600")
            for r in ROLES}
    put(ROOT / "cids.json", cids)
    driver = command(*docker, "info", "--format", "{{.CgroupDriver}}")
    api.need(driver in ("systemd", "cgroupfs"), "VM_CGROUP_DRIVER")
    return {role: (f"/sys/fs/cgroup/system.slice/docker-{cid}.scope" if driver == "systemd"
                   else f"/sys/fs/cgroup/docker/{cid}") for role, cid in cids.items()}


def fixture_kernel(table):
    return {"generation": 2, "providerFlowMatch": "ORIGINAL_TUPLE", "tableName": table,
            "guardedInterfaces": ["vm_g3_egress"], "existingInterfaces": ["vm_g3_shared"],
            "staticFlows": [{"purpose": "DNS", "source": "10.64.0.2", "destination": "10.64.0.53",
                             "protocol": protocol, "port": 53} for protocol in ("tcp", "udp")],
            "providerFlows": [{"endpointRef": "provider", "endpoint": "https://provider.invalid:444/path",
                               "source": "10.64.0.2", "addresses": [ADDRESS], "leaseSeconds": 120,
                               "resolutionEvidenceRef": "fresh", "allowedPrivateAddresses": [ADDRESS]}]}


def stage(cgroups, *, live=False, c_bindings=None):
    for name in ("receipts", "seals", "issuer", G3_STATUS.parent.name):
        (ROOT / name).mkdir(mode=0o700)
    for name in ("adapter.lock", "southbound.lock", "common.lock"):
        api.write_once(ROOT / name, b"")
    src = ROOT / "source/tools/semantic_lease_kernel_migration"
    dispatcher = ROOT / "dispatcher"
    api.write_once(dispatcher, (src / "boot_dispatcher.py").read_bytes())
    closure = {}
    compiler, hashes = compiler_inputs()
    inputs = {f"source/tools/{name}.py": src / f"{name}.py"
              for name in ("boot_runner_v3", "g3_contract", "g3_journal")}
    inputs.update({f"source/{name}": compiler / name for name in hashes})
    # The receipt directory contains a source/tools closure with fixed names.
    sealed = ROOT / "sealed"
    (sealed / "source/tools").mkdir(mode=0o700, parents=True)
    for relative, path in inputs.items():
        raw = path.read_bytes()
        api.write_once(sealed / relative, raw)
        closure[relative] = api.sha(raw)

    binary = Path(shutil.which("nft")).resolve(strict=True)
    nft = {"path": str(binary), "sha256": api.sha(binary.read_bytes())}
    kernel = fixture_kernel(TABLE)
    api.need(api.tables(nft, TABLE) is None, "VM_TABLE_COLLISION")
    api.command(nft, ["-f", "-"], rules(kernel).encode("ascii"))
    pair = api.tables(nft, TABLE)
    profile = g.listing_profile(pair["inet"]["nftables"][0])
    footprint = g.policy_footprint(pair, profile)
    owner = {"generation": 3, "kernel": kernel, "renewalMarginSeconds": 7, "tickSeconds": 5,
             "nftPath": nft["path"], "nftSha256": nft["sha256"], "nftProfile": profile,
             "journalFile": str(JOURNAL), "commonLockFile": str(ROOT / "common.lock"),
             "receiptDirectory": str(ROOT / "receipts"), "sealDirectory": str(ROOT / "seals"),
             "authorizationDirectory": str(ROOT / "issuer"), "cohortCgroups": cgroups,
             "operationLockFiles": [str(ROOT / f"{r}.lock") for r in ROLES],
             "predecessorTableName": "ouf_g3_vm_g2", "admissionFile": str(ROOT / "admission"),
             "applyBudgetSeconds": 12}
    if live:
        import live_observer

        cids = load(ROOT / "cids.json")
        config, anchor, owner = live_observer.stage(owner, cids)
        current, owner_hash = live_observer.publish(config, anchor, owner, footprint, cids)
        api.write_once(AUTHORITY, current.encode("ascii"))
    else:
        owner_hash = put(ROOT / "owner", owner)
        current = publish_head({"ownerConfigurationSha256": owner_hash, "projection": g.PROJECTION,
                                "footprint": footprint}, "OPERATE", None, c_bindings)
    boot = boot_id()
    boot_config = {"kernel": kernel, "nftPath": nft["path"], "lockFile": owner["commonLockFile"],
                   "head": current, "expectedFootprint": footprint, "projection": g.PROJECTION}
    boot_hash = put(ROOT / "boot", boot_config)
    boot_profile = {"coordinatedConfiguration": str(ROOT / "owner"), "coordinatedConfigurationHash": owner_hash,
                    "bootConfiguration": str(ROOT / "boot"), "bootConfigurationHash": boot_hash}
    seal = g.local_seal(current, owner_hash, 3, boot, pair, profile)
    put(ROOT / "seals" / f"{boot}.json", seal)
    closure["initial-seal.json"] = put(sealed / "initial-seal.json", seal)
    generation = {"schema": "ouf.semantic-lease-kernel-generation.v1", "generation": 3,
                  "directory": str(sealed), "runner": "source/tools/boot_runner_v3.py",
                  "closure": closure, "initialSeal": "initial-seal.json",
                  "configurationHash": owner_hash, "predecessorTableName": owner["predecessorTableName"],
                  "bootProfile": {"path": str(ROOT / "profile"), "sha256": put(ROOT / "profile", boot_profile)}}
    put(JOURNAL, {"schema": g.JOURNAL, "head": current, "owner": owner_hash, "generation": 3,
                  "bootId": boot, "state": "QUIESCED", "leaseAuthorized": False, "startAuthorized": False})
    put(POINTER, {"schema": "ouf.semantic-coordinated-boot-pointer.v1",
                  "receiptFile": str(ROOT / "generation"), "receiptHash": put(ROOT / "generation", generation),
                  "observerFile": str(dispatcher), "observerHash": api.sha(dispatcher.read_bytes())})


def guard_command():
    guard = f"/usr/bin/python3 -I -B {ROOT}/dispatcher --pointer {POINTER} --self-sha256 "
    return guard + api.sha((ROOT / "dispatcher").read_bytes())


def install_boot_guard(guard_unit, docker_dropin, guard, *, sandbox=""):
    guard_unit.write_text(
        f"[Unit]\nDescription=G3 VM boot guard\nBefore=docker.service\n"
        f"[Service]\nType=oneshot\nRemainAfterExit=yes\n{sandbox}ExecStart={guard}\n")
    docker_dropin.parent.mkdir(exist_ok=True)
    docker_dropin.write_text(f"[Unit]\nRequires={guard_unit.name}\nAfter={guard_unit.name}\n"
                             f"[Service]\nExecStartPre={guard}\n")


def start_units(supervisor):
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "docker.service", supervisor)
    try:
        command("systemctl", "restart", "docker.service")
    except subprocess.CalledProcessError:
        subprocess.run(["journalctl", "--boot", "--unit", "docker.service",
                        "--unit", GUARD, "--unit", "ouf-semantic-boot-guard.service",
                        "--output=cat", "--no-pager", "-n", "60"], stdout=sys.stderr, timeout=10)
        raise
    command("systemctl", "start", supervisor)


def install_units(*, migration=False, live=False):
    directory = Path("/etc/systemd/system")
    install_boot_guard(directory / GUARD, directory / "docker.service.d/g3-vm.conf", guard_command())
    supervisor = f"/usr/bin/python3 -I -B {ROOT}/scenario.py"
    args = "supervise"
    if live:
        import live_observer

        pin = live_observer.bind(live_observer.SUP_CONFIG)
        python = live_observer.binary("python3")["path"]
        supervisor = f"{python} -I -B {ROOT}/scenario.py"
        args = f"--configuration {pin['path']} --configuration-sha256 {pin['sha256']}"
    lifecycle = (f"Type=simple\nExecStartPre={supervisor} migration-supervisor-start\n"
                 f"ExecStart=/usr/bin/sleep infinity\n" if migration else
                 f"Type=notify\nTimeoutStartSec=30\nTimeoutStopSec=30\nExecStart={supervisor} {args}\n")
    (directory / SUPERVISOR).write_text(
        f"[Unit]\nDescription=G3 VM fixture supervisor\nRequires=docker.service\nAfter=docker.service\n"
        f"[Service]\n"
        f"RuntimeDirectory={STATUS.parent.name}\nRuntimeDirectoryMode=0700\n"
        f"{lifecycle}"
        f"[Install]\nWantedBy=multi-user.target\n")
    start_units(SUPERVISOR)


def renew(coordinator, *, opening=False):
    from tools.semantic_lease_recovery import materialize_southbound_lease_refresh_v2 as refresh

    def resolve(owner):
        now = time.monotonic()
        return [{**{k: flow[k] for k in ("endpointRef", "endpoint", "resolutionEvidenceRef", "addresses")},
                 "observedMonotonic": now, "expiresMonotonic": now + 240, "historicalEvidenceOnly": False}
                for flow in owner["kernel"]["providerFlows"]]

    return lease_supervisor_g3.tick(coordinator, head, resolve, refresh.compile_refresh, opening=opening)


def install_refresh_import():
    sys.modules["tools.materialize_southbound_kernel_v2"] = materializer()


def observe_reconcile(state, evidence):
    # Mirror the reconcile contract for diagnostics only. The real gate compares independently.
    expected = {"head": state.head, "owner": state.owner_hash, "generation": 3, "decision": "OPERATE",
                "projection": g.PROJECTION, "footprint": state.footprint, "bootId": state.boot_id,
                "cohortStopped": True, "epochsTerminal": True, "supervisor": "WAITING"}
    live = {}
    evidence.append({"expected": expected, "live": live})
    current = head()
    lease = current["authorization"]["lease"]
    live.update(head=current["sha256"], owner=lease["ownerConfigurationSha256"], generation=3,
                decision=current["decision"], projection=lease["projection"], footprint=lease["footprint"],
                bootId=boot_id(), supervisor=supervisor_state())
    j.cohort_empty(state.owner, api)
    live.update(cohortStopped=True, epochsTerminal=True)
    return live


def start(coordinator, owner):
    # Give the first opening its empty admission input. The tick owns both
    # transitions and all subsequent publications, including on the next boot.
    runtime.observe(owner, load(JOURNAL), coordinator, head())
    with runtime.locked(coordinator, api) as state:
        if j.optional(api, state.admission_path) is None:
            put(state.admission_path, state.admission({"provider_0": {}}))
    report = renew(coordinator, opening=True)
    command("docker", "start", *(load(ROOT / "cids.json")[r] for r in ROLES))
    for role, row in cohort().items():
        scope = Path(f"/proc/{row['pid']}/cgroup").read_text().split("0::", 1)[1].strip()
        api.need(Path("/sys/fs/cgroup" + scope) == Path(owner["cohortCgroups"][role]), "VM_CGROUP_DRIFT")
    deadline = time.monotonic() + 10
    while supervisor_state() != "ACTIVE":
        api.need(time.monotonic() < deadline, "VM_SUPERVISOR_NOT_ACTIVE")
        time.sleep(.1)
    return report["state"]


def admit():
    if R3.is_dir():
        from migration_63l import Migration

        try:
            Migration().start_gate()
        except (ValueError, RuntimeError) as exc:
            raise ValueError(f"VM_G3_ADMISSION_CLOSED {exc}") from exc
        return
    coordinator, owner = load_context()
    journal = load(JOURNAL)
    api.need(journal["state"] == "LEASE_READY", "VM_G3_ADMISSION_CLOSED")
    runtime.observe(owner, journal, coordinator, head())


def load_supervisor(source):
    # Apply the same boot-quiescence edit as the composed R3 service.
    path = source / "tools/semantic_provider_operation/lease_supervisor_v2.py"
    sources = {path: path.read_bytes()}
    edit, _ = lease_transition_overlay._editor(sources, path)
    lease_transition_overlay.supervisor_boot_quiescence(edit)
    with patch.dict(sys.modules, {"authorization": authorization}):
        from tools.semantic_provider_operation import epochs
        with patch.dict(sys.modules, {"epochs": epochs}):
            module = SimpleNamespace(__name__="vm_supervisor", __file__=str(path))
            exec(compile(sources[path], str(path), "exec"), vars(module))
    return module


def supervise():
    module = load_supervisor(ROOT / "source")
    config, owner = load_context()
    live = (ROOT / "live-observer.json").is_file()

    class ClosedScope(Exception):
        pass

    class Guards:
        Permanent = ClosedScope
        sequence = 1
        epochs = dict.fromkeys(ROLES)

        def custody_guard(self):
            pass

        def scope_guard(self):
            if live:
                current = head()
                self.sequence = current["sequence"]
                if current["decision"] != "OPERATE":
                    self.reason = "OPERATION_STOP"
                    raise ClosedScope
            if not all(row["running"] for row in cohort().values()):
                self.reason = "EPOCH_NOT_LIVE"
                raise ClosedScope
            return boot_id()

    class Scope:
        renewals = 0

        def serve(self, stop, observe):
            observe({"state": "ACTIVE", "reason": None})
            while not stop.wait(.1) and not all(not row["running"] for row in cohort().values()):
                pass

    class ObservedCoordinator(lease_transition_runtime.Coordinator):
        def quiesce(self):
            raw = api.private(JOURNAL)
            if api.document(raw)["state"] != "LEASE_READY":
                return super().quiesce()
            trace = {"bootId": boot_id(), "from": api.sha(raw)}
            batch = lease_supervisor_g3.nft_batch_g3.guarded_batch

            @contextmanager
            def observed_batch():
                with batch() as submit:
                    def observe(table, transaction):
                        trace["closing"] = load(JOURNAL)
                        trace["beforeNft"] = nft_states(TABLE)[TABLE]
                        submit(table, transaction)
                    yield observe

            with patch.object(lease_supervisor_g3.nft_batch_g3, "guarded_batch", observed_batch):
                super().quiesce()
            trace.update(after=api.sha(api.private(JOURNAL)), afterNft=nft_states(TABLE)[TABLE])
            put(ROOT / ("shutdown.json" if service.stop.is_set() else "stop.json"), trace)

    coordinator = ObservedCoordinator(config, SimpleNamespace(
        configuration=owner["kernel"], backend=SimpleNamespace(active_deadline=None)),
        lambda: api.lock(config["commonLockPath"]))
    notify = os.environ["NOTIFY_SOCKET"]
    if notify.startswith("@"):
        notify = "\0" + notify[1:]

    notified = False

    def write_status(path, status):
        nonlocal notified
        module.atomic(path, status)
        if not notified and status["state"] == "WAITING":
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"READY=1", notify)
            notified = True

    service = module.Service({"statusPath": str(G3_STATUS), "limits": {"heartbeatSeconds": 1}},
                             coordinator, Guards(), lambda _: Scope(), writer=write_status)
    signal.signal(signal.SIGTERM, service.terminate)
    return service.run()


def operate_args(action):
    docker = Path(shutil.which("docker")).resolve(strict=True)
    return SimpleNamespace(action=action, role=None, timeout_seconds=45,
                           docker_socket="unix:///var/run/docker.sock",
                           docker=str(docker), docker_sha256=api.sha(docker.read_bytes()),
                           output_directory=str(ROOT / "operate-stop"), install_root=str(ROOT),
                           wrapper=None, wrapper_sha256=None, systemctl=None, systemctl_sha256=None,
                           nft=None, nft_sha256=None)


def operation_observation():
    # Only the VM frame and epoch inventory are adapted. Lifecycle and Engine
    # requests go through operate, and all lease fields come from the live files.
    observed = snapshot()
    return {"configurationSha256": observed["digests"]["generation"],
            "authorization": {"sha256": observed["authority"], "sequence": 1, "decision": "OPERATE"},
            "lease": {key: observed["journal"][key] for key in ("state", "leaseAuthorized")},
            "supervisor": {"state": observed["supervisorState"], "unit": observed["supervisor"],
                           "authorizationSequence": 1},
            "tables": {},
            "candidates": {role: {"cid": row["id"], "docker": {
                "Status": row["status"], "Running": row["running"], "Pid": row["pid"],
                "RestartPolicy": row["restart"]},
                "epoch": {"state": "STARTED" if row["running"] else "DELETED", "live": row["running"]}}
                for role, row in observed["cohort"].items()}}


def governed_stop():
    args = operate_args("stop")
    plan = operate.proposal(args, operation_observation())
    args.plan_sha256 = plan["planSha256"]
    report = {"status": "HELD", **operate.COUNTERS}
    with (patch.object(operate, "observe", side_effect=lambda *a, **k: operation_observation()),
          patch.object(operate.I, "native_switch", return_value=api)):
        try:
            operate.apply(args, plan, report)
        except Exception as exc:
            report.update(operate.error_fields(exc))
        if report.get("outputCreated"):
            put(Path(args.output_directory) / "result.json", report)
    return report


def denied(fn):
    try:
        fn()
    except ValueError as exc:
        return str(exc)
    return None


def closed(journal, state, boot):
    return (journal["state"], journal["bootId"], journal["leaseAuthorized"],
            journal["startAuthorized"]) == (state, boot, False, False)


def empty(snap):
    return set(snap["nft"]) == set(FAMILIES) and all(
        table["members"] == {"provider_0": []} for table in snap["nft"].values())


def stopped(snap):
    return set(snap["cohort"]) == set(ROLES) and all(
        not row["running"] and row["pid"] == 0 and row["restart"] == "no"
        and row["runtime"] == "vm-g3" for row in snap["cohort"].values())


def running(snap):
    return set(snap["cohort"]) == set(ROLES) and all(
        row["running"] and row["pid"] > 0 and row["restart"] == "no"
        and row["runtime"] == "vm-g3" for row in snap["cohort"].values())


def populated(snap):
    return set(snap["nft"]) == set(FAMILIES) and all(
        table["members"] == {"provider_0": [ADDRESS]} for table in snap["nft"].values())


def stop_matches(marker, pre, result_sha):
    return (marker.get("bootId") == pre["bootId"] and marker.get("from") == pre["digests"]["journal"]
            and marker.get("closing") == {**pre["journal"], "state": "QUIESCING", "leaseAuthorized": False}
            and marker.get("after") == result_sha
            and marker.get("beforeNft") == pre["nft"] and empty({"nft": marker.get("afterNft", {})})
            and all(marker["afterNft"][f]["handles"] == pre["nft"][f]["handles"] for f in FAMILIES))


def pre(case):
    command("systemctl", "mask", "--now", "nftables.service")
    live = case == "live-observer"
    cgroups = create_cohort()
    details = {}
    c_bindings = None
    if case == "governed-stop":
        from c_probe_fixture import stage_assets

        c_bindings = stage_assets()
    if case == "compose-site":
        from compose_site import run as compose_site

        details["composeSite"] = compose_site(Path("/etc/g3-vm-compose-site"), ROOT / "source", IMAGE)
    stage(cgroups, live=live, c_bindings=c_bindings)
    install_units(live=live)
    install_refresh_import()
    coordinator, owner = load_context()
    baseline = snapshot()
    if case in ("governed-stop", "active-reboot", "lease-ready-reset", "live-observer"):
        details["start"] = start(coordinator, owner)
        details["activeObservation"] = snapshot()
    if case == "governed-stop":
        from c_probe_fixture import run_phase

        details["cProbe"] = run_phase(coordinator, "pre")
    if case in ("governed-stop", "live-observer"):
        if live:
            import live_observer

            active = live_observer.active_generations(details["activeObservation"]["cohort"])
        details["operateStop"] = governed_stop()
        stop_receipt = ROOT / "stop.json"
        details["stop"] = load(stop_receipt) if stop_receipt.is_file() else {}
        if live:
            live_observer.terminal_records(active)
    after = snapshot()
    ready = case in ("lease-ready-reset", "active-reboot")
    case_ok = (running(after) and populated(after) and after["journal"]["state"] == "LEASE_READY"
               and after["supervisorState"] == "ACTIVE" and after["journal"]["leaseAuthorized"] is True
               and after["journal"]["startAuthorized"] is False) if ready else (
                   stopped(after) and empty(after) and closed(after["journal"], "QUIESCED", boot_id())
                   and after["supervisorState"] == "WAITING")
    if case in ("governed-stop", "live-observer"):
        active = details["activeObservation"]
        case_ok = (case_ok and running(active) and populated(active)
                   and details["operateStop"]["status"] == operate.SUCCESS["stop"]
                   and details["operateStop"]["dockerStopRequests"] == len(ROLES)
                   and stop_matches(details["stop"], active, after["digests"]["journal"])
                   and after["nft"] == baseline["nft"] and after["digests"]["seal"] == baseline["digests"]["seal"])
        if case == "governed-stop":
            probe = details["cProbe"]
            case_ok = (case_ok and probe["passed"]
                       and probe["kernel"]["bootId"] == active["bootId"]
                       and probe["kernel"]["journalSha256"] == active["digests"]["journal"])
    if case == "compose-site":
        case_ok = case_ok and details["composeSite"]["passed"]
    return after, details, {
        "A3-VM-G3-BASELINE": Path("/proc/1/comm").read_text().strip() == "systemd"
        and empty(baseline) and stopped(baseline)
        and closed(baseline["journal"], "QUIESCED", boot_id()) and baseline["supervisor"]["ActiveState"] == "active"
        and baseline["invocations"]["guard"] == 1 and baseline["invocations"]["docker"] == 1,
        "A3-VM-G3-PRECONDITION": case_ok,
    }


def direct_start_denials():
    result = {}
    for role, cid in load(ROOT / "cids.json").items():
        reply = subprocess.run(["docker", "start", cid], text=True, capture_output=True, timeout=30)
        result[role] = {"returncode": reply.returncode, "gate": "VM_G3_ADMISSION_CLOSED" in reply.stderr,
                        "stderr": reply.stderr}
    return result


def ordinary_readiness():
    script = """/busybox httpd -f -p 127.0.0.1:8080 -h /www &
for attempt in 1 2 3; do
    /busybox wget -qO- http://127.0.0.1:8080/ && exit 0
    /busybox sleep 1
done
exit 1
"""
    return command("docker", "run", "--rm", "--pull", "never", "--network", "none", IMAGE,
                   "/busybox", "sh", "-ec", script)


def accepted_denials(denials):
    return all(value["gate"] and value["returncode"] != 0 for value in denials.values())


def replacement(coordinator):
    # Preserve the readback from the successful renewal for comparison.
    before = snapshot()
    with runtime.locked(coordinator, api) as state:
        previous = state.read_pair()
        before_footprint = state.footprint
        script = "".join(f"delete table {f} {state.name}\n" for f in FAMILIES)
        api.command(state.nft, ["-f", "-"], script.encode("ascii"))
        api.command(state.nft, ["-f", "-"], rules(state.owner["kernel"]).encode("ascii"))
        rebuilt = state.read_pair()
        footprint = g.policy_footprint(rebuilt, state.profile)
        api.need(previous != rebuilt, "VM_REPLACEMENT_MISSING")
    with patch.object(lease_supervisor_g3.nft_batch_g3, "guarded_batch",
                      side_effect=ValueError("VM_UNEXPECTED_RENEWAL_BATCH")) as batch:
        reason = denied(lambda: renew(coordinator))
    after = snapshot()
    denial = load(ROOT / "receipts" / f"{boot_id()}.tick-denied.json")
    handles_changed = all(before["nft"][f]["handles"] != after["nft"][f]["handles"] for f in FAMILIES)
    unchanged = all(before["digests"][k] == after["digests"][k] for k in ("seal", "admission", "pointer"))
    ok = (before["bootId"] == after["bootId"] and populated(before) and empty(after) and handles_changed
          and footprint == before_footprint and reason == g.SEAL_DRIFT and batch.call_count == 0
          and denial["reason"] == reason and denial["journalSha256"] == before["digests"]["journal"]
          and closed(after["journal"], "BLOCKED", after["bootId"]) and unchanged)
    return ok, {"before": before, "policyFootprint": footprint, "denial": denial, "batchCalls": batch.call_count}


def revoked_submission(coordinator, owner, original):
    from tools.semantic_runtime_v52 import semantic_provider_docker_runtime_v52 as adapter

    approved = operation_observation()
    journal = load(JOURNAL)
    args = operate_args("start")
    operate.preconditions(args, approved)
    approved["leaseKernel"] = runtime.observe(owner, journal, coordinator, original)
    calls = operate.requests(args, approved)
    reads = []
    raw = api.private(ROOT / "cids.json")
    cids = api.document(raw)
    mandates = ROOT / "mandates.py"
    api.write_once(mandates, (ROOT / "source/tools/semantic_authority_mandates/mandates.py").read_bytes())
    cfg = {"operation": {"mandatesModule": {"path": str(mandates), "sha256": api.sha(api.private(mandates))},
                         **dict.fromkeys(("anchorBinding", "mandateRoot", "authorizationRoot",
                                          "installationRef", "entityRef", "issuerRef"))},
           "opensslBinding": None, "candidates": {cid: {"role": role} for role, cid in cids.items()},
           "admissionConfigurations": {cid: {"sha256": coordinator["ownerConfiguration"]["sha256"]}
                                       for cid in cids.values()}}

    def read_head(*_):
        current = head()
        reads.append(current["sha256"])
        return current

    def authenticate(_):
        return adapter.authorization_head(cfg, raw, cids[ROLES[0]], SimpleNamespace(head=read_head))

    context = (coordinator, approved["leaseKernel"], owner, journal, authenticate)
    with runtime.submission_gate(*context) as verify:
        verify()
    before = snapshot()
    with api.directory_lock(ROOT / "issuer"), api.lock(ROOT / "common.lock"):
        successor = publish_head(original["authorization"]["lease"], "STOP", original["sha256"])
    report = dict(operate.COUNTERS)
    try:
        errors = operate.submit_governed(args, approved, approved, context, calls, "dockerStartRequests", report)
    except operate.A.OperationDenied as exc:
        report.update(operate.error_fields(exc))
    else:
        report["requestErrors"] = errors
    after = snapshot()
    return {"before": before, "after": after, "headReads": reads, "successor": successor, "report": report}


def post(case, receipt):
    checks = receipt["checks"]
    details = receipt["details"]
    evidence = details["reconcileObservations"] = []

    def observe(state):
        return observe_reconcile(state, evidence)

    boot = snapshot()
    receipt["bootObservation"] = boot
    pre_receipt = load(Path("pre.json"))
    previous = pre_receipt["observation"]
    coordinator, owner = load_context()
    archive = ROOT / "receipts" / boot["bootId"]
    claim, guard = load(archive / "claim.json"), load(archive / "guard.json")
    prior = load(archive / "previous.json")
    details.update(claim=claim, guard=guard, previousJournal=prior)
    archived = boot["digests"]["previous"]
    with runtime.locked(coordinator, api) as state:
        state.guard(state.read_pair())
    if case == "active-reboot":
        shutdown = ROOT / "shutdown.json"
        marker = load(shutdown) if shutdown.is_file() else {}
        details["shutdown"] = marker
        prior_ok = (stop_matches(marker, previous, archived)
                    and closed(prior, "QUIESCED", previous["bootId"])
                    and prior == {**marker["closing"], "state": "QUIESCED"})
    else:
        prior_ok = (archived == previous["digests"]["journal"] and prior == previous["journal"]
                    and boot["digests"]["shutdown"] is None)
    checks["A3-VM-G3-RESIDUE"] = (
        prior_ok and boot["bootId"] != previous["bootId"] and claim["mode"] == "rebuild"
        and claim["previousSha256"] == archived and guard["instance"]["bootId"] == boot["bootId"]
        and closed(boot["journal"], "BLOCKED", boot["bootId"]) and empty(boot)
        and boot["supervisorState"] == "WAITING"
        and boot["digests"]["pointer"] == previous["digests"]["pointer"]
        and boot["digests"]["generation"] == previous["digests"]["generation"])
    api.need(boot["docker"]["ActiveState"] == "active", "VM_DOCKER_NOT_ACTIVE")
    service = ordinary_readiness()
    details["ordinaryContainer"] = service
    checks["A3-VM-G3-DOCKER"] = (
        service == "ready" and boot["docker"]["ActiveState"] == "active"
        and int(boot["docker"]["ExecMainStartTimestampMonotonic"]) > 0
        and boot["guard"]["Result"] == "success" and boot["guard"]["ActiveState"] == "active"
        and boot["invocations"] == {"guard": 1, "docker": 1})
    gates = details["directStart"] = direct_start_denials()
    gate_reason = details["governedGate"] = denied(lambda: runtime.observe(owner, load(JOURNAL), coordinator, head()))
    checks["A3-VM-G3-CLOSED"] = (
        stopped(boot) and {r: row["id"] for r, row in boot["cohort"].items()} ==
        {r: row["id"] for r, row in previous["cohort"].items()}
        and accepted_denials(gates) and stopped(snapshot()) and gate_reason == "G3_JOURNAL_DENIED")
    if case == "live-observer":
        import live_observer

        case_ok, after, observer = live_observer.exercise(boot)
        details["liveObserver"] = observer
    elif case == "revoked-head":
        planned = g3_reconcile.plan(POINTER, observe)
        original = head()
        reconciled = g3_reconcile.apply(POINTER, planned["planSha256"], observe)
        submission = revoked_submission(coordinator, owner, original)
        before, after = submission["before"], submission["after"]
        current = head()
        case_ok = (current["sha256"] == submission["successor"] != original["sha256"]
                   and current["supersedes"] == original["sha256"] and current["decision"] == "STOP"
                   and submission["headReads"] == [original["sha256"], current["sha256"]]
                   and submission["report"].get("reason") == "OPERATION_NOT_OPERATE"
                   and submission["report"]["dockerStartRequests"] == 0
                   and closed(before["journal"], "QUIESCED", boot["bootId"]) and empty(before)
                   and stopped(before) and after == {**before, "authority": current["sha256"]})
        details.update(reconciled=reconciled, revokedHead=current, submission=submission)
    else:
        replay_ok = True
        if case == "double-invocation":
            before = snapshot()
            replay_output = command("/usr/bin/python3", "-I", "-B", ROOT / "dispatcher", "--pointer", POINTER,
                                    "--self-sha256", api.sha((ROOT / "dispatcher").read_bytes()))
            replay_ok = replay_output == BOOT_OK and before == snapshot()
            details["replayUnchanged"] = replay_ok
        planned = g3_reconcile.plan(POINTER, observe)
        reconciled = g3_reconcile.apply(POINTER, planned["planSha256"], observe)
        quiescent = snapshot()
        install_refresh_import()
        started = start(coordinator, owner)
        after = snapshot()
        case_ok = (replay_ok and closed(quiescent["journal"], "QUIESCED", boot["bootId"])
                   and empty(quiescent) and started == "LEASE_READY" and running(after) and populated(after)
                   and quiescent["digests"]["seal"] == reconciled["sealSha256"]
                   and after["journal"]["head"] == boot["journal"]["head"] == previous["journal"]["head"]
                   and after["authority"] == previous["authority"])
        details.update(reconciled=reconciled, quiescent=quiescent, renewed=after)
        if case == "governed-stop":
            from c_probe_fixture import run_phase
            previous_c = pre_receipt["details"]["cProbe"]
            current = details["cProbe"] = run_phase(coordinator, "post", previous_c)
            kernel = current["kernel"]
            case_ok = (case_ok and current["passed"]
                       and kernel["bootId"] == boot["bootId"] != previous_c["kernel"]["bootId"]
                       and kernel["selectionSha256"] == previous_c["kernel"]["selectionSha256"]
                       and kernel["journalSha256"] == after["digests"]["journal"])
        if case == "same-boot-replacement":
            denied_replacement, details["replacement"] = replacement(coordinator)
            case_ok = case_ok and denied_replacement
            after = snapshot()
        if case == "compose-site":
            case_ok = case_ok and pre_receipt["details"]["composeSite"]["passed"] is True
    receipt["observation"] = after
    checks["A3-VM-G3-CASE"] = case_ok


def main():
    phase = sys.argv[1]
    if phase == "admit":
        try:
            admit()
        except ValueError as exc:
            sys.exit(str(exc))
        return
    if phase == "migration-supervisor-start":
        api.write_once(STATUS, b"WAITING")
        return
    if phase == "supervise":
        sys.exit(supervise())
    if phase == "--configuration":
        path, flag, digest = sys.argv[2:]
        api.need(flag == "--configuration-sha256", "VM_OBSERVER_SUPERVISOR_CONFIG")
        api.private(path, digest)
        sys.exit(supervise())
    case = sys.argv[2]
    if phase == "post":
        receipt = {"scenario": f"g3/{case}", "phase": phase, "details": {},
                   "checks": dict.fromkeys(("A3-VM-G3-RESIDUE", "A3-VM-G3-DOCKER",
                                            "A3-VM-G3-CLOSED", "A3-VM-G3-CASE"), False)}
        try:
            receipt["bootId"] = boot_id()
            receipt["versions"] = versions()
            post(case, receipt)
        except Exception as exc:
            receipt["error"] = {"type": type(exc).__name__, "message": str(exc)}
            try:
                receipt["observation"] = snapshot()
            except Exception as read_error:
                exc.add_note(f"Could not sample post state: {read_error}")
            raise
        finally:
            print(json.dumps(receipt))
        return
    api.need(phase == "pre", "VM_UNKNOWN_PHASE")
    observed, details, checks = pre(case)
    print(json.dumps({"scenario": f"g3/{case}", "phase": phase, "bootId": observed["bootId"],
                      "versions": versions(), "observation": observed, "details": details, "checks": checks}))


if __name__ == "__main__":
    main()
