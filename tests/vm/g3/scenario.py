"""Disposable systemd/Docker adapter for the real g3 boot and runtime APIs."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import (BOOT_OK, FAMILIES, GUARD, R3, ROLES, ROOT, STATUS, SUPERVISOR, TABLE, boot_id,
                     cohort, command, load, snapshot, versions)

sys.path.insert(0, str(ROOT / "source"))
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_lease_kernel_migration import g3_contract as g, g3_journal as j, g3_reconcile
from tools.semantic_provider_operation import lease_supervisor_g3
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
    hashes = {f"tools/{p.name}": api.sha(p.read_bytes()) for p in (root / "tools").glob("*.py")}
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
    selected = api.private(AUTHORITY).decode("ascii")
    api.need(re.fullmatch("[0-9a-f]{64}", selected), g.BINDING)
    record = api.document(api.private(ROOT / "issuer" / selected, selected))
    if record["supersedes"] is not None:
        api.private(ROOT / "issuer" / record["supersedes"], record["supersedes"])
    return {"sha256": selected, **record}


def publish_head(lease, decision, supersedes):
    body = {"authorization": {"lease": lease}, "decision": decision, "supersedes": supersedes}
    digest = api.digest(body)
    put(ROOT / "issuer" / digest, body)
    if supersedes is None:
        api.write_once(AUTHORITY, digest.encode("ascii"))
    else:
        api.cas(AUTHORITY, supersedes.encode("ascii"), digest.encode("ascii"))
    return digest


def create_cohort():
    # Build the image solely from the APT-authenticated guest binary.
    daemon = Path("/etc/docker/daemon.json")
    daemon.parent.mkdir(exist_ok=True)
    config = load(daemon) if daemon.is_file() else {}
    runtimes = config.setdefault("runtimes", {})
    api.need("vm-g3" not in runtimes, "VM_RUNTIME_COLLISION")
    runtimes["vm-g3"] = {"path": str(ROOT / "runtime.sh")}
    daemon.write_text(json.dumps(config))
    command("systemctl", "restart", "docker.service")
    rootfs = ROOT / "rootfs"
    rootfs.mkdir()
    shutil.copyfile(shutil.which("busybox"), rootfs / "busybox")
    (rootfs / "busybox").chmod(0o755)
    (rootfs / "www").mkdir()
    (rootfs / "www/index.html").write_text("ready\n")
    image = subprocess.check_output(["tar", "-C", rootfs, "-cf", "-", "busybox", "www"], timeout=10)
    subprocess.run(["docker", "import", "-", IMAGE], input=image, stdout=subprocess.DEVNULL,
                   check=True, timeout=30)
    cids = {r: command("docker", "create", "--pull", "never", "--name", f"g3-vm-{r}", "--network", "none",
                       "--restart", "no", "--runtime", "vm-g3", IMAGE, "/busybox", "sleep", "3600")
            for r in ROLES}
    put(ROOT / "cids.json", cids)
    driver = command("docker", "info", "--format", "{{.CgroupDriver}}")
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


def stage(cgroups):
    for name in ("receipts", "seals", "issuer"):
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
    owner_hash = put(ROOT / "owner", owner)
    current = publish_head({"ownerConfigurationSha256": owner_hash, "projection": g.PROJECTION,
                            "footprint": footprint}, "OPERATE", None)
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


def install_units(*, migration=False):
    directory = Path("/etc/systemd/system")
    guard = guard_command()
    (directory / GUARD).write_text(
        f"[Unit]\nDescription=G3 VM boot guard\nBefore=docker.service\n"
        f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={guard}\n")
    dropin = directory / "docker.service.d"
    dropin.mkdir(exist_ok=True)
    (dropin / "g3-vm.conf").write_text(f"[Unit]\nRequires={GUARD}\nAfter={GUARD}\n"
                                        f"[Service]\nExecStartPre={guard}\n")
    supervisor = f"/usr/bin/python3 -I -B {ROOT}/scenario.py"
    lifecycle = (f"Type=simple\nExecStartPre={supervisor} supervisor-start\nExecStart=/usr/bin/sleep infinity\n"
                 if migration else f"Type=oneshot\nRemainAfterExit=yes\nExecStart={supervisor} supervisor-start\n"
                 f"ExecStop={supervisor} shutdown\n")
    (directory / SUPERVISOR).write_text(
        f"[Unit]\nDescription=G3 VM fixture supervisor\nRequires=docker.service\nAfter=docker.service\n"
        f"[Service]\n"
        f"RuntimeDirectory={STATUS.parent.name}\nRuntimeDirectoryMode=0700\n"
        f"{lifecycle}"
        f"[Install]\nWantedBy=multi-user.target\n")
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "docker.service", SUPERVISOR)
    command("systemctl", "restart", "docker.service")
    command("systemctl", "start", SUPERVISOR)


def renew(coordinator):
    from tools.semantic_lease_recovery import materialize_southbound_lease_refresh_v2 as refresh

    def resolve(owner):
        now = time.monotonic()
        return [{**{k: flow[k] for k in ("endpointRef", "endpoint", "resolutionEvidenceRef", "addresses")},
                 "observedMonotonic": now, "expiresMonotonic": now + 240, "historicalEvidenceOnly": False}
                for flow in owner["kernel"]["providerFlows"]]

    return lease_supervisor_g3.tick(coordinator, head, resolve, refresh.compile_refresh)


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
                bootId=boot_id(), supervisor=api.private(STATUS).decode("ascii"))
    j.cohort_empty(state.owner, api)
    live.update(cohortStopped=True, epochsTerminal=True)
    return live


def start(coordinator, owner):
    # The VM opening adapter creates the first admission; subsequent renewals use 63k.
    runtime.observe(owner, load(JOURNAL), coordinator, head())
    with runtime.locked(coordinator, api) as state:
        state.authenticate(head())
        state.verify(state.local_reference(), state.read_pair())
        previous = j.optional(api, state.admission_path)
        admission = api.canonical(state.admission({"provider_0": {}}))
        if previous is None:
            api.write_once(state.admission_path, admission)
        else:
            api.cas(state.admission_path, previous, admission)
        state.transition("LEASE_READY")
    report = renew(coordinator)
    command("docker", "start", *(load(ROOT / "cids.json")[r] for r in ROLES))
    for role, row in cohort().items():
        scope = Path(f"/proc/{row['pid']}/cgroup").read_text().split("0::", 1)[1].strip()
        api.need(Path("/sys/fs/cgroup" + scope) == Path(owner["cohortCgroups"][role]), "VM_CGROUP_DRIFT")
    api.cas(STATUS, b"WAITING", b"ACTIVE")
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


def stop(coordinator, receipt_name):
    with runtime.locked(coordinator, api) as state:
        api.need(state.journal["state"] == "LEASE_READY", "VM_G3_STOP_NOT_READY")
        seal = state.local_reference()
        pair = state.read_pair()
        g.verify_tick(state.authenticate(head()), seal, pair,
                      state.membership(api.document(state.confirmed_admission())), int(time.monotonic()))
        state.transition("QUIESCING")
        closed = api.private(JOURNAL)
        command("docker", "stop", "--time", "2", *(load(ROOT / "cids.json")[r] for r in ROLES))
        flush = "".join(f"flush set {f} {state.name} provider_0\n" for f in FAMILIES)
        api.command(state.nft, ["-f", "-"], flush.encode("ascii"))
        j.cohort_empty(state.owner, api)
        state.verify(seal, state.read_pair())
        j.transition_locked(api, JOURNAL, closed, state.head, state.owner_hash, "QUIESCED")
        api.cas(STATUS, b"ACTIVE", b"WAITING")
        put(ROOT / receipt_name, {"from": api.sha(state.raw), "closing": api.document(closed),
                                  "after": api.sha(api.private(JOURNAL)), "bootId": boot_id()})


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
    return (marker["bootId"] == pre["bootId"] and marker["from"] == pre["digests"]["journal"]
            and closed(marker["closing"], "QUIESCING", pre["bootId"])
            and marker["after"] == result_sha)


def pre(case):
    command("systemctl", "mask", "--now", "nftables.service")
    stage(create_cohort())
    install_units()
    install_refresh_import()
    coordinator, owner = load_context()
    baseline = snapshot()
    details = {}
    if case in ("governed-stop", "active-reboot", "lease-ready-reset"):
        details["start"] = start(coordinator, owner)
        details["activeObservation"] = snapshot()
    if case == "governed-stop":
        stop(coordinator, "stop.json")
        details["stop"] = load(ROOT / "stop.json")
    after = snapshot()
    ready = case in ("lease-ready-reset", "active-reboot")
    case_ok = (running(after) and populated(after) and after["journal"]["state"] == "LEASE_READY"
               and after["supervisorState"] == "ACTIVE" and after["journal"]["leaseAuthorized"] is True
               and after["journal"]["startAuthorized"] is False) if ready else (
                   stopped(after) and empty(after) and closed(after["journal"], "QUIESCED", boot_id())
                   and after["supervisorState"] == "WAITING")
    if case == "governed-stop":
        active = details["activeObservation"]
        case_ok = (case_ok and running(active) and populated(active)
                   and stop_matches(details["stop"], active, after["digests"]["journal"])
                   and after["nft"] == baseline["nft"] and after["digests"]["seal"] == baseline["digests"]["seal"])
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
    from unittest.mock import patch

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
        marker = load(ROOT / "shutdown.json")
        details["shutdown"] = marker
        prior_ok = (stop_matches(marker, previous, archived)
                    and closed(prior, "QUIESCED", previous["bootId"]))
    else:
        prior_ok = (archived == previous["digests"]["journal"] and prior == previous["journal"]
                    and boot["digests"]["shutdown"] is None)
    checks["A3-VM-G3-RESIDUE"] = (
        prior_ok and boot["bootId"] != previous["bootId"] and claim["mode"] == "rebuild"
        and claim["previousSha256"] == archived and guard["instance"]["bootId"] == boot["bootId"]
        and closed(boot["journal"], "BLOCKED", boot["bootId"]) and empty(boot)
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
    if case == "revoked-head":
        planned = g3_reconcile.plan(POINTER, observe)
        original = head()
        with api.directory_lock(ROOT / "issuer"), api.lock(ROOT / "common.lock"):
            successor = publish_head(original["authorization"]["lease"], "STOP", original["sha256"])
        error = denied(lambda: g3_reconcile.apply(POINTER, planned["planSha256"], observe))
        current = head()
        after = snapshot()
        case_ok = (successor != original["sha256"] and current["supersedes"] == original["sha256"]
                   and current["decision"] == "STOP" and error == "G3_RECONCILE_OBSERVATION"
                   and denied(lambda: runtime.observe(owner, load(JOURNAL), coordinator, current)) == g.BINDING
                   and accepted_denials(direct_start_denials()) and stopped(after)
                   and after["digests"] == boot["digests"] and after["nft"] == boot["nft"])
        details.update(revokedHead=current, reconcileDenial=error)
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
        if case == "same-boot-replacement":
            denied_replacement, details["replacement"] = replacement(coordinator)
            case_ok = case_ok and denied_replacement
            after = snapshot()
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
    if phase == "supervisor-start":
        api.write_once(STATUS, b"WAITING")
        return
    if phase == "shutdown":
        if api.private(STATUS) == b"ACTIVE" and load(JOURNAL)["state"] == "LEASE_READY":
            stop(load_context()[0], "shutdown.json")
        return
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
