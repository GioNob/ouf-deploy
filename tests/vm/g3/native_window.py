"""Drive the sealed window on g2 through D-050 staging and issuer recovery."""
import base64
from contextlib import contextmanager
import json
import os
from shlex import quote
import signal
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import G2, G3, ROOT, boot_id, cohort, command, invocations, load, nft_states, sha, unit, versions
from migration_63l import POST, PRE, api, binary, bind, empty, require_check, setup_g2_boot
from delivery_check import exercise_delivery
from live_observer import KEY_REF, SCOPE, install_runtime, put, sign
from scenario import ADDRESS, create_cohort, install_boot_guard, ordinary_readiness, start_units
from signing import generate_key
from window_inputs import rebind
from window_start import DRIVER_BUDGET_SECONDS, smoke_endpoint

from tools.semantic_authority_mandates import mandates
from tools.semantic_g3_window import observations
from tools.semantic_g3_window import cli, driver as D
from tools.semantic_g3_window.controllers import Commands, RUN_DELIVERY, delivery_file
from tools.semantic_g3_window.host import ISSUED, KNOWN
from tools.semantic_lease_kernel_migration import native, transition_g3 as transition
from tools.semantic_provider_operation import authorization
from tools.semantic_provider_r3 import compose, install_common


CASE = "g3/window-native-stage"
SIGNED_CASE = "g3/window-native-signed"
REBOOT_CAS_CASE = "g3/window-reboot-post-cas"
SOURCE = ROOT / "source"
INSTALL = Path("/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1")
WRAPPER = Path("/usr/local/sbin/ouf-semantic-admitted-v2")
READERS = ROOT / "readers"
CHAIN = INSTALL / "authorization"
REGISTRY = INSTALL / "registry"
POINTER = Path(native.POINTER)
GUARD = Path(native.UNITS["guard"]).name
SUPERVISOR = install_common.UNIT
STATUS = INSTALL / "supervisor/state/status.json"
WINDOW = ROOT / "window.json"
SOCKET = "unix:///var/run/docker.sock"
RUNTIME = "ouf-semantic-admitted-v2"
STEPS = ("preflight", "delivery", "site", "site-approval", "nft-review", "stop", "stage")
KEY = ROOT / "key.pem"
SMOKE_ADDR = ("127.0.0.1", 8443)
DRIVER_TIMEOUT_SECONDS = DRIVER_BUDGET_SECONDS + 15


def emit_file(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    api.write_once(path, raw)


def baseline_sequence():
    # 25 is the first R3 composition that supports D-114.
    return 24 if (ROOT / "window-inputs").is_dir() else 1


def installed_code():
    number = baseline_sequence()
    return INSTALL if number == 1 else INSTALL / "versions" / str(number)


def return_supervisor_python(python, number):
    # Keep the generated unit and the sealed commands. Only its N+2 supervisor
    # entry point needs a fixture because the disposable cohort runs plain runc.
    code = INSTALL / "versions" / str(number)
    entry = code / "source/scripts/semantic-provider-lease-supervisor-v2.py"
    launcher = ROOT / "fixture-python3"
    interpreter = quote(python["path"])
    emit_file(launcher, (
        "#!/bin/sh\n"
        f'if [ "$#" -eq 7 ] && [ "$1 $2" = "-I -B" ] && [ "$3" = {quote(str(entry))} ] &&\n'
        '   [ "$4" = "--configuration" ] && [ "$6" = "--configuration-sha256" ]; then\n'
        f'    exec {interpreter} -I -B {quote(__file__)} return-supervisor "$5" "$7"\n'
        "fi\n"
        f'exec {interpreter} "$@"\n'
    ).encode())
    launcher.chmod(0o755)
    return bind(launcher)


def install_g2_r3(owner, owner_path, cids):
    openssl = {**binary("openssl"), "version": command("openssl", "version").split()[1]}
    python = binary("python3")
    placeholder = put(ROOT / "fixture.json", {"fixture": True})
    for path in (CHAIN, REGISTRY, ROOT / "ledger", STATUS.parent / "recovery"):
        path.mkdir(mode=0o700, parents=True)
    for cid in cids.values():
        slot = REGISTRY / cid
        (slot / "epochs").mkdir(mode=0o700, parents=True)
        api.write_once(slot / "operation.lock", b"")
    now = int(time.time())
    with TemporaryDirectory(dir=ROOT) as temp:
        key, public = generate_key(Path(temp), openssl)
        emit_file(KEY, key.read_bytes())
        approval_key, _ = generate_key(Path(temp), openssl, name="approval.pem")
        emit_file(ROOT / "approval.pem", approval_key.read_bytes())
        authority = put(ROOT / "authority.json", {
            "schema": "ouf.semantic-existing-installation-authority-bindings.v1",
            "policyBinding": placeholder,
            "authorities": {k: SCOPE[k] for k in ("installationRef", "entityRef")} |
                           dict.fromkeys(("intentIssuerRef", "approvalIssuerRef"), SCOPE["issuerRef"]),
            "keyRefs": {"installer": KEY_REF},
            "keyBindings": {"installer": bind(KEY), "approver": bind(ROOT / "approval.pem")}})
        anchor = put(ROOT / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
                     **{k: SCOPE[k] for k in ("installationRef", "entityRef")},
                     "basePolicy": placeholder, "authorityProfile": authority,
                     "keys": [{"keyRef": KEY_REF, "issuerRef": SCOPE["issuerRef"],
                               "roles": [authorization.ROLE], "publicKey": public.hex(), "state": "ACTIVE",
                               "notBefore": now - 60, "expiresAt": now + 1800}]})
        config = {**SCOPE, "anchorBinding": anchor, "mandateRoot": str(ROOT / "ledger"),
                  "opensslBinding": openssl}
        code = installed_code()
        supervisor_dir = code / "supervisor"
        supervisor_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        sup = put(supervisor_dir / "configuration.json", {"registryRoot": str(REGISTRY),
                  "authorizationRoot": str(CHAIN), "statusPath": str(STATUS),
                  "recoveryJournalRoot": str(STATUS.parent / "recovery"),
                  "coordinator": {"ownerConfiguration": bind(owner_path), "journalPath": owner["journalFile"],
                                  "commonLockPath": owner["commonLockFile"],
                                  "nftBinding": {"path": owner["nftPath"], "sha256": owner["nftSha256"]}}})
        if baseline_sequence() > 1:
            parents = {role: load(ROOT / "window-inputs" / role / "context")["bundleParent"] for role in cids}
        else:
            parents = None
        entry = code / "source/scripts/semantic-provider-lease-supervisor-v2.py"
        emit_file(entry, (f"import runpy, sys\nsys.argv = [{str(ROOT / 'native_window.py')!r}, 'supervise']\n"
                          "runpy.run_path(sys.argv[0], run_name='__main__')\n").encode())
        cfg = install_runtime(config, INSTALL, WRAPPER, cids, placeholder, sup, bind(entry),
                              code_root=code, bundle_parents=parents)
        digest = placeholder["sha256"]
        roles = {role: dict.fromkeys(("framePolicySha256", "admissionConfigurationSha256",
                                      "rootfsSealSha256", "transportSha256"), digest)
                 | {"containerId": cid, "imageManifestDigest": "sha256:" + digest,
                    "tableName": "vm_epoch_" + role} for role, cid in cids.items()}
        previous = None
        for number in range(1, baseline_sequence() + 1):
            payload = {"schema": authorization.SCHEMA, **SCOPE, "sequence": number, "issuedAt": now,
                       "decision": "OPERATE", "supersedes": previous, "runtimeConfigurationSha256": cfg["sha256"],
                       "acceptanceSha256": digest, "roles": roles,
                       "lease": {"ownerConfigurationSha256": bind(owner_path)["sha256"], "dnsProfileSha256": digest,
                                 "leaseStructureHash": owner["expectedStructureHash"]}}
            previous = sign({"opensslBinding": openssl}, key, payload, CHAIN)
    return cfg, python


def install_window(cfg, python, cids, docker):
    systemctl = binary("systemctl")
    claim = ROOT / "claims"
    claim.mkdir(mode=0o700)
    config = load(Path(cfg["path"]))
    number = baseline_sequence()
    if number == 1:
        scope = put(ROOT / "settings.json", {"anchorBinding": config["operation"]["anchorBinding"]})
        fixture = bind(ROOT / "fixture.json")
        files = dict.fromkeys(compose.DATA_INPUTS_V25, fixture)
        files["settings"] = scope
        sources = dict.fromkeys(compose.SOURCE_INPUTS_V25, fixture)
    else:
        directory = ROOT / "window-inputs"
        raw = {name: (directory / name).read_bytes() for name in compose.DATA_INPUTS_V25}
        settings = {k: config["operation"][k] for k in (*SCOPE, "anchorBinding", "mandateRoot")}
        settings.update(opensslBinding=config["opensslBinding"],
                        runtimeBinding={"path": config["runtimePath"], "sha256": config["runtimeSha256"]})
        commands = {name: binary(name) for name in ("ip", "mount", "nft", "nsenter", "umount", "unshare")}
        files = {}
        return_python = return_supervisor_python(python, number + 2)
        for name, value in rebind(raw, cids, settings, commands, return_python, docker).items():
            path = ROOT / "r3-inputs" / name
            emit_file(path, value)
            files[name] = bind(path)
        delivered = ROOT / "delivered" / (ROOT / "delivery-pin").read_text().strip()
        sources = {path: bind(delivered / path) for path in compose.SOURCE_INPUTS_V25}
    index = put(ROOT / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1",
                "files": files, "sources": sources})
    put(claim / "upgrade-claim.json", {"schema": "ouf.semantic-provider-r3-upgrade.v1", "versionAfter": number,
        "authorization": bind(CHAIN / f"{number}.json"), "installRoot": str(INSTALL),
        "configurationSha256": cfg["sha256"], "docker": {**docker, "socket": SOCKET}, "systemctl": systemctl,
        "inputHashes": {index["path"]: index["sha256"]}})
    put(ROOT / "sources.json", {"fixture": True})
    volatile = put(ROOT / "volatile.json", {"schema": "ouf.semantic-provider-b1-rootfs-evidence.v1",
        "status": "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED", "rule": "D-042",
        "engine": {"dockerSocket": SOCKET}, "sourceManifestSha256": sha(ROOT / "sources.json"),
        "roles": {role: {"containerId": cid} for role, cid in cids.items()}})
    autostart = put(ROOT / "autostart.json", {"schema": "ouf.semantic-provider-r3-autostart.v1",
        "installRoot": str(INSTALL), "dockerSocket": SOCKET, "bindings": {"docker": docker, "systemctl": systemctl},
        "volatileRestore": {"result": volatile["path"], "sha256": volatile["sha256"], "source": str(ROOT)}})
    now = int(time.time())
    claims = {"iss": "vm", "sub": "vm", "tenant_id": "vm", "ouf_actor_type": "HUMAN",
              "scope": "mcp.connect", "exp": now + 1200}
    segment = base64.urlsafe_b64encode(api.canonical(claims)).rstrip(b"=")
    credential = ROOT / "fixture-token"
    api.write_once(credential, b"e30." + segment + b".fixture")
    smoke = put(ROOT / "smoke.json", {"origin": f"https://{SMOKE_ADDR[0]}:{SMOKE_ADDR[1]}", "issuer": "vm",
        "subject": "vm", "tenant": "vm", "credentialFile": str(credential)})
    for name in ("r3_common.py", "r3-status.py", "r3-supervisor-journal.py"):
        emit_file(READERS / name, (SOURCE / "ops/vps/readers" / name).read_bytes())
    put(WINDOW, {"opensAt": now - 1, "closesAt": now + 1200, "checkout": str(ROOT / "delivery-checkout"),
        "commit": (ROOT / "delivery-pin").read_text().strip(), "python": python,
        "claimRoots": [str(claim)], "autostartConfig": autostart, "smoke": smoke,
        "baseline": put(ROOT / "baseline.json", {"sequence": number, "epochs": dict.fromkeys(cids, 1)}),
        "tickSeconds": 5, "renewalMarginSeconds": 7, "applyBudgetSeconds": 12,
        "paths": {"guardLock": str(ROOT / "common.lock"), "readers": str(READERS)}})


def install_units(python):
    dispatcher = ROOT / "dispatcher"
    guard = f"{python['path']} -I -B {dispatcher} --pointer {POINTER} --self-sha256 {sha(dispatcher)}"
    install_boot_guard(Path(native.UNITS["guard"]), Path(native.UNITS["docker"]), guard,
                       sandbox=f"ProtectSystem=strict\nPrivateTmp=yes\nReadWritePaths={ROOT}\n")
    code = installed_code()
    cfg = load(code / "runtime-configuration.json")
    sup = load(code / "supervisor/configuration.json")
    emit_file(install_common.UNIT_PATH, install_common.unit_bytes(INSTALL, cfg, sup, code))
    start_units(SUPERVISOR)


def status(state, epochs=None, *, sequence=None, reason=None):
    D.atomic(STATUS, {"schema": "ouf.semantic-provider-lease-supervisor-status.v1",
        "state": state, "reason": reason if reason is not None else "VM_COHORT_" + state,
        "authorizationSequence": sequence if sequence is not None else baseline_sequence(),
        "epochs": epochs or dict.fromkeys(("adapter", "southbound")),
        "activationsLastHour": int(state == "ACTIVE"), "renewals": 0, "updatedAt": int(time.time())})


def supervise_return(configuration, digest):
    number = baseline_sequence() + 2
    path = INSTALL / "versions" / str(number) / "supervisor/configuration.json"
    api.need(Path(configuration) == path, "VM_RETURN_SUPERVISOR_CONFIGURATION")
    api.need(api.document(api.private(path, digest))["statusPath"] == str(STATUS),
             "VM_RETURN_SUPERVISOR_STATUS_PATH")
    status("WAITING", sequence=number, reason="EPOCH_NOT_LIVE")
    while True:
        signal.pause()


def epoch_rows(rows, sequence, number):
    from tools.semantic_runtime_v52 import semantic_provider_docker_runtime_v52 as runtime

    code = INSTALL if sequence == 1 else INSTALL / "versions" / str(sequence)
    cfg_path = code / "runtime-configuration.json"
    cfg = load(cfg_path)
    _, epochs = runtime.operation_modules(cfg)
    for row in rows.values():
        slot = REGISTRY / row["id"]
        folder = slot / "epochs" / str(number)
        folder.mkdir(mode=0o700)
        digest = put(folder / "adapter.json", {"schema": epochs.JOURNAL_SCHEMA, "state": "STARTED",
            "containerId": row["id"], "epoch": number, "bootId": boot_id(),
            "authorizationSha256": sha(CHAIN / f"{sequence}.json"),
            "configurationHash": sha(cfg_path), "runtimeRoot": None,
            "bundleHash": None, "driverHash": None, "openedAt": int(time.time()), "failure": None,
            "generation": {"pid": row["pid"], "startTicks": epochs.start_ticks(row["pid"])}})
        current = {"epoch": number, "journalSha256": digest["sha256"]}
        if number == 1:
            put(slot / "current", current)
        else:
            D.atomic(slot / "current", current)


def populate(owner, docker):
    command(*docker, "start", *load(ROOT / "cids.json").values())
    rows = cohort()
    epoch_rows(rows, baseline_sequence(), 1)
    kernel = owner["kernel"]
    table = kernel["tableName"]
    members = [[ADDRESS] for _ in kernel["providerFlows"]]
    batch = "".join(f"add element {family} {table} provider_{i} {{ {ADDRESS} timeout {flow['leaseSeconds']}s }}\n"
                    for family in ("inet", "bridge") for i, flow in enumerate(kernel["providerFlows"]))
    journal = Path(owner["journalFile"])
    with api.lock(owner["commonLockFile"]):
        api.command(binary("nft"), ["-f", "-"], batch.encode())
        raw = api.private(journal)
        api.cas(journal, raw, api.canonical({**api.document(raw), "state": "LEASE_READY",
                                            "leaseAddresses": members, "leaseAuthorized": True}))
        status("ACTIVE", dict.fromkeys(rows, 1))


def publish_stop_epochs():
    # Guest runc supplies the Docker exit. The fixture emulates the runtime's
    # registry writes outside the supervisor's read-only /etc mount.
    while True:
        rows = cohort()
        if all(row["status"] == "exited" and row["pid"] == 0 for row in rows.values()):
            with install_common.operation_locks(INSTALL, [row["id"] for row in rows.values()]):
                for row in rows.values():
                    slot = REGISTRY / row["id"]
                    path = slot / "epochs/1/adapter.json"
                    raw = api.private(path)
                    current = slot / "current"
                    pointer = api.private(current)
                    epoch = api.document(raw)
                    api.need(epoch["state"] == "STARTED" and
                             api.document(pointer) == {"epoch": 1, "journalSha256": api.sha(raw)},
                             "VM_STOP_EPOCH_DRIFT")
                    terminal = api.canonical({**epoch, "state": "DELETED"})
                    api.cas(path, raw, terminal)
                    api.cas(current, pointer, api.canonical({"epoch": 1, "journalSha256": api.sha(terminal)}))
            return
        time.sleep(.15)


def apply_stop(digest):
    with subprocess.Popen([sys.executable, "-I", "-B", __file__, "stop-epochs"],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as publisher:
        try:
            result = driver("apply", "stop", "--plan-sha256", digest)
            api.need(publisher.wait(timeout=5) == 0, "VM_STOP_EPOCH_PUBLICATION")
            return result
        finally:
            if publisher.poll() is None:
                publisher.kill()


def supervise():
    # The supervisor fixture only publishes quiescence, as in the real unit.
    _, _, owner = observations.selected(POINTER)
    kernel = owner["kernel"]
    table = kernel["tableName"]
    journal = Path(owner["journalFile"])
    status("WAITING")
    (ROOT / "supervisor-ready").touch()
    while True:
        if load(journal)["state"] == "LEASE_READY":
            rows = cohort()
            if all(row["status"] == "exited" and row["pid"] == 0 for row in rows.values()):
                with api.lock(owner["commonLockFile"]):
                    rules = "".join(f"flush set {family} {table} provider_{i}\n"
                                    for family in ("inet", "bridge") for i in range(len(kernel["providerFlows"])))
                    api.command(binary("nft"), ["-f", "-"], rules.encode())
                    api.empty(api.tables(binary("nft"), table))
                    raw = api.private(journal)
                    api.cas(journal, raw, api.canonical({**api.document(raw), "state": "QUIESCED",
                                                        "leaseAddresses": [[] for _ in kernel["providerFlows"]], "leaseAuthorized": False}))
                    status("WAITING")
        time.sleep(.15)


def driver(*args, held=None, status_held=False, window=WINDOW, cert=None):
    pin = (ROOT / "delivery-pin").read_text().strip()
    script = ROOT / "delivered" / pin / "scripts/g3-window.py"
    command_line = [sys.executable, "-I", "-B", ROOT / "window_start.py", "driver"]
    env = None if cert is None else {**os.environ, "SSL_CERT_FILE": str(cert)}
    result = subprocess.run([*command_line, script, "--window", window, *args],
                            capture_output=True, env=env, timeout=DRIVER_TIMEOUT_SECONDS)
    row = api.document(result.stdout)
    expected = result.returncode == 0 and row["status"] != "HELD" if held is None else (
        result.returncode == 1 and row == {"status": "HELD", "missing": held})
    if status_held:
        expected = result.returncode == 1 and row["status"] == "HELD"
    api.need(expected, f"VM_DRIVER_{args}: {row.get('missing')}")
    return row


def expect_held(reason, operation, *args):
    try:
        operation(*args)
    except D.Held as error:
        api.need(str(error) == reason, f"VM_RECOVERY_{error}")
    else:
        raise AssertionError(reason)


@contextmanager
def native_driver():
    window_ref = bind(WINDOW)
    seal = window_ref["sha256"]
    root = ROOT / ("g3-" + seal)
    window = D.Window(load(WINDOW))
    window.verify_seal = lambda: api.private(WINDOW, seal)
    with cli.custody(ROOT) as fd:
        host = cli.Host(window, window_ref, root, Commands(window, fd))
        yield D.Driver(root, seal, window, host)


def delivery_and_baseline_checks():
    number = baseline_sequence()
    for sequence, epoch, denial in ((number + 1, 1, "BASELINE_SEQUENCE_CHANGED"),
                                    (number, 2, "BASELINE_EPOCH_CHANGED")):
        approved = put(ROOT / f"baseline-denied-{sequence}.json", {"sequence": sequence,
                        "epochs": dict.fromkeys(("adapter", "southbound"), epoch)})
        path = ROOT / f"window-denied-{sequence}.json"
        put(path, {**load(WINDOW), "baseline": approved})
        driver("plan", "preflight", held=denial, window=path)
    launcher = ROOT / "delivery-checkout/ops/vps/r3-g3-delivery.py"
    mode = launcher.stat().st_mode & 0o777
    launcher.chmod(mode | 0o020)
    try:
        driver("plan", "preflight", held="DELIVERY_TOOL_CUSTODY")
    finally:
        launcher.chmod(mode)
    with native_driver() as window_driver:
        path = ROOT / "fd-probe.py"
        emit_file(path, b"print(__file__)\n")
        with delivery_file(path, sha(path)) as fd:
            path.rename(ROOT / "fd-probe-original.py")
            emit_file(path, b"raise SystemExit(99)\n")
            out = window_driver.backend.commands.run([sys.executable, "-I", "-B", "-c", RUN_DELIVERY, fd, path],
                                                     pass_fds=(fd,))
        api.need(out.decode().strip() == str(path), "VM_LAUNCHER_DESCRIPTOR")


def stop_denial_check():
    with native_driver() as window_driver:
        state, host = window_driver.state, window_driver.backend
        stop = state["done"]["stop"]
        folder = Path(stop["receipt"]["path"]).parent
        plan = load(folder / "plan.json")
        live = host.live(state)
        api.need(host.recover_effect(state, plan, folder, live).kind == "done", "VM_STOP_NOT_RECOVERABLE")
        capture = folder / "call-fixture-io.json"
        api.write_once(capture, api.canonical({"status": "HELD", "reason": "OPERATION_IO_UNPROVEN"}) + b"\n")
        try:
            expect_held("OPERATION_IO_UNPROVEN", host.recover_effect, state, plan, folder, live)
        finally:
            capture.unlink()
            api.sync(folder)


def check_stop_binding(site_result, plan, docker, observed):
    site = D.read(site_result["site"])
    observer = D.read(site_result["observer"])
    args = plan["bindings"]
    api.need(all(row["docker"] == docker and row["dockerSocket"] == SOCKET for row in (site, observer))
             and (args["docker"], args["docker_sha256"], args["docker_socket"]) ==
             (docker["path"], docker["sha256"], SOCKET), "VM_STOP_DOCKER_BINDING")
    candidates = plan["observation"]["candidates"]
    api.need(set(candidates) == set(observed) and all(
        (row["cid"], row["docker"]["Pid"], row["docker"]["Runtime"]) ==
        (observed[role]["id"], observed[role]["pid"], RUNTIME) and observed[role]["runtime"] == RUNTIME
        for role, row in candidates.items()), "VM_STOP_DOCKER_OBSERVATION")
    return {**docker, "socket": SOCKET, "runtime": RUNTIME}


def interrupt_issue(digest, boundary):
    pin = (ROOT / "delivery-pin").read_text().strip()
    script = ROOT / "delivered" / pin / "scripts/g3-window.py"
    result = subprocess.run([sys.executable, "-I", "-B", ROOT / "issuer_cut.py", boundary, ROOT,
                             script, WINDOW, digest], timeout=60)
    api.need(result.returncode == -signal.SIGKILL, "VM_ISSUER_CUT_MISSED")


def before_reboot(signed):
    with native_driver() as window_driver:
        state, host = window_driver.state, window_driver.backend
        live = host.live(state)
        api.need(host.return_context(state, live)["leg"]["skip"] == [], "VM_RESTORE_REQUIRED")
        expect_held("RESTORE_RECEIPT_REQUIRED", host.return_context, state, {**live, "fence": None})
    if not signed:
        return None

    plan = driver("plan", "issue")
    digest = plan["planSha256"]
    folder = Path(plan["path"]).parent
    work = folder / "work"
    before = {p.name: sha(p) for p in sorted(CHAIN.iterdir())}
    interrupt_issue(digest, "claim")
    cut = load(ROOT / "issuer-claim-cut.json")
    api.need(cut == {"claim": bind(work / "issue-claim.json"), "chain": before}, "VM_ISSUER_CUT_CLAIM")
    # The detached real issuer still owns the driver flock until publication ends.
    deadline = time.monotonic() + 30
    while True:
        try:
            with cli.custody(ROOT):
                break
        except D.Held as error:
            api.need(str(error) == "WINDOW_INVOCATION_BUSY" and time.monotonic() < deadline,
                     "VM_ISSUER_CUT_TIMEOUT")
            time.sleep(.1)
    after = {p.name: sha(p) for p in sorted(CHAIN.iterdir())}
    number = baseline_sequence() + 1
    api.need(set(after) - set(before) == {f"{number}.json", f"{number}.signature.json"}
             and all(after[name] == value for name, value in before.items()), "VM_ISSUER_EMISSION_COUNT")
    api.need(load(work / "result.json")["status"] == ISSUED and
             (work / "prepared-signature.json").read_bytes() == (CHAIN / f"{number}.signature.json").read_bytes(),
             "VM_ISSUER_PUBLICATION")
    captures = list(folder.glob("call-*.json"))
    interrupt_issue(digest, "index")
    api.need((folder / "receipt.json").is_file() and "issue" not in load(folder.parent / "state.json")["done"],
             "VM_CUT_AFTER_ISSUE_RECEIPT")
    api.need(list(folder.glob("call-*.json")) == captures
             and {p.name: sha(p) for p in sorted(CHAIN.iterdir())} == after, "VM_ISSUER_REPLAY")
    return digest


def after_signed_reboot(digest, old_boot):
    state = driver("status")
    api.need(state["pending"] == "done" and "issue" not in state["evidence"], "VM_SIGNED_PENDING")
    row = driver("apply", "issue", "--plan-sha256", digest)
    api.need(row["status"] == ISSUED and row["result"]["live"]["bootId"] == old_boot, "VM_SIGNED_RECEIPT_REPLAY")
    state = driver("status")
    api.need(state["return"] == "signed" and state["evidence"]["issue"]["head"] == state["live"]["head"],
             "VM_ISSUE_NOT_RECORDED")
    route = driver("return", "plan")
    api.need(driver("return", "apply", "--plan-sha256", route["planSha256"])["status"] == "R2_SELECTED", "VM_D080")
    with native_driver() as window_driver:
        state, host = window_driver.state, window_driver.backend
        live = host.live(state)
        prior = {**state, "leg": {**state["leg"], "bootId": old_boot, "id": "previous-boot"}}
        api.need(host.return_context(prior, live)["status"] == "R2_SELECTED", "VM_ROLLOVER_EXPECTED")
        orphan = window_driver.root / "d050-previous-boot"
        expect_held("RETURN_PREVIOUS_D050_UNPROVEN", host.return_context, prior,
                    {**live, "fence": {"claim": str(orphan)}})
        orphan.mkdir(mode=0o700)
        expect_held("RETURN_PREVIOUS_D050_UNPROVEN", host.return_context, prior, live)


def run_step(step, expected, **options):
    plan = driver("plan", step, **options)
    result = driver("apply", step, "--plan-sha256", plan["planSha256"], **options)
    api.need(result["status"] == expected, f"VM_{step.upper()}_RESULT")
    api.need(driver("apply", step, "--plan-sha256", plan["planSha256"])["status"] == "ALREADY_RECORDED",
             f"VM_{step.upper()}_REPLAY")
    return result["result"]


def fixture_start_readback(before):
    number = before["authorization"]["sequence"]
    candidates = before["candidates"]
    rows = cohort()
    api.need(number == baseline_sequence() + 2 and rows.keys() == candidates.keys()
             and all(row["id"] == candidates[role]["cid"] and row["running"]
                     and row["status"] == "running" and row["pid"] > 1 and row["restart"] == "no"
                     and candidates[role]["epoch"]["epoch"] == 1
                     and candidates[role]["epoch"]["state"] == "DELETED"
                     for role, row in rows.items()), "VM_GOVERNED_START_COHORT")
    _, receipt, owner = observations.selected(POINTER)
    journal = Path(owner["journalFile"])
    payload = api.document(api.private(CHAIN / f"{number}.json", before["authorization"]["sha256"]))
    with install_common.operation_locks(INSTALL, sorted(row["id"] for row in rows.values())), \
            api.lock(owner["commonLockFile"]):
        state = api.private(journal)
        decoded = api.document(state)
        supervisor = load(STATUS)
        api.need(receipt["generation"] == before["leaseKernel"]["generation"] == 2
                 and decoded["state"] == "QUIESCED" and decoded["leaseAuthorized"] is False
                 and not transition.fence_path(POINTER).exists(), "VM_START_FINALIZE_REQUIRED")
        api.need(supervisor["state"] == "WAITING" and supervisor["reason"] == "EPOCH_NOT_LIVE"
                 and supervisor["authorizationSequence"] == number
                 and supervisor["epochs"] == dict.fromkeys(rows), "VM_START_SUPERVISOR_WAITING")
        epoch_rows(rows, number, 2)
        kernel = owner["kernel"]
        batch = "".join(f"add table {family} {r['tableName']}\n"
                        for family in ("inet", "bridge") for r in payload["roles"].values())
        batch += "".join(f"add element {family} {kernel['tableName']} provider_{i} "
                         f"{{ {ADDRESS} timeout {flow['leaseSeconds']}s }}\n"
                         for family in ("inet", "bridge") for i, flow in enumerate(kernel["providerFlows"]))
        api.command(binary("nft"), ["-f", "-",], batch.encode())
        api.cas(journal, state, api.canonical({**decoded, "state": "LEASE_READY", "leaseAuthorized": True,
                                              "leaseAddresses": [[ADDRESS] for _ in kernel["providerFlows"]]}))
        D.atomic(STATUS, {**supervisor, "state": "ACTIVE", "reason": "VM_COHORT_ACTIVE",
                          "epochs": dict.fromkeys(rows, 2), "activationsLastHour": 1,
                          "semanticEpoch": api.digest(rows), "updatedAt": int(time.time())})


def start_and_smoke(number, head, pointer):
    start = run_step("start", "SEMANTIC_PROVIDER_R3_STARTED")
    native = load(Path(start["native"]["path"]))
    api.need(native["dockerStartRequests"] == 2 and start["head"] == head
             and start["sequence"] == number and start["epochs"] == dict.fromkeys(("adapter", "southbound"), 2),
             "VM_N_PLUS_TWO_GOVERNED_START")
    pin = (ROOT / "delivery-pin").read_text().strip()
    checkout = ROOT / "delivery-checkout"
    known = {label: json.loads(command("git", "-C", checkout, "show", f"{pin}:{path}"))
             for label, path in KNOWN.items()}
    semantic, = [row for row in known["semantic"]["calls"] if row["tool"] == "semantic.get"]

    def check_live():
        api.need(sha(CHAIN / f"{number}.json") == head and sha(POINTER) == pointer
                 and all(row["running"] for row in cohort().values())
                 and install_common.wrapper_code_root(INSTALL, WRAPPER.read_bytes()) ==
                 INSTALL / "versions" / str(number), "VM_SMOKE_N_PLUS_TWO_LIVE")

    cert, key = ROOT / "smoke-cert.pem", ROOT / "smoke-key.pem"
    command("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", key, "-out", cert)
    token = (ROOT / "fixture-token").read_text().strip()
    with smoke_endpoint(SMOKE_ADDR, cert, key, token, semantic, known["objects"]["theaters"], check_live) as calls:
        smoke = run_step("smoke", "APPLICATION_PASS", cert=cert)
        api.need(calls == ["ouf.system.status", "semantic.get", "urban.object.search"], "VM_SMOKE_CALLS")
    complete = driver("status")
    api.need(complete["status"] == "COMPLETE" and complete["live"]["head"] == head
             and complete["live"]["pointer"] == pointer and complete["live"]["generation"] == 2
             and complete["live"]["running"] and complete["live"]["fence"] is None,
             "VM_N_PLUS_TWO_FUNCTIONAL")
    app = load(Path(smoke["application"]["path"]))
    evidence = {"head": head, "sequence": number, "bootId": app["bootId"],
                "start": start["status"], "dockerStartRequests": native["dockerStartRequests"],
                "epochs": start["epochs"], "smoke": app["status"], "mcp": app["mcp"],
                "semanticRevision": app["semanticRevision"], "objectCount": app["objectCount"]}
    return start, smoke, evidence


def complete_return(flow_count):
    before = snapshot()
    stage = run_step("stage", "LEASE_KERNEL_G2_RETURN_STAGED")
    issue = run_step("issue", ISSUED)
    cas = run_step("cas", "LEASE_KERNEL_G2_RETURN_SELECTED")
    fence = sha(transition.fence_path(POINTER))
    api.need(fence is not None, "VM_FENCE_AFTER_REVERSE_CAS")
    upgrade = run_step("upgrade", "SEMANTIC_PROVIDER_R3_UPGRADED_WAITING")
    api.need(sha(transition.fence_path(POINTER)) == fence, "VM_FENCE_AFTER_UPGRADE")
    final = run_step("finalize", "LEASE_KERNEL_G2_RETURNED")
    after = snapshot()
    number = baseline_sequence() + 2
    new_files = {f"{number}.json", f"{number}.signature.json"}
    payload = load(CHAIN / f"{number}.json")
    state = driver("status")
    live = state["live"]
    _, receipt, owner = observations.selected(POINTER)
    api.need(set(after["chain"]) == set(before["chain"]) | new_files and
             all(after["chain"][name] == digest for name, digest in before["chain"].items())
             and payload["supersedes"] == before["chain"][f"{number - 1}.json"]
             and issue["head"] == cas["head"] == final["head"] == live["head"] == after["chain"][f"{number}.json"]
             and live["sequence"] == number and live["generation"] == live["signedGeneration"] == 2
             and live["pointer"] == final["pointer"] == cas["pointer"] == after["pointer"]
             and authorization.lease_generation(payload["lease"]) == 2
             and payload["lease"]["ownerConfigurationSha256"] == live["owner"] == receipt["configurationHash"]
             and payload["lease"]["leaseStructureHash"] == owner["expectedStructureHash"]
             == api.digest(api.structure(api.tables(binary("nft"), G2)))
             and live["wrapper"] == upgrade["live"]["wrapper"]
             and install_common.wrapper_code_root(INSTALL, WRAPPER.read_bytes()) == INSTALL / "versions" / str(number)
             and state["next"] == "start" and after["fence"] is None
             and after["cohort"] == before["cohort"] and after["supervisorState"] == "WAITING"
             and after["journal"]["state"] == "QUIESCED" and not after["journal"]["leaseAuthorized"]
             and not after["journal"]["startAuthorized"]
             and empty(after["nftPairs"][G2], provider_flow_count=flow_count)
             and after["nftPairs"][G3] == {}, "VM_N_PLUS_TWO_SELECTION")
    start, smoke, evidence = start_and_smoke(number, live["head"], live["pointer"])
    receipts = {step: result["receipt"] for step, result in
                (("stage", stage), ("issue", issue), ("cas", cas), ("upgrade", upgrade), ("finalize", final),
                 ("start", start), ("smoke", smoke))}
    return {"receipts": receipts, "functional": evidence}


def snapshot():
    pointer, receipt, owner = observations.selected(POINTER)
    fence = transition.fence_path(POINTER)
    staged = sha(Path(load(fence)["claim"]) / "staged.json") if fence.is_file() else None
    cids = load(ROOT / "cids.json")
    epochs = {role: {str(p.relative_to(REGISTRY / cid)): sha(p)
                     for p in (REGISTRY / cid).rglob("*.json")}
              for role, cid in cids.items()}
    return {"bootId": boot_id(), "selected": receipt["generation"], "pointer": api.digest(pointer), "staged": staged,
            "receipt": pointer["receiptHash"], "wrapper": sha(WRAPPER), "epochs": epochs,
            "chain": {p.name: sha(p) for p in sorted(CHAIN.iterdir())}, "fence": sha(fence),
            "cohort": cohort(), "nftPairs": nft_states(G2, G3), "journal": load(Path(owner["journalFile"])),
            "docker": unit("docker.service"), "guard": unit(GUARD), "supervisor": unit(SUPERVISOR),
            "invocations": {"guard": invocations(GUARD), "docker": invocations("docker.service")},
            "supervisorState": load(STATUS)["state"]}


def pre(record):
    details = record["details"]
    details["sourceDelivery"] = exercise_delivery(ROOT)
    command("systemctl", "mask", "--now", "nftables.service")
    docker = binary("docker")
    docker_cli = (docker["path"], "--host", SOCKET)
    # Register guest runc under the admitted name. Epoch and lease readback
    # comes from the guest fixture while the sealed operate checks the real CIDs.
    cgroups = create_cohort(runtime_name=RUNTIME, runtime_path=binary("runc")["path"], docker=docker_cli)
    POINTER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    kernel = dns = retained = None
    if baseline_sequence() > 1:
        original = load(ROOT / "window-inputs/coordinator")
        kernel = {**original["kernel"], "tableName": G2}
        dns = {**original["dns"], "resolvers": ["127.0.0.1"]}
        retained = ROOT / "window-g2-sources"
    owner, path, _ = setup_g2_boot(ROOT / "generations/g2", POINTER, complete=True,
                                  kernel=kernel, dns=dns, retained=retained)
    # D-050 changes the table generation and preserves the provider flows.
    flow_count = details["providerFlowCount"] = len(owner["kernel"]["providerFlows"])
    cids = load(ROOT / "cids.json")
    cfg, python = install_g2_r3(owner, path, cids)
    install_window(cfg, python, cids, docker)
    install_units(python)
    deadline = time.monotonic() + 10
    while not (ROOT / "supervisor-ready").exists():
        api.need(time.monotonic() < deadline, "VM_SUPERVISOR_NOT_READY")
        time.sleep(.1)
    populate(owner, docker_cli)
    delivery_and_baseline_checks()
    baseline = details["baseline"] = snapshot()
    require_check(record, PRE[0], baseline["selected"] == 2 and baseline["journal"]["leaseAuthorized"]
                  and baseline["invocations"] == {"guard": 1, "docker": 1}
                  and baseline["supervisorState"] == "ACTIVE"
                  and all(row["running"] for row in baseline["cohort"].values()))
    results = details["steps"] = {}
    for step in STEPS:
        plan = driver("plan", step)
        if step == "nft-review":
            listings = plan["plan"]["controller"]["listings"]
            api.need(all(ADDRESS in json.dumps(pair) for pair in listings.values()), "VM_NFT_REVIEW_ADDRESS")
        if step == "stop":
            details["dockerBinding"] = check_stop_binding(results["site"], plan["plan"]["controller"]["proposal"],
                                                          docker, baseline["cohort"])
            results[step] = apply_stop(plan["planSha256"])["result"]
            stop_denial_check()
        else:
            results[step] = driver("apply", step, "--plan-sha256", plan["planSha256"])["result"]
    delivered = load(Path(results["delivery"]["delivery"]["path"]))
    manifest = details["sourceDelivery"]
    api.need(delivered["deliveryManifest"]["sha256"] == manifest["manifestSha256"], "VM_ARTIFACT_MISMATCH")
    site = load(Path(results["site"]["site"]["path"]))
    profile = load(Path(site["g3Profile"]["path"]))
    stop = load(Path(results["stop"]["native"]["path"]))
    state = driver("status")
    observed = record["observation"] = snapshot()
    require_check(record, PRE[1], profile["cohortCgroups"] == cgroups and stop["dockerStopRequests"] == 2
                  and state["next"] == "issue" and observed["fence"] and observed["selected"] == 2
                  and observed["staged"] == results["stage"]["native"]["sha256"]
                  and observed["chain"] == baseline["chain"] and observed["pointer"] == baseline["pointer"]
                  and observed["journal"]["state"] == "QUIESCED" and observed["supervisorState"] == "WAITING"
                  and all(row["pid"] == 0 for row in observed["cohort"].values())
                  and all(empty(observed["nftPairs"][table], provider_flow_count=flow_count)
                          for table in (G2, G3)))
    if record["scenario"] == REBOOT_CAS_CASE:
        issue = run_step("issue", ISSUED)
        cas = run_step("cas", "LEASE_KERNEL_G3_SELECTED")
        details["casApproval"] = cas["approval"]
        state = driver("status")
        api.need(state["next"] == "upgrade" and state["live"]["head"] == cas["head"] == issue["head"]
                 and state["live"]["sequence"] == baseline_sequence() + 1 and state["live"]["generation"] == 3
                 and state["live"]["wrapper"] == baseline["wrapper"] and state["live"]["fence"]
                 and state["live"]["stopped"], "VM_CUT_AFTER_CAS_BEFORE_UPGRADE")
    else:
        details["issueApproval"] = before_reboot(record["scenario"] == SIGNED_CASE)
    record["observation"] = snapshot()


def post(record):
    previous = api.document(sys.stdin.buffer.read())
    before = previous["observation"]
    flow_count = previous["details"]["providerFlowCount"]
    boot = record["bootObservation"] = snapshot()
    after_cas = record["scenario"] == REBOOT_CAS_CASE
    expected_journal = {**before["journal"], "state": "BLOCKED"}
    if after_cas:
        expected_journal["bootId"] = boot["bootId"]
    require_check(record, POST[0], boot["bootId"] != before["bootId"]
                  and boot["selected"] == before["selected"] == (3 if after_cas else 2)
                  and all(boot[k] == before[k] for k in
                          ("pointer", "receipt", "chain", "fence", "staged", "wrapper", "epochs"))
                  and boot["journal"] == expected_journal
                  and empty(boot["nftPairs"][G3 if after_cas else G2], provider_flow_count=flow_count)
                  and boot["nftPairs"][G2 if after_cas else G3] == {})
    record["details"]["ordinaryReadiness"] = ordinary_readiness()
    require_check(record, POST[1], boot["invocations"] == {"guard": 1, "docker": 1}
                  and all(boot[k]["ActiveState"] == "active" for k in ("guard", "docker", "supervisor"))
                  and record["details"]["ordinaryReadiness"] == "ready")
    require_check(record, POST[2], boot["cohort"] == before["cohort"]
                  and all(row["pid"] == 0 for row in boot["cohort"].values())
                  and not boot["journal"]["leaseAuthorized"] and not boot["journal"]["startAuthorized"])
    if record["scenario"] in (SIGNED_CASE, REBOOT_CAS_CASE):
        if after_cas:
            custody = next(ROOT.glob("g3-*/state.json")).parent
            tree = lambda: {str(p.relative_to(custody)): sha(p) for p in custody.rglob("*") if p.is_file()}
            retained = tree()
            state = driver("status", status_held=True)
            api.need(state["next"] == "return" and state["return"] == "cas-reboot"
                     and state["missing"] == "FORWARD_POST_CAS_REBOOT", "VM_REBOOT_R2_ONLY")
            denial = driver("plan", "upgrade", held="FORWARD_POST_CAS_REBOOT")
            retry = driver("apply", "cas", "--plan-sha256", previous["details"]["casApproval"],
                           held="FORWARD_POST_CAS_REBOOT")
            api.need(snapshot() == boot and tree() == retained, "VM_REBOOT_FORWARD_SIDE_EFFECT")
            route = driver("return", "plan")
            selected = driver("return", "apply", "--plan-sha256", route["planSha256"])
            api.need(selected["status"] == "R2_SELECTED" and selected["result"]["guard"]["bootId"] == boot["bootId"],
                     "VM_REBOOT_R2_GUARD")
            record["details"]["forwardHeld"] = {"upgrade": denial, "cas": retry}
            record["details"]["return"] = selected["result"]["receipt"]
        else:
            after_signed_reboot(previous["details"]["issueApproval"], before["bootId"])
        api.need(snapshot() == boot and driver("status")["next"] == "stage", "VM_SIGNED_REPLAY_CHANGED_HOST")
        record["details"]["reverse"] = complete_return(flow_count)
        record["observation"] = snapshot()
        require_check(record, POST[3], driver("status")["status"] == "COMPLETE")
        return
    state = driver("status")
    record["details"]["next"] = state["next"]
    record["details"]["afterReset"] = driver("plan", "issue", held="FORWARD_BOOT_CHANGED")
    record["observation"] = snapshot()
    require_check(record, POST[3], state["next"] == "issue" and state["live"]["stopped"]
                  and state["live"]["fence"] is not None and record["observation"] == boot)


if __name__ == "__main__":
    os.umask(0o077)
    phase = sys.argv[1]
    if phase == "supervise":
        supervise()
    elif phase == "return-supervisor":
        supervise_return(*sys.argv[2:])
    elif phase == "stop-epochs":
        publish_stop_epochs()
    elif phase == "start-readback":
        try:
            fixture_start_readback(api.document(sys.stdin.buffer.read()))
        except Exception as error:
            print(D.reason(error))
            raise SystemExit(1)
    elif phase == "observe":
        print(json.dumps(snapshot()))
    else:
        checks, exercise = {"pre": (PRE, pre), "post": (POST, post)}[phase]
        case = "g3/" + sys.argv[2] if len(sys.argv) > 2 else CASE
        record = {"scenario": case, "phase": phase, "bootId": boot_id(), "versions": versions(),
                  "checks": dict.fromkeys(checks, False), "details": {}}
        try:
            exercise(record)
        except Exception as error:
            record["error"] = {"type": type(error).__name__, "message": str(error)}
            raise
        finally:
            print(json.dumps(record))
