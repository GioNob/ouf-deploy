"""Drive the sealed window on g2 through D-050 staging and issuer recovery."""
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import G2, G3, ROOT, boot_id, cohort, command, invocations, load, nft_states, sha, unit, versions
from migration_63l import POST, PRE, api, binary, bind, empty, require_check, setup_g2_boot
from delivery_check import exercise_delivery
from live_observer import KEY_REF, SCOPE, install_runtime, put, sign
from scenario import ADDRESS, create_cohort, ordinary_readiness
from signing import generate_key

from tools.semantic_authority_mandates import mandates
from tools.semantic_g3_window import observations
from tools.semantic_g3_window import cli, driver as D
from tools.semantic_g3_window.controllers import Commands, RUN_DELIVERY, delivery_file, plan_body
from tools.semantic_g3_window.host import ISSUED
from tools.semantic_lease_kernel_migration import native, transition_g3 as transition
from tools.semantic_provider_operation import authorization
from tools.semantic_provider_r3 import compose, install_common


CASE = "g3/window-native-stage"
SIGNED_CASE = "g3/window-native-signed"
SOURCE = ROOT / "source"
INSTALL = Path("/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1")
WRAPPER = Path("/usr/local/sbin/ouf-semantic-admitted-v2")
READERS = ROOT / "readers"
CHAIN = INSTALL / "authorization"
REGISTRY = INSTALL / "registry"
POINTER = Path(native.POINTER)
GUARD = Path(native.UNITS["guard"]).name
SUPERVISOR = install_common.UNIT
STATUS = ROOT / "supervisor-status.json"
WINDOW = ROOT / "window.json"
SOCKET = "unix:///var/run/docker.sock"
STEPS = ("preflight", "delivery", "site", "site-approval", "nft-review", "stop", "stage")
KEY = ROOT / "key.pem"


def emit_file(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    api.write_once(path, raw)


def install_g2_r3(owner, owner_path, cids):
    openssl = {**binary("openssl"), "version": command("openssl", "version").split()[1]}
    python = binary("python3")
    placeholder = put(ROOT / "fixture.json", {"fixture": True})
    for path in (CHAIN, REGISTRY, ROOT / "ledger"):
        path.mkdir(mode=0o700, parents=True)
    for cid in cids.values():
        slot = REGISTRY / cid
        (slot / "epochs").mkdir(mode=0o700, parents=True)
        api.write_once(slot / "operation.lock", b"")
    now = int(time.time())
    with TemporaryDirectory(dir=ROOT) as temp:
        key, public = generate_key(Path(temp), openssl)
        emit_file(KEY, key.read_bytes())
        authority = put(ROOT / "authority.json", {"keyBindings": {"installer": bind(KEY),
                         "approver": {"path": str(ROOT / "approval.pem"), "sha256": placeholder["sha256"]}}})
        anchor = put(ROOT / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
                     **{k: SCOPE[k] for k in ("installationRef", "entityRef")},
                     "basePolicy": placeholder, "authorityProfile": authority,
                     "keys": [{"keyRef": KEY_REF, "issuerRef": SCOPE["issuerRef"],
                               "roles": [authorization.ROLE], "publicKey": public.hex(), "state": "ACTIVE",
                               "notBefore": now - 60, "expiresAt": now + 1800}]})
        config = {**SCOPE, "anchorBinding": anchor, "mandateRoot": str(ROOT / "ledger"),
                  "opensslBinding": openssl}
        sup = put(INSTALL / "supervisor.json", {"registryRoot": str(REGISTRY), "authorizationRoot": str(CHAIN),
                  "statusPath": str(STATUS), "coordinator": {"ownerConfiguration": bind(owner_path),
                  "journalPath": owner["journalFile"], "commonLockPath": owner["commonLockFile"]}})
        entry = bind(ROOT / "native_window.py")
        cfg = install_runtime(config, INSTALL, WRAPPER, cids, placeholder, sup, entry)
        digest = placeholder["sha256"]
        roles = {role: dict.fromkeys(("framePolicySha256", "admissionConfigurationSha256",
                                      "rootfsSealSha256", "transportSha256"), digest)
                 | {"containerId": cid, "imageManifestDigest": "sha256:" + digest,
                    "tableName": "vm_epoch_" + role} for role, cid in cids.items()}
        payload = {"schema": authorization.SCHEMA, **SCOPE, "sequence": 1, "issuedAt": now,
                   "decision": "OPERATE", "supersedes": None, "runtimeConfigurationSha256": cfg["sha256"],
                   "acceptanceSha256": digest, "roles": roles,
                   "lease": {"ownerConfigurationSha256": bind(owner_path)["sha256"], "dnsProfileSha256": digest,
                             "leaseStructureHash": owner["expectedStructureHash"]}}
        sign({"opensslBinding": openssl}, key, payload, CHAIN)
    return cfg, python


def install_window(cfg, python, cids):
    docker, systemctl = binary("docker"), binary("systemctl")
    claim = ROOT / "claims"
    claim.mkdir(mode=0o700)
    config = load(Path(cfg["path"]))
    scope = put(ROOT / "settings.json", {"anchorBinding": config["operation"]["anchorBinding"]})
    fixture = bind(ROOT / "fixture.json")
    files = dict.fromkeys(compose.DATA_INPUTS_V25, fixture)
    files["settings"] = scope
    index = put(ROOT / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1",
                "files": files, "sources": dict.fromkeys(compose.SOURCE_INPUTS_V25, fixture)})
    put(claim / "upgrade-claim.json", {"schema": "ouf.semantic-provider-r3-upgrade.v1", "versionAfter": 1,
        "authorization": bind(CHAIN / "1.json"), "installRoot": str(INSTALL), "configurationSha256": cfg["sha256"],
        "docker": {**docker, "socket": SOCKET}, "systemctl": systemctl,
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
    smoke = put(ROOT / "smoke.json", {"origin": "https://127.0.0.1", "issuer": "vm",
        "subject": "vm", "tenant": "vm", "credentialFile": str(credential)})
    for name in ("r3_common.py", "r3-status.py", "r3-supervisor-journal.py"):
        emit_file(READERS / name, (SOURCE / "ops/vps/readers" / name).read_bytes())
    put(WINDOW, {"opensAt": now - 1, "closesAt": now + 1200, "checkout": str(ROOT / "delivery-checkout"),
        "commit": (ROOT / "delivery-pin").read_text().strip(), "python": python,
        "claimRoots": [str(claim)], "autostartConfig": autostart, "smoke": smoke,
        "baseline": put(ROOT / "baseline.json", {"sequence": 1, "epochs": dict.fromkeys(cids, 1)}),
        "tickSeconds": 5, "renewalMarginSeconds": 7, "applyBudgetSeconds": 12,
        "paths": {"guardLock": str(ROOT / "common.lock"), "readers": str(READERS)}})


def install_units(python):
    dispatcher = ROOT / "dispatcher"
    guard = f"{python['path']} -I -B {dispatcher} --pointer {POINTER} --self-sha256 {sha(dispatcher)}"
    emit_file(Path(native.UNITS["guard"]), (
        f"[Unit]\nBefore=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        f"ProtectSystem=strict\nReadWritePaths={ROOT}\nExecStart={guard}\n").encode())
    emit_file(Path(native.UNITS["docker"]), (
        f"[Unit]\nRequires={GUARD}\nAfter={GUARD}\n[Service]\nExecStartPre={guard}\n").encode())
    emit_file(install_common.UNIT_PATH, (
        f"[Unit]\nRequires=docker.service\nAfter=docker.service\n[Service]\n"
        f"ExecStart={python['path']} -I -B {ROOT}/native_window.py supervise\n"
        "[Install]\nWantedBy=multi-user.target\n").encode())
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "docker.service", SUPERVISOR)
    command("systemctl", "restart", "docker.service")
    command("systemctl", "start", SUPERVISOR)


def status(state, epochs=None):
    D.atomic(STATUS, {"schema": "ouf.semantic-provider-lease-supervisor-status.v1",
        "state": state, "reason": "VM_COHORT_" + state, "authorizationSequence": 1,
        "epochs": epochs or dict.fromkeys(("adapter", "southbound")),
        "activationsLastHour": int(state == "ACTIVE"), "updatedAt": int(time.time())})


def epoch_rows(rows):
    from tools.semantic_runtime_v52 import semantic_provider_docker_runtime_v52 as runtime

    cfg = load(INSTALL / "runtime-configuration.json")
    _, epochs = runtime.operation_modules(cfg)
    for row in rows.values():
        slot = REGISTRY / row["id"]
        folder = slot / "epochs/1"
        folder.mkdir(mode=0o700)
        digest = put(folder / "adapter.json", {"schema": epochs.JOURNAL_SCHEMA, "state": "STARTED",
            "containerId": row["id"], "epoch": 1, "bootId": boot_id(), "authorizationSha256": sha(CHAIN / "1.json"),
            "configurationHash": sha(INSTALL / "runtime-configuration.json"), "runtimeRoot": None,
            "bundleHash": None, "driverHash": None, "openedAt": int(time.time()), "failure": None,
            "generation": {"pid": row["pid"], "startTicks": epochs.start_ticks(row["pid"])}})
        put(slot / "current", {"epoch": 1, "journalSha256": digest})


def populate(owner):
    command("docker", "start", *load(ROOT / "cids.json").values())
    rows = cohort()
    epoch_rows(rows)
    table = owner["kernel"]["tableName"]
    batch = "".join(f"add element {family} {table} provider_0 {{ {ADDRESS} timeout 120s }}\n"
                    for family in ("inet", "bridge"))
    journal = Path(owner["journalFile"])
    with api.lock(owner["commonLockFile"]):
        api.command(binary("nft"), ["-f", "-"], batch.encode())
        raw = api.private(journal)
        api.cas(journal, raw, api.canonical({**api.document(raw), "state": "LEASE_READY",
                                            "leaseAddresses": [[ADDRESS]], "leaseAuthorized": True}))
        status("ACTIVE", dict.fromkeys(rows, 1))


def supervise():
    # The disposable runtime fixture supplies epoch and quiescence readback.
    # The Docker stop requests come from the sealed operate controller.
    _, _, owner = observations.selected(POINTER)
    journal = Path(owner["journalFile"])
    status("WAITING")
    (ROOT / "supervisor-ready").touch()
    while True:
        if load(journal)["state"] == "LEASE_READY":
            rows = cohort()
            if all(row["status"] == "exited" and row["pid"] == 0 for row in rows.values()):
                for row in rows.values():
                    slot = REGISTRY / row["id"]
                    path = slot / "epochs/1/adapter.json"
                    raw = api.private(path)
                    terminal = api.canonical({**api.document(raw), "state": "DELETED"})
                    api.cas(path, raw, terminal)
                    current = slot / "current"
                    api.cas(current, api.private(current),
                            api.canonical({"epoch": 1, "journalSha256": api.sha(terminal)}))
                with api.lock(owner["commonLockFile"]):
                    rules = "".join(f"flush set {family} {G2} provider_0\n" for family in ("inet", "bridge"))
                    api.command(binary("nft"), ["-f", "-"], rules.encode())
                    api.empty(api.tables(binary("nft"), G2))
                    raw = api.private(journal)
                    api.cas(journal, raw, api.canonical({**api.document(raw), "state": "QUIESCED",
                                                        "leaseAddresses": [[]], "leaseAuthorized": False}))
                    status("WAITING")
        time.sleep(.15)


def driver(*args, held=None, window=WINDOW):
    pin = (ROOT / "delivery-pin").read_text().strip()
    script = ROOT / "delivered" / pin / "scripts/g3-window.py"
    result = subprocess.run([sys.executable, "-I", "-B", script, "--window", window, *args],
                            capture_output=True, timeout=60)
    row = api.document(result.stdout)
    expected = result.returncode == 0 and row["status"] != "HELD" if held is None else (
        result.returncode == 1 and row == {"status": "HELD", "missing": held})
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
    for sequence, epoch, denial in ((2, 1, "BASELINE_SEQUENCE_CHANGED"), (1, 2, "BASELINE_EPOCH_CHANGED")):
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


def publish_issuer_fixture(host, state, pending, folder):
    claim = plan_body("issue", pending["controller"]["proposal"])
    payload = claim["payload"]
    number = payload["sequence"]
    work = folder / "work"
    with TemporaryDirectory(dir=ROOT) as temp:
        output = Path(temp)
        # Use the same ephemeral key and authentic chain reader as the baseline.
        sign(host.config(state), KEY, payload, output)
        sig = (output / f"{number}.signature.json").read_bytes()
        api.write_once(work / "prepared-signature.json", sig)
        api.write_once(CHAIN / f"{number}.json", (output / f"{number}.json").read_bytes())
        api.write_once(CHAIN / f"{number}.signature.json", sig)
    put(work / "result.json", {"schema": claim["schema"], "status": ISSUED,
        "planSha256": api.digest(claim), "sequence": number, "payloadSha256": claim["payloadSha256"],
        "authorizationRoot": str(CHAIN), "decision": "OPERATE"})


def before_reboot(signed):
    with native_driver() as window_driver:
        state, host = window_driver.state, window_driver.backend
        live = host.live(state)
        api.need(host.return_context(state, live)["leg"]["skip"] == [], "VM_RESTORE_REQUIRED")
        expect_held("RESTORE_RECEIPT_REQUIRED", host.return_context, state, {**live, "fence": None})
        if not signed:
            return None

        def issue_cli(state, kind, args, *, capture=None, allow_held=False):
            api.need(kind == "issue", "VM_UNEXPECTED_CONTROLLER")
            paths = [args[i + 1] for i, arg in enumerate(args) if arg == "--private-key-path"]
            api.need(paths == [str(ROOT / "approval.pem"), str(KEY)], "VM_KEY_EXCLUSIONS")
            work = Path(args[args.index("--output-directory") + 1])
            if "--plan" in args:
                staged = host.stage_plan(state)
                previous = staged["source"]["head"]
                index = load(Path(args[args.index("--inputs") + 1]))
                owner = index["files"]["coordinator"]
                payload = previous["authorization"] | {"sequence": previous["sequence"] + 1,
                    "issuedAt": int(args[args.index("--issued-at") + 1]), "supersedes": previous["sha256"],
                    "lease": previous["authorization"]["lease"] | {"generation": 3,
                        "projection": authorization.LEASE_G3_PROJECTION, "footprint": staged["footprint"],
                        "leaseStructureHash": staged["footprint"], "ownerConfigurationSha256": owner["sha256"]}}
                body = {"schema": "vm.issuer-fixture/v1", "previousHead": previous, "outputDirectory": str(work),
                        "payload": payload, "payloadSha256": api.digest(payload)}
                return api.canonical({"status": "PLAN_READY", "planSha256": api.digest(body), **body})
            work.mkdir(mode=0o700)
            api.sync(work.parent)
            if len(window_driver.state.get("superseded", [])) == 0:
                row = {"status": "HELD", "reason": "PLAN_DIGEST_MISMATCH"}
            else:
                pending, _ = window_driver.selected()
                put(work / "issue-claim.json", plan_body("issue", pending["controller"]["proposal"]))
                row = {"status": "HELD", "reason": "VM_SIGNER_INTERRUPTED"}
            api.write_once(capture, api.canonical(row) + b"\n")
            return api.canonical(row)

        with patch.object(host, "cli", side_effect=issue_cli):
            first = window_driver.plan("issue")
            expect_held("PLAN_DIGEST_MISMATCH", window_driver.apply, "issue", first["planSha256"])
            api.need(window_driver.status()["pending"] == "replan", "VM_ISSUE_PRECLAIM")
            second = window_driver.plan("issue")
            digest = second["planSha256"]
            api.need(digest != first["planSha256"], "VM_ISSUE_REPLAN")
            expect_held("ISSUE_SIGNING_OUTCOME_UNCERTAIN", window_driver.apply, "issue", digest)
            api.need(window_driver.status()["missing"] == "ISSUE_SIGNING_OUTCOME_UNCERTAIN", "VM_UNCERTAIN_SIGNATURE")
            pending, folder = window_driver.selected()

        publish_issuer_fixture(host, state, pending, folder)
        with patch.object(window_driver, "save", side_effect=D.Held("VM_INDEX_CUT")), \
                patch.object(host, "cli", side_effect=AssertionError("VM_ISSUER_REPLAY")):
            expect_held("VM_INDEX_CUT", window_driver.apply, "issue", digest)
        api.need((folder / "receipt.json").is_file() and "issue" not in load(window_driver.index)["done"],
                 "VM_CUT_AFTER_ISSUE_RECEIPT")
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


def snapshot():
    pointer, receipt, owner = observations.selected(POINTER)
    fence = transition.fence_path(POINTER)
    staged = sha(Path(load(fence)["claim"]) / "staged.json") if fence.is_file() else None
    return {"bootId": boot_id(), "selected": receipt["generation"], "pointer": api.digest(pointer), "staged": staged,
            "chain": {p.name: sha(p) for p in sorted(CHAIN.iterdir())}, "fence": sha(fence),
            "cohort": cohort(), "nftPairs": nft_states(G2, G3), "journal": load(Path(owner["journalFile"])),
            "docker": unit("docker.service"), "guard": unit(GUARD), "supervisor": unit(SUPERVISOR),
            "invocations": {"guard": invocations(GUARD), "docker": invocations("docker.service")},
            "supervisorState": load(STATUS)["state"]}


def pre(record):
    details = record["details"]
    details["sourceDelivery"] = exercise_delivery(ROOT)
    command("systemctl", "mask", "--now", "nftables.service")
    cgroups = create_cohort(runtime_name="runc")
    POINTER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner, path, _ = setup_g2_boot(ROOT / "generations/g2", POINTER, complete=True)
    cids = load(ROOT / "cids.json")
    cfg, python = install_g2_r3(owner, path, cids)
    install_window(cfg, python, cids)
    install_units(python)
    deadline = time.monotonic() + 10
    while not (ROOT / "supervisor-ready").exists():
        api.need(time.monotonic() < deadline, "VM_SUPERVISOR_NOT_READY")
        time.sleep(.1)
    populate(owner)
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
        results[step] = driver("apply", step, "--plan-sha256", plan["planSha256"])["result"]
        if step == "stop":
            stop_denial_check()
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
                  and empty(observed["nftPairs"][G2]) and empty(observed["nftPairs"][G3]))
    details["issueApproval"] = before_reboot(record["scenario"] == SIGNED_CASE)
    record["observation"] = snapshot()


def post(record):
    previous = api.document(sys.stdin.buffer.read())
    before = previous["observation"]
    boot = record["bootObservation"] = snapshot()
    require_check(record, POST[0], boot["bootId"] != before["bootId"]
                  and boot["selected"] == 2 and all(boot[k] == before[k] for k in ("pointer", "chain", "fence", "staged"))
                  and boot["journal"] == {**before["journal"], "state": "BLOCKED"}
                  and empty(boot["nftPairs"][G2]) and boot["nftPairs"][G3] == {})
    record["details"]["ordinaryReadiness"] = ordinary_readiness()
    require_check(record, POST[1], boot["invocations"] == {"guard": 1, "docker": 1}
                  and all(boot[k]["ActiveState"] == "active" for k in ("guard", "docker", "supervisor"))
                  and record["details"]["ordinaryReadiness"] == "ready")
    require_check(record, POST[2], boot["cohort"] == before["cohort"]
                  and all(row["pid"] == 0 for row in boot["cohort"].values())
                  and not boot["journal"]["leaseAuthorized"] and not boot["journal"]["startAuthorized"])
    if record["scenario"] == SIGNED_CASE:
        after_signed_reboot(previous["details"]["issueApproval"], before["bootId"])
        record["observation"] = snapshot()
        require_check(record, POST[3], record["observation"] == boot and driver("status")["next"] == "stage")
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
