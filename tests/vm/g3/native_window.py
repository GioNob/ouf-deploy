"""Drive the sealed 63o CLIs on a signed g2 VM baseline through D-050 staging."""
import base64
import json
import os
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
from scenario import ADDRESS, create_cohort, ordinary_readiness
from signing import generate_key

from tools.semantic_authority_mandates import mandates
from tools.semantic_g3_window import observations
from tools.semantic_g3_window.driver import atomic
from tools.semantic_lease_kernel_migration import native, transition_g3 as transition
from tools.semantic_provider_operation import authorization
from tools.semantic_provider_r3 import compose, install_common


CASE = "g3/window-native-stage"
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
        anchor = put(ROOT / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
                     **{k: SCOPE[k] for k in ("installationRef", "entityRef")},
                     "basePolicy": placeholder, "authorityProfile": placeholder,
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
    files = dict.fromkeys(compose.DATA_INPUTS, fixture)
    files["settings"] = scope
    index = put(ROOT / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1",
                "files": files, "sources": dict.fromkeys(compose.SOURCE_INPUTS, fixture)})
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
    atomic(STATUS, {"schema": "ouf.semantic-provider-lease-supervisor-status.v1",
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


def driver(*args, held=None):
    pin = (ROOT / "delivery-pin").read_text().strip()
    script = ROOT / "delivered" / pin / "scripts/g3-window.py"
    result = subprocess.run([sys.executable, "-I", "-B", script, "--window", WINDOW, *args],
                            capture_output=True, timeout=60)
    row = api.document(result.stdout)
    expected = result.returncode == 0 and row["status"] != "HELD" if held is None else (
        result.returncode == 1 and row == {"status": "HELD", "missing": held})
    api.need(expected, f"VM_DRIVER_{args}: {row.get('missing')}")
    return row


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


def post(record):
    before = api.document(sys.stdin.buffer.read())["observation"]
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
        record = {"scenario": CASE, "phase": phase, "bootId": boot_id(), "versions": versions(),
                  "checks": dict.fromkeys(checks, False), "details": {}}
        try:
            exercise(record)
        except Exception as error:
            record["error"] = {"type": type(error).__name__, "message": str(error)}
            raise
        finally:
            print(json.dumps(record))
