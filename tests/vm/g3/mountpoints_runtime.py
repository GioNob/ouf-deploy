"""Signed disposable v52 fixture for the first native create and start."""
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

# These scripts are staged only in the disposable G3 guest.
sys.path.insert(0, "/var/lib/g3-vm")
from adapter_switch_inputs import C, DELIVERY, DOCKER, I, RUNTIME, WORK
from adapter_switch_inputs import api, binary, bind, command, inspect, write
from live_observer import KEY_REF, SCOPE, sign
from signing import generate_key
from tools.semantic_authority_mandates import mandates
from tools.semantic_provider_operation import authorization
from tools.semantic_provider_r3.driver_denial_overlay_v16 import sources_v16
from tools.semantic_provider_r3.runtime_absent_overlay_v19 import sources_v19

INSTALL = WORK / "install"
SOURCE = INSTALL / "source"
CONFIG = INSTALL / "runtime-configuration.json"
RUNTIME_SOURCE = SOURCE / C.RUNTIME
LAUNCHER = WORK / "v52-wrapper"
SELECTED = INSTALL / "ouf-semantic-admitted-v2"
RUNTIME_ERRORS = WORK / "v52.stderr"
FIRST_START = WORK / "first-start"
BROKER = SOURCE / "fixture-broker.py"
DRIVER = SOURCE / "scripts/semantic-provider-preexec-hook-v2.py"
QUIESCE = SOURCE / "fixture-quiesce.py"
AUTH_SOURCE = "tools/semantic_provider_operation/authorization.py"
EPOCH_SOURCE = "tools/semantic_provider_operation/epochs.py"
MANDATES_SOURCE = "tools/semantic_authority_mandates/mandates.py"
BUNDLE_PARENTS = [f"/run/{root}/io.containerd.runtime.v2.task/moby"
                  for root in ("containerd", "docker/containerd/daemon")]


def configure_runtime():
    daemon = Path("/etc/docker/daemon.json")
    config = json.loads(daemon.read_bytes())
    api.need(config["features"]["containerd-snapshotter"] is True, "VM_D042_SNAPSHOTTER_NOT_CONFIGURED")
    runc = binary("runc")["path"]
    write(RUNTIME_ERRORS, b"")
    write(LAUNCHER, (f"""#!/bin/sh
set -eu
exec 2>>{RUNTIME_ERRORS}
if [ ! -x {SELECTED} ]; then
    case "$*" in
        --version|version|features) exec {runc} "$@" ;;
    esac
    echo SEMANTIC_DOCKER_RUNTIME=BLOCKED REASON=VM_D042_RUNTIME_NOT_STAGED >&2
    exit 1
fi
exec {SELECTED} "$@"
""").encode())
    LAUNCHER.chmod(0o755)
    config.setdefault("runtimes", {})[RUNTIME] = {"path": str(LAUNCHER)}
    daemon.write_bytes(C.canonical(config))
    command("systemctl", "restart", "docker.service")


def stage_runtime(cid, retained, image, d042, limits):
    root = FIRST_START
    chain, ledger = INSTALL / "authorization", INSTALL / "ledger"
    for path in (root, chain, ledger):
        path.mkdir(mode=0o700)
    sources = {name: (DELIVERY / name).read_bytes()
               for name in (C.RUNTIME, AUTH_SOURCE, EPOCH_SOURCE, MANDATES_SOURCE)}
    # Use the same v52 and epoch-reader composition as the D-115 upgrade.
    mapping = {name: name for name in sources}
    for name, raw in sources_v19(sources_v16(sources, mapping), mapping).items():
        write(SOURCE / name, raw)
    for script, action in ((BROKER, "broker"), (DRIVER, "driver"), (QUIESCE, "quiesce")):
        imports = "broker, execute, load_sources" if action == "broker" else action
        write(script, (f"""import sys
sys.path.insert(0, {str(Path(__file__).parent)!r})
from mountpoints_runtime import {imports}, fixture_command
if __name__ == "__main__":
    fixture_command({action})
""").encode())
    for candidate in (cid, retained):
        slot = INSTALL / "registry" / candidate
        if not (slot / "operation.lock").exists():
            write(slot / "operation.lock", b"")
        (slot / "epochs").mkdir(mode=0o700)
    runc, python, ssl = (binary(name) for name in ("runc", "python3", "openssl"))
    ssl["version"] = command(ssl["path"], "version").split()[1]
    key, public = generate_key(root, ssl)
    now = int(time.time())
    fixture = write(root / "fixture.json", {"scope": "disposable no-network mountpoints"})
    anchor = write(root / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
        "installationRef": SCOPE["installationRef"], "entityRef": SCOPE["entityRef"],
        "basePolicy": fixture, "authorityProfile": fixture,
        "keys": [{"keyRef": KEY_REF, "issuerRef": SCOPE["issuerRef"], "roles": [authorization.ROLE],
                  "publicKey": public.hex(), "notBefore": now - 60, "expiresAt": now + 1800, "state": "ACTIVE"}]})
    seal = write(root / "seal.json", d042["roles"]["adapter"]["effectiveSeal"])
    comparison = C.document(read_bound(d042["roles"]["adapter"]["comparison"]))
    frame = comparison["framePolicy"]
    source_hashes = {name: bind(SOURCE / name)["sha256"] for name in
                     (AUTH_SOURCE, EPOCH_SOURCE, str(DRIVER.relative_to(SOURCE)))}
    admission = write(root / "adapter.json", {"sourceRoot": str(SOURCE), "sourceHashes": source_hashes,
        "framePolicy": frame, "rootfsSeal": seal, "rootfsLimits": limits, "d042": bind(WORK / "d042/result.json")})
    admissions = {cid: admission, retained: fixture}
    operation = {**SCOPE, "authorizationRoot": str(chain), "anchorBinding": anchor, "mandateRoot": str(ledger),
                 "mandatesModule": bind(SOURCE / MANDATES_SOURCE)}
    quiesced = write(root / "quiesced.json", {"state": "QUIESCED", "commonLock": str(WORK / "common.lock")})
    cfg = write(CONFIG, {"schema": "ouf.semantic-docker-runtime-adapter.v5.2", "sourceHash": bind(RUNTIME_SOURCE)["sha256"],
        "runtimePath": runc["path"], "runtimeSha256": runc["sha256"],
        "pythonPath": python["path"], "pythonSha256": python["sha256"],
        "driverPath": str(DRIVER), "driverSha256": bind(DRIVER)["sha256"],
        "admissionPath": str(BROKER), "admissionSha256": bind(BROKER)["sha256"],
        "registryRoot": str(INSTALL / "registry"), "runtimeStateRoot": "/run",
        "opensslBinding": ssl, "limits": {"maxEpochsPerHour": 6}, "operation": operation,
        "authorizationModule": bind(SOURCE / AUTH_SOURCE), "epochsModule": bind(SOURCE / EPOCH_SOURCE),
        "leaseQuiesce": {"entrypoint": bind(QUIESCE), "configuration": quiesced},
        "candidates": {candidate: {"role": role, "bundleParents": BUNDLE_PARENTS}
                       for role, candidate in (("adapter", cid), ("southbound", retained))},
        "admissionConfigurations": admissions})
    roles = {role: {"containerId": candidate, "imageManifestDigest": image, "tableName": f"vm_{role}",
                    "framePolicySha256": frame["sha256"], "rootfsSealSha256": seal["sha256"],
                    "admissionConfigurationSha256": admissions[candidate]["sha256"], "transportSha256": fixture["sha256"]}
             for role, candidate in (("adapter", cid), ("southbound", retained))}
    head = sign({"opensslBinding": ssl}, key, {"schema": authorization.SCHEMA, **SCOPE,
        "sequence": 1, "supersedes": None, "issuedAt": now, "decision": "OPERATE",
        "runtimeConfigurationSha256": cfg["sha256"], "acceptanceSha256": fixture["sha256"], "roles": roles,
        "lease": dict.fromkeys(("ownerConfigurationSha256", "dnsProfileSha256", "leaseStructureHash"),
                               fixture["sha256"])}, chain)
    runtime = runpy.run_path(str(RUNTIME_SOURCE))
    selected, raw = runtime["load_configuration"](CONFIG)
    runtime["verify_files"](selected)
    auth, epochs = runtime["operation_modules"](selected)
    for role, candidate in (("adapter", cid), ("southbound", retained)):
        live_head = runtime["authorization_head"](selected, raw, candidate, auth)
        api.need(live_head["sha256"] == head and live_head["authorization"]["roles"][role] == roles[role]
                 and epochs.current(selected["registryRoot"], candidate) is None, "VM_D042_STAGED_AUTHORITY_DRIFT")
    wrapper = write(SELECTED, I.wrapper_bytes(python["path"], INSTALL))
    SELECTED.chmod(0o755)
    api.need(command(LAUNCHER, "--version") == command(runc["path"], "--version"), "VM_D042_RUNTIME_SMOKE_DRIFT")
    return {"containerId": cid, "imageId": image, "configurationSha256": cfg["sha256"],
            "authorizationSha256": head, "wrapperSha256": wrapper["sha256"],
            "v52Sha256": selected["sourceHash"], "epochsBefore": 0}


def read_bound(binding):
    return api.private(Path(binding["path"]), binding["sha256"])


def runtime_context(cid):
    runtime = runpy.run_path(str(RUNTIME_SOURCE))
    cfg, raw = runtime["load_configuration"](CONFIG)
    auth, epochs = runtime["operation_modules"](cfg)
    return cfg, runtime["authorization_head"](cfg, raw, cid, auth), epochs.current(cfg["registryRoot"], cid)


def quiesce():
    parser = argparse.ArgumentParser()
    parser.add_argument("--configuration", type=Path, required=True)
    parser.add_argument("--configuration-sha256", required=True)
    parser.add_argument("--quiesce-only", action="store_true", required=True)
    args = parser.parse_args()
    cfg = json.loads(api.private(args.configuration, args.configuration_sha256))
    with api.lock(Path(cfg["commonLock"])):
        api.need(cfg["state"] == "QUIESCED", "VM_D042_LEASE_NOT_QUIESCED")


def load_sources(configuration):
    admission = json.loads(api.private(Path(configuration)))
    root = Path(admission["sourceRoot"])
    return root, {name: api.private(root / name, digest) for name, digest in admission["sourceHashes"].items()}


def execute(root, verified):
    # v52 uses this configured guest broker bootstrap to validate its grant.
    api.need(root == SOURCE and set(verified) == {AUTH_SOURCE, EPOCH_SOURCE, str(DRIVER.relative_to(root))},
             "VM_D042_BOOTSTRAP_CLOSURE_DRIFT")
    name = "tools.semantic_provider_admission_v2.driver_v7"
    sys.modules[name] = SimpleNamespace(validate=C.document)
    return SimpleNamespace(validate=C.document)


def fixture_command(action):
    try:
        action()
    except Exception as error:
        path = FIRST_START / "denial.json"
        if not path.exists():
            write(path, {"phase": action.__name__, "error": str(error)[:300]})
        raise


def observe_created(cfg, admission, bundle, runtime_root, state, cid, expected):
    # Network/peer eligibility is synthetic for this fixture. NodeObservation
    # still reads the native created task, namespace, generation and rootfs.
    module = runpy.run_path(str(DELIVERY / "scripts/prepare-r3-v40-window.py"))["controller"]("d042")
    source = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
    with I.module_scope():
        module["load_sealer"](source, C.sha((source / "sources.json").read_bytes()))
        node = sys.modules["tools.semantic_provider_node_observation"]
        from tools.semantic_provider_deployment_authentication import VerificationBudget

        runtime = {"path": cfg["runtimePath"], "sha256": cfg["runtimeSha256"]}
        oci = json.loads(api.private(bundle / "config.json"))
        observed_binds = {(m["source"], m["destination"]) for m in oci["mounts"] if m["type"] == "bind"
                          and m["destination"].startswith("/run/ouf-semantic-provider/") and "ro" in m["options"]}
        api.need(oci["root"] == expected["root"] and oci["process"]["args"] == expected["process"]["args"]
                 and oci["process"]["user"]["uid"] == 10006 and observed_binds ==
                 {(m["source"], m["destination"]) for m in expected["mounts"]}, "VM_D042_NATIVE_OCI_DRIFT")
        generation = node.NativeBackend.generation(None, state["pid"])
        app = node.application_hash(oci)
        candidate = {"tableName": "vm_adapter", "networkBindings": [], "transport": [{}]}
        observer = node.NodeObservation({
            "runtimeRootParents": [cfg["runtimeStateRoot"]], "bundleParents": [cfg["registryRoot"]],
            "runtimeBinding": runtime, "rootfsLimits": admission["rootfsLimits"],
            "commands": {name: binary(name) for name in ("ip", "nsenter")}, "candidate": candidate},
            VerificationBudget(18))
        request = {"containerId": cid, "generation": generation, "applicationHash": app,
                   "transportHash": node.transport_hash(candidate), "transactionId": "vm-d042"}
        with patch.object(node, "declarations", return_value=[]), patch.object(node, "live_profile"):
            result = observer.observe(request, {"runtimeRoot": runtime_root, "bundleHash": app}, api.private)
        api.need(result["state"] == state and result["rootfsSeal"] == json.loads(read_bound(admission["rootfsSeal"])),
                 "VM_D042_FIRST_CREATE_SEAL_DRIFT")
        return result["rootfsSeal"]


def broker():
    parser = argparse.ArgumentParser()
    parser.add_argument("--configuration", type=Path, required=True)
    parser.add_argument("--container-id", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--runtime-root", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--mode", choices=("authorize-create", "record-created", "cohort-ready", "prepare"), required=True)
    args = parser.parse_args()
    cid, phase, folder = args.container_id, args.mode, args.bundle.parent
    cfg, head, epoch = runtime_context(cid)
    binding = cfg["admissionConfigurations"][cid]
    admission = json.loads(read_bound(binding))
    expected = head["authorization"]["roles"]["adapter"]
    evidence = json.loads(read_bound(admission["d042"]))
    policy = C.document(read_bound(admission["framePolicy"]))
    api.need(args.configuration == Path(binding["path"]) and args.epoch == 1
             and expected["containerId"] == evidence["roles"]["adapter"]["containerId"] == cid
             and expected["framePolicySha256"] == admission["framePolicy"]["sha256"]
             and expected["rootfsSealSha256"] == admission["rootfsSeal"]["sha256"]
             and evidence["roles"]["adapter"]["effectiveSeal"] == json.loads(read_bound(admission["rootfsSeal"]))
             and evidence["status"] == "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED", "VM_D042_SCOPE_DRIFT")
    api.need(epoch["epoch"] == 1 and epoch["authorizationSha256"] == head["sha256"]
             and epoch["state"] == {"authorize-create": "OPENING", "record-created": "CREATING",
                                    "cohort-ready": "CREATED", "prepare": "PREPARING"}[phase]
             and folder == Path(cfg["registryRoot"]) / cid / "epochs/1", "VM_D042_EPOCH_DRIFT")
    state = json.load(sys.stdin)
    if phase == "authorize-create":
        api.need(state["id"] == cid, "VM_D042_CREATE_AUTHORITY_DRIFT")
        write(folder / "create-authorized.json", state)
        return
    api.need(state["id"] == cid and state["status"] == "created" and state["bundle"] == str(args.bundle)
             and json.loads(api.private(folder / "create-authorized.json"))["bundleHash"] == epoch["bundleHash"],
             "VM_D042_CREATED_TASK_DRIFT")
    if phase != "prepare":
        return
    seal = observe_created(cfg, admission, args.bundle, args.runtime_root, state, cid, policy["expectedOci"])
    write(folder / "node-observation.json", {"containerId": cid, "epoch": 1, "pid": state["pid"], "rootfsSeal": seal})
    write(folder / "driver.json", {"sourceRoot": admission["sourceRoot"], "sourceHashes": admission["sourceHashes"],
        "operationBinding": {"authorizationSha256": head["sha256"], "containerId": cid, "epoch": 1,
                             "configurationHash": binding["sha256"]},
        "operation": {**cfg["operation"], "opensslBinding": cfg["opensslBinding"]},
        "profile": {"containerId": cid, "bundlePath": str(args.bundle), "bundleHash": epoch["bundleHash"]},
        "runtimeBinding": {"path": cfg["runtimePath"], "sha256": cfg["runtimeSha256"], "root": args.runtime_root}})


def driver():
    parser = argparse.ArgumentParser()
    parser.add_argument("--configuration", type=Path, required=True)
    parser.add_argument("--mode", choices=("hook", "start"), required=True)
    args = parser.parse_args()
    root = args.configuration.parent
    grant = C.document(api.private(args.configuration))
    cid = grant["operationBinding"]["containerId"]
    cfg, head, epoch = runtime_context(cid)
    role = head["authorization"]["roles"]["adapter"]
    admission = C.document(read_bound(cfg["admissionConfigurations"][cid]))
    api.need(role["containerId"] == cid and role["rootfsSealSha256"] == admission["rootfsSeal"]["sha256"]
             and epoch["epoch"] == grant["operationBinding"]["epoch"] == 1
             and epoch["authorizationSha256"] == grant["operationBinding"]["authorizationSha256"] == head["sha256"]
             and epoch["state"] == ("PREPARING" if args.mode == "hook" else "STARTING"),
             "VM_D042_DRIVER_AUTHORITY_DRIFT")
    seal = C.document(read_bound(admission["rootfsSeal"]))
    observation = C.document(api.private(root / "node-observation.json"))
    api.need(observation["rootfsSeal"] == seal and observation["containerId"] == cid and observation["epoch"] == 1,
             "VM_D042_DRIVER_SEAL_DRIFT")
    if args.mode == "hook":
        api.need(json.load(sys.stdin)["pid"] == observation["pid"], "VM_D042_DRIVER_GENERATION_DRIFT")
        return
    runc = grant["runtimeBinding"]
    command(runc["path"], "--root", runc["root"], "start", cid)


def start_admitted(cid, staged, seal, receipt):
    _, head, epoch = runtime_context(cid)
    api.need(head["sha256"] == staged["authorizationSha256"] and epoch is None,
             "VM_D042_FIRST_RUNTIME_EPOCH_REQUIRED")
    offset = RUNTIME_ERRORS.stat().st_size
    try:
        reply = subprocess.run([*DOCKER, "start", cid], capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired as error:
        receipt.update(start_denial(offset), dockerError="DOCKER_START_TIMEOUT")
        raise RuntimeError(f"VM_D042_FIRST_START_FAILED {receipt}") from error
    if reply.returncode != 0:
        receipt.update(start_denial(offset), dockerError=reply.stderr.strip())
        raise RuntimeError(f"VM_D042_FIRST_START_FAILED {receipt}")
    api.need(reply.stdout.strip() == cid, "VM_D042_START_CID_DRIFT")
    _, head, epoch = runtime_context(cid)
    frame = inspect(cid)
    observed = C.document(api.private(INSTALL / "registry" / cid / "epochs/1/node-observation.json"))
    api.need(head["sha256"] == staged["authorizationSha256"]
             and epoch["state"] == "STARTED" and epoch["epoch"] == 1
             and epoch["authorizationSha256"] == head["sha256"]
             and frame["State"]["Running"] and epoch["generation"]["pid"] == frame["State"]["Pid"] == observed["pid"]
             and observed["rootfsSeal"] == seal, "VM_D042_FIRST_START_DRIFT")
    receipt.update(containerId=cid, epoch=1, authorizationSha256=head["sha256"], nodeObservation=observed,
                   v52Sha256=staged["v52Sha256"], runtimeRoot=epoch["runtimeRoot"],
                   runtimeName=frame["HostConfig"]["Runtime"])


def verify_bind(cid, payload):
    end = time.monotonic() + 10
    while True:
        if command(*DOCKER, "logs", cid).splitlines() == ["10006", payload.decode().strip()]:
            return {"uid": 10006, "bindRead": True}
        api.need(time.monotonic() < end, "VM_D042_SYNTHETIC_BIND_READ_MISSING")
        time.sleep(0.1)


def start_denial(offset):
    with RUNTIME_ERRORS.open("rb") as stream:
        stream.seek(offset)
        reasons = re.findall(rb"^SEMANTIC_DOCKER_RUNTIME=BLOCKED REASON=([A-Z0-9_]{1,120})$",
                             stream.read(16384), re.MULTILINE)
    denial = FIRST_START / "denial.json"
    return {"v52Denials": [reason.decode("ascii") for reason in reasons],
            "fixtureDenial": C.document(api.private(denial)) if denial.is_file() else None}
