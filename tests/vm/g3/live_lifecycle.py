"""Observe the admitted R3 lifecycle over an unchanged g2 selection."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_check import exercise_delivery
from observe import ROOT, boot_id, command, nft_states, versions
from window_start import smoke_endpoint

SOURCE = ROOT / "source"
sys.path.insert(0, str(SOURCE))
from tools.semantic_g3_window import observations
from tools.semantic_g3_window.driver import read, reference
from tools.semantic_g3_window.host import DEFAULT_PATHS, KNOWN
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_lease_kernel_migration.g3_journal import fence_path
from tools.semantic_lease_kernel_migration.site_composer import file_hash
from tools.semantic_provider_r3 import install_common


CASE = "g3/window-live-lifecycle"
FIXTURE = Path("/var/lib/g3-live-fixture/inputs.json")
WINDOW = ROOT / "live-window.json"
INSTALL = Path(DEFAULT_PATHS["installRoot"])
WRAPPER = Path(DEFAULT_PATHS["wrapper"])
POINTER = Path(DEFAULT_PATHS["pointer"])
UNIT = install_common.UNIT
RUNTIME = WRAPPER.name
SMOKE_ADDR = ("127.0.0.1", 8443)
STOP_SECONDS = 80
PRE = ("A3-VM-G3-BASELINE", "A3-VM-G3-PRECONDITION")
POST = ("A3-VM-G3-RESIDUE", "A3-VM-G3-DOCKER", "A3-VM-G3-CLOSED", "A3-VM-G3-CASE")
STOP = "SEMANTIC_PROVIDER_R3_STOPPED"
START = "SEMANTIC_PROVIDER_R3_STARTED"
FORWARD = ("preflight", "delivery", "site", "site-approval", "nft-review")


def put(path, value):
    api.write_once(path, api.canonical(value))
    return reference(path)


def check(record, name, passed):
    record["checks"][name] = bool(passed)
    api.need(passed, name)


def driver(*args, timeout=100, cert=None):
    pin = (ROOT / "delivery-pin").read_text().strip()
    script = ROOT / "delivered" / pin / "scripts/g3-window.py"
    env = None if cert is None else {**os.environ, "SSL_CERT_FILE": str(cert)}
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-I", "-B", script, "--window", WINDOW, *args],
                            capture_output=True, timeout=timeout, env=env)
    elapsed = time.monotonic() - started
    row = api.document(result.stdout)
    api.need(result.returncode == 0 and row["status"] != "HELD",
             f"VM_LIVE_DRIVER_{args[0]}_{args[1] if len(args) > 1 else 'status'}: {row.get('missing')}")
    return row, elapsed


def step(name, *, timeout=100, cert=None):
    plan, _ = driver("plan", name, cert=cert)
    result, elapsed = driver("apply", name, "--plan-sha256", plan["planSha256"], timeout=timeout, cert=cert)
    return result["result"], elapsed


def service(cfg, code, sup):
    path = Path(cfg["leaseQuiesce"]["entrypoint"]["path"])
    api.need(path == code / "source/scripts/semantic-provider-lease-supervisor-v2.py"
             and cfg["leaseQuiesce"]["configuration"]["path"] == str(code / "supervisor/configuration.json"),
             "VM_LIVE_SUPERVISOR_ENTRYPOINT")
    expected = install_common.unit_bytes(INSTALL, cfg, sup, code)
    api.need(api.private(install_common.UNIT_PATH) == expected, "VM_LIVE_SUPERVISOR_UNIT_BYTES")
    fields = ("MainPID", "ActiveState", "SubState", "ProtectSystem", "ReadWritePaths", "InvocationID", "NRestarts")
    props = dict(line.split("=", 1) for line in command(
        "systemctl", "show", UNIT, *(f"--property={name}" for name in fields)).splitlines())
    writable = set(next(line.split("=", 1)[1] for line in expected.decode().splitlines()
                        if line.startswith("ReadWritePaths=")).split())
    pid = int(props["MainPID"])
    api.need(pid > 1 and props["ActiveState"] == "active" and props["SubState"] == "running"
             and props["ProtectSystem"] == "full" and set(props["ReadWritePaths"].split()) == writable,
             "VM_LIVE_SUPERVISOR_SANDBOX")
    proc = Path("/proc") / str(pid)
    argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
    api.need(argv == [cfg["pythonPath"], "-I", "-B", str(path), "--configuration",
                      cfg["leaseQuiesce"]["configuration"]["path"], "--configuration-sha256",
                      cfg["leaseQuiesce"]["configuration"]["sha256"]], "VM_LIVE_SUPERVISOR_PROCESS")
    state = next(line.split()[1] for line in (proc / "status").read_text().splitlines() if line.startswith("State:"))
    api.need(state in {"R", "S", "D", "I"}, "VM_LIVE_SUPERVISOR_PROCESS_STATE")
    return props


def observe():
    window = api.document(api.private(WINDOW))
    autostart = read(window["autostartConfig"])
    wrapper = install_common.native_switch().custody(WRAPPER, 0o755)[0]
    code = install_common.wrapper_code_root(INSTALL, wrapper)
    config_path = code / "runtime-configuration.json"
    runtime_path = code / "source" / install_common.C.RUNTIME
    digest = api.document(api.private(config_path))["sourceHash"]
    api.need(digest in install_common.installed_runtime_hashes(), "VM_LIVE_RUNTIME_SOURCE")
    runtime = install_common.compiled(api.private(runtime_path, digest), runtime_path, "live_vm_runtime", digest)
    cfg, raw = runtime.load_configuration(config_path)
    runtime.verify_files(cfg)
    api.need(wrapper == install_common.wrapper_bytes(cfg["pythonPath"], code)
             and all(cfg[k + "Path"] == str(code / "source" / path) for k, path in (
                 ("admission", "scripts/semantic-provider-deployment-broker-v2.py"),
                 ("driver", "scripts/semantic-provider-preexec-hook-v2.py"))),
             "VM_LIVE_WRAPPER_OR_ADMISSION_ENTRYPOINT")
    auth, epochs = runtime.operation_modules(cfg)
    heads = [runtime.authorization_head(cfg, raw, cid, auth) for cid in cfg["candidates"]]
    api.need(len(heads) == 2 and heads[0] == heads[1], "VM_LIVE_AUTHORIZATION")
    head = heads[0]
    sup = read(cfg["leaseQuiesce"]["configuration"])
    props = service(cfg, code, sup)
    status = api.document(api.private(sup["statusPath"]))
    status_keys = ("state", "authorizationSequence", "epochs", "semanticEpoch")
    ptr, generation, owner = observations.selected(POINTER)
    api.need(sup["coordinator"]["ownerConfiguration"]["sha256"] == generation["configurationHash"]
             and owner["journalFile"] == sup["coordinator"]["journalPath"], "VM_LIVE_COORDINATOR")
    journal = observations.journal(owner)
    docker_binding = autostart["bindings"]["docker"]
    docker = [api.executable(docker_binding["path"], docker_binding["sha256"]), "--host", autostart["dockerSocket"]]
    configured = json.loads(command(*docker, "info", "--format", "{{json .Runtimes}}"))
    api.need(configured[RUNTIME]["path"] == str(WRAPPER), "VM_LIVE_DOCKER_RUNTIME_PATH")
    role_records = head["authorization"]["roles"]
    inspect = {v["Id"]: v for v in json.loads(command(
        *docker, "inspect", *(r["containerId"] for r in role_records.values())))}
    roles = {}
    for role, bound in role_records.items():
        cid = bound["containerId"]
        row = inspect[cid]
        api.need(row["HostConfig"]["Runtime"] == RUNTIME
                 and row["HostConfig"]["RestartPolicy"]["Name"] == "no", "VM_LIVE_DOCKER_FRAME")
        record = epochs.current(cfg["registryRoot"], cid)
        api.need(record and record["driverHash"], "VM_LIVE_ADMISSION_EPOCH_REQUIRED")
        epoch_root = Path(cfg["registryRoot"]) / cid / "epochs" / str(record["epoch"])
        broker = api.document(api.private(epoch_root / "broker-state.json"))
        api.private(epoch_root / "driver.json", record["driverHash"])
        oci = api.document(api.private(epoch_root / "bundle/config.json"))
        api.need(runtime.digest(oci) == record["bundleHash"] == broker["bundleHash"]
                 and broker["driverHash"] == record["driverHash"]
                 and broker["containerId"] == cid and broker["epoch"] == record["epoch"]
                 and broker["authorizationSha256"] == record["authorizationSha256"]
                 and broker["configurationHash"] == bound["admissionConfigurationSha256"],
                 "VM_LIVE_EPOCH_BROKER_BINDING")
        roles[role] = {"cid": cid, "running": row["State"]["Running"], "state": row["State"]["Status"],
                       "pid": row["State"]["Pid"], "epoch": record["epoch"], "epochState": record["state"],
                       "epochBoot": record["bootId"], "epochHead": record["authorizationSha256"],
                       "epochLive": epochs.live(record, boot_id()), "epochPid": record["generation"]["pid"],
                       "epochSha256": api.sha(api.private(epoch_root / "adapter.json")),
                       "brokerState": broker["state"]}
    table = owner["kernel"]["tableName"]
    tables = nft_states(table, *(r["tableName"] for r in role_records.values()))
    sets = [f"provider_{i}" for i in range(len(owner["kernel"]["providerFlows"]))]
    return {"bootId": boot_id(), "head": head["sha256"], "sequence": head["sequence"],
            "generation": generation["generation"], "pointer": api.digest(ptr), "wrapper": api.sha(wrapper),
            "fence": os.path.lexists(fence_path(POINTER)), "supervisor": props,
            "status": {k: status.get(k) for k in status_keys},
            "roles": roles, "providerSets": {family: {name: tables[table][family]["members"][name] for name in sets}
                                           for family in ("inet", "bridge")},
            "roleTables": {r: sorted(tables[v["tableName"]]) for r, v in role_records.items()},
            "journal": {k: journal[k] for k in ("state", "leaseAuthorized")}}


def epoch_numbers(observed):
    return {role: row["epoch"] for role, row in observed["roles"].items()}


def scope(observed):
    return {key: observed[key] for key in ("bootId", "head", "sequence", "generation", "pointer", "wrapper",
                                           "fence", "supervisor")}


def lifecycle_state(observed, *, active):
    status = observed["status"]
    return (observed["generation"] == 2 and not observed["fence"]
            and status["authorizationSequence"] == observed["sequence"]
            and status["state"] == ("ACTIVE" if active else "WAITING")
            and (not active or (status["epochs"] == epoch_numbers(observed) and status["semanticEpoch"]))
            and observed["journal"] == {"state": "LEASE_READY" if active else "QUIESCED",
                                        "leaseAuthorized": active}
            and all(bool(members) and bool(any(members.values())) == active
                    for members in observed["providerSets"].values())
            and all(families == (["bridge", "inet"] if active else [])
                    for families in observed["roleTables"].values())
            and all(row["running"] is active and row["epochLive"] is active
                    and row["state"] == ("running" if active else "exited")
                    and row["epochState"] == ("STARTED" if active else "DELETED")
                    and row["brokerState"] == ("PROTECTED" if active else "CLEANED")
                    and row["epochBoot"] == observed["bootId"] and row["epochHead"] == observed["head"]
                    and (row["pid"] == row["epochPid"] > 1 if active else row["pid"] == 0)
                    for row in observed["roles"].values()))


def retain(before, after, *, advance):
    return (scope(before) == scope(after) and before["roles"].keys() == after["roles"].keys()
            and all(new["cid"] == before["roles"][role]["cid"]
                    and new["epoch"] == before["roles"][role]["epoch"] + advance
                    for role, new in after["roles"].items()))


def prepare_window():
    api.need(FIXTURE.is_file(), "VM_LIVE_FIXTURE_INPUTS_REQUIRED")
    inputs = api.document(api.private(FIXTURE))
    api.need(set(inputs) == {"baseline", "autostartConfig", "claimRoots"}, "VM_LIVE_FIXTURE_INPUTS_FIELDS")
    api.need(read(inputs["autostartConfig"])["installRoot"] == str(INSTALL), "VM_LIVE_INSTALL_ROOT")
    now = int(time.time())
    claims = {"iss": "vm", "sub": "vm", "tenant_id": "vm", "ouf_actor_type": "HUMAN",
              "scope": "mcp.connect", "exp": now + 1200}
    segment = base64.urlsafe_b64encode(api.canonical(claims)).rstrip(b"=")
    token = ROOT / "live-smoke-token"
    api.write_once(token, b"e30." + segment + b".fixture")
    smoke = put(ROOT / "live-smoke.json", {"origin": f"https://{SMOKE_ADDR[0]}:{SMOKE_ADDR[1]}",
                "issuer": "vm", "subject": "vm", "tenant": "vm", "credentialFile": str(token)})
    readers = ROOT / "readers"
    readers.mkdir(mode=0o700)
    for name in ("r3_common.py", "r3-status.py", "r3-supervisor-journal.py"):
        api.write_once(readers / name, (SOURCE / "ops/vps/readers" / name).read_bytes())
    python_path = Path(sys.executable).resolve()
    python = {"path": str(python_path), "sha256": file_hash(python_path, executable=True)}
    _, _, owner = observations.selected(POINTER)
    put(WINDOW, {**inputs, "mode": "qualification-stop-r1", "opensAt": now - 1, "closesAt": now + 1200, "python": python,
                 "checkout": str(ROOT / "delivery-checkout"), "commit": (ROOT / "delivery-pin").read_text().strip(),
                 "smoke": smoke, "tickSeconds": 5, "renewalMarginSeconds": 7,
                 "applyBudgetSeconds": 12, "paths": {"guardLock": owner["commonLockFile"], "readers": str(readers)}})


def pre(record):
    prepare_window()
    details = record["details"]
    details["sourceDelivery"] = exercise_delivery(ROOT)
    baseline = details["baseline"] = observe()
    check(record, PRE[0], lifecycle_state(baseline, active=True))
    for name in FORWARD:
        step(name)
    stop, elapsed = step("stop", timeout=STOP_SECONDS)
    stopped = record["observation"] = observe()
    details["stop"] = {"applySeconds": elapsed, "epochs": stop["epochs"], "receipt": stop["native"]}
    check(record, PRE[1], elapsed <= STOP_SECONDS and stop["status"] == STOP
          and read(stop["native"])["dockerStopRequests"] == 2 and stop["epochs"] == epoch_numbers(stopped)
          and retain(baseline, stopped, advance=0) and lifecycle_state(stopped, active=False))


def smoke(started):
    pin = (ROOT / "delivery-pin").read_text().strip()
    known = {label: json.loads(command("git", "-C", ROOT / "delivery-checkout", "show", f"{pin}:{path}"))
             for label, path in KNOWN.items()}
    semantic, = [v for v in known["semantic"]["calls"] if v["tool"] == "semantic.get"]
    cert, key = ROOT / "live-smoke-cert.pem", ROOT / "live-smoke-key.pem"
    command("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert)

    def check_live():
        current = observe()
        api.need(retain(started, current, advance=0) and lifecycle_state(current, active=True),
                 "VM_LIVE_SMOKE_SCOPE")

    token = (ROOT / "live-smoke-token").read_text()
    with smoke_endpoint(SMOKE_ADDR, cert, key, token, semantic, known["objects"]["theaters"], check_live) as calls:
        result, _ = step("smoke", cert=cert)
    api.need(calls == ["ouf.system.status", "semantic.get", "urban.object.search"], "VM_LIVE_SMOKE_CALLS")
    return result


def post(record):
    previous = api.document(sys.stdin.buffer.read())
    stopped = record["bootObservation"] = observe()
    check(record, POST[0], stopped == previous["observation"] and lifecycle_state(stopped, active=False))
    plan, _ = driver("return", "plan")
    selected, _ = driver("return", "apply", "--plan-sha256", plan["planSha256"])
    state, _ = driver("status")
    record["details"]["return"] = selected
    check(record, POST[1], selected["status"] == "R1_SELECTED" and state["next"] == "start" and observe() == stopped)
    start, _ = step("start")
    started = record["details"]["started"] = observe()
    record["details"]["start"] = {"epochs": start["epochs"], "receipt": start["native"]}
    check(record, POST[2], start["status"] == START and read(start["native"])["dockerStartRequests"] == 2
          and start["epochs"] == epoch_numbers(started)
          and retain(stopped, started, advance=1) and lifecycle_state(started, active=True))
    result = smoke(started)
    record["details"]["smoke"] = read(result["application"])
    complete, _ = driver("status")
    final = record["observation"] = observe()
    check(record, POST[3], result["status"] == "APPLICATION_PASS" and complete["status"] == "COMPLETE"
          and retain(started, final, advance=0) and lifecycle_state(final, active=True))


if __name__ == "__main__":
    os.umask(0o077)
    phase = sys.argv[1]
    if phase == "observe":
        print(json.dumps(observe()))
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
