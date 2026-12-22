"""Human-invoked R3 lifecycle; installed runtime remains the sole epoch writer."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import traceback
from types import SimpleNamespace

from tools.semantic_provider_r3 import install_common as I
from tools.semantic_provider_r3 import volatile_restore as VR

A, C, V = I.A, I.C, I.V
require, canonical, sha = I.require, I.canonical, I.sha
SCHEMA = "ouf.semantic-provider-r3-operate.v1"
ROLES = ("adapter", "southbound")
TERMINAL = {"DELETED", "FAILED", "ABANDONED"}
COUNTERS = dict(dockerStartRequests=0, dockerStopRequests=0, dockerUpdateRequests=0,
                dockerRestartRequests=0, signaturesIssued=0, privateKeysRead=0, volatileEntriesRemoved=0)
SUCCESS = {"start": "SEMANTIC_PROVIDER_R3_STARTED",
           # Retained CLI choice; preconditions always deny it under D-045.
           "restart-policy": "SEMANTIC_PROVIDER_R3_RESTART_POLICY_SET",
           "restart-one": "SEMANTIC_PROVIDER_R3_RESTARTED_WITHOUT_SIGNATURE",
           "stop": "SEMANTIC_PROVIDER_R3_STOPPED"}
CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


def decode(raw):
    """Docker/nft JSON is not canonical; still reject duplicate/nonfinite fields."""
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "R3_DUPLICATE_OBSERVATION_FIELD")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))


def command(path, digest, argv, timeout):
    """Never inherit stdin/environment or expose command output in an error."""
    binary = V.executable_hash(path, digest)
    try:
        arguments = [binary, *argv]
        if arguments[1:3] == ["-j", "list"]:
            from .lease_kernel_g3 import read_output
            code, raw = read_output(arguments, deadline=time.monotonic() + timeout,
                                    limit=131072, env=I.ENV)
        else:
            with tempfile.TemporaryFile() as output:
                result = subprocess.run(arguments, stdin=subprocess.DEVNULL,
                                        stdout=output, stderr=subprocess.DEVNULL,
                                        env=I.ENV, timeout=timeout)
                output.seek(0)
                raw = output.read(131073)
            code = result.returncode
        require(len(raw) <= 131072, "R3_COMMAND_OUTPUT_UNBOUNDED")
        require(code == 0, "R3_COMMAND_FAILED")
        return raw
    finally:
        V.executable_hash(path, digest)


def docker(args, *argv, timeout=None):
    return command(args.docker, args.docker_sha256, ["--host", args.docker_socket, *argv],
                   args.timeout_seconds if timeout is None else timeout)


def error_fields(error):
    value = {"reason": I.public(error)}
    if isinstance(error, OSError):
        value["errno"] = error.errno
    if type(error).__name__ not in I.PUBLIC:
        value["callChain"] = [{"function": f.name, "line": f.lineno}
                              for f in traceback.extract_tb(error.__traceback__)[-6:]]
    return value


def public_code(value, code):
    require(value is None or type(value) is str and CODE.fullmatch(value), code)
    return value


def docker_fields(raw, cid):
    rows = decode(raw)
    require(type(rows) is list and len(rows) == 1 and rows[0].get("Id") == cid,
            "R3_EXACT_DOCKER_INSPECT_REQUIRED")
    row = rows[0]
    state, host = row["State"], row["HostConfig"]
    require(type(state["Status"]) is str and state["Status"] in
            {"created", "running", "paused", "restarting", "removing", "exited", "dead"}
            and type(state["Running"]) is bool and type(state["Pid"]) is int
            and state["Pid"] >= 0 and type(state["StartedAt"]) is str
            and re.fullmatch(r"[0-9TZ:.+-]{1,64}", state["StartedAt"])
            and type(row["RestartCount"]) is int and row["RestartCount"] >= 0,
            "R3_DOCKER_STATE_INVALID")
    require(host["Runtime"] == "ouf-semantic-admitted-v2", "R3_DOCKER_RUNTIME_DRIFT")
    policy = host["RestartPolicy"]["Name"]
    require(policy in {"no", "always", "on-failure", "unless-stopped"}, "R3_DOCKER_RESTART_POLICY_INVALID")
    return {**{k: state[k] for k in ("Status", "Running", "Pid", "StartedAt")},
            "RestartCount": row["RestartCount"], "Runtime": host["Runtime"], "RestartPolicy": policy}


def terminal_binding(runtime, cfg, head, row):
    """Terminal history keeps its original configuration and authenticated entry."""
    require(row["state"] in TERMINAL, "R3_EPOCH_AUTHORIZATION_DRIFT")
    for sequence in range(1, head["sequence"] + 1):
        raw = runtime.read(Path(cfg["operation"]["authorizationRoot"]) / f"{sequence}.json")
        if sha(raw) == row["authorizationSha256"]:
            payload = A.validate(raw)
            require(payload["decision"] == "OPERATE" and payload["runtimeConfigurationSha256"] == row["configurationHash"],
                    "R3_EPOCH_AUTHORIZATION_DRIFT")
            return
    require(False, "R3_EPOCH_AUTHORIZATION_DRIFT")


def broker_denials(runtime, registry, cid, current):
    """Read broker denial receipts with matching file, CID, epoch and mode."""
    found = []
    if current is None:
        return found
    for number in (current, current - 1) if current > 1 else (current,):
        root = Path(registry) / cid / "epochs" / str(number)
        try:
            paths = sorted(root.glob("broker-denial-*.json"))
        except Exception:
            found.append({"invalid": "BROKER_DENIAL_LIST_FAILED"})
            continue
        for path in paths:
            try:
                raw = runtime.read(path)
                mode = path.name[len("broker-denial-"):-len(".json")]
                found.append(C.B.validate_denial(raw, cid, number, mode))
            except Exception:
                found.append({"invalid": "BROKER_DENIAL_INVALID"})
    return found


def observe(args, *, output_exists=False, deadline=None, locked_cids=(), for_submission=False,
            stop_cleanup=None, head_only=False):
    S = I.native_switch()
    root = V.absolute(args.install_root)
    V.private_directory(root)
    if not head_only: I.output_directory(args.output_directory, root, S, absent=not output_exists)
    wrapper = S.custody(args.wrapper, 0o755)[0]
    require(sha(wrapper) == args.wrapper_sha256, "R3_WRAPPER_DRIFT")
    code_root = I.wrapper_code_root(root, wrapper)
    if code_root != root:
        V.private_directory(root / "versions")
        V.private_directory(code_root)
    runtime_path = code_root / "source" / C.RUNTIME
    runtime_raw = S.custody(runtime_path, 0o600)[0]
    runtime_hash = sha(runtime_raw)
    require(runtime_hash in I.installed_runtime_hashes(), "R3_SOURCE_HASH_DRIFT")
    runtime = I.compiled(runtime_raw, runtime_path, "r3_operate_installed_runtime", runtime_hash)
    cfg, raw = runtime.load_configuration(code_root / "runtime-configuration.json")
    runtime.verify_files(cfg)
    require(cfg["registryRoot"] == str(root / "registry")
            and cfg["operation"]["authorizationRoot"] == str(root / "authorization"),
            "R3_INSTALLED_ROOT_DRIFT")
    require(wrapper == I.wrapper_bytes(cfg["pythonPath"], code_root), "R3_WRAPPER_DRIFT")
    if head_only: return authenticated_head(runtime, cfg, raw, S, args, wrapper)
    auth, epochs = runtime.operation_modules(cfg)
    cids = sorted(cfg["candidates"])
    sup = C.document(runtime.bound_bytes(cfg["leaseQuiesce"]["configuration"]))
    boot = epochs.boot_id()
    with ExitStack() as locks:
        recovery = False
        if getattr(args, "action", None) == "start":
            for cid in cids:
                row = epochs.current(cfg["registryRoot"], cid)
                if row and row["state"] not in TERMINAL and row["bootId"] != boot:
                    if locked_cids:
                        require(sorted(locked_cids) == cids, "R3_OPERATION_LOCK_DRIFT")
                    else:
                        locks.enter_context(I.operation_locks(root, cids))
                    lock = sup["coordinator"]["commonLockPath"]
                    locks.enter_context(I.guard(SimpleNamespace(lock=lock), V.guard_lock(S, lock)))
                    recovery = True
                    break
        return observe_operation(args, deadline, runtime, cfg, raw, wrapper, auth, epochs, sup, boot, recovery,
                                 for_submission, stop_cleanup, locks, root, cids)


def prove_previous_epoch(runtime, cfg, raw, head, cid, role, row, frame):
    require(head["decision"] == "OPERATE" and row["authorizationSha256"] == head["sha256"],
            "R3_PREVIOUS_BOOT_EPOCH_AUTHORIZATION")
    require(row["configurationHash"] == sha(raw), "R3_PREVIOUS_BOOT_EPOCH_CONFIGURATION")
    require(row["containerId"] == cid == head["authorization"]["roles"][role]["containerId"],
            "R3_PREVIOUS_BOOT_EPOCH_COHORT")
    require(frame["Status"] in {"exited", "created"} and frame["Running"] is False and frame["Pid"] == 0,
            "R3_PREVIOUS_BOOT_EPOCH_DOCKER")
    root = Path(row["runtimeRoot"] or "")
    parent = Path(cfg["runtimeStateRoot"])
    require(root.is_absolute() and root.resolve() == root and root.is_relative_to(parent) and root != parent,
            "R3_PREVIOUS_BOOT_EPOCH_RUNTIME_ROOT")
    try:
        status = runtime.inactive(cfg, cid, "state", root, ["--root", str(root), "state", cid])
    except Exception:
        require(False, "R3_PREVIOUS_BOOT_EPOCH_RUNC")
    require(status == 1, "R3_PREVIOUS_BOOT_EPOCH_RUNC")
    return {"epoch": row["epoch"], "abandonedJournalSha256": sha(canonical({**row, "state": "ABANDONED"}))}


def observe_cohort(args, deadline, runtime, cfg, raw, wrapper, auth, epochs, sup, boot, recovery, *, for_submission, stop_cleanup=None):
    S = I.native_switch()
    # The boot driver reads this same authenticated pair before selecting
    # a receipt. Recheck both roles on every operate observation.
    head = cohort_head(runtime, cfg, raw, auth)
    version = C.composition_version(head['sequence'], head['authorization'])
    starting = getattr(args, 'action', None) in {'start', 'restart-one'}
    if starting and version >= 25:
        from .semantic_identity_v25 import semantic_kernel
        semantic_kernel()
    authorization = {k: head[k] for k in ("sha256", "sequence", "decision")}
    if 'compositionCeiling' in head['authorization']:
        authorization['compositionCeiling'] = head['authorization']['compositionCeiling']
    if getattr(args, 'action', None) == 'start' and version >= 25:
        from tools.semantic_provider_routes.quota_migration import start_window
        window = start_window(head['authorization'], cfg['operation']['authorizationRoot'])
        if window is not None:
            authorization['quotaWindow'] = window

    def remaining():
        if deadline is None:
            return min(30, args.timeout_seconds)
        seconds = deadline - time.monotonic()
        require(seconds > 0, "R3_READBACK_TIMEOUT")
        return min(30, seconds)

    candidates = {}
    abandon = {}
    for cid, item in sorted(cfg["candidates"].items()):
        row = epochs.current(cfg["registryRoot"], cid)
        epoch = None
        previous_boot = recovery and row is not None and row["state"] not in TERMINAL and row["bootId"] != boot
        if row is not None:
            if row["state"] in TERMINAL:
                terminal_binding(runtime, cfg, head, row)
            elif not previous_boot:
                require(row["bootId"] == boot, "R3_EPOCH_BOOT_DRIFT")
                require(row["authorizationSha256"] == head["sha256"]
                        and row["configurationHash"] == sha(raw), "R3_EPOCH_AUTHORIZATION_DRIFT")
            epoch = {k: row[k] for k in ("epoch", "state", "bootId", "failure")}
            epoch["live"] = epochs.live(row, boot)
        # Historical journal is read with the installed validator, never rewritten.
        previous = None
        if row is not None and row["epoch"] > 1:
            number = row["epoch"] - 1
            old = epochs.validate_journal(runtime.read(Path(cfg["registryRoot"]) / cid /
                        "epochs" / str(number) / "adapter.json"), cid, number)
            terminal_binding(runtime, cfg, head, old)
            previous = {k: old[k] for k in ("epoch", "state")}
            if old["state"] == "ABANDONED":
                previous["abandonedJournalSha256"] = sha(canonical(old))
        frame = docker_fields(docker(args, "inspect", cid, timeout=remaining()), cid)
        if previous_boot:
            abandon[item["role"]] = prove_previous_epoch(runtime, cfg, raw, head, cid, item["role"], row, frame)
        elif row is not None and row["state"] == "STARTED" and frame["Running"]:
            require(frame["Pid"] == row["generation"]["pid"], "R3_EPOCH_DOCKER_PID_DRIFT")
        candidates[item["role"]] = {"cid": cid, "epoch": epoch, "previousEpoch": previous, "docker": frame,
            "denials": broker_denials(runtime, cfg["registryRoot"], cid, row["epoch"] if row else None)}

    if starting and version >= 25:
        from .semantic_identity_v25 import semantic_observe
        spec = sup['semanticIngress']
        first, _ = semantic_observe(spec['profile'], spec['commands'])
        second, _ = semantic_observe(spec['profile'], spec['commands'])
        require(first == second, 'R3_SEMANTIC_EPOCH_CHANGED')
    require(sup["registryRoot"] == cfg["registryRoot"]
            and sup["authorizationRoot"] == cfg["operation"]["authorizationRoot"], "R3_SUPERVISOR_ROOT_DRIFT")
    properties = command(args.systemctl, args.systemctl_sha256,
        ["show", I.UNIT, "--property=ActiveState", "--property=SubState", "--property=NRestarts"], remaining())
    fields = dict(line.split("=", 1) for line in properties.decode("ascii").splitlines())
    require(set(fields) == {"ActiveState", "SubState", "NRestarts"}
            and fields["NRestarts"].isdigit(), "R3_SUPERVISOR_UNIT_INVALID")
    for name in ("ActiveState", "SubState"):
        require(re.fullmatch(r"[a-z-]{1,40}", fields[name]), "R3_SUPERVISOR_UNIT_INVALID")
    fields["NRestarts"] = int(fields["NRestarts"])
    status = C.document(S.custody(sup["statusPath"], 0o600)[0])
    require(status.get("schema") == "ouf.semantic-provider-lease-supervisor-status.v1"
            and status["state"] in {"WAITING", "ACTIVE", "PARKED_RATE_LIMITED", "STOPPED", "FAILED"}
            and type(status["epochs"]) is dict and set(status["epochs"]) == set(ROLES)
            and all(v is None or type(v) is int and v >= 1 for v in status["epochs"].values())
            and type(status["activationsLastHour"]) is int and status["activationsLastHour"] >= 0
            and (status["authorizationSequence"] is None or type(status["authorizationSequence"]) is int),
            "R3_SUPERVISOR_STATUS_INVALID")
    public_code(status["reason"], "R3_SUPERVISOR_REASON_INVALID")
    supervisor = {"unit": fields, **{k: status[k] for k in
                  ("state", "reason", "epochs", "activationsLastHour", "authorizationSequence")}}
    if version >= 25:
        epoch = status.get('semanticEpoch')
        require(epoch is None or type(epoch) is str and re.fullmatch('[0-9a-f]{64}', epoch),
                'R3_SUPERVISOR_STATUS_INVALID')
        supervisor['semanticEpoch'] = epoch
    journal = C.document(S.custody(sup["coordinator"]["journalPath"], 0o600)[0])
    public_code(journal["state"], "R3_LEASE_STATE_INVALID")
    require(type(journal["leaseAuthorized"]) is bool, "R3_LEASE_STATE_INVALID")
    lease = {k: journal[k] for k in ("state", "leaseAuthorized")}
    nft = decode(command(args.nft, args.nft_sha256, ["-j", "list", "tables"], remaining()))
    tables = {(r["table"]["family"], r["table"]["name"]) for r in nft["nftables"] if "table" in r}
    kernel_state = {}
    if starting and version >= 12:
        owner = C.document(runtime.bound_bytes(sup['coordinator']['ownerConfiguration']))
        require(owner['nftPath'] == args.nft and owner['nftSha256'] == args.nft_sha256,
                'R3_COORDINATOR_BINDING_DRIFT')
        kernel_state['leaseKernel'] = lease_kernel_state(owner, journal, tables,
            lambda family, name: decode(command(args.nft, args.nft_sha256,
                ['-j', 'list', 'table', family, name], remaining())),
            coordinator=sup['coordinator'], head=head, deadline=deadline,
            closed_required=bool(abandon), lock_held=recovery)
    present = {}
    for role in ROLES:
        name = head["authorization"]["roles"][role]["tableName"]
        require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name), "R3_TABLE_NAME_INVALID")
        present[role] = {"tableName": name, **{family: (family, name) in tables for family in ("inet", "bridge")}}
    if abandon:
        require(lease == {"state": "QUIESCED", "leaseAuthorized": False}, "R3_PREVIOUS_BOOT_EPOCH_LEASE")
        require("leaseKernel" in kernel_state, "R3_PREVIOUS_BOOT_EPOCH_INGRESS")
        kernel_state.update(epochsToAbandon=abandon, recoveryBootId=boot)
        require(not any(t[f] for t in present.values() for f in ("inet", "bridge")),
                "R3_PREVIOUS_BOOT_EPOCH_INGRESS")
    runtime.verify_files(cfg)
    require(S.custody(args.wrapper, 0o755)[0] == wrapper, "R3_WRAPPER_DRIFT")
    def authenticate():
        for cid in sorted(cfg["candidates"]):
            require(runtime.authorization_head(cfg, raw, cid, auth) == head,
                    "R3_AUTHORIZATION_CHANGED_DURING_OBSERVATION")
        return head
    snapshot = {"authorization": authorization, "configurationSha256": sha(raw), "candidates": candidates,
                "tables": present, "supervisor": supervisor, "lease": lease, **kernel_state}
    observe_stop_residue(args, runtime, cfg, head, epochs, sup, boot, snapshot, authenticate, stop_cleanup)
    if for_submission:
        require('leaseKernel' in snapshot, 'R3_LEASE_KERNEL_GENERATION_DRIFT')
        def authenticate_submission(api):
            from tools.semantic_lease_kernel_migration import g3_journal
            # An interrupted issuer may have left a complete, visible signature.
            chain = Path(cfg['operation']['authorizationRoot'])
            for suffix in ('json', 'signature.json'):
                path = chain / f"{head['sequence']}.{suffix}"
                g3_journal.sync_verified(api, path, api.private(path), 'G3_AUTHORIZATION_CHANGED')
            return authenticate()
        return snapshot, (sup['coordinator'], snapshot['leaseKernel'], owner, journal, authenticate_submission)
    return snapshot


def lease_kernel_state(owner, journal, tables, read, *, coordinator=None, head=None, deadline=None,
                       closed_required=False, lock_held=False):
    """Start gate only: no nft writes, seal adoption or migration effects."""
    kernel = owner['kernel']
    generation = owner.get('generation', kernel.get('generation'))
    require(type(generation) is int and generation in (2, 3), 'R3_LEASE_KERNEL_GENERATION_DRIFT')
    if generation == 3:
        from . import lease_kernel_g3
        require(type(owner.get('generation')) is int and owner['generation'] == 3
                and coordinator is not None and head is not None, 'G3_BINDING')
        # Preflight rejects a legacy signed lease before reading the g3 instance.
        require('projection' in head['authorization']['lease'], 'R3_LEASE_KERNEL_GENERATION_DRIFT')
        if closed_required:
            require(journal['state'] == 'QUIESCED', 'R3_PREVIOUS_BOOT_EPOCH_LEASE')
        try:
            return lease_kernel_g3.observe(owner, journal, coordinator, head, deadline=deadline, lock_held=lock_held)
        except (OSError, KeyError, ValueError, TypeError) as exc:
            code = str(exc) if isinstance(exc, ValueError) and CODE.fullmatch(str(exc)) else 'G3_EVIDENCE'
            raise A.OperationDenied(code) from exc
    if coordinator is not None:
        require(all(journal.get(k) == v for k, v in owner['binding'].items()), 'R3_COORDINATOR_BINDING_DRIFT')
    if head is not None:
        require(A.lease_generation(head['authorization']['lease']) == 2, 'R3_LEASE_KERNEL_GENERATION_DRIFT')
    if coordinator is not None and 'bootPointer' in coordinator:
        from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
        _, receipt = boot.sealed_receipt(coordinator['bootPointer'])
        require(receipt['generation'] == 2 and receipt['configurationHash'] ==
                coordinator['ownerConfiguration']['sha256'], 'R3_LEASE_KERNEL_GENERATION_DRIFT')
    name = kernel['tableName']
    require(type(kernel.get('generation')) is int and kernel['generation'] == 2
            and kernel.get('providerFlowMatch') == 'ORIGINAL_TUPLE' and name.endswith('_g2'),
            'R3_LEASE_KERNEL_GENERATION_DRIFT')
    require(journal.get('state') != 'BLOCKED', 'R3_LEASE_KERNEL_JOURNAL_BLOCKED')
    require(not any((f, name[:-3]) in tables for f in ('inet', 'bridge')),
            'R3_LEASE_KERNEL_NOT_FINALIZED')
    require(all((f, name) in tables for f in ('inet', 'bridge')), 'R3_LEASE_KERNEL_STRUCTURE_DRIFT')
    actual = {f: read(f, name) for f in ('inet', 'bridge')}
    require(I.lease_structure_hash(actual) == owner['expectedStructureHash']
            == owner['binding']['leaseStructureHash'], 'R3_LEASE_KERNEL_STRUCTURE_DRIFT')
    if closed_required:
        # nft reports remaining time in whole seconds. A listed zero can
        # represent a final fraction of a second. Absence proves expiration.
        for table in actual.values():
            for item in table["nftables"]:
                if "set" in item:
                    require(item["set"].get("elem", []) == [], "R3_PREVIOUS_BOOT_EPOCH_INGRESS")
    return {'generation': 2, 'predecessorAbsent': True, 'structureHash': owner['expectedStructureHash']}


def running(row):
    d, e = row["docker"], row["epoch"]
    return (d["Status"] == "running" and d["Running"] and d["Pid"] > 1
            and e is not None and e["state"] == "STARTED" and e["live"])


def service_active(observation):
    unit = observation["supervisor"]["unit"]
    return unit["ActiveState"] == "active" and unit["SubState"] == "running"


def active(observation):
    sup = observation["supervisor"]
    return (service_active(observation) and sup["state"] == "ACTIVE"
            and ('semanticEpoch' not in sup or sup['semanticEpoch'] is not None)
            and sup["authorizationSequence"] == observation["authorization"]["sequence"]
            and sup["epochs"] == {r: observation["candidates"][r]["epoch"]["epoch"] for r in ROLES})


def quiesced(observation):
    return observation["lease"] == {"state": "QUIESCED", "leaseAuthorized": False}


def preconditions(args, observation):
    require(args.action != "restart-policy", "R3_RESTART_POLICY_DISABLED_D045")
    rows, sup = observation["candidates"], observation["supervisor"]
    if args.action == "start":
        window = observation['authorization'].get('quotaWindow')
        if window is not None:
            from tools.semantic_provider_routes import quota_window as W
            W.check(SimpleNamespace(window=window['path'], window_sha256=window['sha256']))
        require(all(rows[r]["docker"]["RestartPolicy"] == "no" for r in ROLES),
                "R3_RESTART_POLICY_MUST_BE_NO")
        require(VR.cohort_idle(observation), "R3_START_CANDIDATES_NOT_IDLE")
        require(service_active(observation) and sup["state"] == "WAITING"
                and sup["authorizationSequence"] == observation["authorization"]["sequence"],
                "R3_START_SUPERVISOR_NOT_WAITING")
        require(quiesced(observation), "R3_START_LEASE_NOT_QUIESCED")
    elif args.action == "restart-one":
        require(all(running(v) for v in rows.values()), "R3_RUNNING_EPOCHS_REQUIRED")
        require(active(observation), "R3_RESTART_SUPERVISOR_NOT_ACTIVE")
    else:
        require("failedRoleTables" in observation or any(v["docker"]["Running"] and v["docker"]["Status"] == "running"
                                                        for v in rows.values()), "R3_STOP_NO_RUNNING_CANDIDATE")


def proposal(args, observation):
    preconditions(args, observation)
    state = {"schema": SCHEMA, "action": args.action, "role": args.role,
             "installRoot": args.install_root, "outputDirectory": args.output_directory,
             "timeoutSeconds": args.timeout_seconds, "observation": observation,
             "bindings": {k: getattr(args, k) for k in ("wrapper", "wrapper_sha256", "docker",
                 "docker_sha256", "docker_socket", "systemctl", "systemctl_sha256", "nft", "nft_sha256")},
             **COUNTERS}
    if args.action == "start":
        state["volatileRestore"] = VR.plan(args, observation)
    return I.digest_plan(state)


def reached(args, before, after, *, before_cleanup=False):
    if any(before[k] != after[k] for k in ("configurationSha256", "authorization")):
        return False
    if before.get('leaseKernel', {}).get('generation') == 3 and before['leaseKernel'] != after.get('leaseKernel'):
        return False
    if any(before["candidates"][r]["cid"] != after["candidates"][r]["cid"] for r in ROLES):
        return False
    rows = after["candidates"]
    if args.action == "stop":
        return (all(v["docker"]["Status"] == "exited" and not v["docker"]["Running"]
                    and v["docker"]["Pid"] == 0 and v["epoch"] is not None
                    and v["epoch"]["state"] in TERMINAL for v in rows.values())
                and service_active(after) and after["supervisor"]["state"] == "WAITING" and quiesced(after)
                and stop_tables_reached(after["tables"], before["failedRoleTables"]["role"] if before_cleanup else None))
    if args.action == "restart-policy":
        return False
    if not all(running(v) for v in rows.values()):
        return False
    if args.action == "start" and not all(v["docker"]["RestartPolicy"] == "no"
                                          for v in rows.values()):
        return False
    if not active(after):
        return False
    for role in ROLES:
        old, new = before["candidates"][role], rows[role]
        if args.action == "start" or role == args.role:
            number = (old["epoch"]["epoch"] if old["epoch"] else 0) + 1
            if new["epoch"]["epoch"] != number:
                return False
            if role in before.get("epochsToAbandon", {}):
                expected = {**before["epochsToAbandon"][role], "state": "ABANDONED"}
                if new["previousEpoch"] != expected or new["epoch"]["bootId"] != before["recoveryBootId"]:
                    return False
            if args.action == "restart-one" and new["previousEpoch"] != {
                    "epoch": number - 1, "state": "DELETED"}:
                return False
        elif new["epoch"] != old["epoch"] or new["docker"]["Pid"] != old["docker"]["Pid"]:
            return False
    return (after["lease"] == {"state": "LEASE_READY", "leaseAuthorized": True}
            and all(t[f] for t in after["tables"].values() for f in ("inet", "bridge")))


def requests(args, before):
    require(args.action != "restart-policy", "R3_RESTART_POLICY_DISABLED_D045")
    rows = before["candidates"]
    if args.action == "restart-one":
        return [(args.role, ["restart", "--time", "30", rows[args.role]["cid"]])]
    verb = {"start": ["start"], "stop": ["stop", "--time", "30"]}[args.action]
    return [(role, [*verb, rows[role]["cid"]]) for role in ROLES
            if args.action != "stop" or rows[role]["docker"]["Running"]]


def inspect_partial_start(args, before, report, deadline):
    # Even if the signed head or the kernel evidence now denies a full observation,
    # Docker can still report what happened to the CIDs in the approved plan.
    partial = report.setdefault("partialObservation", {})
    for role in ROLES:
        cid = before["candidates"][role]["cid"]
        row = partial.setdefault(role, {"cid": cid, "postAttempted": role != report["deniedRequest"]["role"]})
        try:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "R3_READBACK_TIMEOUT")
            row["docker"] = docker_fields(docker(args, "inspect", cid, timeout=min(30, remaining)), cid)
            row.pop("observationError", None)
        except Exception as error:
            row["observationError"] = error_fields(error)
    return (all("observationError" not in row for row in partial.values())
            and any(row["postAttempted"] and row["docker"]["Status"] in {"running", "restarting"}
                    for row in partial.values()))


def poll(args, before, report, *, before_cleanup=False, deadline=None):
    deadline = time.monotonic() + args.timeout_seconds if deadline is None else deadline
    denied = report.get("deniedRequest")
    bounded = denied or before.get('leaseKernel', {}).get('generation') == 3
    while True:
        partial_started = (denied and inspect_partial_start(args, before, report, deadline)
                           and time.monotonic() <= deadline)
        try:
            latest = observe(args, output_exists=True, deadline=deadline)
            report["lastObservation"] = latest
            report.pop("observationError", None)
            if reached(args, before, latest, before_cleanup=before_cleanup) and (not bounded or time.monotonic() <= deadline):
                return
        except Exception as error:
            report["observationError"] = error_fields(error)
        if partial_started:
            return
        if time.monotonic() >= deadline:
            if denied:
                report["partialReadbackTimeout"] = True
                return
            raise A.OperationDenied("R3_READBACK_TIMEOUT")
        time.sleep(min(.2, max(0, deadline - time.monotonic())))


def read_start_response(client, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, 'R3_DOCKER_REQUEST_TIMEOUT')
    client.sock.response_deadline = deadline
    client.sock.settimeout(remaining)
    with client.getresponse() as response:
        require(time.monotonic() < deadline, 'R3_DOCKER_REQUEST_TIMEOUT')
        require(response.status == 204, 'R3_DOCKER_REQUEST_FAILED')


def submit_governed(args, before, latest, context, calls, counter, report):
    from . import lease_kernel_g3
    from tools.semantic_provider_routes.routes import Held as QuotaHeld

    errors = []
    pending = []
    require(latest['leaseKernel']['generation'] == before['leaseKernel']['generation'],
            'R3_LEASE_KERNEL_GENERATION_DRIFT')
    with ExitStack() as connections, ThreadPoolExecutor(max_workers=len(calls)) as readers:
        with lease_kernel_g3.submission_gate(*context) as verify:
            require(all(latest.get(k) == before[k] for k in
                        ('configurationSha256', 'authorization', 'leaseKernel', 'lease'))
                    and requests(args, latest) == calls, 'G3_BINDING')
            clients = [(role, *lease_kernel_g3.connect_request(args, argv[-1], connections))
                       for role, argv in calls]
            for role, client, resource in clients:
                # No socket bytes or attempted-POST count until admission succeeds.
                try:
                    verify()
                    if 'quotaWindow' in latest['authorization']:
                        preconditions(args, latest)
                except Exception as exc:
                    code = 'G3_EVIDENCE'
                    if (isinstance(exc, (A.OperationDenied, QuotaHeld, ValueError))
                            and CODE.fullmatch(str(exc))) or I.public(exc) == 'OPERATION_NOT_OPERATE':
                        code = str(exc)
                    if not report[counter]:
                        if isinstance(exc, QuotaHeld):
                            raise
                        raise A.OperationDenied(code) from exc
                    report["deniedRequest"] = {"role": role, "reason": code}
                    break
                report[counter] += 1
                deadline = time.monotonic() + args.timeout_seconds
                try:
                    client.request('POST', resource, body=b'')
                    pending.append((role, readers.submit(read_start_response, client, deadline)))
                except Exception as error:
                    errors.append({'role': role, **error_fields(error)})
        for role, response in pending:
            try:
                response.result()
            except TimeoutError:
                errors.append({'role': role, 'reason': 'R3_DOCKER_REQUEST_TIMEOUT'})
            except Exception as error:
                errors.append({'role': role, **error_fields(error)})
    return errors


def apply(args, plan, report):
    require(args.plan_sha256 == plan["planSha256"], "R3_PLAN_DIGEST_CHANGED")
    before = observe(args)
    report["lastObservation"] = before
    require(proposal(args, before) == plan, "R3_PLAN_DIGEST_CHANGED")
    output = Path(args.output_directory)
    # Do not hold runtime CID/guard locks: docker's children need those locks.
    output.mkdir(mode=0o700)
    report.update(outputCreated=True, doNotRerunApply=True, planSha256=plan["planSha256"])
    I.native_switch().sync(output.parent)
    I.write_once(output / "operate-claim.json", canonical(plan), report)
    if args.action == "start":
        VR.apply(args, before, plan["volatileRestore"], report,
                 lambda: observe(args, output_exists=True,
                                 locked_cids=[v["cid"] for v in before["candidates"].values()]))
    authorization = before['authorization']
    context = None
    if args.action in {'start', 'restart-one'} and C.composition_version(authorization['sequence'], authorization) >= 12:
        # Volatile restore can take time: recheck the v12 gate immediately
        # before submitting any request that starts a container.
        if 'leaseKernel' in before:
            current, context = observe(args, output_exists=True, for_submission=True)
        else:
            current = observe(args, output_exists=True)
        preconditions(args, current)
        if 'quotaWindow' in authorization or 'quotaWindow' in current['authorization']:
            require(current['authorization'] == authorization, "R3_PLAN_DIGEST_CHANGED")
        if "epochsToAbandon" in before or "epochsToAbandon" in current:
            require(current == before, "R3_PLAN_DIGEST_CHANGED")
    calls = requests(args, before)
    counter = {"start": "dockerStartRequests", "stop": "dockerStopRequests",
               "restart-one": "dockerRestartRequests"}[args.action]

    def invoke(argv):
        try:
            docker(args, *argv)
            return None
        except Exception as error:
            return error_fields(error)

    # Submit BOTH starts before waiting: cohort-ready needs the sibling's runc create.
    errors = []
    if context is not None:
        errors = submit_governed(args, before, current, context, calls, counter, report)
    elif args.action in {"start", "stop"}:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = []
            for role, argv in calls:
                report[counter] += 1  # count attempted requests even if exec/timeout fails
                report["doNotRerunApply"] = True
                futures.append((role, pool.submit(invoke, argv)))
            for role, future in futures:
                error = future.result()
                if error:
                    errors.append({"role": role, **error})
    else:
        for role, argv in calls:
            report[counter] += 1
            report["doNotRerunApply"] = True
            error = invoke(argv)
            if error:
                errors.append({"role": role, **error})
    report["requestErrors"] = errors
    finish_lifecycle_readback(args, before, report, errors)
    require("deniedRequest" not in report, "R3_PARTIAL_START_DENIED")
    require(not errors, "R3_DOCKER_REQUEST_FAILED")
    report.update(status=SUCCESS[args.action])


def arguments(argv=None):
    parser = I.Arguments(description="Governed R3 lifecycle")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--action", required=True, choices=tuple(SUCCESS))
    parser.add_argument("--role", choices=ROLES)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    for name in ("volatile-rootfs-result", "volatile-rootfs-result-sha256", "volatile-source"):
        parser.add_argument("--" + name)
    for name in ("install-root", "wrapper", "wrapper-sha256", "docker", "docker-sha256", "docker-socket",
                 "systemctl", "systemctl-sha256", "nft", "nft-sha256", "output-directory"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(1 <= args.timeout_seconds <= 600, "INVALID_ARGUMENTS")
    require((args.action == "restart-one") == (args.role is not None), "INVALID_ARGUMENTS")
    require(args.apply == (args.plan_sha256 is not None), "INVALID_ARGUMENTS")
    require(all(V.hashed(v) for k, v in vars(args).items() if k.endswith("sha256") and v is not None),
            "INVALID_ARGUMENTS")
    require(re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", args.docker_socket), "INVALID_ARGUMENTS")
    return args


def main(argv=None):
    report = {"schema": SCHEMA, "status": "HELD", "doNotRerunApply": False, **COUNTERS}
    args = None
    try:
        args = arguments(argv)
        report.update(action=args.action, role=args.role)
        require(sys.platform == "linux" and os.geteuid() == os.getegid() == 0, "ROOT_CUSTODY_REQUIRED")
        require(sys.flags.isolated and sys.flags.dont_write_bytecode, "ISOLATED_PYTHON_REQUIRED")
        os.umask(0o077)
        if args.apply and os.path.lexists(args.output_directory):
            report["doNotRerunApply"] = True
        with I.module_scope():
            observation = observe(args)
            report["lastObservation"] = observation
            plan = proposal(args, observation)
            if args.plan:
                report.update(plan, status="PLAN_READY")
            else:
                apply(args, plan, report)
    except Exception as error:
        report.update(status="HELD", **error_fields(error))
    if report.get("outputCreated"):
        try:
            I.write_once(Path(args.output_directory) / "result.json", canonical(report), report)
        except Exception as error:
            report.update(status="HELD", diagnosisSaved=False, **error_fields(error))
    print(canonical(report).decode("ascii"), flush=True)
    return int(report["status"] == "HELD")


def observe_operation(args, deadline, runtime, cfg, raw, wrapper, auth, epochs, sup, boot, recovery,
                      for_submission, stop_cleanup, locks, root, cids):
    if stop_cleanup is not None:
        from tools.semantic_lease_kernel_migration import boot_dispatcher
        require(args.action == "stop" and not for_submission, "R3_FAILED_ROLE_CLEANUP_SCOPE")
        locks.enter_context(I.operation_locks(root, cids))
        locks.enter_context(boot_dispatcher.directory_lock(root / "authorization"))
    return observe_cohort(args, deadline, runtime, cfg, raw, wrapper, auth, epochs, sup, boot, recovery,
                          for_submission=for_submission, stop_cleanup=stop_cleanup)


def exited(row, states):
    docker, epoch = row["docker"], row["epoch"]
    return (docker["Status"] == "exited" and docker["Running"] is False and docker["Pid"] == 0
            and epoch is not None and epoch["state"] in states and epoch["live"] is False)


def observe_stop_residue(args, runtime, cfg, head, epochs, sup, boot, snapshot, authenticate, approved):
    authenticate()
    if getattr(args, "action", None) != "stop":
        require(approved is None, "R3_FAILED_ROLE_CLEANUP_SCOPE")
        return
    rows, tables = snapshot["candidates"], snapshot["tables"]
    if approved is None:
        residuals = [role for role in ROLES if exited(rows[role], {"FAILED"})
                     and any(tables[role][family] for family in ("inet", "bridge"))]
        if not residuals:
            return
        require(len(residuals) == 1, "R3_FAILED_ROLE_CLEANUP_SCOPE")
        role, = residuals
    else:
        role = approved["failedRoleTables"]["role"]
    peer, = set(ROLES) - {role}
    failed, other = rows[role], rows[peer]
    present = tuple(tables[role][family] for family in ("inet", "bridge"))
    if approved is not None:
        old = approved["candidates"][peer]
        require(all(snapshot[k] == approved[k] for k in ("authorization", "configurationSha256"))
                and failed == approved["candidates"][role]
                and exited(other, TERMINAL) and other["cid"] == old["cid"]
                and all(other["epoch"][k] == old["epoch"][k] for k in ("epoch", "bootId"))
                and other["docker"]["StartedAt"] == old["docker"]["StartedAt"]
                and not any(tables[peer][family] for family in ("inet", "bridge")),
                "R3_FAILED_ROLE_STOP_READBACK_DRIFT")
        if not any(present):
            return  # The runtime has already removed both families.
    peer_presence = tuple(tables[peer][family] for family in ("inet", "bridge"))
    if approved is None and exited(other, TERMINAL) and any(peer_presence):
        # The peer still owns a table while its stop finishes. Publish the
        # observation; a stop plan cannot claim residual-only cleanup yet.
        return
    cid = failed["cid"]
    require(exited(failed, {"FAILED"}) and other["epoch"] is not None
            and other["epoch"]["bootId"] == failed["epoch"]["bootId"] == boot
            and (running(other) and peer_presence == (True, True)
                 or exited(other, TERMINAL) and peer_presence == (False, False))
            and failed["epoch"]["failure"] == "TWO_PHASE_BROKER_DENIED"
            and any(denial.get("containerId") == cid and denial.get("epoch") == failed["epoch"]["epoch"]
                    and denial.get("mode") == "prepare" and denial.get("reason") == "COMMON_LOCK_TIMEOUT"
                    for denial in failed["denials"])
            and present == (True, True) and service_active(snapshot) and quiesced(snapshot)
            and snapshot["supervisor"]["state"] == "WAITING"
            and snapshot["supervisor"]["reason"] == "EPOCH_NOT_LIVE",
            "R3_FAILED_ROLE_CLEANUP_SCOPE")
    epoch = epochs.current(cfg["registryRoot"], cid)
    require(epoch is not None and all(epoch[k] == failed["epoch"][k] for k in ("epoch", "bootId", "state", "failure"))
            and epoch["authorizationSha256"] == head["sha256"]
            and epoch["configurationHash"] == snapshot["configurationSha256"], "R3_FAILED_ROLE_EPOCH_DRIFT")
    approved_proof = None if approved is None else approved["failedRoleTables"]
    with I.module_scope():
        proof, rollback = failed_role_gate(runtime, cfg, head, sup, cid, epoch, args, approved_proof, role)
        if approved_proof is not None:
            authenticate()
            # The preexec owner reacquires the common lock and verifies quiescence,
            # generation and exact tables before performing the existing rollback.
            rollback()
        snapshot["failedRoleTables"] = proof


def failed_role_host_names(profile):
    # Preexec has already verified the one-to-one linkage with the host attachments.
    return {str(link["hostIfindex"]): attachment["interface"]
            for link, attachment in zip(profile["namespaceLinks"], profile["policy"]["attachments"], strict=True)}


def normalize_failed_role_ifindexes(backend, profile, tables):
    """Recover nft's name rendering for the failed role's vanished host ports."""
    from copy import deepcopy

    host_names = failed_role_host_names(profile)
    normalized = deepcopy(tables)
    replaced = False
    for table in normalized.values():
        for row in table["nftables"]:
            for expr in row.get("rule", {}).get("expr", ()):
                match = expr.get("match")
                if not isinstance(match, dict) or match.get("left") not in (
                        {"meta": {"key": "iif"}}, {"meta": {"key": "oif"}}):
                    continue
                right = match.get("right")
                if type(right) is str and not re.fullmatch(r"[+-]?[0-9]+", right):
                    continue
                require(type(right) in (int, str) and str(right) in host_names, "R3_FAILED_ROLE_TABLES_DRIFT")
                match["right"] = host_names[str(right)]
                replaced = True
    if not replaced:
        return tables
    require_failed_role_interfaces_absent(backend, host_names)
    return normalized


def require_failed_role_interfaces_absent(backend, host_names):
    # A successful host listing proves absence by both name and index,
    # including a port whose name or index has been reused.
    drift = "R3_FAILED_ROLE_TABLES_DRIFT"
    try:
        live = decode(backend.run("ip", ["-j", "link", "show"]))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        raise A.OperationDenied(drift) from None
    require(type(live) is list and live and all(
        type(link) is dict and type(link.get("ifindex")) is int and link["ifindex"] > 0
        and type(link.get("ifname")) is str and link["ifname"] for link in live), drift)
    require(all(str(link["ifindex"]) not in host_names and link["ifname"] not in host_names.values()
                for link in live), drift)


def verify_failed_role_tables(backend, profile, record, *, require_absence=False):
    drift = "R3_FAILED_ROLE_TABLES_DRIFT"

    def exact(tables):
        return (backend.footprint(tables) == profile["expectedFootprint"]
                and backend.structure_hash(tables) == record["sharedStructureHash"])

    tables = backend.tables()
    require(tables is not None, drift)
    normalization_required = not exact(tables)
    if normalization_required:
        require(exact(normalize_failed_role_ifindexes(backend, profile, tables)), drift)
    elif require_absence:
        require_failed_role_interfaces_absent(backend, failed_role_host_names(profile))
    require(all(not row.get("set", {}).get("elem", []) and "element" not in row
                for table in tables.values() for row in table["nftables"]), "R3_FAILED_ROLE_TABLE_MEMBERS")
    return normalization_required


def failed_role_gate(runtime, cfg, head, sup, cid, epoch, args, approved_proof, role="southbound"):
    driver, stable = runtime.driver_validator(cfg, cid)
    worker_type = sys.modules[driver.__package__ + ".preparer_v2"].Worker
    folder = Path(cfg["registryRoot"]) / cid / "epochs" / str(epoch["epoch"])
    worker = worker_type(folder / "preparer.json")
    worker.stable()
    admission = worker.record()
    raw = runtime.read(folder / "driver.json")
    grant, driver_hash = driver.validate(raw), sha(raw)
    signed = head["authorization"]["roles"][role]
    binding = {"authorizationSha256": head["sha256"], "epoch": epoch["epoch"], "containerId": cid,
               "configurationHash": signed["admissionConfigurationSha256"]}
    coordinator = sup["coordinator"]
    require(signed["containerId"] == cid and worker.cfg == stable
            and worker.request["configurationBinding"] == cfg["admissionConfigurations"][cid]
            and all(worker.request["binding"][k] == v for k, v in binding.items())
            and epoch["driverHash"] in (None, driver_hash) and admission["driverHash"] == driver_hash
            and admission["state"] in {"PREPARED", "PROTECTED", "FAILED"}
            and grant["operationBinding"] == binding and grant["evidenceBinding"] == worker.request["evidenceBinding"]
            and all(grant[k] == stable[k] for k in ("sourceRoot", "sourceHashes"))
            and grant["profile"]["policy"]["tableName"] == signed["tableName"]
            and grant["profile"]["bundleHash"] == epoch["bundleHash"]
            and grant["runtimeBinding"]["root"] == epoch["runtimeRoot"]
            and all(grant[k] == worker.template[k] for k in ("kernel", "dns", "coordinationBinding", "budgetSeconds"))
            and grant["preexecJournal"] == str(folder / "preexec.json")
            and grant["lockFile"] == coordinator["commonLockPath"] == worker.template["lockFile"]
            and grant["coordinationJournal"] == coordinator["journalPath"] == worker.template["coordinationJournal"]
            and worker.command("nft") == coordinator["nftBinding"] == {"path": args.nft, "sha256": args.nft_sha256}
            and grant["commands"]["nft"] == args.nft, "R3_FAILED_ROLE_FRAME_DRIFT")
    gate, backend = driver.components(grant)
    with gate.coord.hold_lock():
        gate.quiesced()
        record = gate.record()
        generation = admission["containerGeneration"]
        require(record["state"] in {"INSTALLING", "PROTECTED", "REMOVING"}
                and V.hashed(record["sharedStructureHash"])
                and record["transactionId"] == admission["transactionId"] and generation is not None
                and record["containerGeneration"] in (None, generation)
                and backend.generation_alive(generation) is False, "R3_FAILED_ROLE_GENERATION_DRIFT")
        normalization_required = verify_failed_role_tables(backend, grant["profile"], record)
        proof = {"role": role, "driverSha256": driver_hash,
                 "structureSha256": record["sharedStructureHash"],
                 "preexecRecordSha256": sha(canonical(record)),
                 "normalizationRequired": (normalization_required if approved_proof is None
                                           else approved_proof["normalizationRequired"])}
        require(approved_proof is None or proof == approved_proof, "R3_FAILED_ROLE_TABLES_DRIFT")

    def rollback():
        worker.stable()
        require(runtime.read(folder / "driver.json") == raw, "R3_FAILED_ROLE_FRAME_DRIFT")
        current, current_backend = driver.components(grant)
        publish = current.publish
        verified = False

        def verify_rollback(value, check_bindings):
            nonlocal verified
            require(check_bindings is False and value == record, "R3_FAILED_ROLE_TABLES_DRIFT")
            require(current_backend.generation_alive(generation) is False, "R3_FAILED_ROLE_GENERATION_DRIFT")
            verify_failed_role_tables(current_backend, grant["profile"], value,
                                      require_absence=normalization_required or proof["normalizationRequired"])
            verified = True

        def publish_rollback(old, new):
            # The sealed owner can finalize an already absent pair without calling
            # verified. This path requires the approved record and a present pair.
            require(verified, "R3_FAILED_ROLE_TABLES_DRIFT")
            publish(old, new)

        # Keep the sealed owner's lock, journal transitions and removal readback.
        current.verified = verify_rollback
        current.publish = publish_rollback
        current.operate("rollback")

    return proof, rollback


def finish_lifecycle_readback(args, before, report, errors):
    if "failedRoleTables" in before and not errors:
        deadline = time.monotonic() + args.timeout_seconds
        poll(args, before, report, before_cleanup=True, deadline=deadline)
        observe(args, output_exists=True, stop_cleanup=before, deadline=deadline)
        poll(args, before, report, deadline=deadline)
    else:
        poll(args, before, report)


def stop_tables_reached(tables, residue_role):
    return all(not table[family] for role, table in tables.items()
               if role != residue_role for family in ("inet", "bridge"))


def cohort_head(runtime, cfg, raw, auth):
    heads = [runtime.authorization_head(cfg, raw, cid, auth) for cid in sorted(cfg["candidates"])]
    require(len(heads) == 2 and heads[0] == heads[1], "R3_AUTHORIZATION_CHANGED_DURING_OBSERVATION")
    return heads[0]


def authenticated_head(runtime, cfg, raw, switch, args, wrapper):
    auth, _ = runtime.operation_modules(cfg)
    head = cohort_head(runtime, cfg, raw, auth)
    signed = head["authorization"]
    require(head["decision"] == "OPERATE" and signed["sequence"] == head["sequence"]
            and sorted(row["containerId"] for row in signed["roles"].values()) == sorted(cfg["candidates"]),
            "R3_EPOCH_AUTHORIZATION_DRIFT")
    require(switch.custody(args.wrapper, 0o755)[0] == wrapper, "R3_WRAPPER_DRIFT")
    return head, sha(wrapper)


def installed_head(install_root, wrapper_path):
    """Authenticate the live wrapper and its head before choosing a boot intent."""
    with I.module_scope():
        wrapper = I.native_switch().custody(wrapper_path, 0o755)[0]
        args = SimpleNamespace(install_root=install_root, wrapper=wrapper_path, wrapper_sha256=sha(wrapper))
        return observe(args, head_only=True)
