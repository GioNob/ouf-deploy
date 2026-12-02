"""D-114 on the VM, with an ephemeral issuer and a disposable R3 binding."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_check import exercise_delivery
from observe import (CLAIM, G2, G3, GUARD, NEXT, OLD, R3, ROLES, ROOT, STATUS, SUPERVISOR,
                     boot_id, cohort, command, load, snapshot, unit, versions)
from scenario import (POINTER, accepted_denials, api, closed, compiler_inputs, create_cohort,
                      direct_start_denials, fixture_kernel, g, g3_reconcile, guard_command,
                      install_units, j, ordinary_readiness, put, stopped)
from signing import generate_key

from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import migration as m, transition_g3 as t
from tools.semantic_lease_kernel_migration.native import native_template
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
from tools.semantic_provider_operation import authorization as a, lease_supervisor_g3
from tools.semantic_provider_r3 import lease_kernel_g3, lease_transition_runtime, operate, upgrade

CASE = "g3/nft-before-pointer-cas"
SCOPE = {"installationRef": "vm-installation", "entityRef": "vm-entity", "issuerRef": "vm-issuer"}
KEY = "vm-key"
HELD = "LEASE_KERNEL_TRANSITION_IN_PROGRESS"
MIXED = "R3_LEASE_KERNEL_GENERATION_DRIFT"
PRE = ("A3-VM-G3-BASELINE", "A3-VM-G3-PRECONDITION")
POST = ("A3-VM-G3-RESIDUE", "A3-VM-G3-DOCKER", "A3-VM-G3-CLOSED", "A3-VM-G3-CASE")


def bind(path):
    return {"path": str(path), "sha256": api.sha(path.read_bytes())}


def binary(name):
    return bind(Path(shutil.which(name)).resolve(strict=True))


def coordinator(owner, owner_path):
    return {"ownerConfiguration": bind(owner_path), "bootPointer": str(POINTER),
            "commonLockPath": owner["commonLockFile"], "journalPath": owner["journalFile"]}


def runtime_documents(owner, owner_path, sequence):
    sup_path = R3 / f"supervisor-{sequence}.json"
    sup = {"coordinator": coordinator(owner, owner_path)}
    cfg = {"candidates": sorted(load(ROOT / "cids.json").values()),
           "leaseQuiesce": {"configuration": {"path": str(sup_path), "sha256": api.digest(sup)}}}
    return {sup_path: sup, R3 / f"runtime-{sequence}.json": cfg}


def setup_g2_boot(directory, pointer, *, complete=False, kernel=None, dns=None, retained=None):
    directory.mkdir(mode=0o700, parents=True)
    (directory / "source").mkdir(mode=0o700)
    (directory / "source/tools").mkdir(mode=0o700)
    api.write_once(ROOT / "common.lock", b"")
    source = ROOT / "source/tools/semantic_lease_kernel_migration"
    api.write_once(ROOT / "dispatcher", (source / "boot_dispatcher.py").read_bytes())
    api.write_once(directory / "boot-runner-v2.py", (source / "boot_runner_v2.py").read_bytes())
    compiler, hashes = compiler_inputs()
    for name in hashes:
        api.write_once(directory / "source" / name, (compiler / name).read_bytes())
    if complete:
        name = "tools/materialize_southbound_lease_refresh_v2.py"
        raw = (ROOT / "source/tools/semantic_lease_recovery" / Path(name).name).read_bytes()
        api.write_once(directory / "source" / name, raw)
        hashes[name] = api.sha(raw)
    if retained is not None:
        for path in sorted(retained.rglob("*.py")):
            name = path.relative_to(retained).as_posix()
            raw = path.read_bytes()
            if name in hashes:
                api.need(hashes[name] == api.sha(raw), "VM_RETAINED_G2_SOURCE_CHANGED")
                continue
            target = directory / "source" / name
            target.parent.mkdir(mode=0o700, exist_ok=True)
            api.write_once(target, raw)
            hashes[name] = api.sha(raw)

    nft = binary("nft")
    kernel = fixture_kernel(G2) if kernel is None else kernel
    api.need(api.tables(nft, G2) is None, "VM_TABLE_COLLISION")
    rules = api.compiler(directory / "source", hashes).materialize(kernel, empty_provider_sets=True)["nftRules"]
    api.command(nft, ["-f", "-"], rules.encode("ascii"))
    pair = api.tables(nft, G2)
    structure = api.digest(api.structure(pair))
    owner_path = directory / ("coordinated-configuration.json" if complete else "owner.json")
    boot_path = directory / ("boot-configuration.json" if complete else "boot.json")
    profile_path = directory / ("boot-profile.json" if complete else "profile.json")
    journal_path = directory / ("coordination-journal.json" if complete else "journal.json")
    owner = {"kernel": kernel, "nftPath": nft["path"], "nftSha256": nft["sha256"],
             "commonLockFile": str(ROOT / "common.lock"), "journalFile": str(journal_path),
             "expectedStructureHash": structure, "sourceHashes": hashes}
    if complete:
        owner.update(schema="ouf.semantic-coordinated-owner-runtime.v1",
                     dns={"resolvers": ["127.0.0.1"]} if dns is None else dns,
                     readBudgetSeconds=1, pollSeconds=5)
    owner["binding"] = {"transactionId": "1" * 64, "configurationHash": api.digest(owner),
                        "leaseStructureHash": structure}
    put(owner_path, owner)
    put(journal_path, {"schema": "ouf.semantic-lease-coordination.v1", **owner["binding"],
                              "state": "QUIESCED", "leaseAddresses": [[] for _ in kernel["providerFlows"]],
                              "leaseAuthorized": False, "startAuthorized": False})
    compiler_binding = bind(directory / "source/tools/materialize_southbound_kernel_v2.py")
    boot = {"kernel": kernel, "lockFile": owner["commonLockFile"], "nftPath": nft["path"],
            "expectedFootprint": api.digest(api.stable(pair)), "compilerFile": compiler_binding["path"],
            "compilerHash": compiler_binding["sha256"]}
    put(boot_path, boot)
    runner = bind(directory / "boot-runner-v2.py")
    put(profile_path, {"coordinatedConfiguration": str(owner_path),
                              "coordinatedConfigurationHash": api.digest(owner),
                              "bootConfiguration": str(boot_path), "bootConfigurationHash": api.digest(boot),
                              "sourceHashes": hashes if complete else {},
                              "bootGuardFile": runner["path"], "bootGuardHash": runner["sha256"]})
    profile = bind(profile_path)
    receipt = {"schema": "ouf.semantic-lease-kernel-generation.v1", "generation": 2, "directory": str(directory),
               "runner": "boot-runner-v2.py", "bootProfile": profile, "configurationHash": api.digest(owner),
               "predecessorTableName": G2.removesuffix("_g2"),
               "closure": {"boot-runner-v2.py": runner["sha256"],
                           **{f"source/{name}": digest for name, digest in hashes.items()}}}
    if complete:
        receipt["bootProfileHash"] = profile["sha256"]
        receipt["closure"].update({p.name: bind(p)["sha256"] for p in (owner_path, boot_path, profile_path)})
    receipt_path = directory / "generation.json"
    put(receipt_path, receipt)
    put(pointer, {"schema": "ouf.semantic-coordinated-boot-pointer.v1", "receiptFile": str(receipt_path),
                  "receiptHash": api.digest(receipt), "observerFile": str(ROOT / "dispatcher"),
                  "observerHash": bind(ROOT / "dispatcher")["sha256"]})
    return owner, owner_path, profile


def setup_g2(cgroups, public_key, openssl):
    for path in (R3, R3 / "authorization", R3 / "ledger", R3 / "registry"):
        path.mkdir(mode=0o700)
    for cid in load(ROOT / "cids.json").values():
        slot = R3 / "registry" / cid
        slot.mkdir(mode=0o700)
        api.write_once(slot / "operation.lock", b"")
    owner, owner_path, profile = setup_g2_boot(OLD, POINTER)
    put(ROOT / "g2-inputs.json", {"owner": bind(owner_path), "bootProfile": profile, "pointer": bind(POINTER),
                                 "executables": {"python": binary("python3"), "unshare": binary("unshare")}})
    put(ROOT / "g3-options.json", {"cohortCgroups": cgroups, "tickSeconds": 5, "renewalMarginSeconds": 7,
                                   "applyBudgetSeconds": 12, "reconcileObserver": {}})
    now = int(time.time())
    anchor = ROOT / "anchor.json"
    put(anchor, {"schema": mandates.B1B2_ANCHOR_SCHEMA, "installationRef": SCOPE["installationRef"],
                 "entityRef": SCOPE["entityRef"], "basePolicy": bind(owner_path), "authorityProfile": profile,
                 "keys": [{"keyRef": KEY, "issuerRef": SCOPE["issuerRef"], "roles": [a.ROLE],
                           "publicKey": public_key.hex(), "notBefore": now - 60, "expiresAt": now + 3600,
                           "state": "ACTIVE"}]})
    put(ROOT / "trust.json", {"anchor": bind(anchor), "openssl": openssl})
    for path, obj in runtime_documents(owner, owner_path, 1).items():
        put(path, obj)
    api.write_once(R3 / "active", b"1")


class Migration(NativeG3):
    """Keep the native writer and nft custody. Frame observations describe the VM fixture."""

    def __init__(self):
        self.pointer_path, self.fence = POINTER, t.fence_path(POINTER)
        self.generation, self.work, self.dispatcher = NEXT, CLAIM, ROOT / "dispatcher"
        inputs = bind(ROOT / "g2-inputs.json")
        self.args = SimpleNamespace(install_root=str(R3), inputs=inputs["path"], inputs_sha256=inputs["sha256"])
        self.manifest = api.document(self.bound(inputs))
        self.owner = api.document(self.bound(self.manifest["owner"]))
        self.profile = api.document(self.bound(self.manifest["bootProfile"]))
        self.boot = api.document(api.private(self.profile["bootConfiguration"], self.profile["bootConfigurationHash"]))
        self.original_sources = self.old_sources()
        self.nft = {"path": self.owner["nftPath"], "sha256": self.owner["nftSha256"]}
        self.options = api.document(api.private(ROOT / "g3-options.json"))
        self.trust = api.document(api.private(ROOT / "trust.json"))

    def bindings(self):
        return {"claim": str(CLAIM), "inputs": bind(ROOT / "g2-inputs.json"), "pointer": str(POINTER),
                "options": bind(ROOT / "g3-options.json"), "trust": bind(ROOT / "trust.json"),
                "sourceHashes": {name: api.sha(raw) for name, raw in self.delivered_sources().items()}}

    def head(self):
        return a.head(mandates, self.trust["anchor"], str(R3 / "ledger"), self.trust["openssl"],
                      R3 / "authorization", *SCOPE.values(), time.time)

    def publish(self, key, owner, owner_path, sequence, prior=None):
        lease = {"ownerConfigurationSha256": bind(owner_path)["sha256"], "dnsProfileSha256": "d" * 64,
                 "leaseStructureHash": owner["expectedStructureHash"]}
        if prior is None:
            roles = {role: dict.fromkeys(("framePolicySha256", "admissionConfigurationSha256",
                                         "rootfsSealSha256", "transportSha256"), "e" * 64)
                     | {"containerId": cid, "imageManifestDigest": "sha256:" + "f" * 64,
                        "tableName": f"vm_epoch_{role}"} for role, cid in load(ROOT / "cids.json").items()}
        else:
            roles = prior["authorization"]["roles"]
            lease.update(generation=3, projection=g.PROJECTION, footprint=owner["expectedStructureHash"])
        cfg = runtime_documents(owner, owner_path, sequence)[R3 / f"runtime-{sequence}.json"]
        raw = a.canonical({"schema": a.SCHEMA, **SCOPE, "sequence": sequence, "issuedAt": int(time.time()),
                           "supersedes": prior["sha256"] if prior else None, "decision": "OPERATE",
                           "runtimeConfigurationSha256": api.digest(cfg), "acceptanceSha256": "a" * 64,
                           "roles": roles, "lease": lease})
        a.validate(raw)
        header = {"schema": a.SIGNATURE_SCHEMA, **SCOPE, "algorithm": "Ed25519", "keyRef": KEY,
                  "role": a.ROLE, "payloadHash": a.sha(raw)}
        frame = key.with_name(f"frame-{sequence}")
        # OpenSSL requires a seekable input for Ed25519 one-shot signing.
        api.write_once(frame, a.signing_bytes(raw, header))
        signature = api.command(self.trust["openssl"], ["pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                                                       "-in", str(frame)])
        chain = R3 / "authorization"
        with self.locks():
            api.need(self.head() == prior if prior else a.inventory(chain) == 0, "VM_HEAD_CHANGED")
            t.durable_file(chain / f"{sequence}.json", raw, temporary_directory=key.parent)
            t.durable_file(chain / f"{sequence}.signature.json",
                           a.canonical({**header, "signature": signature.hex()}), temporary_directory=key.parent)
            head = self.head()
            self.confirm_head(head)
        return head

    @contextmanager
    def locks(self):
        with ExitStack() as stack:
            for cid in sorted(load(ROOT / "cids.json").values()):
                stack.enter_context(api.lock(R3 / "registry" / cid / "operation.lock"))
            stack.enter_context(api.directory_lock(R3 / "authorization"))
            stack.enter_context(api.lock(self.owner["commonLockFile"]))
            yield

    def runtime(self):
        sequence = int(api.private(R3 / "active"))
        return api.document(api.private(R3 / f"runtime-{sequence}.json")), sequence

    def observe(self):
        cfg, sequence = self.runtime()
        head = self.head()
        journal = load(Path(self.installed_coordinator()["journalPath"]))
        names = self.table_names()
        return {"configurationSha256": api.digest(cfg), "authorization": head, "candidates": {
            role: {"cid": row["id"], "docker": {"Status": row["status"], "Running": row["running"],
                  "Pid": row["pid"], "RestartPolicy": row["restart"]},
                  "epoch": {"state": "DELETED", "live": False}} for role, row in cohort().items()},
                "supervisor": {"state": STATUS.read_text(), "authorizationSequence": sequence,
                               "unit": unit(SUPERVISOR)},
                "lease": {field: journal[field] for field in ("state", "leaseAuthorized")},
                "tables": {role: {"tableName": binding["tableName"],
                                  **{family: (family, binding["tableName"]) in names
                                     for family in ("inet", "bridge")}}
                           for role, binding in head["authorization"]["roles"].items()}}

    def table_names(self):
        entries = api.document(api.command(self.nft, ["-j", "list", "tables"]))["nftables"]
        return {(entry["table"]["family"], entry["table"]["name"]) for entry in entries if "table" in entry}

    def installed_coordinator(self):
        cfg, _ = self.runtime()
        return api.document(self.bound(cfg["leaseQuiesce"]["configuration"]))["coordinator"]

    def verify_installed_stopped(self, head, cids):
        observed = self.observe()
        api.need(observed["authorization"] == head and
                 observed["configurationSha256"] == head["authorization"]["runtimeConfigurationSha256"] and
                 sorted(row["cid"] for row in observed["candidates"].values()) == cids, "VM_R3_CIDS")
        m.idle(observed)

    def verify_boot_target(self, directory):
        api.ancestors(directory)
        commands = {"guard": "ExecStart", "docker": "ExecStartPre"}
        loaded = {}
        for key, name in (("guard", GUARD), ("docker", "docker.service")):
            row = dict(value.split("=", 1) for value in command(
                "systemctl", "show", name, "--property=NeedDaemonReload",
                f"--property={commands[key]}").splitlines())
            api.need(row["NeedDaemonReload"] == "no", "VM_BOOT_UNIT_DRIFT")
            loaded[key] = row
        self.verify_commands(loaded, dict.fromkeys(commands, guard_command()))

    def template(self, kernel):
        # Materialize the approved policy independently in a disposable netns.
        config = {"kernel": {**kernel, "generation": 2}, "nft": self.nft,
                  "parentNamespace": Path("/proc/self/ns/net").stat().st_ino,
                  "sources": {name.name: bind(name) for name in (OLD / "source/tools").glob("*.py")}}
        return api.document(api.command(self.manifest["executables"]["unshare"],
                            ["--net", sys.executable, "-I", "-B", __file__, "template"], api.canonical(config)))

    def start_gate(self, cfg=None, head=None, *, submission=True):
        cfg = self.installed_coordinator() if cfg is None else cfg
        owner = api.document(self.bound(cfg["ownerConfiguration"]))
        if submission:
            j.require_open(POINTER, api)

        def read_table(family, table):
            return api.document(api.command(self.nft, ["-j", "list", "table", family, table]))

        return operate.lease_kernel_state(owner, load(Path(cfg["journalPath"])), self.table_names(), read_table,
                                          coordinator=cfg, head=self.head() if head is None else head,
                                          closed_required=True)

    def upgrade_fixture_binding(self, stage, head):
        owner, path = stage["owner"], Path(stage["ownerPath"])
        with self.locks():
            api.need(head == self.head(), "VM_HEAD_CHANGED")
            upgrade.verify_lease_generation(head, api.private(path), coordinator(owner, path))
            for target, obj in runtime_documents(owner, path, head["sequence"]).items():
                t.durable_file(target, api.canonical(obj))
            api.cas(R3 / "active", b"1", str(head["sequence"]).encode("ascii"))


class BeforePointerCAS(Exception):
    pass


class InterruptedMigration(Migration):
    def cas_pointer(self, old, new):
        # Invoked by the real writer after confirm_selection, head reread and
        # comparison against the old pointer, still under all three locks.
        raise BeforePointerCAS(old, new)


def denial(call):
    try:
        call()
    except (ValueError, a.OperationDenied) as exc:
        return str(exc)
    return None


def empty(pair, *, provider_flow_count=1):
    expected = {f"provider_{i}": [] for i in range(provider_flow_count)}
    return set(pair) == {"inet", "bridge"} and all(
        table["members"] == expected for table in pair.values())


def healthy(observed):
    return (observed["invocations"] == {"guard": 1, "docker": 1}
            and all(observed[name]["ActiveState"] == "active" and observed[name]["Result"] == "success"
                    for name in ("guard", "docker"))
            and observed["supervisorState"] == "WAITING"
            and int(observed["docker"]["ExecMainStartTimestampMonotonic"]) > 0)


def require_check(receipt, name, test):
    receipt["checks"][name] = bool(test)
    api.need(test, name)


def persist_fixture(key_directory):
    # Make the guest inputs durable before the 63l writer creates any claim.
    # The candidate and its journal never pass through this function.
    for directory, _, names in os.walk(ROOT, topdown=False):
        if Path(directory) == key_directory:
            continue
        for name in names:
            with (Path(directory) / name).open("rb") as stream:
                os.fsync(stream.fileno())
        api.sync(directory)
    api.sync(ROOT.parent)
    units = Path("/etc/systemd/system")
    for path in (units / GUARD, units / SUPERVISOR, units / "docker.service.d/g3-vm.conf",
                 Path("/etc/docker/daemon.json"), Path("post.sh"), Path("migration-63l.sh"), Path("probe.sh")):
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
        api.sync(path.parent)
    api.sync(units / "multi-user.target.wants")
    api.sync(Path.cwd().parent)


def pre(receipt):
    receipt["details"]["sourceDelivery"] = exercise_delivery(ROOT)
    command("systemctl", "mask", "--now", "nftables.service")
    cgroups = create_cohort()
    with TemporaryDirectory(dir=ROOT) as temp:
        pin = binary("openssl")
        openssl = {**pin, "version": command("openssl", "version").split()[1]}
        key, public = generate_key(Path(temp), openssl)
        setup_g2(cgroups, public, openssl)
        io = InterruptedMigration()
        prior = io.publish(key, io.owner, OLD / "owner.json", 1)
        install_units(migration=True)
        baseline = receipt["details"]["baseline"] = snapshot()
        require_check(receipt, PRE[0], baseline["selected"] == 2 and healthy(baseline) and stopped(baseline)
                      and baseline["g2Journal"]["state"] == "QUIESCED" and empty(baseline["nftPairs"][G2])
                      and not baseline["nftPairs"][G3])
        persist_fixture(key.parent)
        plan = t.plan(io)
        digest = plan["planSha256"]
        staged = t.stage(io, plan, digest)
        before_signature = denial(lambda: t.switch(io, plan, digest))
        api.need(before_signature == "LEASE_KERNEL_R3_HEAD_NOT_SUCCESSOR"
                 and io.pointer() == plan["source"]["pointer"], "VM_SWITCH_BEFORE_SIGNATURE")
        successor = io.publish(key, staged["owner"], Path(staged["ownerPath"]), 2, prior)
    try:
        t.switch(io, plan, digest)
    except BeforePointerCAS as cut:
        old, new = cut.args
    else:
        raise ValueError("VM_CAS_CUT_MISSED")
    denials = {"start": denial(io.start_gate), "renewal": denial(lambda: lease_transition_runtime.selection(
        io.installed_coordinator(), 2)), "mixed": denial(lambda: io.start_gate(submission=False))}
    observed = receipt["observation"] = snapshot()
    details = receipt["details"]
    details.update(planSha256=digest, prior=prior["sha256"], successor=successor["sha256"],
                   candidatePointerSha256=api.sha(new.encode("ascii")), beforeSignature=before_signature, denials=denials)
    require_check(receipt, PRE[1], observed["selected"] == 2 and io.pointer() == old == plan["source"]["pointer"]
                  and observed["digests"]["pointer"] == baseline["digests"]["pointer"]
                  and observed["digests"]["receipt"] == api.document(new)["receiptHash"]
                  and observed["chain"]["2.json"] == successor["sha256"]
                  and successor["authorization"]["supersedes"] == prior["sha256"]
                  and observed["digests"]["fence"] and observed["digests"]["plan"]
                  and empty(observed["nftPairs"][G2]) and empty(observed["nftPairs"][G3])
                  and closed(observed["g3Journal"], "QUIESCED", observed["bootId"])
                  and stopped(observed) and denials == {"start": HELD, "renewal": HELD, "mixed": MIXED})


def post(receipt):
    original = api.document(sys.stdin.buffer.read())
    before = original["observation"]
    boot = receipt["bootObservation"] = snapshot()
    details = receipt["details"]
    keep = ("pointer", "fence", "plan", "staged", "receipt", "initialSeal", "g3Journal")
    require_check(receipt, POST[0], boot["bootId"] != before["bootId"] and boot["selected"] == 2
                  and boot["chain"] == before["chain"] and all(
                      boot["digests"][name] == before["digests"][name] for name in keep)
                  and boot["g2Journal"] == {**before["g2Journal"], "state": "BLOCKED"}
                  and empty(boot["nftPairs"][G2]) and not boot["nftPairs"][G3]
                  and boot["digests"]["guardReceipt"] is None)
    details["ordinaryReadiness"] = ordinary_readiness()
    require_check(receipt, POST[1], healthy(boot) and details["ordinaryReadiness"] == "ready")
    io = Migration()
    head = io.head()
    cfg2 = io.installed_coordinator()
    details["bootDenials"] = {"mixed": denial(lambda: io.start_gate(cfg2, head, submission=False)),
                              "start": denial(io.start_gate), "direct": direct_start_denials(),
                              "renewal": denial(lambda: lease_transition_runtime.selection(cfg2, 2))}
    denials = details["bootDenials"]
    require_check(receipt, POST[2], stopped(boot) and boot["cohort"].keys() == before["cohort"].keys()
                  and all(boot["cohort"][r]["id"] == before["cohort"][r]["id"] for r in ROLES)
                  and denials["mixed"] == MIXED and denials["start"] == denials["renewal"] == HELD
                  and accepted_denials(denials["direct"])
                  and all(HELD in result["stderr"] for result in denials["direct"].values()))
    plan = api.document(api.private(CLAIM / "plan.json", before["digests"]["plan"]))
    digest = original["details"]["planSha256"]
    api.need(head["sha256"] == original["details"]["successor"], "VM_HEAD_CHANGED")
    selected = t.switch(io, plan, digest)
    api.need(t.switch(io, plan, digest) == selected, "VM_CAS_REPLAY_DRIFT")
    switched = details["afterCAS"] = snapshot()
    stage = io.staged(plan)
    cfg3 = coordinator(stage["owner"], Path(stage["ownerPath"]))
    details["reverseMixed"] = denial(lambda: io.start_gate(cfg3, plan["source"]["head"], submission=False))
    details["renewalAtCAS"] = denial(lambda: lease_supervisor_g3.tick(cfg3, io.head, None, None))
    api.need(switched["selected"] == 3 and switched["digests"]["pointer"] == original["details"]["candidatePointerSha256"]
             and switched["chain"] == before["chain"] and switched["runtimeSequence"] == 1
             and switched["digests"]["receipt"] == before["digests"]["receipt"]
             and switched["digests"]["previous"] == before["digests"]["g3Journal"]
             and switched["digests"]["guardClaim"] and switched["digests"]["guardReceipt"]
             and switched["digests"]["retiring"] and empty(switched["nftPairs"][G2]) and empty(switched["nftPairs"][G3])
             and closed(switched["g3Journal"], "BLOCKED", boot["bootId"])
             and details["reverseMixed"] == MIXED and details["renewalAtCAS"] == HELD, "VM_RESUMED_CAS")

    def observe(state):
        current = io.head()
        lease = current["authorization"]["lease"]
        j.cohort_empty(state.owner, api)
        return {"head": current["sha256"], "owner": lease["ownerConfigurationSha256"],
                "generation": lease["generation"], "decision": current["decision"],
                "projection": lease["projection"], "footprint": lease["footprint"], "bootId": boot_id(),
                "cohortStopped": stopped(snapshot()), "epochsTerminal": True, "supervisor": STATUS.read_text()}

    reconciliation = g3_reconcile.plan(POINTER, observe)
    details["reconciled"] = g3_reconcile.apply(POINTER, reconciliation["planSha256"], observe)
    details["prematureFinalize"] = denial(lambda: t.finalize(io, plan, digest))
    api.need(details["prematureFinalize"] == "LEASE_KERNEL_SUPERVISOR_NOT_WAITING", "VM_FINALIZE_BEFORE_BINDING")
    io.upgrade_fixture_binding(stage, head)
    t.finalize(io, plan, digest)
    t.finalize(io, plan, digest)
    after = receipt["observation"] = snapshot()
    details["finalized"] = load(CLAIM / "finalize-receipt.json")
    require_check(receipt, POST[3], after["selected"] == 3 and after["runtimeSequence"] == 2
                  and after["chain"] == before["chain"] and after["digests"]["pointer"] == switched["digests"]["pointer"]
                  and after["g2Journal"] == boot["g2Journal"]
                  and after["digests"]["plan"] == before["digests"]["plan"] and after["digests"]["fence"] is None
                  and after["digests"]["finalized"] and after["digests"]["reconciled"]
                  and after["digests"]["seal"] == details["reconciled"]["sealSha256"]
                  and details["finalized"]["head"] == head["sha256"] and details["finalized"]["planSha256"] == digest
                  and closed(after["g3Journal"], "QUIESCED", boot["bootId"]) and stopped(after)
                  and not after["nftPairs"][G2] and after["nftPairs"][G3] == switched["nftPairs"][G3]
                  and healthy(after) and after["docker"] == boot["docker"])


def main(phase):
    if phase == "template":
        native_template()
        return
    checks, exercise = {"pre": (PRE, pre), "post": (POST, post)}[phase]
    record = {"scenario": CASE, "phase": phase, "bootId": boot_id(), "versions": versions(),
              "checks": dict.fromkeys(checks, False), "details": {}}
    try:
        exercise(record)
    except Exception as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
        try:
            record["observation"] = snapshot()
        except Exception as read_error:
            exc.add_note(f"Could not sample state: {read_error}")
        raise
    finally:
        print(json.dumps(record))


if __name__ == "__main__":
    main(sys.argv[1])
