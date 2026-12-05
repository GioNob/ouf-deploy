"""Rebind the retained v25/D-107 fixture to real guest artifacts for D-115."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

from observe import ROOT, command, load
from adapter_switch_dns import LEASE_DNS_PORT, LEASE_RESOLVER

DELIVERY = ROOT / "adapter-switch-controllers"
WORK = ROOT / "adapter-switch"
sys.path.insert(0, str(DELIVERY))

import tools
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_provider_r3 import compose as C, install_common as I
from tools.semantic_provider_r3 import adapter_transition as D
from tools.semantic_provider_r3.egress_v15 import ROUTE_INPUT
from tools.semantic_frame_compiler.quota_policy import compile_quota_policy
from tools.semantic_provider_config.contract import PROFILE_PATH
from tools.semantic_provider_routes import quota_migration as Q, quota_release

INSTALL = Path("/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1")
WRAPPER = Path("/usr/local/sbin/ouf-semantic-admitted-v2")
SOCKET = "unix:///var/run/docker.sock"
DOCKER = ("docker", "--host", SOCKET)
RUNTIME = "ouf-semantic-admitted-v2"
ROLES = ("adapter", "southbound")
ACCEPT = "scripts/issue-semantic-provider-acceptance-v51.py"
ACCEPTANCE_CLOSURE = ("tools/semantic_runtime_v51/semantic_provider_docker_runtime_v51.py",
                      "tools/semantic_runtime_v51/arming_verifier_v51.py",
                      "tools/semantic_authority_mandates/mandates.py")
SOURCE = ROOT / "adapter-switch-sources"
INPUTS = ROOT / "adapter-switch-inputs"
QUOTA_ROUTES = {"POST": "/cgi-bin/search", "GET": "/cgi-bin/fetch"}


def docker(*args):
    return command(*DOCKER, *args, env={**os.environ, "DOCKER_API_VERSION": "1.44"})


def inspect(cid):
    rows = json.loads(docker("container", "inspect", cid))
    api.need(len(rows) == 1 and rows[0]["Id"] == cid, "VM_D115_DOCKER_INSPECT_UNPROVEN")
    return rows[0]


def bind(path):
    return {"path": str(path), "sha256": C.sha(path.read_bytes())}


def write(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    api.write_once(path, value if isinstance(value, bytes) else C.canonical(value))
    return bind(path)


def binary(name):
    return bind(Path(shutil.which(name)).resolve(strict=True))


def argv(**fields):
    return [word for key, value in fields.items() for word in ("--" + key.replace("_", "-"), str(value))]


def pinned(**bindings):
    return [word for key, value in bindings.items()
            for word in argv(**{key: value["path"], key + "_sha256": value["sha256"]})]


def cli(script, args, *, status, trace):
    reply = subprocess.run([sys.executable, "-I", "-B", DELIVERY / script, *args], capture_output=True,
                           timeout=150)
    try:
        result = C.document(reply.stdout)
    except Exception:
        raise RuntimeError(f"{script} exited {reply.returncode}: {reply.stderr.decode(errors='replace')}") from None
    fields = ("status", "reason", "phase", "planSha256", "payloadSha256", "sequence", "switchOutcome",
              "versionBefore", "versionAfter", "adapterTransition", "adapterResume", "signaturesIssued")
    trace.append({key: result[key] for key in fields if key in result})
    expected_rc = 1 if status == "HELD" else 0
    api.need(result["status"] == status and reply.returncode == expected_rc, f"VM_CONTROLLER_{script}: {trace[-1]}")
    return result


def plan_apply(script, args, status, trace):
    plan = cli(script, [*args, "--plan"], status="PLAN_READY", trace=trace)
    applied = cli(script, [*args, "--apply", "--plan-sha256", plan["planSha256"]], status=status, trace=trace)
    return plan, applied


def read_fixture(quota):
    keys = C.DATA_INPUTS_V25 | ({"quotaMigration"} if quota else set())
    return {name: load(INPUTS / name) for name in keys}


def recipes(data, role, frame):
    context = data[f"{role}/context"]
    context.update(containerId=frame["Id"], rootfsPath=context["rootfsPath"].rsplit("/", 1)[0] + "/" + frame["Id"])
    compiler = compile_quota_policy if role == "southbound" and "quotaMigration" in data else C.compile_policy
    data[f"{role}/policy"] = compiler(*(data[f"{role}/{part}"] for part in ("template", "launch", "context")))


def mount_inputs(data, quota):
    """Stage small fixture payloads and keep every bound checksum consistent."""
    projection = data[ROUTE_INPUT]
    routes = C.canonical({"routes": projection["routes"], "vmQuotaPaths": QUOTA_ROUTES})
    if quota:
        for mount in ("dataMount", "stateMount"):
            directory = Path(data["quotaMigration"]["plan"][mount]["source"])
            directory.mkdir(mode=0o755, parents=True)
            directory.chmod(0o755)
        write(quota_release.ROOT / "data/limit", b"1\n")
        (quota_release.ROOT / "data/limit").chmod(0o444)
        worker = quota_release.ROOT / "state/worker"
        worker.mkdir(mode=0o700)
        shutil.chown(worker, user=636, group=636)
    for role in ROLES:
        launch = data[f"{role}/launch"]
        for source in launch["sources"]:
            if source.get("kind") == "directory":
                continue
            route = role == "southbound" and source["target"] == Q.P.TARGET
            adapter_config = role == "adapter" and source["target"] == "/run/ouf-semantic-provider/adapter.json"
            raw = (routes if route else C.canonical({"provider": data["adapter/configProjection"]["provider"]})
                   if adapter_config else f"g3 vm {role} {source['target']}\n".encode())
            path = Path(source["source"])
            binding = write(path, raw)
            path.chmod(source["mode"])
            shutil.chown(path, user=source["uid"], group=source["gid"])
            source["sha256"] = binding["sha256"]
            if route:
                projection.update(source=str(path), sha256=binding["sha256"], bytes=len(raw))
            if adapter_config:
                data["adapter/configProjection"].update(sha256=binding["sha256"], bytes=len(raw))
            if source["target"] == "/run/adapter/server.crt":
                projection["adapterTlsIdentity"]["certificateSha256"] = binding["sha256"]
    if quota:
        migration = data["quotaMigration"]
        plan = migration["plan"]
        plan["candidateRoutes"] = bind(Q.CANDIDATE_ROUTES)
        plan["routes"] = [{"method": method, "uri": uri} for method, uri in QUOTA_ROUTES.items()]
        now = int(time.time())
        plan["window"] = write(WORK / "quota-window.json", {
            "schema": "ouf.semantic-provider-quota-window.v1", "opensAt": now - 1, "closesAt": now + 1200})
        migration["planSha256"] = C.sha(C.canonical(plan))
        write(quota_release.ROOT / "migration.json", migration)


def coordinator(data, nft, structure):
    """Rebind the historical G2 preparation to this guest's actual nft owner."""
    owner, plan = data["coordinator"], data["migrationPlan"]
    old = plan["context"]["owner"]
    for row in (owner, old):
        row.update(nftPath=nft["path"], nftSha256=nft["sha256"])
        row["dns"].update(resolvers=[LEASE_RESOLVER], resolverPort=LEASE_DNS_PORT)
    Path(owner["commonLockFile"]).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write(Path(owner["commonLockFile"]), b"")
    owner["expectedStructureHash"] = structure
    plan.pop("planSha256")
    plan["planSha256"] = C.sha(C.canonical(plan))
    owner.pop("binding")
    owner["binding"] = {"configurationHash": C.sha(C.canonical(owner)),
                        "leaseStructureHash": structure, "transactionId": plan["planSha256"]}
    original = write(Path(data["settings"]["coordinatorBinding"]["path"]), owner)
    retained = ROOT / "adapter-switch-g2-sources"
    for name, digest in owner["sourceHashes"].items():
        raw = (retained / name).read_bytes()
        api.need(C.sha(raw) == digest, "VM_D115_RETAINED_OWNER_SOURCE_DRIFT")
        write(Path(original["path"]).parent / "source" / name, raw)
    data["settings"]["coordinatorBinding"] = original
    data["coordinationJournal"].update(owner["binding"])
    write(Path(owner["journalFile"]), data["coordinationJournal"])
    receipt, generation, pointer = (data[key] for key in ("migrationReceipt", "generationReceipt", "bootPointer"))
    receipt["planSha256"] = generation["migrationPlanSha256"] = plan["planSha256"]
    receipt["after"]["structure"] = structure
    generation["configurationHash"] = generation["closure"]["coordinated-configuration.json"] = original["sha256"]
    pointer["receiptHash"] = C.sha(C.canonical(generation))
    raw = encode(data)
    for name, binding in C.migration_bindings(raw).items():
        write(Path(binding["path"]), raw[name])
    return owner


def encode(data):
    return {key: C.canonical(value) + (b"\n" if key.endswith("/policy") else b"")
            for key, value in data.items()}


def source_bytes():
    return {name: (SOURCE / name).read_bytes() for name in C.SOURCE_INPUTS_V25}


def acceptance_bindings(directory):
    root = directory / "acceptance"
    manifest = bind(root / "manifest.json")
    signature = bind(root / f"{manifest['sha256']}.ARTIFACT_ACCEPTANCE.json")
    return manifest, signature


def input_index(directory, data):
    files = {name: write(directory / name, raw) for name, raw in encode(data).items()
             if name not in ("acceptance", "adapterAcceptanceSignature")}
    files["acceptance"], files["adapterAcceptanceSignature"] = acceptance_bindings(directory.parent)
    sources = {name: bind(SOURCE / name) for name in C.SOURCE_INPUTS_V25}
    return write(directory / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1",
                                            "files": files, "sources": sources})


def add_attestation(directory, data, frames, seals, authority, *, predecessor=None, trace):
    """Run the actual v5.1 plan/apply and keep the A2/B1 and D-042 bindings."""
    directory.mkdir(mode=0o700)
    profile, successors = data["installationProfile"], data["successors"]
    profile["paths"] = {"authorityProfile": authority["path"]}
    profile["roles"] = {role: {"containerName": frames[role]["Name"].removeprefix("/"),
                                "networks": {name: {"aliases": endpoint["Aliases"]}
                                             for name, endpoint in frames[role]["NetworkSettings"]["Networks"].items()}}
                        for role in ROLES}
    rows = []
    for role, frame in frames.items():
        if predecessor and role == "southbound":
            retained, = (row for row in predecessor["successors"]["containers"] if row["containerId"] == frame["Id"])
            rows.append(deepcopy(retained))
        else:
            Q.C.stopped(frame)
            rows.append({"containerId": frame["Id"], "image": frame["Image"], "name": frame["Name"],
                         "runtime": frame["HostConfig"]["Runtime"], "status": frame["State"]["Status"],
                         "transaction": frame["Config"]["Labels"][D.LABEL]})
    transactions = {role: frames[role]["Config"]["Labels"][D.LABEL] for role in ROLES}
    successors.update(containers=rows, transactions={row["containerId"]: row["transaction"] for row in rows})
    a2_root = directory / "a2"
    prep = {name: write(a2_root / filename, data[name]) for name, filename in
            (("successors", "successors.json"), ("semanticPeer", "semantic-peer.json"))}
    manifest = data["a2Manifest"]
    manifest["planSha256"] = C.sha(C.canonical({"engineCids": successors["transactions"]}))
    manifest["manifest"].update(directory={"path": str(a2_root)}, successors=successors,
                                semanticPeer=data["semanticPeer"], filesCreated=list(prep.values()))
    prep["manifest"] = write(a2_root / "manifest.json", manifest)
    data["adapterA2Result"] = {**manifest, "status": "SEMANTIC_PROVIDER_PREPARATION_A_STAGED", "replayAllowed": False}
    prep["result"] = write(a2_root / "result.json", data["adapterA2Result"])
    data["rootfs"] = {"schema": "ouf.semantic-provider-b1-rootfs-evidence.v1",
                     "status": "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED", "rule": "D-042",
                     "aSuccessors": prep["successors"], "roles": seals}
    recipe = {role: {"containerId": frames[role]["Id"], "transaction": transactions[role],
                     "recipe": {part: write(directory / role / part, C.canonical(data[f"{role}/{part}"]) +
                                            (b"\n" if part == "policy" else b"")) for part in C.ACCEPT.RECIPE_PARTS}}
              for role in ROLES if predecessor is None or role == "adapter"}
    recreation = {"schema": "ouf.semantic-southbound-successor-recreation.v1", "status": "SOUTHBOUND_RECREATED_STOPPED",
                  "newCid": frames["southbound"]["Id"], "newTransaction": transactions["southbound"]}
    if predecessor:
        recipe["southbound"] = deepcopy(predecessor["adapterB1"]["roles"]["southbound"])
        recreation = {"schema": "ouf.semantic-provider-r3-adapter-creation.v1", "status": "ADAPTER_CREATED_STOPPED",
                      "predecessorCid": predecessor["acceptance"]["roles"]["adapter"]["containerId"],
                      "retainedSouthboundCid": frames["southbound"]["Id"], "newCid": frames["adapter"]["Id"],
                      "newTransaction": transactions["adapter"], "imageId": frames["adapter"]["Image"],
                      "policySha256": recipe["adapter"]["recipe"]["policy"]["sha256"]}
    recreation = write(directory / "creation.json", recreation)
    rootfs = write(directory / "rootfs.json", data["rootfs"])
    b1 = data["adapterB1"] = {"schema": "ouf.semantic-provider-b1-recipes.v1",
         "status": "SEMANTIC_PROVIDER_B1_RECIPES_PREPARED", "recipeRevision": 6 if predecessor else 4,
         "preparationA": {"root": str(a2_root), "planSha256": manifest["planSha256"], "files": prep},
         "recreation": recreation, "rootfs": rootfs, "roles": recipe}
    if predecessor:
        b1["previousAcceptance"], b1["previousAcceptanceSignature"] = acceptance_bindings(WORK / "origin")
    settings = data["settings"]
    openssl = settings["opensslBinding"]
    profile_path = Path(PROFILE_PATH)
    write(directory / "profile.json", profile)
    if profile_path.is_file():
        api.cas(profile_path, api.private(profile_path), C.canonical(profile))
    else:
        write(profile_path, profile)
    arguments = pinned(installation_profile=bind(profile_path),
                       authority_profile=authority, trust_policy=settings["anchorBinding"],
                       recreation_receipt=recreation, rootfs_result=rootfs,
                       recipes_result=write(directory / "b1.json", b1), openssl=openssl)
    arguments += argv(a2_root=a2_root, a2_plan_sha256=manifest["planSha256"],
                      a2_successors_sha256=prep["successors"]["sha256"],
                      adapter_transaction=transactions["adapter"], southbound_transaction=transactions["southbound"],
                      output_root=directory, output_name="acceptance", generation=8 if predecessor else 7,
                      issued_at=settings["issuedAt"], openssl_version=openssl["version"],
                      mandate_root=settings["mandateRoot"], closure_source_commit=(WORK / "baseline-commit").read_text())
    for name in ACCEPTANCE_CLOSURE:
        arguments += ["--closure-file", name + "=" + bind(DELIVERY / name)["sha256"]]
    _, result = plan_apply(ACCEPT, arguments, "SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED", trace)
    data["acceptance"] = load(Path(result["manifest"]["path"]))
    data["adapterAcceptanceSignature"] = load(Path(result["signature"]["path"]))
    return result


@contextmanager
def layer_view(path, lowers, *, upper=None):
    """Mount plain lower directories with a private upper and workdir."""
    path.mkdir(mode=0o700)
    mountpoint, scratch, work = (path / name for name in ("view", "upper", "work"))
    try:
        mountpoint.mkdir()
        work.mkdir()
        if upper is None:
            # Match the top lower root's metadata without copying its children.
            top = Path(lowers[0])
            info = os.stat(top)
            scratch.mkdir()
            os.chown(scratch, info.st_uid, info.st_gid)
            scratch.chmod(stat.S_IMODE(info.st_mode))
            for name in os.listxattr(top):
                os.setxattr(scratch, name, os.getxattr(top, name))
        else:
            # Preserve native device and xattr whiteouts, opaque directories,
            # and hardlinks. OverlayFS must interpret these in the upper layer.
            command("cp", "--archive", "--preserve=xattr", "--no-target-directory", "--", upper, scratch)
        options = f"ro,index=off,lowerdir={':'.join(map(str, lowers))},upperdir={scratch},workdir={work}"
        command("mount", "-t", "overlay", "overlay", "-o", options, mountpoint)
        api.need(os.path.ismount(mountpoint), "VM_D042_SCRATCH_MOUNT_UNPROVEN")
        yield mountpoint
    finally:
        # If cleanup fails, leave the scratch tree in place under the mount.
        if os.path.ismount(mountpoint):
            command("umount", mountpoint)
            api.need(not os.path.ismount(mountpoint), "VM_D042_SCRATCH_MOUNT_RETAINED")
        shutil.rmtree(path)


@contextmanager
def mounted_engine_rootfs(cid, root):
    if os.path.ismount(root):
        yield
        return

    # Keep the export open until the direct read finishes. The Engine owns the
    # mount lifetime, including on classic overlay2 where it can retain the mount.
    with subprocess.Popen([*DOCKER, "export", cid], stdout=subprocess.PIPE,
                          env={**os.environ, "DOCKER_API_VERSION": "1.44"}) as export:
        try:
            deadline = time.monotonic() + 20
            while not os.path.ismount(root):
                api.need(export.poll() is None and time.monotonic() < deadline,
                         "VM_D042_ENGINE_ROOTFS_UNMOUNTED")
                time.sleep(0.05)
            yield
            subprocess.run(["cat"], stdin=export.stdout, stdout=subprocess.DEVNULL, check=True, timeout=30)
            api.need(export.wait(timeout=10) == 0, "VM_D042_ENGINE_EXPORT_FAILED")
        finally:
            if export.poll() is None:
                export.kill()


def observe_node_rootfs(frame, read_entries, reconstructed):
    cid = frame["Id"]
    observed = inspect(cid)
    Q.C.stopped(observed)
    graph = observed["GraphDriver"]
    data = graph["Data"]
    original = frame["GraphDriver"]["Data"]
    api.need(observed["Image"] == frame["Image"] and graph["Name"] == "overlay2"
             and all(data[key] == original[key] for key in ("LowerDir", "UpperDir")),
             "VM_D042_ENGINE_FRAME_DRIFT")
    root = Path(data["MergedDir"])
    api.need(root.is_absolute() and root == Path(original["UpperDir"]).with_name("merged")
             and root.resolve() == root, "VM_D042_ENGINE_ROOTFS_PATH_DRIFT")
    with mounted_engine_rootfs(cid, root):
        before = root.stat()
        direct = read_entries(root)
        after = root.stat()
        api.need(os.path.ismount(root) and os.path.samestat(before, after), "VM_D042_ENGINE_ROOTFS_CHANGED")
        api.need(direct == reconstructed, "VM_D042_NODE_VIEW_DRIFT")
    return {"nodeRootfsPath": str(root), "nodeRootfsSeal": direct[0], "nodeViewMatches": True}


def seal_container(directory, role, frame, image, policy, limits, *, details, certificate=None):
    """Check the stopped guest layers with the D-042 comparer and historical seal."""
    from importlib.util import module_from_spec, spec_from_file_location

    legacy = str(DELIVERY / "tools/semantic_cohort_admission/cohort-draft/tools")
    if legacy not in tools.__path__:
        tools.__path__ = [*tools.__path__, legacy]
    spec = spec_from_file_location("d042", DELIVERY / "scripts/prepare-semantic-provider-b1-rootfs-v3.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    from tools.semantic_provider_node_observation import rootfs_seal

    Q.C.stopped(frame)
    cid, iid = frame["Id"], frame["Image"]
    api.need(frame["GraphDriver"]["Name"] == "overlay2", "VM_D042_OVERLAY2_REQUIRED")
    graph = frame["GraphDriver"]["Data"]
    upper_path = Path(graph["UpperDir"])
    init_layer, *image_layers = graph["LowerDir"].split(":")
    api.need(Path(init_layer).parent.name.endswith("-init") and image_layers, "VM_D042_ENGINE_IMAGE_LAYERS")
    sealer = module.entries
    _, independent = sealer(rootfs_seal, image, limits)
    if len(image_layers) == 1:
        _, observed = sealer(rootfs_seal, Path(image_layers[0]), limits)
    else:
        with layer_view(WORK / "imported-image-view", image_layers) as imported:
            _, observed = sealer(rootfs_seal, imported, limits)
    api.need(independent == observed, "VM_D042_IMPORTED_IMAGE_DRIFT")
    engine_lowers = [init_layer, *image_layers]
    with layer_view(WORK / "image-view", engine_lowers) as expected_view:
        expected_seal, expected = sealer(rootfs_seal, expected_view, limits)
    # Reconstruct the stopped tree before reading Docker's actual mount.
    with layer_view(WORK / "container-view", engine_lowers, upper=upper_path) as container_view:
        effective, actual = sealer(rootfs_seal, container_view, limits)
        upper_seal, upper = sealer(rootfs_seal, upper_path, limits)
        mounts = policy["expectedOci"]["mounts"]
        try:
            corrections, differences = module.correction(expected, actual, upper, mounts, module.source_kind)
        except module.Denied as error:
            if str(error) == "POST_CREATE_UPPER_UNDECLARED_PATH":
                _, allowed, copied = module.mount_targets(mounts, expected, module.source_kind)
                required = {""} | set(allowed)
                details["rootfsUpper"] = {
                    "role": role, "containerId": cid,
                    "undeclaredPaths": ["/" + name for name in sorted(set(upper) - required - copied)],
                    "missingPaths": ["/" + name for name in sorted(required - set(upper))],
                }
            raise
        # The fixture images declare their mount targets ahead of time. Any
        # required correction is a fixture or Engine drift, not an implicit edit.
        api.need(not any(row["currentMode"] != row["expectedMode"] for row in corrections), "VM_D042_UNEXPECTED_MODE")
        if certificate is not None:
            entry = actual.get("vm-southbound.crt", {})
            api.need(entry.get("kind") == "file" and entry.get("sha256") == C.sha(certificate.read_bytes()),
                     "VM_D115_CERTIFICATE")
    node = observe_node_rootfs(frame, lambda root: sealer(rootfs_seal, root, limits), (effective, actual))
    measurement = {"containerId": cid, "imageId": iid, "effectiveSeal": effective}
    return measurement | {
        "offlineImageReceipt": write(directory / "image.json", {"imageId": iid, "rootfsSeal": expected_seal}),
        "offlineDockerReceipt": write(directory / "engine.json", measurement | {"upperSeal": upper_seal}),
        "comparison": write(directory / "comparison.json", measurement | {
            "schema": "ouf.semantic-provider-b1-post-create-comparison.v1", "role": role, "rule": "D-042",
            **node, "differences": differences})}
