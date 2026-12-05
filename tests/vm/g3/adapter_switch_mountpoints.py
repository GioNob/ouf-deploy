"""D-115 mountpoint regression on an offline Docker 29 containerd guest."""
from pathlib import Path
import os
import runpy
import shutil
import stat
import tarfile
from types import SimpleNamespace

from adapter_switch_inputs import C, D, DELIVERY, DOCKER, I, RUNTIME, SOCKET, WORK
from adapter_switch_inputs import api, binary, command, inspect, write
from fixture_image import busybox_rootfs
from mountpoints_runtime import configure_runtime, stage_runtime, start_admitted, verify_bind

TARGET = "/run/ouf-semantic-provider"
FILES = ("adapter.json", "provider-receipt.key", "server.crt", "server.key", "trust-bundle.pem")
TAG = "ouf-g3-d042:local"
LIMITS = {"maxEntries": 10000, "maxBytes": 64 << 20, "maxDepth": 32}
PAYLOAD = b"synthetic bind payload\n"
PROCESS = ["/busybox", "sh", "-ec",
           f'/busybox id -u; /busybox cat {TARGET}/adapter.json; exec /busybox sleep 3600']


def image_layout(root):
    """Make both independent offline input and Docker load input from fixture bytes."""
    tree = root / "image"
    busybox_rootfs(tree)
    tree.chmod(0o755)
    (tree / "run").mkdir(mode=0o755)
    (tree / "run").chmod(0o755)
    layer = root / "layer.tar"
    command("tar", "--format=ustar", "-C", tree, "-cf", layer, ".")
    layout = root / "layout"

    def blob(media_type, raw):
        digest = C.sha(raw)
        write(layout / "blobs/sha256" / digest, raw)
        return {"digest": f"sha256:{digest}", "size": len(raw), "mediaType": media_type}

    prefix = "application/vnd.oci.image."
    layer = blob(prefix + "layer.v1.tar", layer.read_bytes())
    platform = {"architecture": "amd64", "os": "linux"}
    config = blob(prefix + "config.v1+json", C.canonical({
        **platform, "config": {}, "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}))
    manifest = blob(prefix + "manifest.v1+json", C.canonical({
        "schemaVersion": 2, "mediaType": prefix + "manifest.v1+json", "config": config, "layers": [layer]}))
    write(layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
    write(layout / "index.json", {"schemaVersion": 2, "manifests": [{
        **manifest, "platform": platform, "annotations": {
            "org.opencontainers.image.ref.name": TAG, "io.containerd.image.name": "docker.io/library/" + TAG}}]})
    write(layout / "manifest.json", [{
        "Config": "blobs/sha256/" + config["digest"][7:],
        "Layers": ["blobs/sha256/" + layer["digest"][7:]], "RepoTags": [TAG]}])
    archive = root / "image.tar"
    with tarfile.open(archive, "w") as tar:
        for path in sorted(layout.rglob("*")):
            if path.is_file():
                tar.add(path, arcname=str(path.relative_to(layout)))
    command(*DOCKER, "load", "--input", archive)
    return manifest["digest"], tree


def create_candidate(window, args, image_id, name, *, adapter=False):
    mounts = []
    if adapter:
        for filename in FILES:
            payload = PAYLOAD if filename == "adapter.json" else f"synthetic {filename}\n".encode()
            source = Path(write(WORK / "bind-sources" / filename, payload)["path"])
            os.chown(source, 10006, 10006)
            mounts.append({"Type": "bind", "Source": str(source), "Target": f"{TARGET}/{filename}", "ReadOnly": True})
    socket = Path(args.docker_socket.removeprefix("unix://")).resolve(strict=True)
    observed = socket.stat()
    engine = window["Engine"](str(socket), (
        observed.st_dev, observed.st_ino, observed.st_uid, observed.st_gid, stat.S_IMODE(observed.st_mode)))
    transaction = C.sha(name.encode())[:32]
    status, body = engine.request("POST", "/v1.44/containers/create?name=" + name, {
        "Image": image_id, "User": "10006:10006", "Cmd": PROCESS, "Labels": {D.LABEL: transaction},
        "HostConfig": {"Runtime": RUNTIME, "ReadonlyRootfs": True, "NetworkMode": "none",
                       "RestartPolicy": {"Name": "no"}, "CapDrop": ["ALL"],
                       "SecurityOpt": ["no-new-privileges:true"], "Mounts": mounts}})
    api.need(status == 201 and window["D"].hashed(body.get("Id")), "VM_D042_API_CREATE_FAILED")
    frame = inspect(body["Id"])
    window["stopped"](frame, fresh=True)
    host = frame["HostConfig"]
    api.need(frame["Image"] == image_id and host["Runtime"] == RUNTIME and host["ReadonlyRootfs"] is True
             and not host.get("Binds") and frame["Mounts"] is not None
             and sorted((m["Source"], m["Destination"], m["Type"], m["RW"]) for m in frame["Mounts"])
             == sorted((m["Source"], m["Target"], "bind", False) for m in mounts),
             "VM_D042_CREATED_FRAME_DRIFT")
    return body["Id"], mounts


def run(phase, details, check):
    os.umask(0o077)
    if phase == "pre":
        WORK.mkdir(mode=0o700)
        configure_runtime()
    window = runpy.run_path(str(DELIVERY / "scripts/prepare-r3-v40-window.py"))
    module = window["controller"]("d042")
    v1 = module["V1"]
    args = SimpleNamespace(docker_socket=SOCKET, docker_root=Path("/var/lib/docker"),
                           output_root=WORK, output_name="d042")
    for key in ("docker", "mount", "umount"):
        binding = binary(key)
        setattr(args, key, Path(binding["path"]))
        setattr(args, key + "_sha256", binding["sha256"])
    docker = window["d042_docker"](module, args, None)
    docker.config = WORK / "docker-config"
    version, info = window["d042_engine"](module, docker, args.docker_root)
    api.need(RUNTIME in info["Runtimes"] and ["driver-type", "io.containerd.snapshotter.v1"] in info["DriverStatus"],
             "VM_D042_CONTAINERD_SNAPSHOTTER_OR_RUNTIME_DRIFT")
    init = binary("docker-initlayer")
    module["program"](Path(init["path"]), init["sha256"])
    runc = binary("runc")
    runc_report = command(runc["path"], "--version")
    component, = (item for item in version["Components"] if item["Name"] == "runc")
    api.need(runc_report.splitlines()[0].removeprefix("runc version ").removeprefix("v")
             == component["Version"].removeprefix("v")
             and component["Details"]["GitCommit"] in runc_report, "VM_D042_RUNC_ENGINE_DRIFT")
    details["engine"] = {"version": version["Version"], "commit": version["GitCommit"],
                         "snapshotter": info["Driver"], "driverType": "io.containerd.snapshotter.v1",
                         "runc": {**runc, "version": component["Version"], "commit": component["Details"]["GitCommit"]}}
    if phase == "pre":
        check("D115-D042-CONTAINERD")
        return

    offline = WORK / "offline"
    offline.mkdir(mode=0o700)
    image_id, tree = image_layout(offline)
    cid, mounts = create_candidate(window, args, image_id, "g3-vm-d042-adapter", adapter=True)
    origin, _ = create_candidate(window, args, image_id, "g3-vm-d042-origin")
    retained, _ = create_candidate(window, args, image_id, "g3-vm-d042-retained")
    for role, value in (("adapter", cid), ("southbound", retained)):
        for key, field in (("container_id", value), ("image_id", image_id), ("archive", None),
                           ("archive_sha256", None), ("config_digest", None)):
            setattr(args, f"{role}_{key}", field)
    for view in ("image", "container"):
        path = WORK / f"{view}-view"
        path.mkdir(mode=0o700)
        setattr(args, f"adapter_{view}_view", path)
    source = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
    args.source_manifest_sha256 = C.sha((source / "sources.json").read_bytes())
    with I.module_scope():
        sealer = module["load_sealer"](source, args.source_manifest_sha256)
    pre_init = sealer(tree, LIMITS, module["Budget"]())
    bundle = offline / "bundle/rootfs"
    shutil.copytree(tree, bundle)
    command(init["path"], bundle)
    module["program"](Path(init["path"]), init["sha256"])
    image_receipt = write(offline / "image.json", {"schema": "ouf.semantic-offline-image-rootfs.v1",
        "manifestDigest": image_id, "rootfsLimits": LIMITS, "rootfsSeal": pre_init})
    offline_seal = sealer(bundle, LIMITS, module["Budget"]())
    docker_receipt = write(offline / "engine.json", {"schema": "ouf.semantic-offline-docker-rootfs.v1",
        "manifestDigest": image_id, "rootfsLimits": LIMITS, "rootfsSeal": offline_seal,
        "imageReceiptSha256": image_receipt["sha256"], "imageRootfsSeal": pre_init,
        "sourceManifestSha256": args.source_manifest_sha256, "engineCommit": window["ENGINE_COMMIT"]})
    oci = {"root": {"path": str(args.docker_root / "rootfs/overlayfs" / cid), "readonly": True},
           "process": {"args": PROCESS},
           "mounts": [{"destination": mount["Target"], "source": mount["Source"],
                       "type": "bind", "options": ["bind", "ro"]} for mount in mounts]}
    policy = {"expectedOci": oci, "manifest": {"mounts": [
        {"source": mount["Source"], "target": mount["Target"], "readOnly": True} for mount in mounts]}}
    for field, value in (("frame_policy", policy), ("oci_config", oci)):
        binding = write(WORK / (field + ".json"), value)
        setattr(args, "adapter_" + field, Path(binding["path"]))
        setattr(args, "adapter_" + field + "_sha256", binding["sha256"])
    previous = {"engine": {"commit": window["ENGINE_COMMIT"]}, "roles": {"adapter": {
        "containerId": cid, "imageId": image_id, "offlineImageReceipt": image_receipt,
        "offlineDockerReceipt": docker_receipt, "effectiveSeal": offline_seal,
        "comparison": write(offline / "prior-comparison.json", {})}}}
    docker = window["d042_docker"](module, args, cid)
    docker.config = WORK / "docker-config"
    baselines = {r: docker.selected(v1.spec(args, r)) for r in ("adapter", "southbound")}

    def compare():
        with I.module_scope():
            return module["compare_role"](args, docker, "adapter", previous, {}, baselines, sealer)

    try:
        compare()
    except module["Denied"] as error:
        api.need(str(error) == "POST_CREATE_MOUNTPOINT_NOT_IN_UPPER", f"VM_D042_WRONG_DENIAL_{error}")
        details["before"] = str(error)
    else:
        raise RuntimeError("VM_D042_MISSING_MOUNTPOINTS_ACCEPTED")
    check("D115-D042-MOUNTPOINTS-ABSENT")
    with I.module_scope():
        plan = window["missing_mountpoints"](module, args, docker, "adapter", previous, baselines, sealer)
    api.need({node["path"] for node in plan["nodes"]} == {TARGET[1:], *(f"{TARGET[1:]}/{n}" for n in FILES)},
             "VM_D042_MOUNTPOINT_PLAN_DRIFT")
    phases = fixture_window(window, args, previous, origin, retained, cid)
    mountpoints_plan = phases("mountpoints")
    mounted = phases("mountpoints", mountpoints_plan["planSha256"])
    api.need(mounted["status"] == "V40_MOUNTPOINTS_PREPARED" and mounted["containerId"] == cid
             and mounted["dockerStartRequests"] == 0, "VM_D042_MOUNTPOINT_APPLY_INCOMPLETE")
    details["mountpoints"] = mounted
    details["nodes"] = plan["nodes"]
    check("D115-D042-MOUNTPOINTS-APPLIED")
    d042_plan = phases("d042")
    d042 = phases("d042", d042_plan["planSha256"])
    role = d042["roles"]["adapter"]
    api.need(d042["status"] == "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED" and role["containerId"] == cid
             and role["effectiveSeal"] == mounted["effectiveSeal"] and d042["chmods"] == [],
             "VM_D042_EVIDENCE_DRIFT")
    window["stopped"](inspect(cid), fresh=True)
    details["d042"] = d042
    check("D115-D042-MOUNTPOINTS-SEALED")
    api.need(not os.path.lexists(WORK / "install" / "registry" / cid), "VM_D042_CANDIDATE_REGISTERED_EARLY")
    window["stopped"](inspect(retained), fresh=True)
    staged = stage_runtime(cid, retained, image_id, d042, LIMITS)
    details["runtimeStaged"] = staged
    check("D115-D042-RUNTIME-STAGED")
    details["firstStart"] = {}
    start_admitted(cid, staged, role["effectiveSeal"], details["firstStart"])
    check("D115-D042-FIRST-GOVERNED-START")
    details["firstStart"].update(verify_bind(cid, PAYLOAD))
    check("D115-D042-BIND-UID-10006")


def fixture_window(window, args, previous, origin, retained, cid):
    """Provide disposable site bindings to both real plan/apply branches."""
    controller = window["Window"].__new__(window["Window"])
    controller.work = WORK
    controller.install = WORK / "install"
    lock = write(WORK / "common.lock", b"")
    for old in (origin, retained):
        write(controller.install / "registry" / old / "operation.lock", b"")
    grants = window["Window"]._d042_compare.__globals__
    grants["ORIGIN"] = {"adapter": origin, "southbound": retained}
    controller.origin = lambda name: {"commonLockFile": lock["path"]} if name == "coordinator" else None
    controller.reader = SimpleNamespace(hashes={}, read=lambda path: path.read_bytes())
    controller.document = lambda binding: api.document(api.private(Path(binding["path"]), binding["sha256"]))
    frame = inspect(cid)
    row = {"containerId": cid, "image": frame["Image"], "name": frame["Name"],
           "runtime": RUNTIME, "transaction": frame["Config"]["Labels"][D.LABEL]}
    recipe = {"policy": controller.document({"path": str(args.adapter_frame_policy),
                                             "sha256": args.adapter_frame_policy_sha256})}
    controller.prior = {"roles": {"southbound": {"rootfs": {"effectiveSeal": previous["roles"]["adapter"]["effectiveSeal"]}}}}
    controller.site = {key: previous["roles"]["adapter"][key]
                       for key in ("offlineDockerReceipt", "offlineImageReceipt")}
    controller.site["hostedDockerReceipt"] = previous["roles"]["adapter"]["comparison"]
    args.source = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
    prep = {"files": {"successors": write(WORK / "a2/successors.json", {"containers": [row]})}}
    old_frames = {old: inspect(old) for old in (origin, retained)}

    def stopped_site(sequence):
        api.need(not os.path.lexists(controller.install / "registry" / cid), "VM_D042_CANDIDATE_REGISTERED_EARLY")
        for old, baseline in old_frames.items():
            observed = inspect(old)
            window["stopped"](observed, fresh=True)
            api.need(window["without_virtual_macs"](observed) == window["without_virtual_macs"](baseline),
                     "VM_D042_ORIGIN_DRIFT")
        return {"sequence": sequence}

    controller.stopped_site = stopped_site
    controller.revalidate = lambda: stopped_site(39)
    module = window["controller"]("d042")
    docker = window["d042_docker"](module, args, cid)
    docker.config = WORK / "docker-config"
    image = controller.document(controller.site["offlineDockerReceipt"])

    def phase(name, approved=None):
        return controller._d042_compare(module, module["V1"], args, docker, stopped_site(39),
                                        {"southbound": inspect(retained)}, row, recipe, "adapter", retained,
                                        prep, image, approved, WORK / name, name)

    return phase
