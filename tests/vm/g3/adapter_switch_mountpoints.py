"""D-115 mountpoint regression on an offline Docker 29 containerd guest."""
from pathlib import Path
import os
import runpy
import shutil
import stat
import tarfile
from types import SimpleNamespace

from adapter_switch_inputs import C, DELIVERY, DOCKER, I, RUNTIME, SOCKET, WORK
from adapter_switch_inputs import api, binary, command, inspect, write
from fixture_image import busybox_rootfs

TARGET = "/run/ouf-semantic-provider"
FILES = ("adapter.json", "provider-receipt.key", "server.crt", "server.key", "trust-bundle.pem")
TAG = "ouf-g3-d042:local"
LIMITS = {"maxEntries": 10000, "maxBytes": 64 << 20, "maxDepth": 32}


def image_layout(root):
    """Make both independent offline input and Docker load input from fixture bytes."""
    tree = root / "image"
    busybox_rootfs(tree)
    tree.chmod(0o755)
    (tree / "run").mkdir(mode=0o755)
    (tree / "run").chmod(0o755)
    layer = root / "layer.tar"
    command("tar", "-C", tree, "-cf", layer, ".")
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


def create_candidate(window, args, image_id, *, adapter):
    mounts = []
    if adapter:
        for name in FILES:
            source = write(WORK / "sources" / name, b"synthetic bind payload\n")
            mounts.append({"Type": "bind", "Source": source["path"], "Target": f"{TARGET}/{name}", "ReadOnly": True})
    socket = Path(args.docker_socket.removeprefix("unix://")).resolve(strict=True)
    observed = socket.stat()
    engine = window["Engine"](str(socket), (
        observed.st_dev, observed.st_ino, observed.st_uid, observed.st_gid, stat.S_IMODE(observed.st_mode)))
    name = "g3-vm-d042-adapter" if adapter else "g3-vm-d042-retained"
    status, body = engine.request("POST", "/v1.44/containers/create?name=" + name, {
        "Image": image_id, "User": "10006:10006", "Cmd": ["/busybox", "sleep", "3600"],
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
    api.need(RUNTIME in info["Runtimes"], "VM_D042_ADMITTED_RUNTIME_NOT_INSTALLED")
    init = binary("docker-initlayer")
    module["program"](Path(init["path"]), init["sha256"])
    details["engine"] = {"version": version["Version"], "commit": version["GitCommit"], "driver": info["Driver"]}
    if phase == "pre":
        check("D115-D042-CONTAINERD")
        return

    offline = WORK / "offline"
    offline.mkdir(mode=0o700)
    image_id, tree = image_layout(offline)
    cid, mounts = create_candidate(window, args, image_id, adapter=True)
    retained, _ = create_candidate(window, args, image_id, adapter=False)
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
           "mounts": [{"destination": mount["Target"], "source": mount["Source"],
                       "type": "bind", "options": ["bind", "ro"]} for mount in mounts]}
    for field, value in (("frame_policy", {"expectedOci": oci}), ("oci_config", oci)):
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
    with I.module_scope():
        window["materialize_mountpoints"](module, args, docker, "adapter", baselines, sealer, LIMITS, plan,
                                          lambda: write(WORK / "mountpoints/claim.json", plan))
    final = compare()
    window["verify_materialized_mountpoints"](plan, final)
    window["stopped"](inspect(cid), fresh=True)
    details["after"] = {"cid": cid, "claim": str(WORK / "mountpoints/claim.json"),
                        "nodes": plan["nodes"], "effectiveSeal": final["effectiveSeal"],
                        "nodeViewMatches": final["nodeViewMatches"]}
    check("D115-D042-MOUNTPOINTS-SEALED")
