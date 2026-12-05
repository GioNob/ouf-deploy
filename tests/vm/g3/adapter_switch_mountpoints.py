"""D-042 on Docker 29 containerd, feeding the normal D-115 forward case."""
from pathlib import Path, PurePosixPath
import os
import re
import runpy
import shutil
import subprocess
import tarfile
from types import SimpleNamespace

from adapter_switch_inputs import C, DELIVERY, DOCKER, I, INSTALL, ROOT, ROLES, RUNTIME, SOCKET, WORK
from adapter_switch_inputs import api, binary, bind, command, inspect, write
from mountpoints_runtime import PROBE, PROBE_RECEIPT, runtime_receipt

TARGET = "/run/ouf-semantic-provider"
FILES = ("adapter.json", "provider-receipt.key", "server.crt", "server.key", "trust-bundle.pem")
DESTINATIONS = frozenset(f"{TARGET}/{name}" for name in FILES)
DOCKER_ROOT = Path("/var/lib/docker")
HISTORICAL = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
CONTAINERD_VERSION = "2.3.5"
CONTAINERD_SOCKET = "/run/containerd/containerd.sock"
BUNDLE_PARENT = PurePosixPath("/run/containerd/io.containerd.runtime.v2.task/moby")
DAEMON_UNITS = {"dockerd": "docker.service", "containerd": "containerd.service"}
EXPECTED_DAEMON_UMASKS = {"dockerd": "0000", "containerd": "0022"}
EXPECTED_OCI_MODE = 0o644


def add_fixture_binds(data):
    """Keep the original five private targets in the forward frame."""
    launch = data["adapter/launch"]
    mounts = launch["manifest"]["mounts"]
    oci = data["adapter/template"]["expectedOci"]["mounts"]
    config, = (row for row in launch["sources"] if row["target"] == f"{TARGET}/adapter.json")
    config_mount, = (row for row in oci if row["destination"] == config["target"])
    for filename in FILES[1:]:
        source, target = f"/fixture/d042-{filename}", f"{TARGET}/{filename}"
        mounts.append({"source": source, "target": target, "readOnly": True})
        launch["sources"].append({**config, "source": source, "target": target})
        oci.append({**config_mount, "source": source, "destination": target})


def image_layout(tree, tag):
    """Load the image and keep the same OCI layout for the independent D-042 read."""
    layer = tree.with_suffix(".tar")
    command("tar", "--format=ustar", "-C", tree, "-cf", layer, ".")
    layout = tree.with_name(tree.name + "-layout")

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
            "org.opencontainers.image.ref.name": tag, "io.containerd.image.name": "docker.io/library/" + tag}}]})
    write(layout / "manifest.json", [{
        "Config": "blobs/sha256/" + config["digest"][7:],
        "Layers": ["blobs/sha256/" + layer["digest"][7:]], "RepoTags": [tag]}])
    archive = tree.with_name(tree.name + "-load.tar")
    with tarfile.open(archive, "w") as tar:
        for path in sorted(layout.rglob("*")):
            if path.is_file():
                tar.add(path, arcname=str(path.relative_to(layout)))
    command(*DOCKER, "load", "--input", archive)
    return manifest["digest"]


def context():
    window = runpy.run_path(str(DELIVERY / "scripts/prepare-r3-v40-window.py"))
    module = window["controller"]("d042")
    args = SimpleNamespace(docker_socket=SOCKET, docker_root=DOCKER_ROOT, source=HISTORICAL,
                           source_manifest_sha256=bind(HISTORICAL / "sources.json")["sha256"],
                           output_root=WORK, output_name="d042")
    for key in ("docker", "mount", "umount"):
        binding = binary(key)
        setattr(args, key, Path(binding["path"]))
        setattr(args, key + "_sha256", binding["sha256"])
    return window, module, args


def engine_inputs(details):
    window, module, args = context()
    docker = window["d042_docker"](module, args, None)
    docker.config = WORK / "docker-config"
    version, info = window["d042_engine"](module, docker, args.docker_root)
    api.need(RUNTIME in info["Runtimes"] and ["driver-type", "io.containerd.snapshotter.v1"] in info["DriverStatus"],
             "VM_D042_CONTAINERD_SNAPSHOTTER_OR_RUNTIME_DRIFT")
    runc = binary("runc")
    report = command(runc["path"], "--version")
    component, = (item for item in version["Components"] if item["Name"] == "runc")
    api.need(report.splitlines()[0].removeprefix("runc version ").removeprefix("v")
             == component["Version"].removeprefix("v") and component["Details"]["GitCommit"] in report,
             "VM_D042_RUNC_ENGINE_DRIFT")
    engine = details["engine"] = {"version": version["Version"], "commit": version["GitCommit"],
                                  "snapshotter": info["Driver"], "runc": runc}
    containerd, = (item for item in version["Components"] if item["Name"] == "containerd")
    engine["containerd"] = {"version": containerd["Version"], "commit": containerd["Details"]["GitCommit"]}
    archive = ROOT / "containerd-static-2.3.5-linux-amd64.tar.gz.sha256sum"
    if archive.is_file():
        digest, name = api.private(archive).decode("ascii").split()
        engine["containerd"]["archive"] = {"sha256": digest, "name": name}


def daemon_processes():
    processes = {}
    for name, service in DAEMON_UNITS.items():
        unit = dict(line.split("=", 1) for line in command(
            "systemctl", "show", "--property=MainPID", "--property=ControlGroup", service).splitlines())
        pid, group = int(unit["MainPID"]), unit["ControlGroup"]
        api.need(pid > 1 and group.startswith("/"), f"VM_D042_ENGINE_SERVICE_UNPROVEN unit={service}")
        proc = Path("/proc") / str(pid)
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        mask = fields.get("Umask", "").strip()
        api.need(fields["Name"].strip() == name and f"0::{group}" in (proc / "cgroup").read_text().splitlines()
                 and re.fullmatch(r"[0-7]{4}", mask),
                 f"VM_D042_ENGINE_PROCESS_UNPROVEN unit={service} pid={pid}")
        executable = proc / "exe"
        processes[name] = {"unit": service, "cgroup": group, "pid": pid, "umask": mask,
                           "binary": {**bind(executable), "path": str(executable.resolve(strict=True))},
                           "argv": (proc / "cmdline").read_bytes().rstrip(b"\0").decode().split("\0")}
    return processes


def observe_engine_binding(data, image, details):
    daemons = daemon_processes()
    masks = {name: daemon["umask"] for name, daemon in daemons.items()}
    binding = details["engineBinding"] = {"daemons": daemons, "daemonUmasks": masks,
                                          "containerdSocket": CONTAINERD_SOCKET}
    docker, containerd = daemons["dockerd"], daemons["containerd"]
    endpoint = [arg for arg in docker["argv"][1:] if arg == "--containerd" or arg.startswith("--containerd=")]
    api.need(docker["cgroup"] != containerd["cgroup"] and endpoint == [f"--containerd={CONTAINERD_SOCKET}"]
             and Path(CONTAINERD_SOCKET).is_socket(), "VM_D042_ENGINE_SYSTEM_CONTAINERD_UNPROVEN")
    reported = command(containerd["binary"]["path"], "--version")
    binary_version, commit = reported.splitlines()[0].rsplit(maxsplit=2)[-2:]
    component = details["engine"]["containerd"]
    component["binaryVersionOutput"] = reported
    api.need(binary_version.removeprefix("v") == component["version"].removeprefix("v") == CONTAINERD_VERSION
             and commit == component["commit"], "VM_D042_CONTAINERD_ENGINE_DRIFT")
    # A disposable probe reaches the native runtime edge without invoking runc create.
    cid = command(*DOCKER, "create", "--runtime", RUNTIME, "--network", "none", image, "/busybox", "true")
    write(PROBE, {"containerId": cid})
    result = subprocess.run([*DOCKER, "start", cid], capture_output=True, timeout=30)
    api.need(result.returncode != 0 and not inspect(cid)["State"]["Pid"] and PROBE_RECEIPT.is_file(),
             "VM_D042_ENGINE_BINDING_PROBE_FAILED")
    receipt = C.document(api.private(PROBE_RECEIPT))
    api.need(receipt["containerId"] == cid, "VM_D042_ENGINE_PROBE_CID_DRIFT")
    mode = receipt["ociFile"]["mode"]
    binding.update(receipt, configMode=f"{mode:04o}")
    api.need(receipt["bundleParent"] == str(BUNDLE_PARENT) and receipt["bundle"] == str(BUNDLE_PARENT / cid),
             f"VM_D042_ENGINE_BUNDLE_PATH expected={BUNDLE_PARENT / cid} observed={receipt['bundle']}")
    api.need(mode == EXPECTED_OCI_MODE,
             f"VM_D042_ENGINE_BUNDLE_MODE config.json expected={EXPECTED_OCI_MODE:04o} "
             f"observed={mode:04o} daemonUmasks={masks}")
    api.need(masks == EXPECTED_DAEMON_UMASKS,
             f"VM_D042_ENGINE_DAEMON_UMASK expected={EXPECTED_DAEMON_UMASKS} observed={masks}")
    api.need("denial" not in receipt, f"VM_D042_ENGINE_BUNDLE_CUSTODY {receipt}")
    PROBE.unlink()
    command(*DOCKER, "rm", cid)
    data["settings"]["runtimeRootParent"] = str(Path(receipt["runtimeRoot"]).parent)
    for role in ROLES:
        data[f"{role}/context"]["bundleParent"] = receipt["bundleParent"]


def offline_evidence(window, module, args, directory, tree, image, limits, sealer):
    directory.mkdir(mode=0o700, parents=True)
    init = binary("docker-initlayer")
    module["program"](Path(init["path"]), init["sha256"])
    bundle = directory / "bundle/rootfs"
    shutil.copytree(tree, bundle)
    command(init["path"], bundle)
    module["program"](Path(init["path"]), init["sha256"])
    # compare_role reopens the OCI layout alongside the offline Docker receipt.
    shutil.copytree(tree.with_name(tree.name + "-layout"), directory / "layout")
    image_seal = sealer(tree, limits, module["Budget"]())
    image_receipt = write(directory / "image.json", {"schema": "ouf.semantic-offline-image-rootfs.v1",
        "manifestDigest": image, "rootfsLimits": limits, "rootfsSeal": image_seal})
    offline_seal = sealer(bundle, limits, module["Budget"]())
    docker_receipt = write(directory / "engine.json", {"schema": "ouf.semantic-offline-docker-rootfs.v1",
        "manifestDigest": image, "rootfsLimits": limits, "rootfsSeal": offline_seal,
        "imageReceiptSha256": image_receipt["sha256"], "imageRootfsSeal": image_seal,
        "sourceManifestSha256": args.source_manifest_sha256, "engineCommit": window["ENGINE_COMMIT"]})
    return {"offlineImageReceipt": image_receipt, "offlineDockerReceipt": docker_receipt,
            "comparison": write(directory / "offline-comparison.json", {"rootfsSeal": offline_seal}),
            "effectiveSeal": offline_seal}


def prepare(window, module, args, data, tree, frames, directory, measured_roles):
    sealer = module["load_sealer"](args.source, args.source_manifest_sha256)
    v1 = module["V1"]
    previous = {"engine": {"commit": window["ENGINE_COMMIT"]}, "roles": {}}
    for role, frame in frames.items():
        cid, image = frame["Id"], frame["Image"]
        policy = data[f"{role}/policy"]
        for key, value in (("container_id", cid), ("image_id", image), ("archive", None),
                           ("archive_sha256", None), ("config_digest", None)):
            setattr(args, f"{role}_{key}", value)
        for view in ("image", "container"):
            path = directory / role / f"{view}-view"
            path.mkdir(mode=0o700, parents=True)
            setattr(args, f"{role}_{view}_view", path)
        for field, value in (("frame_policy", policy), ("oci_config", policy["expectedOci"])):
            binding = write(directory / role / f"{field}.json", value)
            setattr(args, f"{role}_{field}", Path(binding["path"]))
            setattr(args, f"{role}_{field}_sha256", binding["sha256"])
        if role in measured_roles:
            evidence = offline_evidence(window, module, args, directory / role / "offline", tree, image,
                                        data["settings"]["rootfsLimits"], sealer)
            previous["roles"][role] = {"containerId": cid, "imageId": image, **evidence}
    docker = window["d042_docker"](module, args, frames["adapter"]["Id"])
    docker.config = WORK / "docker-config"
    baselines = {role: docker.selected(v1.spec(args, role)) for role in ROLES}
    return docker, baselines, previous, sealer


def baseline_seals(data, tree, frames):
    window, module, args = context()
    directory = WORK / "stopped-39"
    with I.module_scope():
        docker, baselines, previous, sealer = prepare(window, module, args, data, tree, frames, directory, ROLES)
        result = {}
        for role, evidence in previous["roles"].items():
            comparison = module["compare_role"](args, docker, role, previous, {}, baselines, sealer)
            api.need(comparison["currentSeal"] == comparison["expectedSeal"], "VM_D042_BASELINE_CHMOD_REQUIRED")
            result[role] = {**evidence, "effectiveSeal": comparison["effectiveSeal"],
                            "comparison": write(directory / role / "comparison.json", comparison)}
    return result


def prepare_mountpoints(data, tree, origin, adapter, retained, details, check):
    window, module, args = context()
    frames = {"adapter": adapter, "southbound": retained}
    cid = adapter["Id"]
    with I.module_scope():
        docker, baselines, previous, sealer = prepare(
            window, module, args, data, tree, frames, WORK / "stopped-40", ("adapter",))
        try:
            module["compare_role"](args, docker, "adapter", previous, {}, baselines, sealer)
        except module["Denied"] as error:
            api.need(str(error) == "POST_CREATE_MOUNTPOINT_NOT_IN_UPPER", f"VM_D042_WRONG_DENIAL_{error}")
            details["before"] = str(error)
        else:
            raise RuntimeError("VM_D042_MISSING_MOUNTPOINTS_ACCEPTED")
    check("D115-D042-MOUNTPOINTS-ABSENT")
    phase = fixture_window(window, module, args, data, previous["roles"]["adapter"], docker, origin, adapter, retained)
    plan = phase("mountpoints")
    targets = {str(Path(path).relative_to("/")) for path in (*DESTINATIONS, TARGET)}
    api.need({node["path"] for node in plan["plan"]["mountpoints"]["nodes"]} == targets, "VM_D042_MOUNTPOINT_PLAN_DRIFT")
    mounted = phase("mountpoints", plan["planSha256"])
    api.need(mounted["status"] == "V40_MOUNTPOINTS_PREPARED" and mounted["containerId"] == cid
             and mounted["dockerStartRequests"] == 0, "VM_D042_MOUNTPOINT_APPLY_INCOMPLETE")
    details["mountpoints"] = mounted
    check("D115-D042-MOUNTPOINTS-APPLIED")
    d042 = phase("d042", phase("d042")["planSha256"])
    role = d042["roles"]["adapter"]
    api.need(d042["status"] == "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED" and role["containerId"] == cid
             and role["effectiveSeal"] == mounted["effectiveSeal"] and d042["chmods"] == [],
             "VM_D042_EVIDENCE_DRIFT")
    window["stopped"](inspect(cid), fresh=True)
    api.need(not os.path.lexists(INSTALL / "registry" / cid), "VM_D042_CANDIDATE_REGISTERED_EARLY")
    details["d042"] = d042
    check("D115-D042-MOUNTPOINTS-SEALED")
    return role


def fixture_window(window, module, args, data, previous, docker, origin, adapter, retained):
    """Bind the window phases to the actual stopped 39 pair and 40 candidate."""
    controller = window["Window"].__new__(window["Window"])
    controller.work, controller.install = WORK, INSTALL
    cid, old_cid, south = adapter["Id"], origin["Id"], retained["Id"]
    window["Window"]._d042_compare.__globals__["ORIGIN"] = {"adapter": old_cid, "southbound": south}
    controller.origin = lambda name: data[name]
    controller.reader = SimpleNamespace(hashes={}, read=lambda path: path.read_bytes())
    controller.document = lambda binding: api.document(api.private(Path(binding["path"]), binding["sha256"]))
    controller.prior = {"roles": {"southbound": {"rootfs": data["rootfs"]["roles"]["southbound"]}}}
    controller.site = {key: previous[key] for key in ("offlineDockerReceipt", "offlineImageReceipt")}
    controller.site["hostedDockerReceipt"] = previous["comparison"]
    row = {"containerId": cid, "image": adapter["Image"], "name": adapter["Name"], "runtime": RUNTIME,
           "transaction": adapter["Config"]["Labels"][window["D"].LABEL]}
    prep = {"files": {"successors": write(WORK / "stopped-40/successors.json", {"containers": [row]})}}

    def stopped_site(sequence):
        api.need(not os.path.lexists(INSTALL / "registry" / cid), "VM_D042_CANDIDATE_REGISTERED_EARLY")
        for baseline in (origin, retained):
            observed = inspect(baseline["Id"])
            window["stopped"](observed)
            api.need(window["without_virtual_macs"](observed) == window["without_virtual_macs"](baseline),
                     "VM_D042_ORIGIN_DRIFT")
        return {"sequence": sequence}

    controller.stopped_site = stopped_site
    controller.revalidate = lambda: stopped_site(39)
    evidence = controller.document(previous["offlineDockerReceipt"])

    def phase(name, approved=None):
        return controller._d042_compare(module, module["V1"], args, docker, stopped_site(39),
                                        {"southbound": retained}, row, {"policy": data["adapter/policy"]},
                                        "adapter", south, prep, evidence, approved, WORK / name, name)

    return phase


def verify_first_start(data, head, live, seal, cid):
    expected = head["authorization"]["roles"]["adapter"]
    native = runtime_receipt(cid)
    api.need(live["containerId"] == expected["containerId"] == seal["containerId"] == cid and live["epoch"] == 1
             and native["configurationSha256"] == head["authorization"]["runtimeConfigurationSha256"]
             and native["authorizationSha256"] == head["sha256"]
             and native["pid"] == live["docker"]["Pid"]
             and native["rootfsSeal"] == seal["effectiveSeal"], "VM_D042_FIRST_START_DRIFT")
    api.need(command(*DOCKER, "exec", cid, "/busybox", "id", "-u") == "10006", "VM_D042_FIRST_START_UID")
    sources = [row for row in data["adapter/launch"]["sources"] if row["target"] in DESTINATIONS]
    api.need({row["target"] for row in sources} == DESTINATIONS, "VM_D042_BIND_SET_DRIFT")
    for source in sources:
        actual = command(*DOCKER, "exec", cid, "/busybox", "sha256sum", source["target"]).split()[0]
        api.need(actual == source["sha256"], "VM_D042_SYNTHETIC_BIND_READ_MISSING")
    return {**native, "epoch": live["epoch"], "uid": 10006, "bindRead": True}
