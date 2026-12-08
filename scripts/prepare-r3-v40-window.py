#!/usr/bin/env python3
"""Prepare one adapter-only R3 window from a sealed private site selection."""

import argparse
from copy import deepcopy
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path, PurePosixPath
import re
import runpy
import sys
import time
from types import FunctionType, SimpleNamespace
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.semantic_application_cutover.engine_creation import Engine, requested_host_config_matches
from tools.semantic_provider_operation import supersede_gate as stop_gate
from tools.semantic_provider_config.contract import PROFILE_PATH
from tools.semantic_provider_r3 import adapter_transition as D, compose as C, install_common as I
from tools.semantic_provider_r3 import semantic_identity_v25 as peer

ROLES = ("adapter", "southbound")
PARTS = ("launch", "context", "template", "policy")
STOPPED = {"created", "exited"}
ENGINE_COMMIT = "464cd50c3d9e92877d56940ea160de6fca7bea23"
SCRIPTS = {
    "acceptance": "issue-semantic-provider-acceptance-v51.py",
    "a2": "prepare-semantic-provider-a2-20261113.py",
    "d042": "prepare-semantic-provider-b1-rootfs-v3.py",
    "issue": "issue-semantic-provider-operation-authorization.py",
}


class Held(RuntimeError):
    pass


def need(condition, reason):
    if not condition:
        raise Held(reason)


def controller(name):
    return runpy.run_path(str(ROOT / "scripts" / SCRIPTS[name]))


def put(path, data):
    raw = data if isinstance(data, bytes) else C.canonical(data)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"path": str(path), "sha256": C.sha(raw)}


def new_output(path):
    path.mkdir(mode=0o700)
    I.native_switch().sync(path.parent)


def bound_path(reader, path):
    return {"path": str(path), "sha256": C.sha(reader.read(path))}


def stopped(frame, *, fresh=False):
    state = frame["State"]
    need(state["Status"] in ({"created"} if fresh else STOPPED)
         and type(state["Pid"]) is int and state["Pid"] == 0
         and all(state[k] is False for k in ("Running", "Paused", "Restarting", "Dead"))
         and frame["HostConfig"]["RestartPolicy"]["Name"] == "no", "STOPPED_FRAME_REQUIRED")
    if fresh:
        need(state["StartedAt"].startswith("0001-") and frame["RestartCount"] == 0, "NEVER_STARTED_REQUIRED")


def created_host_config_matches(expected, actual):
    """Moby materializes a requested null OomKillDisable as false at create time (VPS 05/12)."""
    return requested_host_config_matches(expected, actual, started=True)


def creation_request(old, image, networks, transaction, policy):
    """Keep the approved adapter application and host controls on the new image."""
    host = deepcopy(old["HostConfig"])
    need(host["Runtime"] == "ouf-semantic-admitted-v2" and host["ReadonlyRootfs"] is True
         and host["CapDrop"] == ["ALL"] and host["SecurityOpt"] == ["no-new-privileges:true"]
         and not any(host.get(k) for k in
             ("Privileged", "CapAdd", "PortBindings", "PublishAllPorts", "VolumesFrom", "AutoRemove", "Tmpfs")),
         "ADAPTER_ISOLATION_DRIFT")
    need(host["NetworkMode"] in networks and host["RestartPolicy"]["Name"] == "no", "ADAPTER_HOST_DRIFT")
    config = old["Config"]
    startup = {k: config[k] for k in ("User", "Entrypoint", "Cmd", "WorkingDir", "Env")}
    image_config = image["Config"]
    need(not image_config.get("Volumes") and image_config.get("Cmd") in (None, [])
         and all(startup[k] == image_config.get(k) for k in startup if k != "Cmd"),
         "ADAPTER_IMAGE_STARTUP_DRIFT")
    D.live_command(old, policy)
    need(all(m["Type"] == "bind" and m["RW"] is False for m in old["Mounts"]), "ADAPTER_FILE_BINDS_REQUIRED")
    host["Binds"] = None
    host["Mounts"] = [{"Type": "bind", "Source": m["Source"], "Target": m["Destination"], "ReadOnly": True,
                       "BindOptions": {"Propagation": m["Propagation"] or "rprivate"}} for m in old["Mounts"]]
    endpoints = {name: {"NetworkID": row["networkId"], "IPAMConfig": {"IPv4Address": row["ipv4"]},
                        "Aliases": row["aliases"]} for name, row in networks.items()}
    return {**startup, "Image": image["Id"], "Labels": {**image["Config"]["Labels"], D.LABEL: transaction},
            "HostConfig": host, "NetworkingConfig": {"EndpointsConfig": endpoints}}


def recipe_for(previous, cid):
    """Rebind only the closed Docker context slots of the signed origin recipe."""
    recipe = deepcopy(previous)
    context = recipe["context"]
    old = context["containerId"]
    need(context["rootfsPath"] == f"/var/lib/docker/rootfs/overlayfs/{old}"
         and context["networkNamespaceName"] in (None, old, old[:12]), "ADAPTER_CONTEXT_REVIEW_REQUIRED")
    context["containerId"] = cid
    context["rootfsPath"] = f"/var/lib/docker/rootfs/overlayfs/{cid}"
    if context["networkNamespaceName"] is not None:
        context["networkNamespaceName"] = cid[:len(context["networkNamespaceName"])]
    recipe["policy"] = C.compile_policy(recipe["template"], recipe["launch"], context)
    return recipe


def recipe_bytes(part, value):
    return C.canonical(value) + (b"\n" if part == "policy" else b"")


def adapter_correction_fds(controller):
    # Keep the byte-pinned D-042 implementation and its descriptor checks.
    # Select one role in a private globals copy, as the sealer does for modes.
    implementation = controller["correction_fds"].__wrapped__
    return contextmanager(FunctionType(implementation.__code__,
                          {**implementation.__globals__, "ROLES": ("adapter",)}))


def without_virtual_macs(frame):
    frame["Config"].pop("MacAddress", None)
    for endpoint in frame["NetworkSettings"]["Networks"].values():
        endpoint.pop("MacAddress", None)
    return frame


def d042_docker(module, args, adapter_id):
    class Docker(module["Docker"]):
        def selected(self, role_spec):
            frame = super().selected(role_spec)
            if frame["Id"] == adapter_id:
                stopped(frame, fresh=True)
            # Compare the CLI snapshots around the export. Endpoint MACs are
            # allocated by Docker and are outside the stopped identity.
            return without_virtual_macs(frame)

    return Docker(args)


def d042_engine(module, docker, docker_root):
    version = module["decode"](docker.read("version", "--format", "{{json .Server}}"))
    info = module["decode"](docker.read("info", "--format", "{{json .}}"))
    need(version["GitCommit"] == ENGINE_COMMIT[:7] and version["Version"] == info["ServerVersion"] == "29.8.1"
         and info["Driver"] == "overlayfs" and info["DockerRootDir"] == str(docker_root),
         "D042_ENGINE_PROFILE_DRIFT")
    return version, info


def missing_mountpoints(module, args, docker, role, previous, baselines, sealer):
    """Prove a pristine snapshot and derive its missing nodes from the verified OCI."""
    nodes = []

    def pristine(image, actual, upper, mounts, source_kind):
        targets, allowed, _ = module["mount_targets"](mounts, image, source_kind)
        need(allowed and not (set(allowed) & (set(actual) | set(upper))) and set(upper) == {""},
             "D042_PRISTINE_MISSING_MOUNTPOINTS_REQUIRED")
        # Validate all image and physical upper entries. This observation is
        # only a precondition for writing, never the comparison used for B1.
        module["compare_entries"](image, actual, upper, [], source_kind)
        for path in sorted(allowed, key=lambda path: (path.count("/"), path)):
            kind = allowed[path]
            mode = (0o711 if path not in targets else 0o700 if kind == "directory" else 0o600)
            nodes.append({"path": path, "kind": kind, "mode": mode})
        return [], []

    compare = module["compare_role"]
    observe = FunctionType(compare.__code__, {**compare.__globals__, "correction": pristine})
    before = observe(args, docker, role, previous, {}, baselines, sealer)
    need("rw" in before["snapshot"]["options"], "D042_WRITABLE_ENGINE_VIEW_REQUIRED")
    return {"before": before, "nodes": nodes}


def fd_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        ids = [line.split()[1] for line in info if line.startswith("mnt_id:\t")]
    need(len(ids) == 1 and ids[0].isdecimal(), "D042_MOUNT_ID_UNPROVEN")
    return ids[0]


def verify_engine_view(root, fd, mount_id):
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read(1048577)
    need(len(raw) <= 1048576, "D042_MOUNTINFO_UNBOUNDED")
    target = os.fsencode(root)
    rows = [line.split(b" ", 6) for line in raw.splitlines()]
    selected = [row for row in rows if row[4] == target]
    need(len(selected) == 1 and selected[0][0] == mount_id.encode("ascii")
         and not any(row[4].startswith(target + b"/") for row in rows)
         and os.path.samestat(os.fstat(fd), root.lstat()), "D042_ENGINE_VIEW_DRIFT")


def create_empty_node(root_fd, mount_id, node):
    # Let OverlayFS copy up existing image ancestors through this mount.
    path = PurePosixPath(node["path"])
    need(path.parts and not path.is_absolute() and ".." not in path.parts, "D042_MOUNTPOINT_PATH_DENIED")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as opened:
        parent = root_fd
        for component in path.parts[:-1]:
            parent = os.open(component, flags, dir_fd=parent)
            opened.callback(os.close, parent)
            need(fd_mount_id(parent) == mount_id, "D042_ENGINE_VIEW_DRIFT")
        if node["kind"] == "directory":
            os.mkdir(path.name, mode=0o700, dir_fd=parent)
            fd = os.open(path.name, flags, dir_fd=parent)
        else:
            fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        opened.callback(os.close, fd)
        need(fd_mount_id(fd) == mount_id, "D042_ENGINE_VIEW_DRIFT")
        os.fchown(fd, 0, 0)
        os.fchmod(fd, node["mode"])
        os.fsync(fd)
        os.fsync(parent)


def materialize_mountpoints(module, args, docker, role, baselines, sealer, limits, plan, claim):
    before = plan["before"]
    v1 = module["V1"]
    with v1.checked_export(args, docker, role, baselines) as root, module["directory_fd"](root) as fd:
        mount_id = fd_mount_id(fd)
        verify_engine_view(root, fd, mount_id)
        snapshot = module["overlay_binding"](root, args.docker_root)
        need(snapshot == before["snapshot"]
             and module["entries"](sealer, root, limits)[0] == before["currentSeal"]
             and module["entries"](sealer, Path(snapshot["upper"]), limits)[0] == before["upperSeal"],
             "D042_MOUNTPOINT_BASELINE_DRIFT")
        rows = [row for row in module["mount_rows"]() if row["target"] == str(root)]
        need(len(rows) == 1 and "rw" in rows[0]["options"] and "rw" in rows[0]["super"],
             "D042_WRITABLE_ENGINE_VIEW_REQUIRED")
        verify_engine_view(root, fd, mount_id)
        claim()
        for node in plan["nodes"]:
            verify_engine_view(root, fd, mount_id)
            create_empty_node(fd, mount_id, node)
        verify_engine_view(root, fd, mount_id)
        need(module["overlay_binding"](root, args.docker_root) == snapshot, "D042_SNAPSHOT_DRIFT")


@contextmanager
def candidate_operation_lock(work):
    """Serialize use of the candidate and export views in this private window."""
    import fcntl

    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
             "PRIVATE_WINDOW_ROOT_REQUIRED")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(os.path.samestat(info, work.lstat()), "D042_WINDOW_LOCK_DRIFT")
        yield
    finally:
        os.close(fd)


def verify_materialized_mountpoints(plan, final):
    nodes = sorted((row["path"], row["kind"], row["mode"]) for row in plan["nodes"])
    observed = sorted((row["path"], row["after"]["kind"], row["after"]["mode"])
                      for row in final["differences"] if row["change"] in ("mountpoint", "ancestor"))
    need(observed == nodes and final["snapshot"] == plan["before"]["snapshot"]
         and final["imageOverlaySeal"] == plan["before"]["imageOverlaySeal"]
         and final["upperSeal"] == final["expectedUpperSeal"]
         and final["currentSeal"] == final["effectiveSeal"] == final["nodeRootfsSeal"]
         and final["nodeViewMatches"], "D042_MATERIALIZED_MOUNTPOINT_DRIFT")


# In-image grammar suite of the v42 adapter (build-r3-v40-adapter-image.py keyword_result).
V42_KEYWORD_TESTS = 117


@dataclass
class Window:
    site: dict
    reader: object

    def __post_init__(self):
        self.sequence = self.site.get("originSequence", 39)
        need(type(self.sequence) is int and self.sequence in (39, 41), "SITE_ORIGIN_SEQUENCE_REQUIRED")
        self.work = Path(self.site["work"])
        self.install = Path(self.site["installRoot"])
        self.wrapper = self.site["wrapper"]
        st = self.work.lstat()
        I.native_switch().directory(self.work)
        need((st.st_uid, st.st_gid, st.st_mode & 0o777) == (0, 0, 0o700), "PRIVATE_WINDOW_ROOT_REQUIRED")
        self.index = self.document(self.site["originInputs"])
        files = set(self.index["files"])
        historical = C.DATA_INPUTS_V25 | D.EVIDENCE | {D.INPUT}
        allowed = (C.DATA_INPUTS_V25, historical) if self.sequence == 39 else (historical | {"semanticT2"},)
        need(files in allowed
             and set(self.index["sources"]) == C.SOURCE_INPUTS_V25, "NO_D107_ORIGIN_INDEX_REQUIRED")
        self.settings = self.origin("settings")
        authority = self.document(self.site["authorityProfile"])
        need(self.document(self.settings["anchorBinding"])["authorityProfile"] == self.site["authorityProfile"],
             "SITE_AUTHORITY_PROFILE_DRIFT")
        self.reader.private_paths.update(Path(b["path"]) for b in authority["keyBindings"].values())
        need(not self.reader.private_paths.intersection(Path(path) for path in self.reader.hashes),
             "PRIVATE_KEY_AS_PUBLIC_INPUT_FORBIDDEN")
        self.prior_binding = self.index["files"]["acceptance"]
        self.prior = C.ACCEPT.decode_manifest(self.reader.bound(self.prior_binding))
        self.signature = self.site["previousAcceptanceSignature"]
        self.verifier, self.head = self.authenticate()
        self.origin_head = self.head if self.head["sequence"] == self.sequence else self.authenticated_origin()
        self.origin_cids = {r: self.origin_head["authorization"]["roles"][r]["containerId"] for r in ROLES}
        need(self.origin_cids == self.site["originCids"], "SITE_ORIGIN_CID_DRIFT")
        if self.sequence == 41:
            self.check_semantic_t2_origin()
        need(self.origin_head["authorization"]["acceptanceSha256"] == self.prior_binding["sha256"]
             and self.verifier.verify_b1b2_detached(self.reader.bound(self.prior_binding),
                   self.reader.bound(self.signature), "ARTIFACT_ACCEPTANCE", self.settings["issuerRef"],
                   self.settings["installationRef"], self.settings["entityRef"]) is True, "ORIGIN_SIGNATURE_DRIFT")
        self.networks = self.site["adapterNetworks"]
        ips = self.site["originNetworkIps"]
        need(set(ips) == set(ROLES) and all(type(values) is list and values == sorted(set(values)) and values
                                           for values in ips.values()), "SITE_ORIGIN_IPS_REQUIRED")
        self.origin_ips = {role: set(values) for role, values in ips.items()}
        alias = self.site["adapterAlias"]
        D.network_profile(self.networks, self.origin("adapter/historicalTemplate")["candidate"]["networkBindings"])
        need({v["ipv4"] for v in self.networks.values()} == self.origin_ips["adapter"]
             and all(v["aliases"] == [alias] for v in self.networks.values()),
             "ADAPTER_SITE_NETWORK_DRIFT")
        native = self.site["docker"]
        need(native["socket"] == "unix:///var/run/docker.sock", "SITE_ENGINE_SOCKET_DRIFT")
        path = "/var/run/docker.sock"
        st = os.stat(path, follow_symlinks=False)
        self.socket_binding = (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode & 0o777)
        self.engine = Engine(path, self.socket_binding)

    def document(self, binding):
        return C.document(self.reader.bound(binding))

    def origin(self, name):
        return self.document(self.index["files"][name])

    def authenticate(self):
        issue = controller("issue")
        binding = self.index["sources"][C.MANDATES]
        mandates = issue["load_mandates"](self.reader.bound(binding), binding["sha256"], C.MANDATES)
        s = self.settings
        verifier = mandates.MandateAuthenticator(s["anchorBinding"], s["mandateRoot"], s["opensslBinding"], time.time)
        head = issue["authorization_head"](SimpleNamespace(install_root=str(self.install)), mandates, s, time.time)
        need(head["sequence"] in (self.sequence, self.sequence + 1)
             and head["decision"] == "OPERATE", "EXPECTED_OPERATE_HEAD_REQUIRED")
        return verifier, head

    def authenticated_origin(self):
        for digest, payload in stop_gate.chain_bindings(self.install / "authorization", self.head).items():
            if payload["sequence"] == self.sequence:
                return {"sequence": self.sequence, "sha256": digest, "authorization": payload, "decision": payload["decision"]}
        raise Held("AUTHENTICATED_ORIGIN_REQUIRED")

    def check_semantic_t2_origin(self):
        from tools.semantic_provider_r3 import semantic_t2

        payload = self.origin_head["authorization"]
        selected = self.origin(semantic_t2.INPUT)
        selection = semantic_t2.selection(C.canonical(selected), C.document)
        base = selection["base"]
        need(selection["sequence"] == self.sequence
             and payload["supersedes"] == C.sha(C.canonical(base))
             and payload["acceptanceSha256"] == base["acceptanceSha256"], "SEMANTIC_T2_ORIGIN_DRIFT")
        semantic_t2.retained_roles(base, payload["roles"], payload["lease"])
        transport = self.document(self.site["originSouthboundTransport"])
        gates = [flow["peerIngress"]["declaration"] for flow in transport["transport"]
                 if flow["peerIngress"]["kind"] == "SEMANTIC_PROFILE"]
        need(C.sha(C.canonical(transport)) == payload["roles"]["southbound"]["transportSha256"]
             and gates == [self.origin("semanticProfile")], "SEMANTIC_T2_ORIGIN_DRIFT")
        self.semantic_cid = selection["selectedCid"]

    def inspect(self, value, *, absent=False):
        status, frame = self.engine.request("GET", "/v1.44/containers/" + quote(value, safe="") + "/json")
        need(status == (404 if absent else 200), "EXACT_DOCKER_INSPECTION_REQUIRED")
        return frame if absent else without_virtual_macs(frame)

    def stopped_site(self, sequence):
        need(self.head["sequence"] == sequence
             and stop_gate.active_head(self.install, self.head, self.wrapper) == self.head,
             "WRAPPER_AND_AUTHENTICATED_HEAD_DRIFT")
        need(all(not os.path.lexists(self.install / "versions" / str(v)) for v in range(sequence + 1, self.sequence + 3)),
             "RESERVED_VERSION_OCCUPIED")
        epochs = stop_gate.observe(self.install, self.head, wrapper_path=self.wrapper)
        owner = self.origin("coordinator")
        journal_path = Path(owner["journalFile"])
        raw = self.reader.read(journal_path)
        journal = C.document(raw)
        need(journal["state"] == "QUIESCED" and journal["leaseAuthorized"] is False
             and journal["startAuthorized"] is False
             and all(journal[k] == v for k, v in owner["binding"].items()), "LIVE_LEASE_NOT_QUIESCED")
        return {"head": self.head["sha256"], "epochs": epochs, "journalSha256": C.sha(raw)}

    def pair(self):
        origin = self.origin_head["authorization"]
        result = {}
        for role, cid in self.origin_cids.items():
            frame = self.inspect(cid)
            stopped(frame)
            prior = self.prior["roles"][role]
            row = origin["roles"][role]
            need(frame["Id"] == prior["containerId"] == row["containerId"] == cid
                 and frame["Image"] == prior["imageId"] == row["imageManifestDigest"]
                 and (frame["Config"]["Labels"].get(D.LABEL)
                      == self.prior["creation"]["roles"][role]["transactionRef"]), "ORIGIN_FRAME_DRIFT")
            policy = self.document(prior["recipe"]["policy"])
            need(C.sha(C.canonical(policy)) == row["framePolicySha256"], "ORIGIN_POLICY_DRIFT")
            D.live_frame(frame, {"containerId": cid, "image": prior["imageId"], "name": frame["Name"],
                                 "transaction": frame["Config"]["Labels"][D.LABEL],
                                 "runtime": "ouf-semantic-admitted-v2"}, policy)
            endpoints = frame["NetworkSettings"]["Networks"]
            need({(ep["IPAMConfig"] or {}).get("IPv4Address") for ep in endpoints.values()} == self.origin_ips[role]
                 and all(not ep.get("EndpointID") and not ep.get("IPAddress") for ep in endpoints.values()),
                 "ORIGIN_STOPPED_ENDPOINT_DRIFT")
            result[role] = frame
        D.live_network(result["adapter"], self.networks)
        # D-107 is out of this window. Require the exact signed file recipe.
        south_policy = self.document(self.prior["roles"]["southbound"]["recipe"]["policy"])
        need(not C.directory_sources(south_policy["sources"])
             and len(south_policy["sources"]) == 4, "D107_OR_SOUTHBOUND_MOUNT_DRIFT")
        return result

    def image_identity(self):
        result = self.document(self.site["verifiedImage"])
        need(all(re.fullmatch(r"sha256:[0-9a-f]{64}", result[key]) for key in
                 ("manifestDigest", "configDigest"))
             and result["imageId"] in (result["manifestDigest"], result["configDigest"]), "VERIFIED_IMAGE_ID_REQUIRED")
        if self.site.get("originSequence", 39) == 39:
            need(result["status"] == "V40_BYTES_VERIFIED" and result["producer"]["runId"] == "47499566843",
                 "VERIFIED_V40_IMAGE_REQUIRED")
        else:
            need(result["status"] == "V42_BYTES_VERIFIED" and result["producer"] == self.site["imageProducer"]
                 and result["gatewaySourceCommit"] == self.site["gatewaySourceCommit"]
                 and re.fullmatch(r"[0-9a-f]{40}", result["gatewaySourceCommit"])
                 and D.hashed(result["buildInputsSha256"]) and result["tests"] == V42_KEYWORD_TESTS,
                 "VERIFIED_V42_IMAGE_REQUIRED")
        return result

    def create_plan(self):
        state = self.stopped_site(self.sequence)
        pair = self.pair()
        identity = self.image_identity()
        image_id = identity["manifestDigest"]  # Docker containerd store on this site.
        status, image = self.engine.request("GET", f"/v1.44/images/{image_id}/json")
        need(status == 200 and image["Id"] == image_id, "SITE_MANIFEST_IMAGE_REQUIRED")
        if self.sequence == 41:
            labels = image["Config"]["Labels"]
            need(labels["org.opencontainers.image.revision"] == identity["gatewaySourceCommit"]
                 and labels["ouf.build-inputs.sha256"] == identity["buildInputsSha256"], "SITE_IMAGE_SOURCE_DRIFT")
        name, transaction = self.site["adapterName"], self.site["transaction"]
        need(re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,63}", name) and re.fullmatch(r"[0-9a-f]{32}", transaction)
             and transaction not in {f["Config"]["Labels"][D.LABEL] for f in pair.values()}, "RESERVATION_DRIFT")
        self.inspect(name, absent=True)
        policy = self.document(self.prior["roles"]["adapter"]["recipe"]["policy"])
        request = creation_request(pair["adapter"], image, self.networks, transaction, policy)
        plan = dict(state, name=name, transaction=transaction, imageId=image_id,
                    socketIdentity=list(self.socket_binding), requestSha256=C.sha(C.canonical(request)),
                    networks=self.networks)
        return plan, request

    def create(self, approved, output):
        plan, request = self.create_plan()
        digest = self.approve("create", plan, approved)
        if approved is None:
            return digest
        with stop_gate.operation_locks(self.install, self.origin_cids.values()):
            # Reopen the selection and Engine socket while the role locks are held.
            self.revalidate()
            need(self.create_plan() == (plan, request), "CREATE_PLAN_CHANGED")
            new_output(output)
            put(output / "claim.json", digest)
            status, response = self.engine.request("POST", "/v1.44/containers/create?name=" + plan["name"], request)
            need(status == 201 and D.hashed(response.get("Id")), "CREATE_OUTCOME_REQUIRES_RECONCILIATION")
            frame = self.inspect(response["Id"])
            stopped(frame, fresh=True)
            need(frame["Id"] == response["Id"] and frame["Name"] == "/" + plan["name"]
                 and frame["Image"] == plan["imageId"]
                 and all(frame["Config"].get(k) == v for k, v in request.items()
                         if k not in ("HostConfig", "NetworkingConfig"))
                 and created_host_config_matches(request["HostConfig"], frame["HostConfig"]),
                 "CREATE_FRAME_REQUIRES_RECONCILIATION")
            D.live_network(frame, self.networks)
            recipe = self.new_recipe(frame["Id"])
            row = self.fresh_row(frame)
            D.live_frame(frame, row, recipe["policy"], fresh=True)
            result = {"schema": "ouf.semantic-provider-r3-adapter-creation.v1", "status": "ADAPTER_CREATED_STOPPED",
                      "predecessorCid": self.origin_cids["adapter"], "retainedSouthboundCid": self.origin_cids["southbound"],
                      "newCid": frame["Id"], "newTransaction": plan["transaction"], "imageId": frame["Image"],
                      "policySha256": C.sha(recipe_bytes("policy", recipe["policy"]))}
            put(output / "result.json", result)
            return result

    def revalidate(self):
        self.reader.verify()
        need(self.authenticate()[1] == self.head, "AUTHORIZATION_CHANGED_DURING_OBSERVATION")

    def approve(self, phase, plan, approved):
        digest = C.sha(C.canonical({"phase": phase, "plan": plan, "inputs": self.reader.hashes}))
        if approved is not None:
            need(digest == approved, "WINDOW_PLAN_DIGEST_DRIFT")
        return {"status": "PLAN_READY", "phase": phase, "planSha256": digest, "plan": plan}

    def new_recipe(self, cid):
        return recipe_for({part: self.document(self.prior["roles"]["adapter"]["recipe"][part]) for part in PARTS}, cid)

    def fresh_row(self, frame):
        stopped(frame, fresh=True)
        need(frame["Name"] == "/" + self.site["adapterName"]
             and all(not ep.get("IPAddress") and not ep.get("EndpointID")
                     for ep in frame["NetworkSettings"]["Networks"].values())
             and frame["Config"]["Labels"].get(D.LABEL) == self.site["transaction"], "FRESH_ADAPTER_DRIFT")
        return {"containerId": frame["Id"], "transaction": self.site["transaction"], "status": "created",
                "runtime": frame["HostConfig"]["Runtime"], "name": frame["Name"], "image": frame["Image"]}

    def candidate(self):
        path = self.work / "create/result.json"
        creation = self.reader.document(path)
        frame = self.inspect(creation["newCid"])
        identity = self.image_identity()
        row = self.fresh_row(frame)
        need(row["containerId"] == creation["newCid"] and row["image"] == creation["imageId"] == identity["manifestDigest"]
             and creation["status"] == "ADAPTER_CREATED_STOPPED"
             and creation["predecessorCid"] == self.origin_cids["adapter"]
             and creation["retainedSouthboundCid"] == self.origin_cids["southbound"]
             and creation["newTransaction"] == row["transaction"], "CREATION_RECEIPT_DRIFT")
        D.live_network(frame, self.networks)
        recipe = self.new_recipe(row["containerId"])
        need(creation["policySha256"] == C.sha(recipe_bytes("policy", recipe["policy"])), "CREATION_POLICY_DRIFT")
        D.live_frame(frame, row, recipe["policy"], fresh=True)
        return frame, row, recipe

    def a2(self, approved, output):
        module = controller("a2")
        state = self.stopped_site(self.sequence)
        pair = self.pair()
        frame, row, recipe = self.candidate()
        base = self.prior["preparationA"]
        prior_successors = self.document(base["files"]["successors"])
        retained, = (r for r in prior_successors["containers"] if r["containerId"] == self.origin_cids["southbound"])
        need(retained["status"] == "created" and retained["image"] == pair["southbound"]["Image"]
             and retained["transaction"] == pair["southbound"]["Config"]["Labels"][D.LABEL]
             and retained["name"] == pair["southbound"]["Name"], "SIGNED_SOUTHBOUND_LINEAGE_DRIFT")
        successors = {"containers": [row, retained], "transactions":
                      {r["containerId"]: r["transaction"] for r in (row, retained)},
                      "southboundCertificate": prior_successors["southboundCertificate"]}
        profile = self.origin("semanticProfile")
        commands = {**self.site["peerCommands"], "socket": self.site["docker"]["socket"][len("unix://"):]}
        observed, current = peer.semantic_observe(profile, commands)
        semantic = {**self.document(base["files"]["semanticPeer"]), **observed,
                    "image": current["Image"], "networkId": profile["networkId"]}
        if self.sequence == 41:
            need(current["Id"] == self.semantic_cid, "SEMANTIC_T2_ORIGIN_DRIFT")
        semantic["proposedIngress"] = {**semantic["proposedIngress"], "sourceIpv4": profile["ipv4"],
                                       "ifindex": semantic["binding"]["hostIfindex"]}
        staged = {"semantic-peer.json": semantic, "successors.json": successors}
        manifest = {"schema": "ouf.semantic-provider-preparation-a.manifest.v1",
                    "cutoverDPlanSha256": self.document(base["files"]["manifest"])["manifest"]["cutoverDPlanSha256"],
                    "semanticPeer": semantic, "successors": successors, "directory": {"path": str(output)},
                    "filesCreated": [{"path": str(output / name), "sha256": C.sha(C.canonical(doc) + b"\n")}
                                     for name, doc in staged.items()],
                    "runtimeObjectsCreated": [], "runtimeObjectsModified": [], "wrapperPrepared": False}
        plan = {"state": state, "manifest": manifest, "candidate": row}
        decision = self.approve("a2", plan, approved)
        if approved is None:
            return decision
        self.revalidate()
        need(self.stopped_site(self.sequence) == state and self.pair() == pair and self.candidate() == (frame, row, recipe)
             and peer.semantic_observe(profile, commands)[0] == observed, "A2_OBSERVATION_CHANGED")
        result = {"manifest": manifest, "planSha256": approved, "replayAllowed": False}
        module["stage"](manifest, approved, staged, result, output)
        return {"status": result["status"], "planSha256": approved, "candidate": row}

    def preparation(self):
        root = self.work / "a2"
        files = {kind: bound_path(self.reader, root / name) for kind, name in
                 (("manifest", "manifest.json"), ("result", "result.json"), ("successors", "successors.json"),
                  ("semanticPeer", "semantic-peer.json"))}
        manifest = self.document(files["manifest"])
        result = self.document(files["result"])
        need(result["status"] == "SEMANTIC_PROVIDER_PREPARATION_A_STAGED" and result["replayAllowed"] is False
             and all(result[k] == value for k, value in manifest.items()), "A2_RESULT_DRIFT")
        return {"root": str(root), "planSha256": result["planSha256"], "files": files}

    def mountpoints(self, approved, output):
        return self.d042(approved, output, phase="mountpoints")

    def d042(self, approved, output, *, phase="d042"):
        m = controller("d042")
        v1 = m["V1"]
        state = self.stopped_site(self.sequence)
        prior = self.pair()
        frame, row, recipe = self.candidate()
        role = "adapter"
        retained_id = self.origin_cids["southbound"]
        prep = self.preparation()
        need(row in self.document(prep["files"]["successors"])["containers"], "D042_A2_CANDIDATE_DRIFT")
        offline = self.site["offline"]
        view = self.site["d042Views"]
        evidence = self.document(self.site["offlineDockerReceipt"])
        hosted = self.document(self.site["hostedDockerReceipt"])
        image = self.document(self.site["offlineImageReceipt"])
        hosted_image = self.document(self.site["hostedImageReceipt"])
        identity = self.image_identity()
        for actual, expected in ((image, hosted_image), (evidence, hosted)):
            need(all(actual[k] == expected[k] for k in ("rootfsSeal", "rootfsLimits", "manifestDigest",
                                                        "configDigest", "archiveSha256", "diffIds"))
                 and actual["manifestDigest"] == row["image"] == identity["manifestDigest"]
                 and actual["configDigest"] == identity["configDigest"]
                 and actual["archiveSha256"] == identity["archiveSha256"], "HOSTED_ROOTFS_SEAL_DRIFT")
        need(evidence["engineCommit"] == ENGINE_COMMIT, "D042_ENGINE_SOURCE_DRIFT")
        site_args = dict(docker_root=Path("/var/lib/docker"), docker_socket=self.site["docker"]["socket"],
                         output_root=self.work, output_name="d042",
                         source=Path(offline["source"]), source_manifest_sha256=offline["sourceManifestSha256"],
                         adapter_container_id=row["containerId"], adapter_image_id=row["image"],
                         southbound_container_id=retained_id, southbound_image_id=prior["southbound"]["Image"],
                         **{r + "_" + k: None for r in ROLES for k in ("archive", "archive_sha256", "config_digest")})
        for key in ("docker", "mount", "umount"):
            binding = self.site[key]
            site_args[key], site_args[key + "_sha256"] = Path(binding["path"]), binding["sha256"]
            m["program"](site_args[key], site_args[key + "_sha256"])
        for key in ("image", "container"):
            path = Path(view[key])
            need(path.parent == self.work and path.name == "d042-" + key + "-view", "EXACT_D042_VIEW_REQUIRED")
            m["empty_mountpoint"](path)
            site_args[f"adapter_{key}_view"] = path
        recipe_root = self.work / "recipe"
        for key, name, model in (("frame_policy", "policy", recipe["policy"]),
                                 ("oci_config", "expected-oci.json", recipe["policy"]["expectedOci"])):
            path = recipe_root / name
            binding = bound_path(self.reader, path)
            need(self.document(binding) == model, "D042_RECIPE_INPUT_DRIFT")
            site_args["adapter_" + key], site_args["adapter_" + key + "_sha256"] = path, binding["sha256"]
        args = SimpleNamespace(**site_args)
        docker = d042_docker(m, args, row["containerId"])
        # As the historic v3 controller: point the Docker CLI at an absent leaf inside a fresh
        # private 0700 directory of the window, so plan-time exports read no operator config.
        scratch = Path(tempfile.mkdtemp(prefix="docker-config.", dir=str(self.work)))
        os.chmod(scratch, 0o700)
        docker.config = scratch / "config"
        try:
            return self._d042_compare(m, v1, args, docker, state, prior, row, recipe, role, retained_id,
                                      prep, evidence, approved, output, phase)
        finally:
            shutil.rmtree(scratch)

    def _d042_compare(self, m, v1, args, docker, state, prior, row, recipe, role, retained_id,
                      prep, evidence, approved, output, phase):
        cid = row["containerId"]
        need(D.hashed(cid), "D042_EXACT_CANDIDATE_REQUIRED")
        registry = self.install / "registry" / cid
        with ExitStack() as locks:
            locks.enter_context(candidate_operation_lock(self.work))
            if approved is not None:
                from tools.semantic_lease_kernel_migration import boot_dispatcher as boot

                # Issue/upgrade serialize publication on the installed pair. The
                # selected runtime only operates on that pair while the origin holds.
                locks.enter_context(stop_gate.operation_locks(self.install, self.origin_cids.values()))
                locks.enter_context(boot.lock(Path(self.origin("coordinator")["commonLockFile"])))
                self.revalidate()
                need(self.stopped_site(self.sequence) == state, "D042_PLAN_DRIFT")
            need(not os.path.lexists(registry), "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS")
            need(not os.path.lexists(output), "PHASE_OUTPUT_ALREADY_EXISTS")
            return self._d042_locked_compare(m, v1, args, docker, state, prior, row, recipe, role, retained_id,
                                             prep, evidence, approved, output, phase, registry)

    def _d042_locked_compare(self, m, v1, args, docker, state, prior, row, recipe, role, retained_id,
                             prep, evidence, approved, output, phase, registry):
        version, info = d042_engine(m, docker, args.docker_root)
        previous = {"engine": {"commit": ENGINE_COMMIT},
                    "roles": {role: {"offlineDockerReceipt": self.site["offlineDockerReceipt"],
                                     "offlineImageReceipt": self.site["offlineImageReceipt"],
                                     "comparison": self.site["hostedDockerReceipt"], "containerId": row["containerId"],
                                     "imageId": row["image"], "effectiveSeal": evidence["rootfsSeal"]}}}
        baselines = {r: docker.selected(v1.spec(args, r)) for r in ROLES}
        D.live_frame(baselines[role], row, recipe["policy"], fresh=True)
        states = docker.states()
        with I.module_scope():
            sealer = m["load_sealer"](args.source, args.source_manifest_sha256)

        def compare(*, missing=False):
            try:
                with I.module_scope():
                    # The historic loader installs a private package named tools.
                    # Restore the D-115 import scope after each observation.
                    if missing:
                        return missing_mountpoints(m, args, docker, role, previous, baselines, sealer)
                    return m["compare_role"](args, docker, role, previous, {}, baselines, sealer)
            finally:
                need(docker.states() == states, "D042_CONTAINER_STATES_DRIFT")
                for r in ROLES:
                    v1.unchanged_candidate(docker, v1.spec(args, r), baselines[r])

        if phase == "mountpoints":
            need(baselines[role]["HostConfig"]["ReadonlyRootfs"] is True
                 and recipe["policy"]["expectedOci"]["root"]["readonly"] is True,
                 "D042_READONLY_CONTAINER_REQUIRED")
            observed = compare(missing=True)
            plan = {"state": state, "mountpoints": observed, "aSuccessors": prep["files"]["successors"],
                    "statesSha256": C.sha(C.canonical(states))}
            decision = self.approve(phase, plan, approved)
            if approved is None:
                return decision

            def claim():
                need(not os.path.lexists(registry), "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS")
                new_output(output)
                put(output / "claim.json", decision)

            with I.module_scope():
                materialize_mountpoints(m, args, docker, role, baselines, sealer,
                                        evidence["rootfsLimits"], observed, claim)
            final = compare()
            verify_materialized_mountpoints(observed, final)
            need(self.stopped_site(self.sequence) == state, "D042_MOUNTPOINT_STATE_DRIFT")
            self.revalidate()
            need(not os.path.lexists(registry), "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS")
            result = {"status": "V40_MOUNTPOINTS_PREPARED", "planSha256": approved,
                      "containerId": row["containerId"], "imageId": row["image"],
                      "dockerStartRequests": 0, "effectiveSeal": final["effectiveSeal"],
                      "comparison": put(output / "adapter-comparison.json", final)}
            put(output / "result.json", result)
            return result

        mountpoints = self.work / "mountpoints"
        receipt_path = mountpoints / "result.json"
        if os.path.lexists(mountpoints):
            need(os.path.lexists(receipt_path), "D042_MOUNTPOINT_PARTIAL_REQUIRES_RECONCILIATION")
        comparison = compare()
        plan = {"state": state, "roles": {role: {"comparison": comparison}},
                "aSuccessors": prep["files"]["successors"], "statesSha256": C.sha(C.canonical(states))}
        if os.path.lexists(mountpoints):
            binding = bound_path(self.reader, receipt_path)
            receipt = self.document(binding)
            need(receipt["status"] == "V40_MOUNTPOINTS_PREPARED"
                 and receipt["containerId"] == row["containerId"] and receipt["imageId"] == row["image"]
                 and receipt["effectiveSeal"] == comparison["effectiveSeal"]
                 and self.document(receipt["comparison"]) == comparison, "D042_MOUNTPOINT_RECEIPT_DRIFT")
            plan["mountpointsReceipt"] = binding
        decision = self.approve("d042", plan, approved)
        if approved is None:
            return decision
        self.revalidate()
        need(self.stopped_site(self.sequence) == state and compare() == comparison, "D042_PLAN_DRIFT")
        need(not os.path.lexists(registry), "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS")
        new_output(output)
        put(output / "claim.json", decision)
        chmods = []
        with adapter_correction_fds(m)(plan) as held:
            need(docker.states() == states, "D042_CONTAINER_STATES_DRIFT")
            for r in ROLES:
                v1.unchanged_candidate(docker, v1.spec(args, r), baselines[r])
            for name, entry, fd, _ in held:
                m["chmod_ancestor"](fd, entry, name, output, {}, chmods)
        final = compare()
        need(final == m["corrected_comparison"](comparison), "D042_POST_CHMOD_DRIFT")
        need(not os.path.lexists(registry), "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS")
        # D-042 is complete only after the actual and predicted seals agree.
        binding = put(output / "adapter-comparison.json", final)
        new = {**previous["roles"][role], "comparison": binding, "effectiveSeal": final["effectiveSeal"]}
        retained = {"containerId": retained_id, "imageId": prior["southbound"]["Image"],
                    **self.prior["roles"]["southbound"]["rootfs"]}
        result = {"schema": "ouf.semantic-provider-b1-rootfs-evidence.v1",
                  "status": "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED", "rule": "D-042",
                  "planSha256": approved, "aSuccessors": prep["files"]["successors"],
                  "sourceManifestSha256": args.source_manifest_sha256,
                  "engine": {"version": version["Version"], "commit": ENGINE_COMMIT,
                             "serverGitCommit": version["GitCommit"], "storageDriver": info["Driver"],
                             "dockerRoot": str(args.docker_root), "dockerSocket": args.docker_socket},
                  "roles": {role: new, "southbound": retained}, "chmods": chmods}
        put(output / "result.json", result)
        return result

    def recipe(self, approved, output):
        state = self.stopped_site(self.sequence)
        self.pair()
        _, row, recipe = self.candidate()
        result = self.approve("recipe", {"state": state, "candidate": row,
            "hashes": {part: C.sha(recipe_bytes(part, recipe[part])) for part in PARTS}}, approved)
        if approved is None:
            return result
        self.revalidate()
        new_output(output)
        for part in PARTS:
            put(output / part, recipe_bytes(part, recipe[part]))
        put(output / "expected-oci.json", recipe["policy"]["expectedOci"])
        return {"status": "V40_RECIPE_PREPARED", "planSha256": approved, "candidate": row}

    def b1(self, approved, output):
        state = self.stopped_site(self.sequence)
        self.pair()
        _, row, recipe = self.candidate()
        prep = self.preparation()
        a = self.document(prep["files"]["successors"])
        retained, = (r for r in a["containers"] if r["containerId"] == self.origin_cids["southbound"])
        rootfs = bound_path(self.reader, self.work / "d042/result.json")
        rf = self.document(rootfs)
        comparison = self.document(rf["roles"]["adapter"]["comparison"])
        need(row in a["containers"] and rf["aSuccessors"] == prep["files"]["successors"] and rf["rule"] == "D-042"
             and comparison["nodeViewMatches"] is True and comparison["containerId"] == row["containerId"]
             and comparison["imageId"] == row["image"] and comparison["effectiveSeal"] == comparison["nodeRootfsSeal"],
             "B1_D042_CID_OR_SEAL_DRIFT")
        recipes = {part: bound_path(self.reader, self.work / "recipe" / part) for part in PARTS}
        need(all(self.document(recipes[part]) == value for part, value in recipe.items()), "B1_RECIPE_DRIFT")
        profile = self.document(self.prior["profile"])
        adapter = profile["roles"]["adapter"]
        name = row["name"].removeprefix("/")
        adapter["containerName"] = name
        # The C probe requires containerName among the dnsNames of the relay endpoint (N6).
        need(adapter["networks"].keys() == self.networks.keys(), "B1_ADAPTER_NETWORK_DRIFT")
        for network, endpoint in adapter["networks"].items():
            binding = self.networks[network]
            need(endpoint["ipv4"] == binding["ipv4"], "B1_ADAPTER_NETWORK_DRIFT")
            endpoint["dnsNames"] = sorted({name, *binding["aliases"]})
        creation = bound_path(self.reader, self.work / "create/result.json")
        roles = {"adapter": {"containerId": row["containerId"], "transaction": row["transaction"], "recipe": recipes},
                 "southbound": {"containerId": retained["containerId"], "transaction": retained["transaction"],
                                "recipe": self.prior["roles"]["southbound"]["recipe"]}}
        result = {"schema": "ouf.semantic-provider-b1-recipes.v1", "status": "SEMANTIC_PROVIDER_B1_RECIPES_PREPARED",
                  "recipeRevision": 6, "preparationA": prep, "recreation": creation, "rootfs": rootfs, "roles": roles,
                  "previousAcceptance": self.prior_binding, "previousAcceptanceSignature": self.signature}
        decision = self.approve("b1", {"state": state, "recipes": result, "profileSha256": C.sha(C.canonical(profile))},
                                approved)
        if approved is None:
            return decision
        self.revalidate()
        new_output(output)
        put(output / "installation-profile.json", profile)
        put(output / "result.json", result)
        return result

    def profile(self, direction, approved, output):
        from contextlib import ExitStack
        from tools.semantic_lease_kernel_migration import boot_dispatcher as boot

        sequence = self.sequence + (direction == "return")
        state = self.stopped_site(sequence)
        self.pair()
        if direction == "forward":
            self.candidate()
        path = Path(PROFILE_PATH)
        staged = self.work / "b1/installation-profile.json"
        original = self.work / "profile-forward/original.json"
        before, after = ((self.reader.bound(self.prior["profile"]), self.reader.read(staged))
                         if direction == "forward" else (self.reader.read(staged), self.reader.read(original)))
        need(C.sha(before if direction == "forward" else after) == self.prior["profile"]["sha256"]
             and self.prior["profile"]["path"] == PROFILE_PATH
             and self.reader.read(path, C.sha(before)) == before and before != after, "INSTALLATION_PROFILE_DRIFT")
        plan = {"state": state, "path": str(path), "beforeSha256": C.sha(before), "afterSha256": C.sha(after)}
        decision = self.approve("profile-" + direction, plan, approved)
        if approved is None:
            return decision
        with ExitStack() as locks:
            cids = {r["containerId"] for r in self.head["authorization"]["roles"].values()} | set(self.origin_cids.values())
            locks.enter_context(stop_gate.operation_locks(self.install, cids))
            locks.enter_context(boot.lock(Path(self.origin("coordinator")["commonLockFile"])))
            self.revalidate()
            need(self.stopped_site(sequence) == state, "INSTALLATION_PROFILE_PLAN_DRIFT")
            new_output(output)
            if direction == "forward":
                put(output / "original.json", before)
            put(output / "claim.json", decision)
            boot.cas(path, before, after)
            result = {"status": "V40_INSTALLATION_PROFILE_PUBLISHED", "direction": direction,
                      "planSha256": approved, "profile": {"path": str(path), "sha256": C.sha(after)}}
            put(output / "result.json", result)
            return result

    def index_for(self, mode, approved, output):
        sequence = self.sequence + (mode == "return")
        state = self.stopped_site(sequence)
        self.pair()
        creation = self.reader.document(self.work / "create/result.json")
        if mode == "forward":
            self.candidate()
        acceptance = self.site["candidateAcceptance"]
        signature = self.site["candidateAcceptanceSignature"]
        need(self.verifier.verify_b1b2_detached(self.reader.bound(acceptance), self.reader.bound(signature),
             "ARTIFACT_ACCEPTANCE", self.settings["issuerRef"], self.settings["installationRef"],
             self.settings["entityRef"]) is True, "CANDIDATE_ACCEPTANCE_SIGNATURE_DRIFT")
        change = {"schema": D.SCHEMA, "origin": self.origin_head["authorization"],
                  "originSouthboundTransport": self.document(self.site["originSouthboundTransport"]),
                  "forwardAdapter": {"containerId": creation["newCid"], "imageId": creation["imageId"]},
                  "forwardAcceptanceSha256": acceptance["sha256"], "docker": self.site["docker"],
                  "networks": self.networks}
        D.check_head(change, self.head["authorization"], sequence + 1, self.head["sha256"])
        files = self.index["files"].copy()
        if self.sequence == 41:
            del files["semanticT2"]  # Keep the signed 41 peer profile with D-115 as the new transition.
        files["coordinationJournal"] = bound_path(self.reader, Path(self.origin("coordinator")["journalFile"]))
        if mode == "forward":
            prep = self.preparation()["files"]
            live_profile = bound_path(self.reader, Path(PROFILE_PATH))
            need(live_profile["sha256"] == bound_path(self.reader, self.work / "b1/installation-profile.json")["sha256"],
                 "FORWARD_INSTALLATION_PROFILE_DRIFT")
            files.update(acceptance=acceptance, adapterAcceptanceSignature=signature,
                         a2Manifest=prep["manifest"], adapterA2Result=prep["result"],
                         semanticPeer=prep["semanticPeer"], successors=prep["successors"],
                         adapterB1=bound_path(self.reader, self.work / "b1/result.json"),
                         installationProfile=live_profile,
                         rootfs=bound_path(self.reader, self.work / "d042/result.json"))
            files.update({f"adapter/{part}": bound_path(self.reader, self.work / "recipe" / part) for part in PARTS})
        else:
            files.update(adapterAcceptanceSignature=self.signature, adapterA2Result=self.prior["preparationA"]["files"]["result"],
                         adapterB1=self.site["originB1"])
        files[D.INPUT] = {"path": str(output / "adapter-transition.json"), "sha256": C.sha(C.canonical(change))}
        sources = self.site["transitionSources"]
        need(C.input_set(files, sources), "D115_INPUT_SET_DRIFT")
        raw = {name: self.reader.bound(binding) for name, binding in files.items() if name != D.INPUT}
        raw[D.INPUT] = C.canonical(change)
        source_bytes = {name: self.reader.bound(binding) for name, binding in sources.items()}
        C.compose({"files": raw, "sources": source_bytes}, sequence + 1,
                  sequence=sequence + 1, supersedes=self.head["sha256"])
        index = {"schema": "ouf.semantic-provider-r3-inputs.v1", "files": files, "sources": sources}
        decision = self.approve(mode, {"state": state, "inputsSha256": C.sha(C.canonical(index))}, approved)
        if approved is None:
            return decision
        self.revalidate()
        new_output(output)
        put(output / "adapter-transition.json", change)
        binding = put(output / "inputs.json", index)
        return {"status": "V40_INPUTS_PREPARED", "direction": mode, "sequence": sequence + 1,
                "planSha256": approved, "inputs": binding}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("site")
    parser.add_argument("site_sha256")
    parser.add_argument("phase", choices=("create", "a2", "recipe", "mountpoints", "d042", "b1", "profile-forward",
                                          "profile-return", "profile-cancel", "forward", "return"))
    parser.add_argument("mode", choices=("plan", "apply"))
    parser.add_argument("plan_sha256", nargs="?")
    args = parser.parse_args()
    try:
        need(sys.platform == "linux" and os.geteuid() == os.getegid() == 0
             and sys.flags.isolated and sys.dont_write_bytecode, "ISOLATED_ROOT_REQUIRED")
        need((args.mode == "apply") == (args.plan_sha256 is not None)
             and (args.plan_sha256 is None or D.hashed(args.plan_sha256)), "APPROVED_PLAN_REQUIRED")
        os.umask(0o077)
        reader = controller("acceptance")["Reader"]()
        site = C.document(reader.read(args.site, args.site_sha256))
        window = Window(site, reader)
        output = window.work / args.phase
        need(not os.path.lexists(output), "PHASE_OUTPUT_ALREADY_EXISTS")
        if args.phase in ("forward", "return"):
            result = window.index_for(args.phase, args.plan_sha256, output)
        elif args.phase.startswith("profile-"):
            result = window.profile(args.phase.removeprefix("profile-"), args.plan_sha256, output)
        else:
            result = getattr(window, args.phase)(args.plan_sha256, output)
        print(json.dumps(result, sort_keys=True))
    except Exception as error:
        reason = str(error)
        if not re.fullmatch(r"[A-Z0-9_]+", reason):
            reason = "V40_SITE_INPUT_OR_OBSERVATION_FAILED"
        print(json.dumps({"status": "HELD", "phase": args.phase, "reason": reason}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
