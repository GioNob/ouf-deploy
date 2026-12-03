"""Exercise the composer with real Engine CIDs, systemd and cgroup v2."""
from collections import Counter
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import shutil
import socket
from socketserver import StreamRequestHandler
import stat
import subprocess
from threading import Thread
import time
from unittest.mock import patch

from plan_trace import Descriptors, FD_CHANGES, fd_path
from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_lease_kernel_migration import site_composer as composer
from tools.semantic_provider_operation import authorization as auth
from tools.semantic_provider_r3 import compose, install_common

SCOPE = {"installationRef": "vm-fixture", "entityRef": "vm-fixture", "issuerRef": "vm-fixture"}
DIGEST = "1" * 64
GUARD_UNIT = Path("/run/systemd/system") / composer.GUARD
DOCKER_DROPIN = Path("/run/systemd/system/docker.service.d/90-ouf-compose-site.conf")
ENGINE = "/var/run/docker.sock"


def bind(path):
    return {"path": str(path), "sha256": api.sha(path.read_bytes())}


def put(path, obj):
    api.write_once(path, api.canonical(obj))
    return bind(path)


def command(*args):
    return subprocess.check_output(args, timeout=20).strip()


def binary(name):
    return bind(Path(shutil.which(name)).resolve(strict=True))


@contextmanager
def engine_probe(path, cids):
    from socketserver import UnixStreamServer

    requests = []
    inspect = re.compile(r"/v[0-9]+\.[0-9]+/containers/(" + "|".join(cids) + r")/json")

    class Handler(StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(10)
            method, target, _ = self.rfile.readline(4096).decode("ascii").split()
            requests.append((method, target))
            while self.rfile.readline(65536) not in (b"\r\n", b""):
                pass
            if not (target == "/_ping" and method in ("HEAD", "GET")
                    or method == "GET" and inspect.fullmatch(target)):
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            connection = HTTPConnection("localhost", timeout=10)
            with socket.socket(socket.AF_UNIX) as upstream:
                upstream.settimeout(10)
                upstream.connect(ENGINE)
                connection.sock = upstream
                connection.request(method, target)
                response = connection.getresponse()
                body = response.read()
                self.wfile.write(f"HTTP/1.1 {response.status} {response.reason}\r\n".encode("ascii"))
                for name, value in response.getheaders():
                    if name.lower() not in ("connection", "content-length", "transfer-encoding"):
                        self.wfile.write(f"{name}: {value}\r\n".encode("ascii"))
                self.wfile.write(f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body)

    with UnixStreamServer(str(path), Handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield requests, inspect
        finally:
            server.shutdown()
            worker.join()


FILE_MUTATIONS = set("creat mkdir mkdirat unlink unlinkat rmdir rename renameat renameat2 link linkat symlink "
                     "symlinkat chmod fchmodat fchmodat2 chown lchown fchownat truncate mknod mknodat utime "
                     "utimes futimesat utimensat setxattr lsetxattr removexattr lremovexattr".split())
FD_MUTATIONS = set("write writev pwrite64 pwritev pwritev2 fchmod fchown ftruncate fsetxattr "
                   "fremovexattr fallocate".split())


def trace_writes(prefix):
    """Read traced path and descriptor mutations, including unlinked temporary files."""
    for trace in prefix.parent.glob(prefix.name + ".*"):
        descriptors = Descriptors()
        for line in trace.read_text(encoding="utf-8").splitlines():
            call, _, args = line.partition("(")
            if call in FD_CHANGES or call == "memfd_create":
                descriptors.record_change(call, args)
            elif call in ("execve", "execveat") and args.endswith(" = 0"):
                descriptors = Descriptors()
            if call == "connect":
                api.need(not re.search(r'sun_path="(?:/var)?/run/docker\.sock"', args), "VM_ENGINE_PROBE_BYPASSED")
            if call in FD_MUTATIONS:
                path = fd_path(args)
                # The composer writes the snapshots and sets their mode before sealing them.
                snapshot_setup = call == "write" or (call == "fchmod" and args.endswith(", 0500) = 0"))
                if path and path != "/dev/null" and not (snapshot_setup and descriptors.is_snapshot(args, path)):
                    yield Path(path)
            if call in FILE_MUTATIONS or (call in ("open", "openat", "openat2") and re.search(
                    r"\bO_(?:WRONLY|CREAT|TRUNC|APPEND|TMPFILE)\b", args)):
                paths = re.findall(r'(?:\d+<(/[^>]+)>,\s*)?"([^"]*)"', args)
                api.need(paths, "VM_UNPARSED_WRITE")
                if call == "linkat" and ", AT_EMPTY_PATH)" in args:
                    api.need(len(paths) == 2 and paths[0][1] == "", "VM_UNPARSED_WRITE")
                    paths = paths[1:]  # Only the destination gains a directory entry.
                for directory, name in paths[:2] if call in ("rename", "renameat", "renameat2", "link", "linkat") else paths[:1]:
                    path = Path(directory) / name
                    api.need(path.is_absolute() and ".." not in path.parts, "VM_UNPARSED_WRITE_PATH")
                    yield path


def signed_head(root, install, python, cids, owner):
    openssl = binary("openssl")
    key = root / "ephemeral.pem"
    command(openssl["path"], "genpkey", "-algorithm", "Ed25519", "-out", key)
    public = subprocess.check_output([openssl["path"], "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=20)
    api.need(public.startswith(mandates.DER_PREFIX) and len(public) == len(mandates.DER_PREFIX) + 32, "VM_ED25519")
    now = int(time.time())
    anchor = put(root / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
                 "installationRef": SCOPE["installationRef"], "entityRef": SCOPE["entityRef"],
                 "basePolicy": owner, "authorityProfile": owner,
                 "keys": [{"keyRef": "fixture-key", "issuerRef": SCOPE["issuerRef"], "roles": [auth.ROLE],
                           "publicKey": public[len(mandates.DER_PREFIX):].hex(),
                           "notBefore": now - 60, "expiresAt": now + 600, "state": "ACTIVE"}]})
    chain = install / "authorization"
    ledger = root / "ledger"
    for path in (chain, ledger):
        path.mkdir(mode=0o700)
    module = root / "mandates.py"
    api.write_once(module, Path(mandates.__file__).read_bytes())
    config = put(install / "runtime-configuration.json", {"pythonPath": python["path"],
                 "pythonSha256": python["sha256"],
                 "opensslBinding": {**openssl, "version": command(openssl["path"], "version").decode().split()[1]},
                 "operation": {**SCOPE, "authorizationRoot": str(chain), "anchorBinding": anchor,
                               "mandateRoot": str(ledger), "mandatesModule": bind(module)}})
    roles = {role: dict.fromkeys(("framePolicySha256", "admissionConfigurationSha256",
                                 "rootfsSealSha256", "transportSha256"), DIGEST)
             | {"containerId": cid, "imageManifestDigest": "sha256:" + DIGEST, "tableName": f"vm_{role}"}
             for role, cid in cids.items()}
    payload = put(chain / "1.json", {"schema": auth.SCHEMA, **SCOPE, "sequence": 1,
                  "issuedAt": now, "supersedes": None, "decision": "OPERATE", "roles": roles,
                  "runtimeConfigurationSha256": config["sha256"], "acceptanceSha256": DIGEST,
                  "lease": {"ownerConfigurationSha256": owner["sha256"], "dnsProfileSha256": DIGEST,
                            "leaseStructureHash": DIGEST}})
    header = {"schema": auth.SIGNATURE_SCHEMA, **SCOPE, "algorithm": "Ed25519", "keyRef": "fixture-key",
              "role": auth.ROLE, "payloadHash": payload["sha256"]}
    frame = root / "signing-frame"
    api.write_once(frame, auth.signing_bytes(Path(payload["path"]).read_bytes(), header))
    signature = subprocess.check_output([openssl["path"], "pkeyutl", "-sign", "-rawin", "-inkey", key,
                                         "-in", frame], timeout=20)
    put(chain / "1.signature.json", {**header, "signature": signature.hex()})
    key.unlink()
    return payload, config["sha256"], now


def fixture(root, source, cids, docker, socket):
    install, generations, delivery, claims, output, alternate = (
        root / name for name in ("install", "generations", "delivery", "claims", "output", "alternate"))
    generation = generations / "g2"
    for path in (install, generations, generation, delivery, claims, output, alternate):
        path.mkdir(mode=0o700)
    for cid in cids.values():
        registry = install / "registry" / cid
        registry.mkdir(mode=0o700, parents=True)
        api.write_once(registry / "operation.lock", b"")
    lock = root / "coordinator.lock"
    api.write_once(lock, b"")
    python, systemctl, unshare = (binary(name) for name in ("python3", "systemctl", "unshare"))
    runner = generation / "boot-runner-v2.py"
    tool_sources = generation / "source/tools"
    tool_sources.mkdir(mode=0o700, parents=True)
    api.write_once(runner, (source / "tools/semantic_lease_kernel_migration/boot_runner_v2.py").read_bytes())
    sources = {}
    for folder, name in (("semantic_cohort_admission/cohort-draft/tools", "materialize_southbound_kernel.py"),
                         ("semantic_cohort_admission/cohort-draft/tools", "materialize_southbound_kernel_v2.py"),
                         ("semantic_lease_recovery", "materialize_southbound_lease_refresh_v2.py")):
        path = tool_sources / name
        api.write_once(path, (source / "tools" / folder / name).read_bytes())
        sources[f"tools/{name}"] = bind(path)["sha256"]
    compiler = tool_sources / "materialize_southbound_kernel_v2.py"
    kernel = {"generation": 2}
    nft = binary("nft")
    owner = put(generation / "coordinated-configuration.json", {"kernel": kernel, "expectedStructureHash": DIGEST,
                "commonLockFile": str(lock), "nftPath": nft["path"], "sourceHashes": sources})
    boot = put(generation / "boot-configuration.json", {"kernel": kernel, "lockFile": str(lock),
               "nftPath": nft["path"], "compilerFile": str(compiler), "compilerHash": bind(compiler)["sha256"]})
    profile = put(generation / "boot-profile.json", {"coordinatedConfiguration": owner["path"],
                  "coordinatedConfigurationHash": owner["sha256"], "bootConfiguration": boot["path"],
                  "bootConfigurationHash": boot["sha256"], "sourceHashes": sources,
                  "bootGuardFile": str(runner), "bootGuardHash": bind(runner)["sha256"]})
    closure = {Path(ref["path"]).name: ref["sha256"] for ref in (owner, boot, profile, bind(runner))}
    closure.update({f"source/{name}": digest for name, digest in sources.items()})
    receipt = {"schema": "ouf.semantic-lease-kernel-generation.v1", "generation": 2,
               "directory": str(generation), "configurationHash": owner["sha256"],
               "bootProfile": profile, "bootProfileHash": profile["sha256"], "runner": runner.name}
    complete = put(generation / "generation.json", {**receipt, "closure": closure})
    incomplete = put(generation / "incomplete.json", receipt)
    dispatcher = root / "dispatcher"
    api.write_once(dispatcher, Path(api.__file__).read_bytes())
    selection = {"schema": "ouf.semantic-coordinated-boot-pointer.v1", "observerFile": str(dispatcher),
                 "observerHash": bind(dispatcher)["sha256"]}
    pointer = put(root / "pointer.json", {**selection, "receiptFile": complete["path"], "receiptHash": complete["sha256"]})
    bad_pointer = put(root / "bad-pointer.json", {**selection, "receiptFile": incomplete["path"],
                      "receiptHash": incomplete["sha256"]})
    head, config_digest, now = signed_head(root, install, python, cids, owner)
    wrapper = root / "wrapper"
    api.write_once(wrapper, install_common.wrapper_bytes(python["path"], install))
    wrapper.chmod(0o755)
    index = put(root / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1",
                "files": dict.fromkeys(compose.DATA_INPUTS, owner),
                "sources": dict.fromkeys(compose.SOURCE_INPUTS, owner)})
    claim = put(claims / "upgrade-claim.json", {"schema": "ouf.semantic-provider-r3-upgrade.v1",
                "versionAfter": 1, "authorization": head, "installRoot": str(install), "configurationSha256": config_digest,
                "docker": {**docker, "socket": socket}, "systemctl": systemctl,
                "inputHashes": {index["path"]: index["sha256"]}})
    sources = put(root / "sources.json", {"fixture": True})
    result = put(root / "result.json", {"schema": "ouf.semantic-provider-b1-rootfs-evidence.v1",
                 "status": "SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED", "rule": "D-042",
                 "engine": {"dockerSocket": socket}, "sourceManifestSha256": sources["sha256"],
                 "roles": {role: {"containerId": cid} for role, cid in cids.items()}})
    config = put(root / "autostart.json", {"schema": "ouf.semantic-provider-r3-autostart.v1",
                 "installRoot": str(install), "dockerSocket": socket,
                 "bindings": {"docker": docker, "systemctl": systemctl},
                 "volatileRestore": {"result": result["path"], "sha256": result["sha256"], "source": str(root)}})
    manifest = put(delivery / "manifest", {"fixture": True})
    observer = root / "observer"
    api.write_once(observer, b"#!/bin/sh\nexit 99\n")
    observer.chmod(0o700)
    window = put(root / "window.json", {"opensAt": now, "closesAt": now + 300})
    boot_command = (f"{python['path']} -I -B {dispatcher} --pointer {pointer['path']} "
                    f"--self-sha256 {bind(dispatcher)['sha256']}")
    with GUARD_UNIT.open("x", encoding="ascii") as stream:
        stream.write(f"[Service]\nType=oneshot\nProtectSystem=strict\nReadWritePaths={generations}\n"
                     f"ExecStart={boot_command}\n")
    DOCKER_DROPIN.parent.mkdir(exist_ok=True)
    docker_unit = f"[Service]\nExecStartPre={boot_command}\n"
    with DOCKER_DROPIN.open("x", encoding="ascii") as stream:
        stream.write(docker_unit)
    command("systemctl", "daemon-reload")
    args = [python["path"], "-I", "-B", source / "scripts/compose-semantic-lease-kernel-g3.py",
            "--install-root", install, "--wrapper", wrapper, "--boot-pointer", pointer["path"],
            "--autostart-config", config["path"], "--unshare", unshare["path"],
            "--claim-root", claims, "--delivery", delivery,
            "--delivery-manifest", *manifest.values(), "--reconcile-observer", *bind(observer).values(),
            "--window", *window.values(), "--opens-at", str(now), "--closes-at", str(now + 300),
            "--tick-seconds", "5", "--renewal-margin-seconds", "7", "--apply-budget-seconds", "12"]
    return args, claim, output, alternate, lock, bad_pointer, docker_unit


def inspect(docker, cids):
    return {role: command(docker["path"], "inspect", "--format", "{{.State.Pid}}", cid).decode()
            for role, cid in cids.items()}


def pin_races(root):
    executable = root / "pinned-tool"
    replacement = root / "replacement-tool"
    for path, word in ((executable, "verified"), (replacement, "replacement")):
        api.write_once(path, f"#!/bin/sh\nprintf '{word}'\n".encode("ascii"))
        path.chmod(0o700)
    original = subprocess.check_output
    observed = []

    def replace_before_exec(*args, **kwargs):
        replacement.replace(executable)
        observed.append(original(*args, **kwargs))
        return observed[-1]

    with patch.object(composer.subprocess, "check_output", side_effect=replace_before_exec):
        try:
            composer.execute(bind(executable), [])
        except ValueError as error:
            api.need(str(error) == "BOUND_FILE_CHANGED", "VM_BINARY_SWAP_UNEXPECTED_ERROR")
        else:
            raise ValueError("VM_BINARY_SWAP_ACCEPTED")
    api.need(observed == [b"verified"], "VM_BINARY_SWAP_EXECUTED_REPLACEMENT")

    destination, displaced = root / "pin-output", root / "displaced-output"
    destination.mkdir(mode=0o700)
    original_link = composer.link_from_descriptor

    def replace_before_link(source_fd, directory_fd, name):
        if not displaced.exists():
            destination.rename(displaced)
            destination.mkdir(mode=0o700)
        api.need(not list(displaced.iterdir()) and os.fstat(source_fd).st_nlink == 0,
                 "VM_OUTPUT_NAMED_STAGE")
        original_link(source_fd, directory_fd, name)
        api.need(not list(destination.iterdir()), "VM_OUTPUT_SWAP_WROTE_REPLACEMENT")

    with composer.output_directory(destination) as fd, \
            patch.object(composer, "link_from_descriptor", side_effect=replace_before_link):
        try:
            composer.publish(destination, fd, (("g3-profile.json", b"{}"), ("site.json", b"{}")))
        except ValueError as error:
            api.need(str(error) == "COMPOSE_OUTPUT_DIRECTORY_CHANGED", "VM_OUTPUT_SWAP_UNEXPECTED_ERROR")
        else:
            raise ValueError("VM_OUTPUT_SWAP_ACCEPTED")
    api.need(not list(displaced.iterdir()) and not list(destination.iterdir()), "VM_OUTPUT_SWAP_LEFT_FILES")


def run(root, source, image):
    root.mkdir(mode=0o700)
    docker = binary("docker")
    endpoint = root / "engine.sock"
    api.need(not any(os.path.lexists(unit) for unit in (GUARD_UNIT, DOCKER_DROPIN)), "VM_COMPOSE_UNIT_COLLISION")
    cids = {}
    try:
        for role in composer.ROLES:
            cids[role] = command(docker["path"], "run", "-d", "--pull", "never", "--runtime", "runc",
                                 "--network", "none", image, "/busybox", "sleep", "180").decode()
        args, claim, output, alternate, lock, bad_pointer, docker_unit = fixture(
            root, source, cids, docker, f"unix://{endpoint}")
        pids = inspect(docker, cids)
        scratch = root / "mandate-tmp"
        scratch.mkdir(mode=0o700)
        trace_calls = ",".join(["%file", "connect", "memfd_create", *sorted(FD_MUTATIONS | FD_CHANGES)])

        def compose_trace(invoke, destination, label):
            trace = root / (label + ".trace")
            command = ["strace", "-ff", "-qq", "-y", "-s", "8192", "-o", trace, "-e", "trace=" + trace_calls]
            result = subprocess.run([*command, *invoke, "--output-directory", destination], capture_output=True,
                                    env={**os.environ, "TMPDIR": str(scratch)}, timeout=30)
            writes = set(trace_writes(trace))
            outside = sorted(path for path in writes if not (path.is_relative_to(destination)
                                                             or path.is_relative_to(scratch)))
            remaining = sorted(scratch.iterdir())
            api.need(not remaining and not outside, f"VM_COMPOSE_WRITE_SCOPE outside={outside} remaining={remaining}")
            return result, writes

        def held(reason, invoke=args):
            probe, writes = compose_trace(invoke, alternate, reason + "-" + str(time.monotonic_ns()))
            api.need(probe.returncode == 1 and probe.stderr == f"HELD {reason}\n".encode("ascii")
                     and not list(alternate.iterdir()) and all(path.is_relative_to(scratch) for path in writes),
                     "VM_COMPOSE_EXPECTED_" + reason)

        with engine_probe(endpoint, cids.values()) as (requests, inspect_path):
            install = root / "install"
            for cid in sorted(cids.values()):
                with api.lock(install / "registry" / cid / "operation.lock"):
                    held("COMPOSE_SOURCE_BUSY")
            with api.directory_lock(install / "authorization"):
                held("COMPOSE_SOURCE_BUSY")
            with api.lock(lock):
                held("COMPOSE_SOURCE_BUSY")
            incomplete = args.copy()
            incomplete[incomplete.index("--boot-pointer") + 1] = bad_pointer["path"]
            held("G2_BOOT_CLOSURE_REQUIRED", incomplete)
            duplicate = Path(claim["path"]).parent / "duplicate"
            duplicate.mkdir(mode=0o700)
            duplicate_claim = duplicate / "upgrade-claim.json"
            api.write_once(duplicate_claim, Path(claim["path"]).read_bytes())
            held("R3_HEAD_CLAIM_NOT_UNIQUE")
            duplicate_claim.unlink()
            DOCKER_DROPIN.write_text("[Service]\nExecStartPre=/usr/bin/true\n", encoding="ascii")
            command("systemctl", "daemon-reload")
            held("LOADED_BOOT_COMMAND_DRIFT")
            DOCKER_DROPIN.write_text(docker_unit + "InaccessiblePaths=/sys/fs/cgroup\n", encoding="ascii")
            command("systemctl", "daemon-reload")
            held("G2_HOST_CGROUP_HIERARCHY_HIDDEN")
            full_protection = docker_unit + "ProtectSystem=full\nReadWritePaths=\n"
            DOCKER_DROPIN.write_text(full_protection, encoding="ascii")
            command("systemctl", "daemon-reload")
            held("G2_GENERATION_PARENT_NOT_WRITABLE")
            DOCKER_DROPIN.write_text(full_protection + f"ReadWritePaths={root / 'generations'}\n", encoding="ascii")
            command("systemctl", "daemon-reload")
            api.need(not requests, "VM_HELD_COMPOSE_REACHED_ENGINE")
            success, writes = compose_trace(args, output, "composed")
            api.need(success.returncode == 0, "VM_COMPOSE_FAILED_" + success.stderr.decode("ascii").strip())
            inspected = Counter(inspect_path.fullmatch(target)[1] for method, target in requests
                                if method == "GET" and inspect_path.fullmatch(target))
            pings = sum(target == "/_ping" and method in ("HEAD", "GET") for method, target in requests)
            mutations = sum(method not in ("HEAD", "GET") for method, _ in requests)
            api.need(mutations == 0 and inspected == Counter(dict.fromkeys(cids.values(), 2))
                     and len(requests) == pings + sum(inspected.values()), "VM_COMPOSE_ENGINE_REQUESTS")
        published = {output / "site.json", output / "g3-profile.json"}
        api.need(published <= writes, "VM_COMPOSE_MISSING_WRITE_TRACE")
        pin_races(root)
        site_raw = api.private(output / "site.json")
        site = api.document(site_raw)
        profile = api.document(api.private(site["g3Profile"]["path"], site["g3Profile"]["sha256"]))
        actual = {role: "/sys/fs/cgroup" + Path(f"/proc/{pid}/cgroup").read_text().strip()[3:]
                  for role, pid in pids.items()}
        modes = {stat.S_IMODE(path.stat().st_mode) for path in output.iterdir()}
        digest = hashlib.sha256(site_raw).hexdigest()
        api.need(profile["cohortCgroups"] == actual and modes == {0o600} and set(output.iterdir()) == published
                 and digest in success.stdout.decode() and inspect(docker, cids) == pids, "VM_COMPOSE_READBACK")
        return {"passed": True, "engineInspectGETs": sum(inspected.values()), "enginePings": pings,
                "engineMutationRequests": mutations, "lockContentionDenials": len(cids) + 2,
                "writesInOutput": sum(path.is_relative_to(output) for path in writes),
                "writesInMandateTemp": sum(path.is_relative_to(scratch) for path in writes)}
    finally:
        for unit in (DOCKER_DROPIN, GUARD_UNIT):
            unit.unlink(missing_ok=True)
        command("systemctl", "daemon-reload")
        for cid in cids.values():
            command(docker["path"], "rm", "-f", cid)
