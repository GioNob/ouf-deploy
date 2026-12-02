"""Exercise the composer with real Engine CIDs, systemd and cgroup v2."""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import time

from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_lease_kernel_migration import site_composer as composer
from tools.semantic_provider_operation import authorization as auth
from tools.semantic_provider_r3 import compose, install_common

SCOPE = {"installationRef": "vm-fixture", "entityRef": "vm-fixture", "issuerRef": "vm-fixture"}
DIGEST = "1" * 64


def bind(path):
    return {"path": str(path), "sha256": api.sha(path.read_bytes())}


def put(path, obj):
    api.write_once(path, api.canonical(obj))
    return bind(path)


def command(*args):
    return subprocess.check_output(args, timeout=20).strip()


def binary(name):
    return bind(Path(shutil.which(name)).resolve(strict=True))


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
    python, systemctl, unshare = (binary(name) for name in ("python3", "systemctl", "unshare"))
    owner = put(generation / "owner.json", {"kernel": {"generation": 2}, "expectedStructureHash": DIGEST})
    profile = put(generation / "boot-profile.json", {"coordinatedConfiguration": owner["path"],
                  "coordinatedConfigurationHash": owner["sha256"]})
    receipt = put(generation / "generation.json", {"schema": "ouf.semantic-lease-kernel-generation.v1",
                  "generation": 2, "directory": str(generation), "configurationHash": owner["sha256"],
                  "bootProfile": profile})
    dispatcher = root / "dispatcher"
    api.write_once(dispatcher, Path(api.__file__).read_bytes())
    pointer = put(root / "pointer.json", {"schema": "ouf.semantic-coordinated-boot-pointer.v1",
                  "observerFile": str(dispatcher), "observerHash": bind(dispatcher)["sha256"],
                  "receiptFile": receipt["path"], "receiptHash": receipt["sha256"]})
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
    unit = Path("/run/systemd/system") / composer.GUARD
    with unit.open("x", encoding="ascii") as stream:
        stream.write(f"[Service]\nType=oneshot\nProtectSystem=strict\nReadWritePaths={generations}\n"
                     f"ExecStart={python['path']} -I -B {dispatcher} --pointer {pointer['path']} "
                     f"--self-sha256 {bind(dispatcher)['sha256']}\n")
    command("systemctl", "daemon-reload")
    args = [python["path"], "-I", "-B", source / "scripts/compose-semantic-lease-kernel-g3.py",
            "--install-root", install, "--wrapper", wrapper, "--boot-pointer", pointer["path"],
            "--autostart-config", config["path"], "--unshare", unshare["path"],
            "--claim-root", claims, "--delivery", delivery,
            "--delivery-manifest", *manifest.values(), "--reconcile-observer", *bind(observer).values(),
            "--window", *window.values(), "--opens-at", str(now), "--closes-at", str(now + 300),
            "--tick-seconds", "5", "--renewal-margin-seconds", "7", "--apply-budget-seconds", "12"]
    return args, claim, output, alternate


def inspect(docker, cids):
    return {role: command(docker["path"], "inspect", "--format", "{{.State.Pid}}", cid).decode()
            for role, cid in cids.items()}


def run(root, source, image):
    root.mkdir(mode=0o700)
    docker = binary("docker")
    socket = "unix:///var/run/docker.sock"
    unit = Path("/run/systemd/system") / composer.GUARD
    api.need(not os.path.lexists(unit), "VM_COMPOSE_UNIT_COLLISION")
    cids = {}
    try:
        for role in composer.ROLES:
            cids[role] = command(docker["path"], "run", "-d", "--pull", "never", "--runtime", "runc",
                                 "--network", "none", image, "/busybox", "sleep", "180").decode()
        args, claim, output, alternate = fixture(root, source, cids, docker, socket)
        pids = inspect(docker, cids)
        report = command(*args, "--output-directory", output).decode()
        site_raw = api.private(output / "site.json")
        site = api.document(site_raw)
        profile = api.document(api.private(site["g3Profile"]["path"], site["g3Profile"]["sha256"]))
        actual = {role: "/sys/fs/cgroup" + Path(f"/proc/{pid}/cgroup").read_text().strip()[3:]
                  for role, pid in pids.items()}
        duplicate = Path(claim["path"]).parent / "duplicate"
        duplicate.mkdir(mode=0o700)
        api.write_once(duplicate / "upgrade-claim.json", Path(claim["path"]).read_bytes())
        denied = subprocess.run([*args, "--output-directory", alternate], capture_output=True, timeout=20)
        modes = {stat.S_IMODE(path.stat().st_mode) for path in output.iterdir()}
        digest = hashlib.sha256(site_raw).hexdigest()
        return (profile["cohortCgroups"] == actual and modes == {0o600} and digest in report
                and denied.returncode == 1 and denied.stderr == b"HELD R3_HEAD_CLAIM_NOT_UNIQUE\n"
                and not list(alternate.iterdir()) and inspect(docker, cids) == pids)
    finally:
        if unit.exists():
            unit.unlink()
            command("systemctl", "daemon-reload")
        for cid in cids.values():
            command(docker["path"], "rm", "-f", cid)
