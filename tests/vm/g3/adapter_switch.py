"""Same-boot D-115 qualification using the G3 guest Engine and pinned controllers."""
from copy import deepcopy
from pathlib import Path
import os
import runpy
import shutil
import socketserver
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import ROOT, boot_id, command, load, unit, versions
from fixture_image import busybox_rootfs, import_image
from adapter_switch_dns import PROVIDER_ADDRESS as ADDRESS, dns_response, observe_with_denial, provider_questions
from adapter_switch_inputs import (
    C, D, DELIVERY, DOCKER, I, INSTALL, PROFILE_PATH, ROLES, RUNTIME, SOCKET, WORK, WRAPPER,
    add_attestation, api, argv, binary, bind,
    cli, coordinator, docker, encode, input_index, inspect, mount_inputs, pinned, plan_apply, read_fixture, recipes,
    seal_container, source_bytes, write,
)

sys.path.insert(0, str(DELIVERY / "tools/semantic_provider_operation"))
from tools.semantic_authority_mandates import mandates
from tools.semantic_provider_operation import authorization, epochs
from tools.semantic_provider_routes.quota_create import Docker, private_bind
from signing import generate_key
from live_observer import sign

CHAIN = INSTALL / "authorization"
STATUS = INSTALL / "supervisor/state/status.json"
DNS_DENIAL = STATUS.with_name("vm-dns-denial.json")
ORIGIN, FORWARD, RETURN = 39, 40, 41
ISSUER = "scripts/issue-semantic-provider-operation-authorization.py"
UPGRADE = "scripts/upgrade-semantic-provider-r3.py"
KEY_REF = "vm-adapter-switch"
WAITING = "SEMANTIC_PROVIDER_R3_UPGRADED_WAITING"
ISSUED = "SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED"
SEMANTIC_T2 = "adapter-switch-semantic-t2"
SEMANTIC_RELEASE = {"adapter-switch-semantic-release-forward",
                    "adapter-switch-semantic-release-return"}
CONTAINERD_CASES = {"adapter-switch-mountpoints", SEMANTIC_T2}


def state(frame):
    return {key: frame["State"][key] for key in ("Status", "Running", "Pid", "StartedAt")}


def stopped(frame):
    return frame["State"]["Status"] in ("created", "exited", "dead") and (
        frame["State"]["Running"], frame["State"]["Pid"]) == (False, 0)


def static_frame(frame):
    return {"cid": frame["Id"], "image": frame["Image"], "name": frame["Name"],
            "runtime": frame["HostConfig"]["Runtime"], "transaction": frame["Config"]["Labels"][D.LABEL],
            "mounts": sorted((row["Source"], row["Destination"], row["Type"], row["RW"]) for row in frame["Mounts"]),
            "networks": {name: {"networkId": ep["NetworkID"], "desiredIp": (ep["IPAMConfig"] or {}).get("IPv4Address"),
                                 "aliases": sorted(ep["Aliases"] or ())}
                         for name, ep in frame["NetworkSettings"]["Networks"].items()}}


def scope(settings):
    return {key: settings[key] for key in ("installationRef", "entityRef", "issuerRef")}


def launcher(path, body):
    write(path, ("#!/bin/sh\nset -eu\n" + body).encode())
    path.chmod(0o755)
    return bind(path)


def native_tools(*, containerd=False):
    # Lifecycle uses the existing G3 plain-runc fixture edge. Only the guest
    # runc invocation for the selected southbound is faulted in the partial case.
    runc = binary("runc")
    edge = f'{sys.executable} -I -B {Path(__file__).with_name("mountpoints_runtime.py")}' if containerd else runc["path"]
    runtime = launcher(WORK / "runc-fixture", f"""
for arg in "$@"; do
    if [ "$arg" = create ] && [ -f {WORK}/deny-oci-create ]; then
        read -r denied < {WORK}/deny-oci-create
        for cid in "$@"; do
            if [ "$cid" = "$denied" ]; then
                printf '%s\\n' "$cid" > {WORK}/observed-oci-denial
                echo VM_D115_PARTIAL_START >&2
                exit 1
            fi
        done
    fi
done
exec {edge} "$@"
""")
    daemon = Path("/etc/docker/daemon.json")
    config = load(daemon) if daemon.exists() else {}
    config.setdefault("runtimes", {})[RUNTIME] = {"path": runtime["path"]}
    daemon.write_bytes(C.canonical(config))
    command("systemctl", "restart", "docker.service")
    systemctl_path = binary("systemctl")["path"]
    python = launcher(WORK / "python-fixture", f"""
if [ "$#" -eq 7 ] && [ "$1 $2" = "-I -B" ] &&
   [ "${{3##*/}}" = "semantic-provider-lease-supervisor-v2.py" ] &&
   [ "$4 $6" = "--configuration --configuration-sha256" ]; then
    if [ -f {WORK}/deny-supervisor-start ]; then exit 77; fi
    exec {sys.executable} -I -B {__file__} supervise "$3" "$5" "$7"
fi
exec {sys.executable} "$@"
""")
    systemctl = launcher(WORK / "systemctl-fixture", f"""
if [ "$#" -eq 2 ] && [ "$1 $2" = "start {I.UNIT}" ]; then
    printf 'start\\n' >> {WORK}/supervisor-starts
    if [ -f {WORK}/deny-supervisor-start ]; then
        {systemctl_path} "$@" || true
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            if [ "$({systemctl_path} show --property=ExecMainStatus --value {I.UNIT})" = 77 ]; then
                printf '77\\n' >> {WORK}/systemd-faults
                break
            fi
            sleep .1
        done
        {systemctl_path} stop {I.UNIT}
        mv {WORK}/deny-supervisor-start {WORK}/denied-supervisor-start
        exit 1
    fi
fi
exec {systemctl_path} "$@"
""")
    return {"python": python, "systemctl": systemctl, "docker": binary("docker"), "nft": binary("nft"),
            "runtime": runc}


def supervise(entrypoint, configuration, digest):
    """Run the installed supervisor with a loopback DNS peer in the guest."""
    sup = C.document(api.private(Path(configuration), digest))
    bindings = sup["coordinator"]
    dns_binding = bindings["dnsProfile"]
    profile = C.document(api.private(Path(dns_binding["path"]), dns_binding["sha256"]))
    resolver_address, = profile["resolvers"]
    owner = bindings["ownerConfiguration"]
    kernel = C.document(api.private(Path(owner["path"]), owner["sha256"]))["kernel"]
    questions = provider_questions(kernel["providerFlows"])

    class Resolver(socketserver.BaseRequestHandler):
        def handle(self):
            query, sock = self.request
            answer = dns_response(query, questions, ADDRESS)
            if answer is not None:
                sock.sendto(answer, self.client_address)

    bootstrap = runpy.run_path(entrypoint)
    root, verified = bootstrap["load_sources"](configuration, digest)
    supervisor = bootstrap["execute"](root, verified)
    bind_ingress = supervisor.bind_semantic_gate

    def bind_fixture_ingress(cfg, coordinator, guards, reader):
        bind_ingress(cfg, coordinator, guards, reader)
        # Plain runc has no admitted semantic ingress driver. Keep the real
        # quiescence hook and exercise the separate two-family provider lease.
        coordinator.semantic_tick = lambda *_: None
        # The sealed supervisor loads its recovery DNS module before ingress.
        dns = sys.modules["dns"]

        def report(denial):
            try:
                supervisor.atomic(DNS_DENIAL, {**denial, "authorizationSequence": guards.sequence,
                                               "epochs": dict(guards.epochs)})
            except OSError as error:
                print(f"VM_D115_DNS_DENIAL_RECEIPT: {error}", file=sys.stderr, flush=True)

        dns.observe_many = observe_with_denial(dns, report)

    supervisor.bind_semantic_gate = bind_fixture_ingress
    with socketserver.UDPServer((resolver_address, profile["resolverPort"]), Resolver) as resolver:
        worker = threading.Thread(target=resolver.serve_forever, daemon=True)
        worker.start()
        try:
            return supervisor.main(["--configuration", configuration, "--configuration-sha256", digest])
        finally:
            resolver.shutdown()
            worker.join()


def create_networks(data):
    nics = {nic["bridge"]: nic["ipv4"] for role in ROLES
            for nic in data[f"{role}/historicalTemplate"]["candidate"]["networkBindings"]}
    networks = {}
    for bridge, address in sorted(nics.items()):
        subnet = address.rsplit(".", 1)[0] + ".0/24"
        networks[bridge] = docker("network", "create", "--internal", "--subnet", subnet,
                                  "--opt", f"com.docker.network.bridge.name={bridge}", f"vm-{bridge}")
    return networks


def create(data, role, image, variant, networks, native):
    name = f"g3-vm-{role}-{variant}"
    alias = f"vm-{role}"
    launch = data[f"{role}/launch"]
    nics = data[f"{role}/historicalTemplate"]["candidate"]["networkBindings"]
    if role == "southbound" and "quotaMigration" in data:
        entry = ["/busybox", "httpd", "-f", "-p", "9080", "-h", "/www"]
    else:
        entry = ["/busybox", "sleep", "3600"]
    launch["startup"]["args"] = entry
    data[f"{role}/template"]["expectedOci"]["process"]["args"] = entry
    endpoints = {f"vm-{nic['bridge']}": {
        "NetworkID": networks[nic["bridge"]],
        "IPAMConfig": {"IPv4Address": nic["ipv4"]},
        "Aliases": [alias]} for nic in nics}
    request = {
        "Image": image if image.startswith("sha256:") else docker("image", "inspect", "--format", "{{.Id}}", image),
        "Cmd": entry, "Labels": {D.LABEL: uuid.uuid4().hex}, "User": launch["manifest"]["user"],
        "HostConfig": {"Runtime": RUNTIME, "RestartPolicy": {"Name": "no"},
                       "ReadonlyRootfs": launch["manifest"]["readOnlyRoot"],
                       "NetworkMode": f"vm-{nics[0]['bridge']}",
                       "Mounts": [private_bind(mount) for mount in launch["manifest"]["mounts"]]},
        "NetworkingConfig": {"EndpointsConfig": endpoints},
    }
    engine = Docker(SimpleNamespace(docker=native["docker"]["path"], docker_sha256=native["docker"]["sha256"],
                                    docker_socket=SOCKET))
    cid = engine.create(name, request)
    frame = inspect(cid)
    api.need(frame["State"]["Status"] == "created" and stopped(frame), "VM_D115_CREATE_STATE")
    recipes(data, role, frame)
    return frame


def image(data, variant, *, containerd=False):
    root = WORK / f"rootfs-{variant}"
    busybox_rootfs(root)
    root.chmod(0o755)
    shutil.copyfile(WORK / "southbound-fixture.crt", root / "vm-southbound.crt")
    (root / "vm-southbound.crt").chmod(0o644)
    if variant != "39":
        marker = root / "www/adapter-generation"
        marker.write_text(variant + "\n")
        marker.chmod(0o644)
    # The containerd regression leaves the five bind targets absent on 40.
    roles, missing = ROLES, set()
    if containerd and variant == "40":
        from adapter_switch_mountpoints import DESTINATIONS

        roles, missing = ("adapter",), DESTINATIONS
    for role in roles:
        targets = {row["target"]: "directory" if Path(row["source"]).is_dir() else "file"
                   for row in data[f"{role}/launch"]["manifest"]["mounts"]}
        for mount in data[f"{role}/template"]["expectedOci"]["mounts"]:
            dest = mount["destination"]
            if dest not in ("/dev/pts", "/dev/mqueue", "/dev/shm"):
                targets.setdefault(dest, "directory" if mount["type"] != "bind" else "file")
        for dest, kind in targets.items():
            if dest in missing:
                continue
            path = root / dest.lstrip("/")
            if kind == "directory":
                path.mkdir(mode=0o755, parents=True, exist_ok=True)
                path.chmod(0o755)
            else:
                path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                path.touch()
                path.chmod(0o644)
    if "quotaMigration" in data:
        from adapter_switch_quota import install_cgi

        install_cgi(root)
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    name = f"g3-vm-fixture:d115-{variant}"
    if containerd:
        from adapter_switch_mountpoints import image_layout

        return image_layout(root, name), root
    import_image(root, name, DOCKER)
    return name, root


def nft_pair(owner):
    return api.tables({"path": owner["nftPath"], "sha256": owner["nftSha256"]}, owner["kernel"]["tableName"])


def materializer():
    root = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
    names = ("tools/materialize_southbound_kernel.py", "tools/materialize_southbound_kernel_v2.py")
    return api.compiler(root, {name: bind(root / name)["sha256"] for name in names})


def attestation_authority(data, native):
    settings = data["settings"]
    openssl = binary("openssl")
    openssl["version"] = command(openssl["path"], "version").split()[1]
    now = int(time.time())
    key, public = generate_key(WORK, openssl)
    base = write(WORK / "test-base-policy.json", {"scope": "disposable VM"})
    s = scope(settings)
    authority = write(WORK / "authority.json", {
        "schema": "ouf.semantic-existing-installation-authority-bindings.v1",
        "policyBinding": base,
        "authorities": {key: s[key] for key in ("installationRef", "entityRef")} |
                       dict.fromkeys(("intentIssuerRef", "approvalIssuerRef"), s["issuerRef"]),
        "keyRefs": {"installer": KEY_REF}, "keyBindings": {"installer": bind(key)}})
    anchor = write(WORK / "anchor.json", {"schema": mandates.B1B2_ANCHOR_SCHEMA,
                  "installationRef": s["installationRef"], "entityRef": s["entityRef"], "basePolicy": base,
                  "authorityProfile": authority, "keys": [{
                      "keyRef": KEY_REF, "issuerRef": s["issuerRef"],
                      "roles": sorted([authorization.ROLE, "ARTIFACT_ACCEPTANCE"]), "publicKey": public.hex(),
                      "notBefore": now - 60, "expiresAt": now + 1800, "state": "ACTIVE"}]})
    ledger = WORK / "ledger"
    ledger.mkdir(mode=0o700)
    settings.update(issuedAt=now, anchorBinding=anchor, mandateRoot=str(ledger), opensslBinding=openssl,
                    runtimeBinding=native["runtime"])
    return authority


def publish_origin(data, native, manifest, sequence):
    files = encode({k: v for k, v in data.items() if k not in D.EVIDENCE and k != "acceptance"})
    # The issuer signs the manifest bytes including their final newline.
    files["acceptance"] = api.private(Path(manifest["path"]), manifest["sha256"])
    inputs = {"files": files, "sources": source_bytes()}
    result = C.compose(inputs, sequence, sequence=sequence, supersedes="0" * 64)
    # Configuration is independent of the previous digest. Seed the predecessor
    # chain with disposable keys, then compose and publish the exact origin payload.
    payload = C.document(result["authorization"])
    CHAIN.mkdir(mode=0o700, parents=True)
    previous = None
    for number in range(1, sequence):
        entry = payload | {"sequence": number, "supersedes": previous}
        if number < entry["compositionCeiling"]:
            del entry["compositionCeiling"]
        previous = sign(data["settings"], WORK / "key.pem", entry, CHAIN, key_ref=KEY_REF)
    result = C.compose(inputs, sequence, sequence=sequence, supersedes=previous)
    payload = C.document(result["authorization"])
    sign(data["settings"], WORK / "key.pem", payload, CHAIN, key_ref=KEY_REF)
    for path in result["layout"]["directories0700"]:
        (INSTALL / path).mkdir(mode=0o700, parents=True, exist_ok=True)
    for role in payload["roles"].values():
        write(INSTALL / "registry" / role["containerId"] / "operation.lock", b"")
    for path, raw in result["documents"].items():
        write(INSTALL / path, raw)
    code = INSTALL / "versions" / str(sequence)
    cfg = load(code / "runtime-configuration.json")
    sup = load(code / "supervisor/configuration.json")
    write(WRAPPER, I.wrapper_bytes(native["python"]["path"], code))
    WRAPPER.chmod(0o755)
    write(I.UNIT_PATH, I.unit_bytes(INSTALL, cfg, sup, code))
    command("systemctl", "daemon-reload")
    command("systemctl", "start", I.UNIT)
    wait_supervisor(sequence)
    return payload


def wait_supervisor(sequence):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if STATUS.is_file():
            row = load(STATUS)
            if (row["authorizationSequence"], row["state"], row["reason"]) == (sequence, "WAITING", "EPOCH_NOT_LIVE"):
                if unit(I.UNIT)["SubState"] == "running":
                    return
        time.sleep(0.1)
    raise RuntimeError(f"VM_D115_WAITING_MISSING_{sequence}")


def record_epoch(cid, sequence, frame, terminal=None, *, native=None):
    slot = INSTALL / "registry" / cid
    current = slot / "current"
    prior = epochs.current(str(INSTALL / "registry"), cid)
    if terminal:
        api.need(prior is not None, "VM_D115_MISSING_STARTED_EPOCH")
        path = slot / "epochs" / str(prior["epoch"]) / "adapter.json"
        row = prior | {"state": terminal, "failure": "VM_D115_PARTIAL_START" if terminal == "FAILED" else None}
        api.cas(path, api.private(path), C.canonical(row))
    else:
        number = (prior["epoch"] if prior else 0) + 1
        path = slot / "epochs" / str(number) / "adapter.json"
        pid = frame["State"]["Pid"]
        row = {"schema": epochs.JOURNAL_SCHEMA, "containerId": cid, "epoch": number,
               "state": "STARTED", "bootId": boot_id(), "openedAt": int(time.time()), "failure": None,
               "authorizationSha256": bind(CHAIN / f"{sequence}.json")["sha256"],
               "configurationHash": bind(INSTALL / f"versions/{sequence}/runtime-configuration.json")["sha256"],
               "runtimeRoot": native["runtimeRoot"] if native else None,
               "bundleHash": native["bundleSha256"] if native else None, "driverHash": None,
               "generation": {"pid": pid, "startTicks": epochs.start_ticks(pid)}}
        write(path, row)
    pointer = C.canonical({"epoch": row["epoch"], "journalSha256": bind(path)["sha256"]})
    if current.exists():
        api.cas(current, api.private(current), pointer)
    else:
        write(current, pointer)
    return row


def verified_head(data, number):
    with I.module_scope():
        _, head = I.authorization(data["settings"], source_bytes(), INSTALL)
    api.need(head["sequence"] == number and head["decision"] == "OPERATE", "VM_D115_HEAD")
    return head


def start_selected(data, number, *, partial=False, containerd=False):
    head = verified_head(data, number)
    api.need(I.wrapper_code_root(INSTALL, WRAPPER.read_bytes()).name == str(number), "VM_D115_WRAPPER_VERSION")
    roles = head["authorization"]["roles"]
    result = {}
    for role in ROLES:
        cid = roles[role]["containerId"]
        if partial and role == "southbound":
            marker = WORK / "deny-oci-create"
            write(marker, (cid + "\n").encode())
            reply = subprocess.run([*DOCKER, "start", cid], capture_output=True, text=True, timeout=20)
            marker.unlink()
            api.need(reply.returncode != 0 and stopped(inspect(cid)) and
                     (WORK / "observed-oci-denial").read_text().strip() == cid, "VM_D115_PARTIAL_START_NOT_OBSERVED")
            return result, {"southbound": state(inspect(cid)), "dockerExit": reply.returncode}
        docker("start", cid)
        frame = inspect(cid)
        api.need(frame["State"]["Running"] and frame["State"]["Pid"] > 0, "VM_D115_START_NOT_OBSERVED")
        native = None
        if containerd:
            from mountpoints_runtime import runtime_receipt

            native = runtime_receipt(cid)
        row = record_epoch(cid, number, frame, native=native)
        result[role] = {"containerId": cid, "docker": state(frame), "epoch": row["epoch"]}
    return result, None


def lease_expiries(rows):
    return {family: {entry["set"]["name"]: [element["elem"] for element in entry["set"].get("elem", [])]
                     for entry in rows[family]["nftables"] if "set" in entry}
            for family in ("inet", "bridge")}


def lease_extended(before, after):
    if after["status"]["renewals"] <= before["status"]["renewals"]:
        return False
    elapsed = after["sampledMonotonic"] - before["sampledMonotonic"]
    # nft reports integer seconds. Require an increase in the absolute
    # deadlines larger than readback rounding, for every set in both families.
    return all(elapsed + members[0]["expires"] > before["sets"][family][name][0]["expires"] + 2
               for family, sets in after["sets"].items() for name, members in sets.items())


def lease_sample(owner, number, live):
    status = load(STATUS)
    if status["authorizationSequence"] != number:
        return None
    if live:
        wanted = {role: row["epoch"] for role, row in live.items()}
        if status["state"] != "ACTIVE" or status["epochs"] != wanted:
            return None
    elif (status["state"], status["reason"]) != ("WAITING", "EPOCH_NOT_LIVE"):
        return None
    with api.lock(owner["commonLockFile"]):
        journal = load(Path(owner["journalFile"]))
        if journal["state"] != ("LEASE_READY" if live else "QUIESCED") or status != load(STATUS):
            return None
        sampled = time.monotonic()
        pair = nft_pair(owner)
        api.need(journal["leaseAuthorized"] is bool(live) and not journal["startAuthorized"] and
                 I.lease_structure_hash(pair) == owner["expectedStructureHash"], "VM_D115_LEASE_BINDING")
        sets = lease_expiries(pair)
        names = {f"provider_{i}" for i, _ in enumerate(owner["kernel"]["providerFlows"])}
        api.need(all(set(rows) == names for rows in sets.values()), "VM_D115_PROVIDER_SETS")
        members = [members for rows in sets.values() for members in rows.values()]
        api.need(all(len(row) == 1 and row[0]["val"] == ADDRESS and row[0]["expires"] > 0
                     for row in members) if live else not any(members), "VM_D115_LEASE_MEMBERSHIP")
        expected_addresses = [[ADDRESS] if live else [] for _ in names]
        api.need(journal["leaseAddresses"] == expected_addresses, "VM_D115_LEASE_JOURNAL_MEMBERSHIP")
        return {"status": status, "journal": journal, "sets": sets, "sampledMonotonic": sampled}


def wait_lease(data, number, live=None, *, renewed_after=None):
    owner = data["coordinator"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            sample = lease_sample(owner, number, live)
        except BlockingIOError:
            sample = None  # The supervisor currently holds the common lock.
        if sample is not None and (renewed_after is None or lease_extended(renewed_after, sample)):
            return sample
        time.sleep(0.1)
    reason = "VM_D115_LEASE_NOT_RENEWED" if renewed_after else "VM_D115_LEASE_STATE_TIMEOUT"
    raise RuntimeError(f"{reason}_{number}: {load(STATUS)}")


def renew(data, number, live):
    supervisor = unit(I.UNIT)
    before = wait_lease(data, number, live)
    after = wait_lease(data, number, live, renewed_after=before)
    api.need(supervisor["SubState"] == "running" and unit(I.UNIT) == supervisor and
             before["status"]["recoveryScope"] == after["status"]["recoveryScope"],
             "VM_D115_RENEWAL_RESTARTED_SUPERVISOR")
    api.need(all(state(inspect(row["containerId"])) == row["docker"] for row in live.values()),
             "VM_D115_RENEWAL_RESTARTED_ROLE")
    return {"before": before, "after": after, "roles": live}


def close(data, number, live, *, partial=False):
    result = {}
    for role, row in live.items():
        cid = row["containerId"]
        docker("stop", "--time", "1", cid)
        frame = inspect(cid)
        api.need(stopped(frame), "VM_D115_STOP_NOT_OBSERVED")
        terminal = record_epoch(cid, number, frame, "FAILED" if partial else "DELETED")
        result[role] = {"containerId": cid, "docker": state(frame), "epoch": terminal}
    closed = wait_lease(data, number)
    return {"roles": result, "sets": closed["sets"], "journal": closed["journal"]}


def configure_baseline(quota, details, *, sequence=ORIGIN, containerd=False, semantic_t2=False):
    native = native_tools(containerd=containerd)
    data = read_fixture(quota)
    if containerd:
        from adapter_switch_mountpoints import add_fixture_binds, engine_inputs

        engine_inputs(details)
        add_fixture_binds(data)
    networks = create_networks(data)
    mount_inputs(data, quota)
    cert = WORK / "southbound-fixture.crt"
    command("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=vm-southbound", "-addext", "subjectAltName=DNS:vm-southbound",
            "-keyout", WORK / "southbound-fixture.key", "-out", cert)
    name, tree = image(data, str(sequence), containerd=containerd)
    if containerd:
        from adapter_switch_mountpoints import observe_engine_binding

        observe_engine_binding(data, name, details)
    frames = {role: create(data, role, name, str(sequence), networks, native) for role in ROLES}
    settings = data["settings"]
    authority = attestation_authority(data, native)
    commands = {key: binary(key) for key in ("ip", "mount", "nft", "nsenter", "umount", "unshare")}
    for role in ROLES:
        template = data[f"{role}/historicalTemplate"]
        template.update(pythonPath=native["python"]["path"], pythonHash=native["python"]["sha256"],
                        commands={key: item["path"] for key, item in commands.items()},
                        commandHashes={key: item["sha256"] for key, item in commands.items()})
    peer = data["identityProviderPeer"]
    peer["peer"]["dockerBinding"] = native["docker"]
    peer["southbound"]["containerId"] = frames["southbound"]["Id"]
    semantic = {}
    if semantic_t2:
        from adapter_switch_semantic_t2 import baseline

        semantic["originalSemanticCid"] = baseline(data, name, networks)
    if quota:
        # Origin 39 already owns the staged D-107 mounts. Its plan's retained
        # adapter predates this window, so keep the old southbound lineage.
        from tools.semantic_provider_routes import quota_release

        receipt = data["quotaMigration"]
        receipt["plan"]["predecessor"]["cids"]["adapter"] = frames["adapter"]["Id"]
        receipt["planSha256"] = C.sha(C.canonical(receipt["plan"]))
        path = quota_release.ROOT / "migration.json"
        api.cas(path, api.private(path), C.canonical(receipt))
    # Supply the fixture compiler as in the other G3 guest cases.
    compiler = materializer()
    sys.modules["tools.materialize_southbound_kernel_v2"] = compiler
    owner = data["coordinator"]
    api.command(native["nft"], ["-f", "-"], compiler.materialize(
        owner["kernel"], empty_provider_sets=True)["nftRules"].encode())
    owner.update(nftPath=native["nft"]["path"], nftSha256=native["nft"]["sha256"])
    coordinator(data, native["nft"], I.lease_structure_hash(nft_pair(owner)))
    # Verify the certificate from the sealed rootfs. Docker's archive endpoint
    # sets up mounts on the stopped container before serving a copy.
    if containerd:
        from adapter_switch_mountpoints import baseline_seals

        seals = baseline_seals(data, tree, frames)
    else:
        seals = {role: seal_container(WORK / f"seals-{sequence}" / role, role, frame, tree, data[f"{role}/policy"],
                                     settings["rootfsLimits"], details=details,
                                     certificate=cert if role == "southbound" else None)
                 for role, frame in frames.items()}
    api.need("does match" in command("openssl", "x509", "-in", cert, "-noout", "-checkhost", "vm-southbound"),
             "VM_D115_CERTIFICATE")
    configured_der = subprocess.check_output(["openssl", "x509", "-in", cert, "-outform", "DER"], timeout=10)
    data["successors"]["southboundCertificate"] = {"configuredDerMatches": True, "sni": "vm-southbound",
                                                    "derSha256": C.sha(configured_der)}
    acceptance = add_attestation(WORK / "origin", data, frames, seals, authority, trace=details["controllers"])
    origin = publish_origin(data, native, acceptance["manifest"], sequence)
    head = verified_head(data, sequence)
    live, _ = start_selected(data, sequence, containerd=containerd)
    details.update(head=head, acceptance=acceptance["manifest"], live=live,
                   nft=wait_lease(data, sequence, live)["sets"])
    write(WORK / "state.json", {"data": data, "native": native, "authority": authority, "origin": origin,
                               "live": live, "networks": networks, **semantic})


def arguments(data, native, index, authority, version, *, wrapper):
    settings = data["settings"]
    common = ["--adapter-transition", *argv(install_root=INSTALL, issued_at=settings["issuedAt"]),
              "--table-name", *(f"{role}={settings['tableNames'][role]}" for role in ROLES),
              *pinned(inputs=index)]
    if "quotaMigration" in data:
        common += pinned(window=data["quotaMigration"]["plan"]["window"])
    issue = [*common, "--supersede", *pinned(authority_profile=authority),
             *argv(output_directory=WORK / f"issue-{version}", private_key_path=WORK / "key.pem")]
    upgrade = [*common, *pinned(docker=native["docker"], systemctl=native["systemctl"]),
               *argv(wrapper=WRAPPER, current_wrapper_sha256=wrapper, lock=data["coordinator"]["commonLockFile"],
                     docker_socket=SOCKET, output_directory=WORK / f"upgrade-{version}")]
    return issue, upgrade


def transition(data, native, authority, number, directory, details, *, fail=False):
    index = input_index(directory / "inputs", data)
    before = bind(WRAPPER)["sha256"]
    issue, upgrade = arguments(data, native, index, authority, number, wrapper=before)
    plan, receipt = plan_apply(ISSUER, issue, ISSUED, details["controllers"])
    head = verified_head(data, number)
    api.need(plan["payloadSha256"] == head["sha256"] == receipt["payloadSha256"] and
             bind(WRAPPER)["sha256"] == before, "VM_D115_ISSUER_HEAD_MISMATCH")
    if not fail:
        plan, result = plan_apply(UPGRADE, upgrade, WAITING, details["controllers"])
        return head, plan, result
    return head, *resume_after_failure(upgrade, before, number, details)


def resume_after_failure(upgrade, before, number, details):
    out = WORK / f"upgrade-{number}"
    marker = WORK / "deny-supervisor-start"
    trace = details["controllers"]
    write(marker, b"fail after native publication\n")
    initial, held = plan_apply(UPGRADE, upgrade, "HELD", trace)
    failure = bind(out / "result.json")
    faults = WORK / "systemd-faults"
    published_path = INSTALL / f"versions/{number}/runtime-configuration.json"
    published = bind(published_path)
    api.need(held["phase"] == "START_SUPERVISOR" and held["reason"] == "R3_SYSTEMCTL_FAILED" and
             held["switchOutcome"] == "UNCHANGED" and bind(WRAPPER)["sha256"] == before and
             published["sha256"] == initial["configurationSha256"] and faults.read_text().splitlines() == ["77"],
             "VM_D115_EXPECTED_PUBLISHED_HOLD")
    details["failedStart"] = {"resultSha256": failure["sha256"], "published": published, "wrapperSha256": before,
                              "systemdExecMainStatus": 77}
    upgrade = [*upgrade, "--resume-adapter-switch"]
    write(marker, b"fail once after the resume claim\n")
    first, held = plan_apply(UPGRADE, upgrade, "HELD", trace)
    claim = bind(out / f"adapter-resume-claim-{first['adapterResume']['claimSha256']}.json")
    starts = WORK / "supervisor-starts"
    attempts = starts.read_bytes()
    old = cli(UPGRADE, [*upgrade, "--apply", "--plan-sha256", first["planSha256"]], status="HELD", trace=trace)
    api.need(held["phase"] == "START_SUPERVISOR" and old["reason"] == "R3_PLAN_DIGEST_CHANGED"
             and starts.read_bytes() == attempts and bind(WRAPPER)["sha256"] == before
             and faults.read_text().splitlines() == ["77", "77"],
             "VM_D115_CONSUMED_CLAIM_REPLAYED")
    retry, result = plan_apply(UPGRADE, upgrade, WAITING, trace)
    second = bind(out / f"adapter-resume-claim-{claim['sha256']}.json")
    api.need(retry["planSha256"] != first["planSha256"] and
             retry["adapterResume"]["previousAttemptSha256"] == claim["sha256"]
             and bind(out / "result.json") == failure and bind(published_path) == published and
             load(out / "adapter-resume-result.json")["status"] == WAITING, "VM_D115_RESUME_LINEAGE")
    details["resumeClaims"] = [claim, second]
    return retry, result


def switched(number, head, plan, result, old, selected, retired, *, returning=False):
    active = head["authorization"]
    api.need(active["roles"]["adapter"]["containerId"] == selected["Id"] and
             active["roles"]["southbound"]["containerId"] == old["roles"]["southbound"]["containerId"]
             and set(plan["adapterTransition"]["operationLocks"]) ==
             {row["containerId"] for row in old["roles"].values()} | ({selected["Id"]} if returning else set())
             and active["lease"] == old["lease"] and result["switchOutcome"] == "REPLACED"
             and result["versionAfter"] == number and result["authorization"]["sha256"] == head["sha256"]
             and bind(WRAPPER)["sha256"] == result["wrapperAfter"] and stopped(inspect(retired["Id"])),
             "VM_D115_SWITCH_READBACK")
    fields = ("containerId", "imageManifestDigest", "framePolicySha256", "rootfsSealSha256", "tableName")
    api.need(all(active["roles"]["southbound"][key] == old["roles"]["southbound"][key] for key in fields),
             "VM_D115_SOUTHBOUND_CHANGED")
    wait_supervisor(number)


def exercise(case, details, check, sequence):
    forward_number, return_number = sequence + 1, sequence + 2
    operation = case.replace("adapter-switch-v41-", "adapter-switch-")
    containerd = case in CONTAINERD_CASES
    retained = load(WORK / "state.json")
    original, native, authority, origin = (retained[key] for key in ("data", "native", "authority", "origin"))
    sys.modules["tools.materialize_southbound_kernel_v2"] = materializer()
    details[f"stop{sequence}"] = close(original, sequence, retained["live"])
    check(f"D115-STOP-{sequence}")
    old, south = (inspect(origin["roles"][role]["containerId"]) for role in ROLES)
    retired_epoch = bind(INSTALL / "registry" / old["Id"] / "epochs/1/adapter.json")
    forward = deepcopy(original)
    image_name, tree = image(forward, str(forward_number), containerd=containerd)
    fresh = create(forward, "adapter", image_name, str(forward_number), retained["networks"], native)
    networks = {f"vm-{nic['bridge']}": {"networkId": retained["networks"][nic["bridge"]],
                "bridge": nic["bridge"], "ipv4": nic["ipv4"], "aliases": ["vm-adapter"]}
                for nic in forward["adapter/historicalTemplate"]["candidate"]["networkBindings"]}
    D.live_network(old, networks)
    D.live_network(fresh, networks)
    details["coexistence"] = {"old": {"cid": old["Id"], **state(old)}, "new": {"cid": fresh["Id"], **state(fresh)},
                              "profile": networks, "southbound": static_frame(south)}
    api.need(old["Id"] != fresh["Id"] and old["Image"] != fresh["Image"] and stopped(old) and stopped(fresh),
             "VM_D115_IP_COEXISTENCE")
    check("D115-IP-COEXISTENCE")
    limits = forward["settings"]["rootfsLimits"]
    if containerd:
        from adapter_switch_mountpoints import prepare_mountpoints

        seal = prepare_mountpoints(forward, tree, old, fresh, south, details, check)
    else:
        seal = seal_container(WORK / f"seals-{forward_number}/adapter", "adapter", fresh, tree, forward["adapter/policy"], limits,
                              details=details)
    seals = {"adapter": seal, "southbound": original["rootfs"]["roles"]["southbound"]}
    acceptance = add_attestation(WORK / "forward", forward, {"adapter": fresh, "southbound": south}, seals,
                                 authority, predecessor=original, trace=details["controllers"])
    details["attestation"] = {"before": origin["acceptanceSha256"], "after": acceptance["manifest"]["sha256"],
                              "oldSeal": original["rootfs"]["roles"]["adapter"]["effectiveSeal"],
                              "newSeal": seal["effectiveSeal"], "comparison": load(Path(seal["comparison"]["path"]))}
    check("D115-D042-ACCEPTANCE")
    new_acceptance = acceptance["manifest"]["sha256"]
    change = {"schema": D.SCHEMA, "origin": origin, "forwardAdapter": {"containerId": fresh["Id"], "imageId": fresh["Image"]},
              "originSouthboundTransport": load(INSTALL / f"versions/{sequence}/documents/southbound/transport.json"),
              "forwardAcceptanceSha256": new_acceptance, "docker": {**native["docker"], "socket": SOCKET},
              "networks": networks}
    forward[D.INPUT] = change
    if sequence == 41:
        forbidden = {"quotaMigration", D.PROOF, *D.QUOTA_EVIDENCE.values()}
        api.need(not (forbidden & (forward.keys() | original.keys())), "VM_D115_QUOTA_EVIDENCE_PRESENT")
        check("D115-NO-QUOTA")
    quota = operation == "adapter-switch-retained-quota"
    resume = operation == "adapter-switch-resume"
    if quota:
        from adapter_switch_quota import qualify_before_switch

        qualify_before_switch(forward, fresh, south, tree, details)
    head, plan, result = transition(forward, native, authority, forward_number, WORK / "forward", details, fail=resume)
    switched(forward_number, head, plan, result, origin, fresh, old)
    api.need(bind(Path(retired_epoch["path"])) == retired_epoch and
             head["authorization"]["acceptanceSha256"] == new_acceptance and
             static_frame(inspect(south["Id"])) == static_frame(south), "VM_D115_FORWARD_LINEAGE")
    details[f"head{forward_number}"] = head
    check(f"D115-SWITCH-{forward_number}")
    if resume:
        check("D115-START-HELD")
        check("D115-RESUME-ONE-SHOT")
    live, failed_role = start_selected(forward, forward_number, partial=resume, containerd=containerd)
    if containerd:
        from adapter_switch_mountpoints import verify_first_start

        details["firstStart"] = verify_first_start(forward, head, live["adapter"], seal, fresh["Id"])
        check(f"D115-D042-FIRST-START-{forward_number}")
        check("D115-D042-BIND-UID-10006")
    if resume:
        details["partialStart"] = {"adapter": live["adapter"], **failed_role}
        details[f"stop{forward_number}"] = close(forward, forward_number, live, partial=True)
        api.need(stopped(inspect(south["Id"])) and details[f"stop{forward_number}"]["roles"]["adapter"]["epoch"]["state"] == "FAILED",
                 "VM_D115_PARTIAL_STOP")
        check("D115-PARTIAL-START-CLOSED")
    else:
        details[f"lease{forward_number}"] = renew(forward, forward_number, live)
        check(f"D115-LEASE-{forward_number}")
    if case == SEMANTIC_T2:
        from adapter_switch_semantic_t2 import exercise as semantic_t2

        semantic_t2(forward, native, authority, retained["originalSemanticCid"], image_name, head, live, details, check)
    if case in SEMANTIC_RELEASE:
        from adapter_switch_semantic_release import exercise as semantic_release

        semantic_release(case, forward, native, authority, retained["originalSemanticCid"],
                         image_name, head, live, details, check)
    if quota:
        from adapter_switch_quota import qualify_after_switch

        qualify_after_switch(forward, live, details, check)
    return_resume = operation == "adapter-switch-return-resume"
    if operation == "adapter-switch-return" or return_resume:
        details[f"stop{forward_number}"] = close(forward, forward_number, live)
        check(f"D115-STOP-{forward_number}")
    if operation in {"adapter-switch-return", "adapter-switch-resume"} or return_resume:
        profile_path = Path(PROFILE_PATH)
        api.cas(profile_path, api.private(profile_path), C.canonical(original["installationProfile"]))
        original[D.INPUT] = change
        returned, plan, result = transition(original, native, authority, return_number, WORK / "origin", details,
                                            fail=return_resume)
        if return_resume:
            check("D115-START-HELD")
            check("D115-RESUME-ONE-SHOT")
        switched(return_number, returned, plan, result, head["authorization"], old, fresh, returning=True)
        api.need(returned["authorization"]["supersedes"] == head["sha256"] and
                 returned["authorization"]["acceptanceSha256"] == origin["acceptanceSha256"] and
                 bind(Path(retired_epoch["path"])) == retired_epoch and
                 static_frame(inspect(south["Id"])) == static_frame(south), "VM_D115_RETURN_LINEAGE")
        details[f"head{return_number}"] = returned
        check(f"D115-SWITCH-{return_number}")
        live, _ = start_selected(original, return_number)
        api.need(live["adapter"]["epoch"] == 2 and stopped(inspect(fresh["Id"])), "VM_D115_RETURN_REGISTRY")
        details[f"lease{return_number}"] = renew(original, return_number, live)
        check(f"D115-LEASE-{return_number}")


def main(phase, case):
    os.umask(0o077)
    spec = load(Path("scenario.json"))["caseReceipts"][case]
    sequence = spec.get("origin", ORIGIN)
    checks = dict.fromkeys(spec[phase], False)
    details = {"controllers": []}
    record = {"phase": phase, "scenario": "g3/" + case, "bootId": boot_id(), "versions": versions(),
              "checks": checks, "details": details}

    def check(name):
        api.need(name in checks, "VM_D115_UNKNOWN_CHECK")
        checks[name] = True

    try:
        api.need(command("hostname") == "vmtest" and os.geteuid() == 0, "VM_D115_DISPOSABLE_GUEST_REQUIRED")
        if phase == "pre":
            WORK.mkdir(mode=0o700)
            shutil.copyfile(ROOT / "adapter-switch-commit", WORK / "baseline-commit")
            containerd = case in CONTAINERD_CASES
            configure_baseline(
                case == "adapter-switch-retained-quota", details, sequence=sequence,
                containerd=containerd, semantic_t2=case == SEMANTIC_T2 or case in SEMANTIC_RELEASE)
            if containerd:
                check("D115-D042-CONTAINERD")
            check(f"D115-{sequence}-SIGNED")
            check(f"D115-{sequence}-LIVE")
        else:
            exercise(case, details, check, sequence)
    except Exception as error:
        details["error"] = f"{type(error).__name__}: {error}"
        if str(error).startswith(("VM_D115_LEASE_STATE_TIMEOUT_", "VM_D115_LEASE_NOT_RENEWED_")) and DNS_DENIAL.is_file():
            status, denial = load(STATUS), load(DNS_DENIAL)
            if all(denial[key] == status[key] for key in ("authorizationSequence", "epochs")):
                details["lastDnsDenial"] = denial
        raise
    finally:
        print(C.canonical(record).decode(), flush=True)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    if sys.argv[1] == "supervise":
        raise SystemExit(supervise(*sys.argv[2:]))
    else:
        raise SystemExit(main(*sys.argv[1:]))
