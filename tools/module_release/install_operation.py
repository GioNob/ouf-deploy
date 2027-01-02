"""First installation. All callers that mutate hold the exclusive A2 executor lock."""
from copy import deepcopy
import hashlib
import ipaddress
from pathlib import Path
import tempfile
from urllib.parse import quote

from . import frame_spec, operation, public_output
from .contract import Held, SHA, digest, matches, package, require
from .frame import baseline, configuration, merge_image, snapshot as release_snapshot
from .install_contract import validate
from .operation import confirm, never_started, park, read, ready_status, reason, record, sync_dir


def canonical_mounts(doc):
    """Docker may list the same mounts in another order: compare them sorted by destination."""
    return sorted(doc["Mounts"], key=lambda m: m["Destination"])


def snapshot(doc):
    """Generation digest for module-install: the release snapshot over canonically ordered mounts.

    Used for the gate generation, the resume checks, the receipt and the `.installed` pointer
    (module_operation reads it as `install.snapshot`)."""
    return release_snapshot(dict(doc, Mounts=canonical_mounts(doc)))


LABEL = "ouf.install.plan"
# The digest field cannot include itself. Commit the entire request with a
# fixed-width zero slot, then substitute the approved digest in that slot only.
EMPTY_LABEL = "0" * 64


def engine(profile):
    # A future release may change the launch command. Installation always
    # proves the unmodified gate.command against the installed process.
    return operation.Docker({k: v for k, v in profile.items() if k != "candidate"})


def network_inventory(p, rt, own=None):
    result = {}
    for name in p["networks"]:
        net = rt.api("GET", "/networks/" + quote(name, safe=""), missing=True)
        require(net and net["Name"] == name and matches(SHA, net["Id"]) and net["Driver"] not in ("host", "null"),
                "NETWORK_UNAVAILABLE")
        ips = {ep["IPv4Address"].split("/")[0] for cid, ep in (net.get("Containers") or {}).items() if cid != own}
        subnets = [ipaddress.ip_network(s["Subnet"]) for s in net["IPAM"]["Config"] if s.get("Subnet")]
        address = ipaddress.IPv4Address(p["networks"][name]["ipv4"])
        require(any(address in s and address not in (s.network_address, s.broadcast_address)
                    for s in subnets if s.version == 4), "IPV4_OUTSIDE_NETWORK")
        for subnet in net["IPAM"]["Config"]:
            ips.add(subnet.get("Gateway"))
            ips.update((subnet.get("AuxiliaryAddresses") or {}).values())
        result[name] = {"NetworkID": net["Id"], "ips": ips, "aliases": set()}
    # Network inspect lacks DNS aliases and stopped containers' reservations.
    for peer in network_peers(rt, own):
        collect_aliases(result, peer)
        endpoints = peer["NetworkSettings"]["Networks"]
        for network in result.keys() & endpoints.keys():
            endpoint = endpoints[network]
            allocation = endpoint.get("IPAMConfig") or {}
            addresses = result[network]["ips"]
            addresses.update((
                endpoint.get("IPAddress"),
                allocation.get("IPv4Address"),
            ))
    require_free_name(p["container"], result)
    return result


def summary(p):
    section = frame_spec.install_section(p["install"])
    ready = p["readiness"]
    return {"imageId": p["ci"]["imageId"], "container": p["container"], "networks": p["networks"],
            "binds": [public_pin(row, {k: row[k] for k in ("target", "mode", "sha256") if k in row}) for row in section["binds"]],
            "tmpfs": section["tmpfs"], "user": section["user"], "env": [row["name"] for row in section["env"]],
            "readiness": {key: ready[key] for key in ("port", "path", "acceptStatus", "jsonStatus", "attempts", "functionsPath")
                          if key in ready}, "tls": "tls" in ready}


def ownership(p, rt, stamp):
    candidate = rt.inspect(p["container"], missing=True)
    require(candidate and matches(SHA, candidate["Id"]) and candidate["Name"] == "/" + p["container"]
            and (candidate["Config"].get("Labels") or {}).get(LABEL) == stamp
            and candidate["Image"] == p["ci"]["imageId"], owner_error(p, candidate))
    return candidate


def observe(p, rt, *, resume=None, archive=None, verified_package=None):
    validate(p)
    parent = Path(p["journal"])
    require(not (parent / (p["module"] + ".lock")).exists(), "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
    history = []
    for claim in sorted(parent.glob("*/install-intent.json")):
        if claim.parent.name == resume or read(claim.parent, claim.name)["module"] != p["module"]:
            continue
        if (claim.parent / "parked.json").exists():
            history.append(digest(read(claim.parent, "parked.json")))
        elif not (claim.parent / "receipt.json").exists() or (claim.parent / "park-intent.json").exists():
            raise Held("INSTALL_CREATION_PENDING")
        elif rt.inspect(p["container"], missing=True) is None:
            raise Held("INSTALLED_SERVICE_MISSING")
    if resume:
        own = resume_owner(p, rt, resume)
    else:
        require(rt.inspect(p["container"], missing=True) is None, "SERVICE_EXISTS")
        own = None
    require(rt.inspect(p["install"]["failedName"], missing=True) is None, "CUSTODY_NAME_OCCUPIED")
    if verified_package is None:
        defaults = {}
        artifact = package(p, archive, image_defaults=defaults)
    else:
        artifact, defaults = verified_package
    live = network_inventory(p, rt, own)
    facts = {"imageId": p["ci"]["imageId"], "Config": defaults, "networks": live}
    section = p["install"]
    body, custody = approved_custody(p, facts, defaults, fresh="generation" in p and not resume)
    plan = {**public_output.run_fields(), "operation": "module-install", "module": p["module"], "profileSha256": public_output.binding("profile", p),
            "ci": public_ci(p["ci"]), "artifact": artifact, "review": summary(p),
            "preconditions": {"absent": [p["container"], section["failedName"]], "pending": False,
                              "bindingsFree": True, "bindCustody": custody,
                              "previousIsolations": history,
                              "networks": {n: {"NetworkID": ep["NetworkID"]} for n, ep in live.items()}},
            "requestSha256": public_output.binding("install.request", body)}
    return installation_plan(p, rt, plan, body, defaults, resume)


def plan(p, runtime=None, *, resume=None):
    try:
        rt = runtime or engine(p)
        if resume is not None:
            require(matches(SHA, resume), "PLAN_DIGEST_REQUIRED")
            root = Path(p["journal"]) / resume
            require((root / "install-intent.json").is_file() and not (root / "park-intent.json").exists()
                    and not (root / "install-return.json").exists()
                    and not (root / "failure.json").exists(), "INSTALL_RESUME_UNAVAILABLE")
        body, req, defaults = observe(p, rt, resume=resume)
        stamp = hashlib.sha256(frame_spec.canonical(body)).hexdigest()
        if resume:
            require(stamp == resume and read(root, "plan.json") == body, "PLAN_CHANGED")
            cid = resume_owner(p, rt, resume)
            req["Labels"][LABEL] = stamp
            doc = verify_resume(p, rt, root, body, req, defaults, cid)
            if (root / "receipt.json").exists():
                require(snapshot(doc) == read(root, "receipt.json")["frameSha256"], "INSTALL_RECEIPT_DRIFT")
        return {"status": "PLANNED", "planSha256": stamp, "plan": body}
    except Exception as exc:
        from .generation import transient
        if "generation" in p and transient(exc):
            return {"status": "RETRY", "reason": reason(exc)}
        return {"status": "HELD", "reason": reason(exc)}


# Linux Engine API 1.44 serializes omitted CREATE settings as typed Go zero
# values, and materializes a small set of daemon defaults. Keep these closed:
# an unknown field (even zero) requires review before we adopt its frame.
HOST_DEFAULTS = {
    **dict.fromkeys(("CpuShares Memory NanoCpus BlkioWeight CpuPeriod CpuQuota CpuRealtimePeriod "
                     "CpuRealtimeRuntime MemoryReservation MemorySwap KernelMemory KernelMemoryTCP "
                     "OomScoreAdj CpuCount CpuPercent IOMaximumIOps IOMaximumBandwidth").split(), (0,)),
    **dict.fromkeys("Privileged AutoRemove PublishAllPorts".split(), (False,)),
    **dict.fromkeys(("ContainerIDFile VolumeDriver Cgroup PidMode UTSMode UsernsMode Isolation CgroupParent "
                     "CpusetCpus CpusetMems").split(), ("",)),
    **dict.fromkeys(("Binds VolumesFrom CapAdd CapDrop Dns DnsOptions DnsSearch ExtraHosts Links "
                     "BlkioWeightDevice BlkioDeviceReadBps BlkioDeviceWriteBps BlkioDeviceReadIOps "
                     "BlkioDeviceWriteIOps Devices DeviceCgroupRules DeviceRequests Ulimits SecurityOpt").split(),
                    (None, [])),
    **dict.fromkeys("PortBindings StorageOpt Sysctls Annotations".split(), (None, {})),
    "MemorySwappiness": (None,), "PidsLimit": (None, 0), "OomKillDisable": (None, False),
    "Init": (None, False), "ConsoleSize": ([0, 0],), "IpcMode": ("", "private"),
    "Runtime": ("", "runc"), "CgroupnsMode": ("", "private"), "ShmSize": (64 << 20,),
    "LogConfig": ({"Type": "json-file", "Config": {}},),
    "MaskedPaths": (None, sorted(("/proc/acpi /proc/asound /proc/interrupts /proc/kcore /proc/keys "
                           "/proc/latency_stats /proc/sched_debug /proc/scsi /proc/timer_list "
                           "/proc/timer_stats /sys/devices/virtual/powercap /sys/firmware").split()),),
    "ReadonlyPaths": (None, sorted("/proc/bus /proc/fs /proc/irq /proc/sys /proc/sysrq-trigger".split())),
}


def compare_fields(actual, expected, defaults, code):
    """An explicit request wins. Only named Engine defaults may appear in addition."""
    for key in actual.keys() | expected.keys():
        if key in expected:
            require(key in actual and actual[key] == expected[key]
                    and type(actual[key]) is type(expected[key]), code)
        else:
            require(any(type(actual[key]) is type(value) and actual[key] == value
                        for value in defaults.get(key, ())), code)


def verify_frame(p, doc, req, defaults, networks, cid, *, parking=False):
    cfg = dict(doc["Config"])
    cfg.pop("MacAddress", None)
    expected = deepcopy({k: v for k, v in req.items() if k not in ("HostConfig", "NetworkingConfig")})
    merge_image(expected, defaults)
    names = {"/" + p["container"]}
    if parking:
        names.add("/" + p["install"]["failedName"])
    require(doc["Id"] == cid and doc["Name"] in names and doc["Image"] == req["Image"]
            and [doc["Path"], *doc["Args"]] == req["Entrypoint"] + req["Cmd"], "INSTALL_IDENTITY_CHANGED")
    if cfg.get("Env") is None:
        cfg["Env"] = []
    compare_fields(cfg, expected, {
        "Hostname": (cid[:12],), "Domainname": ("",), "WorkingDir": ("", "/"), "StopSignal": ("",),
        "Healthcheck": (None,), "StopTimeout": (None,), "Shell": (None, []), "OnBuild": (None, []),
        "Volumes": (None, {}), "ExposedPorts": (None, {}),
        **dict.fromkeys("AttachStdin AttachStdout AttachStderr Tty OpenStdin StdinOnce ArgsEscaped NetworkDisabled".split(),
                        (False,)),
    }, "INSTALL_CONFIG_CHANGED")
    host, want = dict(doc["HostConfig"]), dict(req["HostConfig"])
    if "SecurityOpt" in want:
        from .protections import verify
        host = verify(p["module"], want["Memory"], host)
    for field, empty in (("Mounts", []), ("GroupAdd", []), ("Tmpfs", {})):
        if host.get(field) is None:
            host[field] = empty
    for field in ("MaskedPaths", "ReadonlyPaths"):
        if isinstance(host.get(field), list):
            host[field] = sorted(host[field])
    compare_fields(host.pop("RestartPolicy"), want.pop("RestartPolicy"), {"MaximumRetryCount": (0,)},
                   "INSTALL_HOST_CONFIG_CHANGED")
    requested = sorted(want.pop("Mounts"), key=lambda m: m["Target"])
    observed = sorted(host.pop("Mounts"), key=lambda m: m["Target"])
    require(len(requested) == len(observed), "INSTALL_HOST_MOUNTS_CHANGED")
    for mount, binding in zip(observed, requested):
        compare_fields({"ReadOnly": False, **mount}, binding, {"BindOptions": (None, {})}, "INSTALL_HOST_MOUNTS_CHANGED")
    compare_fields(host, want, HOST_DEFAULTS, "INSTALL_HOST_CONFIG_CHANGED")
    realized = sorted(doc["Mounts"], key=lambda m: m["Destination"])
    require(len(requested) == len(realized), "INSTALL_MOUNTS_CHANGED")
    for mount, binding in zip(realized, requested):
        compare_fields(mount, {"Type": "bind", "Source": binding["Source"], "Destination": binding["Target"],
                               "RW": not binding["ReadOnly"]},
                       {"Mode": ("", "ro" if binding["ReadOnly"] else "rw"), "Propagation": ("rprivate",)},
                       "INSTALL_MOUNTS_CHANGED")
    ports = doc["NetworkSettings"].get("Ports") or {}
    require(ports.keys() <= (expected.get("ExposedPorts") or {}).keys()
            and all(value in (None, []) for value in ports.values()),
            "INSTALL_HOST_CONFIG_CHANGED")
    actual = doc["NetworkSettings"]["Networks"]
    require(req["NetworkingConfig"]["EndpointsConfig"].keys() == networks.keys() and
            (actual.keys() <= networks.keys() if parking else actual.keys() == networks.keys()), "NETWORK_SET_CHANGED")
    for name, ep in actual.items():
        binding = req["NetworkingConfig"]["EndpointsConfig"][name]
        expected_names = set(binding["Aliases"])
        dns_names = set(ep.get("DNSNames") or [])
        ip = binding["IPAMConfig"]["IPv4Address"]
        # These are Engine observations of the attachment. All requestable
        # endpoint settings below have an expected value from CREATE or a zero default.
        allocated = {"EndpointID", "Gateway", "IPPrefixLen", "IPv6Gateway", "GlobalIPv6Address",
                     "GlobalIPv6PrefixLen", "MacAddress"}
        require(ep.keys() <= allocated | {"NetworkID", "IPAddress", "Aliases", "DNSNames", "IPAMConfig",
                                          "Links", "DriverOpts", "GwPriority"}
                and ep["IPAMConfig"] == binding["IPAMConfig"]
                and set(ep.get("Aliases") or ()) in (expected_names, expected_names | {cid[:12]})
                and dns_names <= expected_names | {cid[:12], doc["Name"].lstrip("/")}
                and ep.get("IPAddress", "") in ("", ip)
                and not ep.get("Links") and not ep.get("DriverOpts") and not ep.get("GwPriority")
                and ep["NetworkID"] in ("", networks[name]["NetworkID"]), "ENDPOINT_DELTA")
        if doc["State"]["Running"]:
            require(ep["NetworkID"] == networks[name]["NetworkID"] and ep["IPAddress"] == ip,
                    "ENDPOINT_DELTA")


class GateFailure(Held):
    """Only a failed gate or readiness on an attested generation can initiate park."""
    def __init__(self, reason_code, generation):
        super().__init__(reason_code)
        self.generation = generation


def park_proof(doc):
    # Docker releases its live network allocations on exit. verify_frame checks
    # the remaining attachments against CREATE, including addresses and aliases.
    network = {k: v for k, v in doc["NetworkSettings"].items() if k not in
               ("Networks", "Ports", "SandboxID", "SandboxKey", "EndpointID", "MacAddress")}
    return {"cid": doc["Id"], "frameSha256": snapshot(doc),
            "epoch": {"startedAt": doc["State"]["StartedAt"], "restartCount": doc["RestartCount"]},
            "stableFrameSha256": public_output.observed_binding("install.stable-frame", doc, [doc["Image"], configuration(doc), doc["HostConfig"],
                                         canonical_mounts(doc), doc["Path"], doc["Args"], network])}


def same_stopped_run(doc, observed, approved):
    state = doc["State"]
    return (state["Running"] is False and state["Pid"] == 0 and (state["Status"] == "exited" or never_started(doc))
            and all(observed[k] == approved.get(k) for k in ("cid", "epoch", "stableFrameSha256")))


def finish(p, rt, root, req, defaults, networks, cid):
    def checked():
        doc = rt.inspect(cid)
        verify_frame(p, doc, req, defaults, networks, cid)
        return doc

    doc = checked()
    if "generation" in p:
        doc = start_install(p, rt, root, networks, cid, checked)
    elif never_started(doc):
        start_once(rt, root, cid)
        doc = checked()
    require(read(root, "start-intent.json") == {"cid": cid} and doc["State"]["Running"]
            and doc["State"]["Pid"] > 0 and doc["RestartCount"] == 0, "GATE_NOT_RUNNING")
    proof = park_proof(doc)
    generation = proof["frameSha256"]
    signal = {"cid": cid, "generation": generation}
    for name, value in gate_entries(p, signal, proof):
        confirm(root, name, value)

    def live():
        current = checked()
        require(snapshot(current) == generation and read(root, "generation.json") == signal, "GENERATION_CHANGED")
        return current

    from .generation import available, signal_state, transient
    # Ordinary installs use signal.json as their only dispatch witness. Still
    # validate extended witnesses if resuming a journal that already has them.
    extended = "generation" in p or (root / "signal-prepared.json").exists() or (root / "signal-sent.json").exists()
    if extended:
        unsent = signal_state(root, "signal", signal) == "UNSENT"
    else:
        unsent = not (root / "signal.json").exists()
        if not unsent:
            require(read(root, "signal.json") == signal, "SIGNAL_GENERATION_CHANGED")
    if unsent:
        try:
            for _ in range(p["readiness"]["attempts"]):
                if rt.process(live(), gated=True):
                    break
                rt.pause()
            else:
                raise GateFailure("GATE_NOT_PROVEN", generation)
            prepare_signal(p, rt, root, live, signal)
        except Exception as exc:
            if transient(exc):
                raise operation.SignalRetry(reason(exc)) from None
            raise
        operation.before_effect()
        record(root, "signal.json", signal)
        operation.before_effect()
        try:
            rt.signal(cid)
        except Exception as exc:
            record(root, "signal-failure.json", {"reason": reason(exc)})
        else:
            if extended:
                record(root, "signal-sent.json", signal)
    for _ in range(p["readiness"]["attempts"]):
        status = available(p, rt, live) if "generation" in p else ready_status(rt, live(), p["readiness"])
        if status:
            doc = live()
            if extended:
                confirm(root, "signal-sent.json", signal)
            installed_baseline(p, rt, root, doc, req, generation)
            return {"operation": "module-install", "status": "READY", "cid": cid, "imageId": req["Image"],
                    "frameSha256": generation, "planSha256": root.name, "readyHttp": status}
        rt.pause()
    if "generation" in p and not rt.process(live(), gated=True):
        # The signal was consumed. Keep observing the same process on retry.
        from .generation import Retry
        raise Retry("READINESS_NOT_UP")
    raise GateFailure("READINESS_NOT_UP", generation)


def install_claim(p, req, stamp):
    claim = {"module": p["module"], "requestSha256": public_output.binding("install.request", req), "planSha256": stamp}
    if "generation" in p:
        root = Path(p["journal"]) / stamp
        if not (root / "install-intent.json").exists() or read(root, "install-intent.json") != claim:
            claim["dispatch"] = "install-dispatch.json"
    return claim


def verify_creation(p, rt, root, body, req, defaults, cid, *, ready=None):
    require(read(root, "install-intent.json") == install_claim(p, req, root.name), "INSTALL_INTENT_CHANGED")
    doc = rt.inspect(cid)
    verify_frame(p, doc, req, defaults, body["preconditions"]["networks"], cid)
    if (root / "created.json").exists():
        require(read(root, "created.json") == {"cid": cid}, "CREATE_UNCERTAIN")
    else:
        require(never_started(doc) and not (root / "start-intent.json").exists(), "CREATE_UNCERTAIN")
    if ready is not None:
        require(ready_frame(p, doc, ready), "GENERATION_CHANGED")
    elif (root / "generation.json").exists() or (root / "signal.json").exists():
        binding = {"cid": cid, "generation": snapshot(doc)}
        require(read(root, "generation.json") == binding, "GENERATION_CHANGED")
        if (root / "signal.json").exists():
            require(read(root, "signal.json") == binding, "SIGNAL_GENERATION_CHANGED")
    return doc


def approved_create(p, root, body, defaults):
    """Reconstruct from the approved plan without requiring free names or reopening a writable bind."""
    image = p["ci"]["imageId"]
    nets = {name: {**net, "aliases": [], "ips": []} for name, net in body["preconditions"]["networks"].items()}
    req = approved_request(p, image, defaults, nets)
    require(public_output.binding("install.request", req) == body["requestSha256"], "INSTALL_REQUEST_CHANGED")
    req["Labels"][LABEL] = root.name
    require(read(root, "install-intent.json") == install_claim(p, req, root.name), "INSTALL_INTENT_CHANGED")
    return req


class InstallParkRuntime:
    """Check the very reads that park uses to decide stop, disconnect and rename."""
    def __init__(self, rt, check):
        self.runtime = rt
        self.check = check
        self.first = True
        self.stop = rt.stop
        self.disconnect = rt.disconnect
        self.rename = rt.rename

    def inspect(self, cid):
        doc = self.runtime.inspect(cid)
        self.check(doc, self.first)
        self.first = False
        return doc


RESTART_RECEIPTS = Path("/var/lib/ouf-platform/receipts")


def restart_custody(path):
    require(path.resolve() == path and path.stat().st_nlink == 1
            and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
                    for p in (path, *path.parents)), "RESTART_CUSTODY")


def restarted(root, doc, observed, original, rt, name, *, admitted=False):
    """Accept the exact restart witness or a still gated, interrupted start."""
    state = doc["State"]
    if (original["cid"] != doc["Id"] or observed["stableFrameSha256"] != original["stableFrameSha256"]
            or observed["epoch"]["restartCount"] != original["epoch"]["restartCount"]):
        return False
    path = RESTART_RECEIPTS/("restart-"+root.name+".json")
    if path.is_file() and not path.is_symlink():
        restart_custody(path)
        witness = read(path.parent, path.name)
        if witness.get("startedAt") == state["StartedAt"]:
            pid = witness.get("pid")
            return (witness == dict(cid=doc["Id"], planSha256=root.name, startedAt=state["StartedAt"], pid=pid)
                    and type(pid) is int and pid > 0
                    and (state["Pid"] == pid if state["Running"] else state["Pid"] == 0 and state["Status"] == "exited"))
    if admitted:
        return False  # A pending start may be parked, never used as READY.
    gate = RESTART_RECEIPTS/("gate-"+doc["Id"]+".state")
    if not state["Running"] or not gate.is_file() or gate.is_symlink():
        return False
    restart_custody(gate)
    intent = read(gate.parent, gate.name)
    previous = intent.get("previousStartedAt")
    profile = intent.get("profileSha256")
    launch = dict(imageId=doc["Image"], entrypoint=doc["Config"]["Entrypoint"], command=doc["Config"]["Cmd"])
    starting = dict(phase="starting", cid=doc["Id"], planSha256=root.name, containerName=name,
                    previousStartedAt=previous, profileSha256=profile, gateSha256=digest(launch))
    armed = dict(starting, phase="armed", startedAt=state["StartedAt"], pid=state["Pid"])
    return (matches(SHA, profile) and isinstance(previous, str) and previous and previous != state["StartedAt"]
            and intent in (starting, armed) and rt.process(doc, gated=True))


def isolate(p, rt, root, body, req, defaults, cid, *, failure=None):
    failed = p["install"]["failedName"]
    networks = body["preconditions"]["networks"]
    continuing = (root / "park-intent.json").exists()
    require(read(root, "created.json") == {"cid": cid}
            and read(root, "install-intent.json") == install_claim(p, req, root.name), "PARK_IDENTITY_CHANGED")
    doc = rt.inspect(cid)
    verify_frame(p, doc, req, defaults, networks, cid, parking=continuing)
    for name in (p["container"], failed):
        owner = rt.inspect(name, missing=True)
        require(owner is None or owner["Id"] == cid, "CUSTODY_NAME_OCCUPIED")
    observed = park_proof(doc)
    original = read(root, "gate-run.json") if (root/"gate-run.json").exists() else None
    changed = (failure is None and original and (root/"receipt.json").exists()
               and observed["epoch"] != original["epoch"])
    if continuing:
        claim = read(root, "park-intent.json")
        require(claim["cid"] == cid and (observed["frameSha256"] == claim["frameSha256"]
                or same_stopped_run(doc, observed, claim)),
                "PARK_GENERATION_CHANGED")
        # A stopped gate can no longer be inspected. Its verified epoch is
        # already pinned by the park intent, before any stop or disconnection.
        governed = changed and (claim.get("restartOf") == original["frameSha256"]
                                or restarted(root, doc, observed, original, rt, p["container"]))
    else:
        governed = changed and restarted(root, doc, observed, original, rt, p["container"])
        claim = observed
        if not never_started(doc):
            require(read(root, "start-intent.json") == {"cid": cid}, "GENERATION_CHANGED")
            if doc["State"]["Running"]:
                require(doc["State"]["Pid"] > 0 and doc["RestartCount"] == 0, "GENERATION_CHANGED")
            else:
                require(failure is None and ("generation" in p or (root / "signal.json").exists()
                        and (root / "gate-run.json").exists()), "GENERATION_CHANGED")
                claim = observed if governed else stopped_proof(root, doc, observed)
                require(same_stopped_run(doc, observed, claim), "GENERATION_CHANGED")
    binding = {"cid": cid, "generation": (original if governed else claim)["frameSha256"]}
    if failure is not None:
        require(not continuing and binding["generation"] == failure.generation, "GENERATION_CHANGED")
    if failure is not None or any((root / f).exists() for f in ("generation.json", "signal.json", "receipt.json")):
        require(read(root, "generation.json") == binding, "GENERATION_CHANGED")
    if (root / "signal.json").exists():
        require(read(root, "signal.json") == binding, "SIGNAL_GENERATION_CHANGED")
    if (root / "receipt.json").exists():
        require(read(root, "receipt.json")["frameSha256"] == binding["generation"], "GENERATION_CHANGED")
    if not continuing:
        if failure is not None:
            confirm(root, "failure.json", {"reason": reason(failure)})
        record(root, "park-intent.json", dict(claim, restartOf=binding["generation"]) if governed else claim)

    def check(current, first):
        verify_frame(p, current, req, defaults, networks, cid, parking=continuing or not first)
        proof = park_proof(current)
        if first:
            require(proof == observed and current["State"]["Running"] == doc["State"]["Running"]
                    and current["State"]["Status"] == doc["State"]["Status"], "PARK_GENERATION_CHANGED")
        else:
            require(same_stopped_run(current, proof, observed), "PARK_GENERATION_CHANGED")

    # Engine mutations address a CID and have no atomic generation precondition.
    park(InstallParkRuntime(rt, check), cid, failed, networks)
    result = {"status": "ROLLED_BACK", "cid": cid, "planSha256": root.name}
    confirm(root, "parked.json", result)
    return result


def apply(p, stamp, runtime=None):
    try:
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        validate(p)
        rt = runtime or engine(p)
        root = Path(p["journal"]) / stamp
        if (root / "plan.json").exists():
            saved = public_output.use_plan(read(root, "plan.json"))
            require(digest(saved) == stamp and saved["profileSha256"] == public_output.binding("profile", p), "PLAN_CHANGED")
            defaults = {}
            require(package(p, image_defaults=defaults) == saved["artifact"], "ARTIFACT_CHANGED")
            if (root / "receipt.json").exists():
                receipt = read(root, "receipt.json")
                if "previousWritablePaths" in p.get("generation", {}):
                    from .generation import verify_backup
                    verify_backup(root, saved)
                req = approved_create(p, root, saved, defaults)
                binding = {"cid": receipt["cid"], "generation": receipt["frameSha256"]}
                require(receipt["planSha256"] == stamp and receipt["cid"] == read(root, "created.json")["cid"]
                        and read(root, "generation.json") == read(root, "signal.json") == binding
                        and receipt["imageId"] == p["ci"]["imageId"] and receipt["status"] == "READY",
                        "INSTALL_RECEIPT_DRIFT")
                if not (root / "park-intent.json").exists():
                    verify_installed(p, rt, root, saved, req, defaults, receipt)
                return receipt
            if (root / "park-intent.json").exists() or (root / "failure.json").exists():
                raise Held("INSTALL_PARKED_OR_RETURNING")
        pending = (root / "install-intent.json").exists()
        with tempfile.TemporaryFile(dir=p["journal"]) as archive:
            body, req, defaults = observe(p, rt, resume=stamp if pending else None, archive=archive)
            require(digest(body) == stamp, "PLAN_CHANGED")
            req["Labels"][LABEL] = stamp
            claim = install_claim(p, req, stamp)
            if pending and "generation" not in p:
                cid = ordinary_owner(p, rt, root, claim)
            elif not pending:
                # The same immutable image is used if CREATE needs another dispatch.
                archive.seek(0)
                operation.before_effect()
                rt.load(archive, body["artifact"])
                frame_spec.check_image_volumes(rt.image_defaults(req["Image"]).get("Volumes"), p)
                current, _, _ = observe(p, rt, verified_package=(body["artifact"], defaults))
                require(current == body, "PLAN_CHANGED")
                root.mkdir(mode=0o700, exist_ok=True)
                sync_dir(root.parent)
                confirm(root, "plan.json", body)
            if "generation" in p:
                cid = create_install(p, rt, root, body, req, defaults, claim)
            elif not pending:
                operation.record(root, "install-intent.json", claim)
                cid = dispatch_create(p, rt, req)
            require(matches(SHA, cid), "CREATE_UNCERTAIN")
            verify_creation(p, rt, root, body, req, defaults, cid)
            confirm(root, "created.json", {"cid": cid})
        try:
            if "previousWritablePaths" in p.get("generation", {}) and (root/"install-migration.json").exists():
                from .generation import verify_backup
                verify_backup(root, body)
            result = finish(p, rt, root, req, defaults, body["preconditions"]["networks"], cid)
        except operation.SignalRetry as exc:
            return {"status": "RETRY", "reason": reason(exc), "planSha256": stamp}
        except GateFailure as exc:
            isolate(p, rt, root, body, req, defaults, cid, failure=exc)
            return {"status": "HELD", "reason": reason(exc), "rollback": "ROLLED_BACK", "planSha256": stamp}
        operation.stamp_event(result)
        record(root, "receipt.json", result)
        return result
    except Exception as exc:
        if "generation" in p:
            from .generation import transient
            if transient(exc):
                return {"status": "RETRY", "reason": reason(exc), "planSha256": stamp}
        return {"status": "HELD", "reason": reason(exc)}


def rollback(p, stamp, runtime=None):
    try:
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        rt = runtime or engine(p)
        root = Path(p["journal"]) / stamp
        require(not (root.parent / (p["module"] + ".lock")).exists(), "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
        require((root / "install-intent.json").is_file(), "NO_INSTALL_TO_RETURN")
        body = public_output.use_plan(read(root, "plan.json"))
        require(body["operation"] == "module-install" and digest(body) == stamp
                and body["profileSha256"] == public_output.binding("profile", p), "PLAN_CHANGED")
        if "generation" in p and (not (root / "created.json").exists()
                                  or read(root, "created.json")["cid"] is None):
            defaults = rt.image_defaults(p["ci"]["imageId"])
            req = approved_create(p, root, body, defaults)
            confirm(root, "install-return.json", {"planSha256": stamp})
            cid = create_install(p, rt, root, body, req, defaults, install_claim(p, req, stamp), returning=True)
            if cid is None:
                # The window pairs parked with the CREATE outcome. Null denotes
                # verified absence and must never be passed to an Engine method.
                result = dict(status="ROLLED_BACK", cid=None, planSha256=stamp)
                confirm(root, "parked.json", result)
                return result
        require((root / "created.json").exists(), "CREATE_UNCERTAIN")
        cid = read(root, "created.json")["cid"]
        require(matches(SHA, cid), "CREATE_UNCERTAIN")
        if (root / "parked.json").exists():
            return read(root, "parked.json")
        defaults = rt.image_defaults(p["ci"]["imageId"])
        req = approved_create(p, root, body, defaults)
        return isolate(p, rt, root, body, req, defaults, cid)
    except Exception as exc:
        from .generation import transient
        if "generation" in p and transient(exc):
            return {"status": "RETRY", "reason": reason(exc)}
        return {"status": "HELD", "reason": reason(exc)}


from .contract import validate_profile_options

_engine = engine
_plan = plan
_apply = apply
_rollback = rollback


def engine(profile):
    validate_profile_options(profile)
    return _engine(profile)


def plan(p, runtime=None, *, resume=None):
    try:
        validate_profile_options(p)
    except Held as exc:
        return {"status": "HELD", "reason": reason(exc)}
    with public_output.scope(p):
        return _plan(p, runtime, resume=resume)


def apply(p, stamp, runtime=None):
    try:
        validate_profile_options(p)
    except Held as exc:
        return {"status": "HELD", "reason": reason(exc)}
    with public_output.scope(p):
        return apply_install(p, stamp, runtime)


def rollback(p, stamp, runtime=None):
    try:
        validate_profile_options(p)
    except Held as exc:
        return {"status": "HELD", "reason": reason(exc)}
    with public_output.scope(p):
        return _rollback(p, stamp, runtime)


def public_pin(row, facts):
    if "sha256" not in facts:
        return facts
    # The private approval pin is checked against the open file by bind_facts.
    facts = dict(facts)
    facts["hmacSha256"] = public_output.fingerprint(["install.bind", row["target"]], facts.pop("sha256"))
    return facts


def approved_custody(profile, facts, defaults, *, fresh=False):
    body, custody = frame_spec.create_with_custody(profile, facts, EMPTY_LABEL, fresh=fresh)
    public_output.begin(profile, {}, defaults)
    binds = profile["install"].get("binds", [])
    return install_environment(profile, body), [public_pin(row, observed) for row, observed in zip(binds, custody, strict=True)]


def public_ci(ci):
    from .contract import CI_COORDINATES, structured_secret
    if not structured_secret(ci):
        return ci
    return {k: v for k, v in ci.items() if k in CI_COORDINATES or k == "artifactPrefix"}


def public_review(plan):
    # Keep the journaled plan intact for digest verification and resume.
    return {key: value for key, value in plan["review"].items() if key != "networks"}


def approved_request(p, image, defaults, networks):
    facts = {"imageId": image, "Config": defaults, "networks": networks}
    return install_environment(p, frame_spec.create_request(p, facts, EMPTY_LABEL))


def install_environment(p, request):
    if "generation" in p:
        from .generation import environment
        env = environment(p)
        require(not any(item.partition("=")[0] in env for item in request["Env"]), "AMBIGUOUS_ENV")
        request["Env"].extend(name + "=" + env[name] for name in sorted(env))
    return request


def installation_plan(p, rt, plan, request, defaults, resume):
    if "generation" in p:
        from .generation import plan_binding
        previous = [frame_spec.path(path) for path in p["generation"].get("previousWritablePaths", [])]
        shared = [m["Source"] for m in request["HostConfig"]["Mounts"] if not m.get("ReadOnly")
                  and ("previousWritablePaths" not in p["generation"] or not frame_spec.disjoint(frame_spec.path(m["Source"]), previous))]
        # An empty inventory is only meaningful for an initial generation.
        # approved_target verifies this bootstrap against the source instance.
        if not previous and not p["generation"].get("bootstrapSha256"):
            require(all(m.get("ReadOnly") for m in request["HostConfig"]["Mounts"]), "SEPARATE_WRITABLE_PATHS")
        require(not shared, "SEPARATE_WRITABLE_PATHS " + ", ".join(shared))
        if "flyway" in p["migration"]:
            from .contract import jar_name
            from pathlib import PurePosixPath
            jar = PurePosixPath("/app", jar_name(request["Cmd"]))
            require(not any(jar.is_relative_to(m["Target"]) for m in request["HostConfig"]["Mounts"]),
                    "FLYWAY_JAR_SHADOWED")
        started = resume and (Path(p["journal"]) / resume / "install-migration.json").is_file()
        plan["generation"] = plan_binding(p, rt, None, request, defaults,
                                          networks=plan["preconditions"]["networks"], started=started)
    return plan, request, defaults


def prepare_signal(p, rt, root, live, signal):
    if "generation" in p:
        from .generation import atomic_mcp, complete_dedicated, dispatch_once, review, transient
        plan = read(root, "plan.json")
        try:
            if "previousWritablePaths" in p["generation"]:
                from .generation import backup_empty
                if not (root / "install-migration.json").exists():
                    review(p, rt, None, live(), plan)
                backup_empty(p, root, plan)
            if not (root / "install-migration.json").exists():
                proof = review(p, rt, None, live(), plan)
                if proof["mode"] == "dedicated":
                    require(rt.process(live(), gated=True), "GATE_CHANGED")
                operation.before_effect()
                record(root, "install-migration.json", proof)
                if proof["mode"] == "dedicated" and not atomic_mcp(p):
                    operation.before_effect()
                    dispatch_once(rt.migrate, signal["cid"], p["migration"]["command"])
            proof = read(root, "install-migration.json")
            if p["migration"]["mode"] == "dedicated":
                complete_dedicated(p, rt, None, live, plan, proof)
            else:
                require(review(p, rt, None, live(), plan) == proof, "MIGRATION_INVENTORY_CHANGED")
            require(rt.process(live(), gated=True), "GATE_CHANGED")
        except Exception as exc:
            if isinstance(exc, operation.EffectDenied) or transient(exc):
                raise
            raise GateFailure(reason(exc), signal["generation"]) from None
    else:
        require(rt.process(live(), gated=True), "GATE_CHANGED")


def installed_baseline(p, rt, root, doc, req, generation):
    baseline(p, doc, predecessor_image=req["Image"])
    if "generation" in p:
        from .generation import transient, verify_final
        try:
            verify_final(p, rt, None, doc, read(root, "plan.json"), read(root, "install-migration.json"))
        except Exception as exc:
            if transient(exc):
                raise
            raise GateFailure(reason(exc), generation) from None


def ready_frame(p, doc, receipt):
    """The original frame, or an exact controller witness for this READY installation."""
    from . import history
    if not doc or doc["Id"] != receipt["cid"] or not doc["State"]["Running"]:
        return False
    if snapshot(doc) == receipt["frameSha256"]:
        return True
    stamp = receipt["planSha256"]
    if ("generation" not in p or not matches(SHA, stamp) or receipt.get("status") != "READY"
            or receipt.get("operation") != history.INSTALL or doc["Name"] != "/"+p["container"]
            or doc["Image"] != receipt["imageId"] or doc["Image"] != p["ci"]["imageId"]
            or (doc["Config"].get("Labels") or {}).get(LABEL) != stamp):
        return False
    root = Path(p["journal"])/stamp
    if history.return_started(root):
        return False
    plan = read(root, "plan.json")
    original = read(root, "gate-run.json")
    binding = dict(cid=doc["Id"], generation=receipt["frameSha256"])
    if (digest(plan) != stamp or plan["profileSha256"] != public_output.binding("profile", p)
            or read(root, "receipt.json") != receipt or read(root, "created.json") != {"cid":doc["Id"]}
            or read(root, "generation.json") != binding or read(root, "signal.json") != binding
            or original["frameSha256"] != receipt["frameSha256"]
            or original["epoch"]["startedAt"] == doc["State"]["StartedAt"]
            or not restarted(root, doc, park_proof(doc), original, None, p["container"], admitted=True)):
        return False
    history.install_materials(p, plan, stamp, doc["Id"], doc["Mounts"], doc["NetworkSettings"]["Networks"],
                              running=True)
    return True


def verify_installed(p, rt, root, saved, req, defaults, receipt):
    def checked():
        return verify_creation(p, rt, root, saved, req, defaults, receipt["cid"],
                               ready=receipt if "generation" in p else None)

    doc = checked()
    if "generation" in p:
        installed_baseline(p, rt, root, doc, req, snapshot(doc))
        from .generation import confirm_available
        confirm_available(p, rt, checked)


def apply_install(p, stamp, runtime):
    if "generation" not in p or not matches(SHA, stamp):
        return _apply(p, stamp, runtime)
    try:
        validate(p)
        root = Path(p["journal"]) / stamp
        if any((root / name).exists() for name in ("park-intent.json", "failure.json", "install-return.json")):
            return _rollback(p, stamp, runtime)
        rt = runtime or engine(p)
        if (root / "start-intent.json").exists() and not (root / "receipt.json").exists():
            cid = read(root, "created.json")["cid"]
            require(matches(SHA, cid), "CREATE_UNCERTAIN")
            if rt.inspect(cid)["State"]["Status"] == "exited":
                # isolate() verifies the CID, started epoch, frame and signal before parking.
                return _rollback(p, stamp, rt)
        return _apply(p, stamp, rt)
    except Exception as exc:
        from .generation import transient
        if "generation" in p and transient(exc):
            return {"status": "RETRY", "reason": reason(exc)}
        return {"status": "HELD", "reason": reason(exc)}


def owner_error(p, candidate):
    return "INSTALL_OWNER_CHANGED" if "generation" in p and candidate is not None else "CREATE_UNCERTAIN"


def resume_owner(p, rt, stamp):
    if "generation" in p and rt.inspect(p["container"], missing=True) is None:
        return None
    return ownership(p, rt, stamp)["Id"]


def verify_resume(p, rt, root, body, req, defaults, cid):
    if cid is not None:
        return verify_creation(p, rt, root, body, req, defaults, cid)
    require(not any((root / f).exists() for f in ("created.json", "start-intent.json", "receipt.json"))
            and read(root, "install-intent.json") == install_claim(p, req, root.name), "INSTALL_INTENT_CHANGED")


def ordinary_owner(p, rt, root, claim):
    require(read(root, "install-intent.json") == claim, "INSTALL_INTENT_CHANGED")
    return ownership(p, rt, root.name)["Id"]


def dispatch_create(p, rt, req):
    operation.before_effect()
    try:
        return rt.create(p["container"], req)
    except Exception:
        raise Held("CREATE_UNCERTAIN") from None


def create_install(p, rt, root, body, req, defaults, claim, *, returning=False):
    def observed():
        doc = operation.named_effect(rt, p["container"], LABEL, root.name, "INSTALL_OWNER_CHANGED")
        if doc is None:
            return None
        cid = ownership(p, rt, root.name)["Id"]
        require(cid == doc["Id"], "INSTALL_OWNER_CHANGED")
        verify_creation(p, rt, root, body, req, defaults, cid)
        return {"cid": cid}

    def create():
        return dispatch_create(p, rt, req)

    return operation.reconcile(root, "install", claim, observed, None if returning else create,
                               proof="created.json", attempts=p["readiness"]["attempts"], pause=rt.pause,
                               dispatch=claim.get("dispatch"))["cid"]


def start_once(rt, root, cid):
    require(not any((root / name).exists() for name in ("generation.json", "signal.json")), "GENERATION_CHANGED")
    confirm(root, "start-intent.json", {"cid": cid})
    operation.before_effect()
    rt.start(cid)


def start_install(p, rt, root, networks, cid, checked):
    from .generation import verify_empty

    def observed():
        doc = checked()
        if never_started(doc):
            return None
        require(doc["State"]["Running"] and doc["RestartCount"] == 0, "GATE_NOT_RUNNING")
        return {"cid": cid, "epoch": operation.epoch(doc)}

    def start():
        verify_empty(p, rt, None, read(root, "plan.json"), dict(checked(), NetworkSettings={"Networks": networks}))
        start_once(rt, root, cid)

    operation.reconcile(root, "start", {"cid": cid}, observed, start, proof="started.json",
                        attempts=p["readiness"]["attempts"], pause=rt.pause)
    return checked()


def gate_entries(p, signal, proof):
    entries = (("generation.json", signal), ("gate-run.json", proof))
    # Preserve the epoch first for a crash between the two journal writes.
    return reversed(entries) if "generation" in p else entries


def stopped_proof(root, doc, observed):
    if (root / "gate-run.json").exists():
        return read(root, "gate-run.json")
    # Our attested CID exited on its first start, before any gate observation.
    require(not (root / "generation.json").exists() and not (root / "signal.json").exists()
            and doc["RestartCount"] == 0 and doc["State"]["StartedAt"] not in
            ("", "0001-01-01T00:00:00Z") and doc["State"]["Status"] == "exited", "GENERATION_CHANGED")
    return observed


def network_peers(rt, own):
    for row in rt.api("GET", "/containers/json?all=1"):
        if row["Id"] != own:
            yield rt.inspect(row["Id"])


def check_aliases(rt, container, result, own=None):
    for doc in network_peers(rt, own):
        collect_aliases(result, doc)
    require_free_name(container, result)


def collect_aliases(result, doc):
    for name, ep in doc["NetworkSettings"]["Networks"].items():
        if name in result:
            aliases = result[name]["aliases"]
            aliases.update(ep.get("Aliases") or ())
            aliases.update(ep.get("DNSNames") or ())
            aliases.add(doc["Name"].lstrip("/"))


def require_free_name(container, result):
    require(all(container.lower() not in {a.lower() for a in net["aliases"]} for net in result.values()),
            "ALIAS_UNAVAILABLE")
