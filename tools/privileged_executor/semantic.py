"""Engine API 1.44, exact worker delta and a generation-bound release."""
import copy
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import time
from urllib.parse import quote

from gated_creation_plan import ENTRY
from gated_process_observation import GatedProcessObservation
from gateway_admin import connect, shared_endpoints
from semantic_dns_policy import MAX_ENDPOINT_ALIASES, profile_binding
from semantic_identity_v25 import semantic_configuration
from mandate import Held, canonical, hex64, need
from module_release.docker import Docker, supervised_gate
from module_release.frame import merge_image
from semantic_t2_install_books import ROW_DRIFT, row_environment, row_profile, row_projection

WORKER = "OUF_DISCOVERY_WORKER_ENABLED"
PROVIDER = "OUF_SCHEMA_GOV_ENABLED"


def configuration(request):
    return {k: v for k, v in request.items() if k not in ("HostConfig", "NetworkingConfig")}


def installation_dns(cfg):
    try:
        return profile_binding(cfg)
    except ValueError as error:
        raise Held(str(error)) from None


def original_networking(old):
    return {"EndpointsConfig": {
        name: {k: copy.deepcopy(ep[k]) for k in ("IPAMConfig", "Aliases", "DriverOpts", "Links")
               if ep.get(k) is not None}
        for name, ep in old["NetworkSettings"]["Networks"].items()
    }}


def backend_endpoint(old, profile):
    matches = [(name, ep) for name, ep in old["NetworkSettings"]["Networks"].items()
               if ep["NetworkID"] == profile["networkId"]]
    need(len(matches) == 1, "SEMANTIC_DNS_BACKEND_NETWORK")
    name, ep = matches[0]
    need(ep["IPAddress"] == (ep.get("IPAMConfig") or {}).get("IPv4Address") == profile["ipv4"],
         "SEMANTIC_DNS_BACKEND_IP")
    return name, ep


def check_compatibility(cfg, old, dns):
    # A generated CID can still be an upstream host. Inspect APISIX before
    # omitting it, including when Docker omits DNSNames in the 1.44 frame.
    alias, aliases = dns
    omitted = {old["Id"][:12], old["Id"]} - {a.lower() for a in [alias, *aliases]}
    if not omitted:
        return

    def uses_omitted_host(body):
        if isinstance(body, list):
            return any(uses_omitted_host(item) for item in body)
        if not isinstance(body, dict):
            return False
        nodes = body.get("nodes")
        if isinstance(nodes, dict):
            hosts = (address.partition(":")[0] for address in nodes)
        elif isinstance(nodes, list):
            hosts = (node.get("host", "") for node in nodes if isinstance(node, dict))
        else:
            hosts = ()
        return (any(isinstance(host, str) and host.removesuffix(".").lower() in omitted for host in hosts)
                or any(uses_omitted_host(value) for value in body.values()))

    with connect(cfg["gateway"]) as (admin, _):
        for kind in ("routes", "services", "upstreams", "plugin_configs", "global_rules"):
            need(not uses_omitted_host(admin.list_resources(kind)), "SEMANTIC_DNS_COMPATIBILITY_INCOMPLETE")


def prepare(old, profile, successor_image=None, image_config=None, *, worker_enabled=False, dns=None, review_batch=None, row_model=None, mirror=None, generation_profile=None):
    cfg, host = copy.deepcopy(old["Config"]), copy.deepcopy(old["HostConfig"])
    need(old["Image"] == profile["image"] and semantic_configuration(old) == profile["configurationSha256"]
         and old["Name"] == "/" + profile["containerName"], "BASELINE_DRIFT")
    env = cfg["Env"]
    keys = [v.split("=", 1)[0] for v in env]
    baseline = "true" if worker_enabled else "false"
    need(len(keys) == len(set(keys)) and WORKER+"="+baseline in env and PROVIDER+"=true" in env,
         "WORKER_BASELINE")
    need(cfg["Entrypoint"] in (ENTRY, supervised_gate.ENTRY) and cfg["Cmd"] == ["java", "-XX:MaxRAMPercentage=75", "-jar",
         "/app/application.jar"] and cfg["User"] == "10001:10001" and not host["AutoRemove"]
         and host["RestartPolicy"]["Name"] == "no" and not host["Privileged"], "GATED_BASELINE")
    expected = copy.deepcopy(old)
    if row_model is None and mirror is None:
        configure_environment(env, keys, review_batch, image_config if successor_image is not None else None)
    else:
        flags = row_profile({"semantic": {"rowModel": row_model, **({"ontopia": mirror} if mirror else {})}}, need, projection=True)
        need(worker_enabled and cfg["Image"] == old["Image"]
             and isinstance(successor_image, str) and successor_image.startswith("sha256:")
             and hex64(successor_image[7:]) and (successor_image == old["Image"]) == flags["enabled"], ROW_DRIFT)
        expected["Config"]["Image"] = successor_image
        if review_batch is not None:
            need(REVIEW_BATCH + "=" + str(review_batch).lower() in env, ROW_DRIFT)
        cfg["Env"], _ = row_environment(env, need, origin=old, mirror=mirror)
        expected["Config"]["Env"] = list(cfg["Env"])
    if successor_image is not None:
        # The request always carries the gate Entrypoint, so the daemon ignores the image's own.
        need(isinstance(image_config, dict), "IMAGE_CONFIG_REQUIRED")
        if row_model is not None:
            row_environment(image_config.get("Env") or [], need)
        merge_image(cfg, image_config)
        cfg["Image"] = successor_image
        profile = {**profile, "image": successor_image}
    if generation_profile is not None and successor_image is not None:
        from module_release import generation
        need(row_model is None and successor_image == generation_profile["ci"]["imageId"],
             "SEMANTIC_GENERATION_PROFILE")
        cfg = generation.project(generation_profile, {"Config": cfg})["Config"]
        if "resilience" in generation_profile:
            from module_release import resilience
            resilience.launch(generation_profile, cfg, host)
            # Only R3 can prove an inherited @file is a read-only bind of -D properties.
            # Keep its reference intact in CREATE and in the signed configuration.
            checked = []
            for item in cfg["Env"]:
                if item.startswith("JDK_JAVA_OPTIONS=@"):
                    from semantic_t2_install_books import check_row_channel
                    check_row_channel("JDK_JAVA_OPTIONS", item.partition("=")[2], old["Mounts"], need)
                else:
                    checked.append(item)
            resilience.check_launch(generation_profile, dict(cfg, Env=checked), image_config)
            expected["HostConfig"] = copy.deepcopy(host)
            expected["Path"], *expected["Args"] = cfg["Entrypoint"] + cfg["Cmd"]
        cfg["Labels"] = {**(cfg.get("Labels") or {}),
                         "ouf.semantic.bootstrap": generation_profile["generation"]["bootstrapSha256"]}
        # The retained process may have used governed SQL. Only the new
        # process may run Flyway, and only after the R3 signal.
        cfg["Env"] = ["SPRING_FLYWAY_ENABLED=true" if item == "SPRING_FLYWAY_ENABLED=false" else item
                      for item in cfg["Env"]]
    if row_model is not None:
        need(cfg == expected["Config"], ROW_DRIFT)
        expected_digest = semantic_configuration(row_projection(expected))
    expected["Config"] = copy.deepcopy(cfg)
    cfg.pop("MacAddress", None)
    if cfg["Hostname"] == old["Id"][:12]:
        cfg["Hostname"] = ""
    projected = row_model is not None or generation_profile is not None
    networking = original_networking(row_projection(old) if projected else old)
    endpoints = networking["EndpointsConfig"]
    for ep in old["NetworkSettings"]["Networks"].values():
        ipam = ep.get("IPAMConfig") or {}
        need(ep["IPAddress"] and ipam.get("IPv4Address") == ep["IPAddress"] and
             (not ep.get("GlobalIPv6Address") or ipam.get("IPv6Address") == ep["GlobalIPv6Address"]),
             "STATIC_ADDRESS_REQUIRED")
        need(not ep.get("GwPriority"), "ENGINE_API_FRAME")
    if dns is not None:
        alias, aliases = dns
        name, ep = backend_endpoint(old, profile)
        requested = requested_aliases(old, alias, aliases, row_model or generation_profile)
        retained = {a.lower() for a in requested} | {profile["containerName"].lower(), cfg["Hostname"].lower()}
        generated = {old["Id"], old["Id"][:12]}
        observed = {a.lower() for a in [*(ep.get("Aliases") or []), *(ep.get("DNSNames") or [])]}
        need(observed <= retained | generated, "SEMANTIC_DNS_COMPATIBILITY_INCOMPLETE")
        need(len(requested) <= MAX_ENDPOINT_ALIASES, "SEMANTIC_DNS_ALIASES_REQUIRED")
        endpoints[name].update(NetworkID=ep["NetworkID"], Aliases=requested)
        expected["NetworkSettings"]["Networks"][name].update(
            projected_aliases(ep, endpoints[name], old["Id"], old["Id"], profile["containerName"], cfg["Hostname"]))
    declared = {m["Target"]: (m["Type"], m.get("Source")) for m in host.get("Mounts") or []}
    for binding in host.get("Binds") or []:
        parts = binding.split(":")
        need(len(parts) in (2, 3), "EXPLICIT_MOUNT_REQUIRED")
        declared[parts[1]] = ("bind" if parts[0].startswith("/") else "volume", parts[0])
    need(endpoints and not host.get("VolumesFrom"), "EXPLICIT_BINDINGS_REQUIRED")
    need(set(cfg.get("Volumes") or {}) <= set(declared), "EXPLICIT_MOUNT_REQUIRED")
    for m in old["Mounts"]:
        src = m["Name"] if m["Type"] == "volume" else m["Source"]
        need(m["Type"] in ("volume", "bind") and declared.get(m["Destination"]) == (m["Type"], src),
             "EXPLICIT_MOUNT_REQUIRED")
    request = {**cfg, "HostConfig": host, "NetworkingConfig": networking}
    target = semantic_configuration(row_projection(expected) if projected else expected)
    if row_model is not None:
        need(target == expected_digest and target != profile["configurationSha256"], ROW_DRIFT)
    return request, {**profile, "configurationSha256": target}


def profile_template(old):
    # Retain only the creation-time fields consumed by the existing R3 hash.
    # The new CID is allocated after review. API 1.44 adds its short alias.
    nets = {}
    for name, ep in old["NetworkSettings"]["Networks"].items():
        nets[name] = {k: ep.get(k) for k in ("NetworkID", "IPAMConfig", "IPAddress", "GlobalIPv6Address",
                      "Links", "DriverOpts", "GwPriority", "Aliases", "DNSNames")}
    cfg = dict(old["Config"])
    cfg.pop("MacAddress", None)
    return {**{k: old[k] for k in ("Id", "HostConfig", "Mounts", "Path", "Args")},
            "Config": cfg, "NetworkSettings": {"Networks": nets}}


def allocated_profile(plan, cid):
    need(hex64(cid) and cid != plan["old"], "CREATE_CID_REQUIRED")
    expected = copy.deepcopy(plan["template"])
    need(expected["Id"] == plan["old"], "TEMPLATE_CID_DRIFT")
    expected["Id"] = cid
    cfg = expected["Config"] = configuration(plan["request"])
    if "semanticGeneration" in plan or cfg["Entrypoint"] == supervised_gate.ENTRY:
        expected["HostConfig"] = plan["request"]["HostConfig"]
        expected["Path"], *expected["Args"] = cfg["Entrypoint"] + cfg["Cmd"]
    cfg.pop("MacAddress", None)
    if cfg["Hostname"] == "":
        cfg["Hostname"] = cid[:12]
    for name, ep in expected["NetworkSettings"]["Networks"].items():
        requested = plan["request"]["NetworkingConfig"]["EndpointsConfig"][name]
        if "NetworkID" in requested:
            need(requested["NetworkID"] == ep["NetworkID"], "SEMANTIC_DNS_BACKEND_NETWORK")
            ep.update(projected_aliases(ep, requested, plan["old"], cid, plan["target"]["containerName"], cfg["Hostname"]))
            continue
        if plan["old"][:12] in (ep["Aliases"] or []):
            ep["Aliases"] = sorted(set(requested.get("Aliases") or ()) | {cid[:12]})
        if ep["DNSNames"]:
            names = set(ep["DNSNames"])
            if plan["old"][:12] not in (requested.get("Aliases") or []):
                names.discard(plan["old"][:12])
            ep["DNSNames"] = sorted(names | {cid[:12]})
    stamp = semantic_configuration(expected)
    if "rowModel" in plan:
        check_row_allocation(plan, expected)
    return {**plan["target"], "configurationSha256": stamp}


def projected_aliases(original, requested, old, cid, name, hostname):
    aliases = set(requested["Aliases"])
    # API 1.44 adds the current short CID to the inspect view of Aliases.
    if old[:12] in (original.get("Aliases") or []):
        aliases.add(cid[:12])
    # DNSNames is omitted in the API 1.44 view. When present, it is generated
    # from the requested aliases, service name, short CID and configured hostname.
    dns = original.get("DNSNames")
    if dns:
        dns = sorted(set(requested["Aliases"]) | {name, cid[:12]} | ({hostname} if hostname else set()))
    return {"Aliases": sorted(aliases), "DNSNames": dns}


def dns_scope(cfg, profile):
    engine = Docker(cfg["gateway"])
    gateway = engine.inspect(cfg["gateway"]["container"])
    networks = sorted(ep["NetworkID"] for ep in gateway["NetworkSettings"]["Networks"].values() if ep["NetworkID"])
    need(gateway["State"]["Running"] is True and profile["networkId"] in networks, "SEMANTIC_DNS_APISIX_SCOPE")
    return engine, {"cid": gateway["Id"], "networks": networks}


def dns_owners(cfg, profile, binding, *, scope=None, cid=None, frame=None, stable=True):
    engine, current = dns_scope(cfg, profile)
    need(scope is None or current == scope, "SEMANTIC_DNS_APISIX_SCOPE")
    owners = shared_endpoints(engine, current["cid"])
    need(dns_scope(cfg, profile)[1] == current, "SEMANTIC_DNS_APISIX_SCOPE")
    alias, aliases = binding
    matches = {a.lower(): owners.get(a.lower(), {}) for a in [alias, *aliases]}
    if cid is None:
        need(not any(matches.values()), "SEMANTIC_DNS_COLLISION")
    else:
        backend = profile["networkId"]
        backend_endpoint(frame, profile)
        expected = {ep["NetworkID"]: ep["IPAddress"] for ep in frame["NetworkSettings"]["Networks"].values()}
        for a, candidates in matches.items():
            need(set(candidates) <= {cid}, "SEMANTIC_DNS_COLLISION")
            endpoints = candidates.get(cid, {})
            if a == alias.lower():
                desired = {backend: profile["ipv4"]} if stable else {}
                need(endpoints == desired, "SEMANTIC_DNS_OWNER_DRIFT")
            else:
                need(backend in endpoints and all(ip and expected.get(net) == ip for net, ip in endpoints.items()),
                     "SEMANTIC_DNS_OWNER_DRIFT")
    return {"scope": current, "owners": matches}


def never_started(state):
    return (state["Status"] == "created" and state["Pid"] == 0 and state["Running"] is False
            and state["StartedAt"] == "0001-01-01T00:00:00Z")


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host_path)


class Engine:
    def __init__(self, path, *, guard=None):
        self.path, self.guard = path, guard

    def call(self, method, resource, body=None, *, absent=False):
        conn = UnixHTTP("localhost", timeout=45)
        conn.host_path = self.path
        try:
            payload = None if body is None else canonical(body)
            if method != "GET" and self.guard is not None:
                self.guard()
            conn.request(method, "/v1.44/" + resource, payload,
                         {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read(2**20+1)
            if absent and response.status == 404:
                return None
            need(200 <= response.status < 300 and len(raw) <= 2**20, "ENGINE_OPERATION_HELD")
            return json.loads(raw) if raw.strip() else None
        finally:
            conn.close()

    def inspect(self, name, absent=False):
        return self.call("GET", "containers/" + quote(name, safe="") + "/json", absent=absent)

    def detach(self, cid, name, networks):
        row = self.inspect(cid)
        need(row["Id"] == cid and set(row["NetworkSettings"]["Networks"]) == set(networks), "DETACH_FRAME")
        if row["State"]["Running"]:
            self.call("POST", f"containers/{cid}/stop?t=30")
        row = self.inspect(cid)
        need(row["State"]["Pid"] == 0 and not row["State"]["Running"], "STOP_UNPROVEN")
        for net in networks.values():
            self.call("POST", "networks/" + net + "/disconnect", {"Container": cid, "Force": False})
        need(self.inspect(cid)["NetworkSettings"]["Networks"] == {}, "DETACH_UNPROVEN")
        self.call("POST", f"containers/{cid}/rename?name=" + quote(name, safe=""))
        need(self.inspect(name)["Id"] == cid, "RENAME_UNPROVEN")
        return cid

    def create(self, name, request, image):
        need(self.inspect(name, True) is None and
             self.call("GET", "images/" + quote(request["Image"], safe="") + "/json")["Id"] == image,
             "CREATE_TARGET_DRIFT")
        result = self.call("POST", "containers/create?name=" + quote(name, safe=""), request)
        need(hex64(result["Id"]) and not result.get("Warnings"), "CREATE_RECEIPT_UNPROVEN")
        return result["Id"]

    def reconnect(self, cid, name, endpoints, networks):
        row = self.inspect(cid)
        need(row["Id"] == cid and not row["State"]["Running"] and not row["NetworkSettings"]["Networks"]
             and self.inspect(name, True) is None, "RETURN_CID_UNPROVEN")
        return self.reconnect_missing(cid, name, endpoints, networks, rename=True, missing=networks)

    def reconnect_missing(self, cid, name, endpoints, networks, *, rename, missing):
        if rename:
            need(self.inspect(name, True) is None, "RETURN_NAME_IN_USE")
            self.call("POST", f"containers/{cid}/rename?name=" + quote(name, safe=""))
        need(self.inspect(name)["Id"] == cid, "RETURN_CID_UNPROVEN")
        for network in missing:
            self.call("POST", "networks/" + networks[network] + "/connect",
                      {"Container": cid, "EndpointConfig": endpoints[network]})
        return cid

    def stopped_gate(self, cid, name, request, image):
        row = self.inspect(cid)
        cfg = dict(row["Config"])
        cfg.pop("MacAddress", None)
        if cfg["Hostname"] == cid[:12] and request["Hostname"] == "":
            cfg["Hostname"] = ""
        expected = configuration(request)
        need(row["Id"] == cid and row["Name"] == "/" + name and row["Image"] == image
             and row["State"]["Pid"] == 0 and not row["State"]["Running"] and cfg == expected
             and row["Config"]["Entrypoint"] in (ENTRY, supervised_gate.ENTRY), "STOPPED_GATE_FRAME_DRIFT")
        host = dict(row["HostConfig"])
        # API 1.44 represents the cgroup-v2 default as false until start.
        if host.get("OomKillDisable") is False and request["HostConfig"].get("OomKillDisable") is None:
            host["OomKillDisable"] = None
        need(host == request["HostConfig"], "STOPPED_HOST_FRAME_DRIFT")
        return row

    def start_gate(self, cid, name, request, image):
        self.stopped_gate(cid, name, request, image)
        return self.call("POST", f"containers/{cid}/start")

    def remove_stopped(self, cid, name, *, created=False):
        row = self.inspect(cid)
        need(hex64(cid) and row["Id"] == cid and row["Name"] == "/" + name
             and row["State"]["Status"] in ("created", "exited") and row["State"]["Pid"] == 0
             and row["State"]["Running"] is False, "REMOVE_CID_DRIFT")
        if created:
            need(never_started(row["State"]), "NEVER_STARTED_REQUIRED")
        self.call("DELETE", f"containers/{cid}")
        need(self.inspect(cid, True) is None and self.inspect(name, True) is None, "REMOVE_UNPROVEN")
        return cid

    def process(self, cid, profile, kind):
        row = self.inspect(cid)
        need(row["Id"] == cid and row["Name"] == "/" + profile["containerName"]
             and row["Image"] == profile["image"] and semantic_configuration(row) == profile["configurationSha256"]
             and row["State"]["Running"] and not row["State"]["Paused"] and not row["State"]["Restarting"],
             "SEMANTIC_FRAME_DRIFT")
        pid = row["State"]["Pid"]
        status = (Path("/proc") / str(pid) / "status").read_text()
        nspid, = [s for s in status.splitlines() if s.startswith("NSpid:")]
        need(nspid.split()[-1] == "1", "NAMESPACE_PID_ONE_REQUIRED")
        observed = observe_process(row["Config"], pid)
        need(observed["processKind"] == kind, "PROCESS_KIND_UNPROVEN")
        return {"cid": cid, "image": row["Image"], "startedAt": row["State"]["StartedAt"],
                **observed["generation"]}


def signal_once(engine, journal, cid, profile, generation, deadline=None, *, before_send=None):
    # Pin the kernel process before the last observation. Recording intent before
    # sending makes an interrupted system call non-repeatable, even on runner loss.
    fd = os.pidfd_open(generation["pid"])
    try:
        need(engine.process(cid, profile, "GATE_WAITING") == generation, "GATE_GENERATION_DRIFT")
        def send():
            if before_send is not None:
                before_send()
            if journal.guard is not None:
                journal.guard()
            need(deadline is None or time.monotonic() < deadline, "INGRESS_WINDOW_EXPIRED")
            signal.pidfd_send_signal(fd, signal.SIGUSR1)
            return {"sent": 1}
        return journal.effect("signal", generation, send)
    finally:
        os.close(fd)


REVIEW_BATCH = "OUF_SEM_REVIEW_BATCH_ENABLED"


def row_model(profile):
    return row_profile(profile, need)


def review_batch_enabled(profile):
    semantic = profile.get("semantic", {})
    row_model(profile)
    if "reviewBatch" not in semantic:
        return None
    batch = semantic["reviewBatch"]
    need(type(batch) is dict and batch.keys() == {"enabled"} and type(batch["enabled"]) is bool,
         "SEMANTIC_REVIEW_BATCH_PROFILE")
    return batch["enabled"]


def configure_environment(env, keys, review_batch, image_config):
    env[keys.index(WORKER)] = WORKER + "=true"
    flag = REVIEW_BATCH + ("=true" if review_batch else "=false")
    if REVIEW_BATCH in keys:
        env[keys.index(REVIEW_BATCH)] = flag
        return
    defaults = (image_config.get("Env") or []) if isinstance(image_config, dict) else []
    if review_batch is not None or any(entry.partition("=")[0] == REVIEW_BATCH for entry in defaults):
        # Put the explicit value in the request before Docker image defaults.
        env.append(flag)


def check_row_allocation(plan, expected):
    # The signed supervisor still verifies the full, receipt-specific R3 digest.
    projected = semantic_configuration(row_projection(expected))
    need(projected == plan["rowModel"]["targetSha256"] == plan["target"]["configurationSha256"], ROW_DRIFT)


def requested_aliases(old, alias, aliases, row_model):
    requested = [*aliases, alias]
    if row_model is not None:
        # A compatibility requirement on the retiring CID conflicts with an allocation-free delta.
        need(old["Id"][:12] not in {a.lower() for a in requested}, ROW_DRIFT)
    return requested


def observe_process(config, pid):
    """The kind of process, always with the generation of PID 1, the one that holds the admission."""
    if config["Entrypoint"] != supervised_gate.ENTRY:
        return GatedProcessObservation(config).observe(pid)
    observer = GatedProcessObservation({**config, "Entrypoint": ENTRY})
    observer.gate_args = [*supervised_gate.ENTRY, *config["Cmd"]]
    shell, root = observer.observe(pid), Path("/proc") / str(pid)
    if shell["processKind"] != "UNPROVEN" or supervised_gate.shell_state(root, supervised_gate.ENTRY, config["Cmd"]) != "admitted":
        return shell
    child = supervised_gate.application(root, observer.application_args)
    if child is None:  # Between two runs of the application.
        return shell
    java = observer.observe(int(child.name))
    need(java["generation"]["namespaceInode"] == shell["generation"]["namespaceInode"]
         and observer.observe(pid) == shell, "SUPERVISED_PROCESS_DRIFT")
    return {**java, "generation": shell["generation"]}
