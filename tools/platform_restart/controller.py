"""Plan and execute the ordered levels against a narrowly scoped Docker interface."""
from contextlib import ExitStack
from datetime import datetime, timezone
import http.client
import json
import multiprocessing
import os
from pathlib import Path
import socket
import ssl
import sys
import time
import uuid

from .docker import GateHeld
from . import identity
from .identity import messages
from .profile import Held, canonical, require, save, sha, supervised_gate, unique, wait_mount


def reconcile_publications(sources):
    """Exclusive A2 lock. Complete only a signed terminal edge, even with Docker stopped."""
    history = identity.history
    for source in sources:
        if source["source"] != "module-install":
            continue
        root = Path(source["executorRoot"])
        policy = identity.read(root / "profile.json")
        module = source["module"]
        if module not in policy.get("moduleReleases", {}):
            continue
        profile = identity.publication_profile(policy, module)
        state, journal = root / "state", Path(source["journalRoot"])
        require(profile["journal"] == str(journal), "MODULE_PROFILE_DRIFT")
        try:
            h = history.classify(state, journal, module, identity.read)
            candidate = history.unpublished(h)
            if not candidate or candidate[2] == "rollback":
                continue
            stamp, issuer, phase = candidate
            require(h.problems == [("ready-pointer", stamp, None)] and not h.warnings
                    and h.active == h.plans[stamp]["oldCid"], "MODULE_RELEASE_HEAD_DRIFT")
            for key, status in h.states.items():
                if key != stamp and status == history.SUCCESS and h.plans[key]["operation"] == history.RELEASE:
                    identity.check_publication(profile, h.plans[key], journal/key/"receipt.json",
                                               state, module, h.results[key]["successorCid"], {})
            plan, result = h.plans[stamp], h.results[stamp]
            identity.check_publication(profile, plan, journal/stamp/"receipt.json",
                                       state, module, result["successorCid"], {})
            pointer = state / ("module-" + module + ".ready")
            tip = dict(run=issuer, phase=phase, planSha256=stamp)
            history.prove_completion(h, state, tip, profile, policy.get("fingerprintKeyFile"))
            history.preview(state, h, module, state/issuer/(phase+".result"), result, pointer, tip)
            save(pointer, tip)
        except history.Held as error:
            raise Held(str(error)) from None
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Held("RELEASE_JOURNAL_UNVERIFIED") from None


def stamp():
    return datetime.now(timezone.utc).isoformat()


def persist(directory, filename, value):
    if value.get("mode") == "boot" and value.get("status") == "SUCCEEDED":
        # The unique success receipt is a checkpoint too. Publish whole bytes
        # under the platform lock, never an empty file left by process death.
        path = Path(directory) / filename
        require(not os.path.lexists(path), "BOOT_ALREADY_ATTEMPTED")
        save(path, value)
        return
    save(Path(directory) / filename, value, exclusive=True)


def receipt(directory, report):
    report["finishedAt"] = stamp()
    token = (uuid.UUID(report["bootId"]) if report["mode"] == "boot" and report["status"] == "SUCCEEDED"
             else uuid.uuid4())
    filename = f"{report['mode']}-{token.hex}.json"
    persist(directory, filename, report)
    return filename


class Boot:
    """One boot, possibly many processes, serialized by the CLI platform lock."""

    def __init__(self, controller, boot_id):
        self.directory = Path(controller.cfg["receipts"])
        self.binding = dict(bootId=boot_id, profileSha256=controller.profile_hash,
                            sourceSha256=controller.source_hash)
        self.active = False
        self.supervised = "recovery" in controller.cfg

    def paths(self):
        boot_id = self.binding["bootId"]
        require(isinstance(boot_id, str) and str(uuid.UUID(boot_id)) == boot_id, "BOOT_ID_INVALID")
        self.path = self.directory / f"boot-{boot_id}.marker"
        self.success = self.directory / f"boot-{uuid.UUID(boot_id).hex}.json"

    def confirmed(self):
        prior = json.loads(self.success.read_bytes(), object_pairs_hook=unique)
        expected = dict(self.binding, schema="ouf.platform-restart-receipt.v1",
                        status="SUCCEEDED", action="start", mode="boot")
        require(isinstance(prior, dict) and all(prior.get(k) == v for k, v in expected.items()),
                "BOOT_RECEIPT_CHANGED")
        return dict(prior, receipt=self.success.name)

    def complete(self):
        """Read only. A matching pair can rebuild lost guardian telemetry."""
        try:
            self.paths()
            saved = json.loads(self.path.read_bytes(), object_pairs_hook=unique)
            return saved == dict(self.binding, phase="complete") and bool(self.confirmed())
        except (FileNotFoundError, Held, ValueError):
            return False

    def begin(self):
        self.paths()
        if self.path.exists():
            saved = json.loads(self.path.read_bytes(), object_pairs_hook=unique)
            if self.supervised and saved == dict(self.binding, phase="complete"):
                self.confirmed()
                raise Held("BOOT_ALREADY_ATTEMPTED")
            phases = ("running", "deferred", "held") if self.supervised else ("running", "deferred")
            if self.supervised and saved == dict(self.binding, phase="stopped"):
                raise Held("STOP_REQUESTED")
            require(saved in [dict(self.binding, phase=p) for p in phases],
                    "BOOT_RECEIPT_CHANGED" if self.supervised else "BOOT_ALREADY_ATTEMPTED")
            if self.success.exists():
                # Interrupted after success but before the last two publications.
                prior = self.confirmed()
                self.active = True
                return prior
        else:
            require(not self.success.exists(), "BOOT_RECEIPT_CHANGED")
        save(self.path, dict(self.binding, phase="running"))
        self.active = True

    def finish(self, result, on_success):
        if not self.active:
            return
        phase = "held"
        if result["status"] == "SUCCEEDED":
            if on_success:
                on_success()
            phase = "complete"
        elif result.get("reason") == "STOP_REQUESTED":
            phase = "stopped"
        elif self.supervised:
            # Retry observation even for a refusal. A new process must prove
            # all identities, locks and the complete plan again before acting.
            result["deferred"] = True
            phase = "deferred"
        save(self.path, dict(self.binding, phase=phase))


def java_gate(gate):
    return gate["command"][0].rsplit("/", 1)[-1] == "java"


def tcp_ready(address, port, timeout):
    if address:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(timeout)
            try:
                return probe.connect_ex((address, port)) == 0
            except OSError:
                return False
    return False


def http_ready(probe, *, client=None):
    conn = None
    try:
        if "tls" in probe:
            tls = probe["tls"]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_verify_locations(cafile=tls["caFile"])
            if client:
                context.load_cert_chain(*client, password=b"")
            conn = http.client.HTTPSConnection(tls["serverName"], probe["port"],
                                               timeout=probe["timeoutSeconds"], context=context)
            with socket.create_connection((tls["address"], probe["port"]), timeout=probe["timeoutSeconds"]) as raw:
                conn.sock = context.wrap_socket(raw, server_hostname=tls["serverName"])
        else:
            conn = http.client.HTTPConnection(probe["address"], probe["port"], timeout=probe["timeoutSeconds"])
        conn.request("GET", probe["path"])
        response = conn.getresponse()
        if response.status not in probe["acceptStatus"]:
            return False
        if "jsonStatus" not in probe:
            return True
        body = response.read(65537)
        if len(body) > 65536:
            return False
        payload = json.loads(body, object_pairs_hook=unique)
        return isinstance(payload, dict) and payload.get("status") == probe["jsonStatus"]
    except (OSError, http.client.HTTPException, ValueError, RecursionError, Held):
        return False
    finally:
        if conn is not None:
            conn.close()


def probe_in_namespace(pid, probe):
    try:
        with (Path("/proc") / str(pid) / "ns/net").open("rb", buffering=0) as namespace:
            os.setns(namespace.fileno(), os.CLONE_NEWNET)
        up = http_ready(probe)
    except OSError:
        up = False
    raise SystemExit(0 if up else 1)


def application_ready(pid, probe, timeout):
    # Only the child enters the network namespace. Bound the entire HTTP exchange,
    # including a slow stream of response bytes, by the remaining monotonic budget.
    deadline = time.monotonic() + timeout
    child = multiprocessing.get_context("fork").Process(target=probe_in_namespace, args=(pid, probe))
    child.start()
    try:
        child.join(max(0, deadline - time.monotonic()))
        return child.exitcode == 0
    finally:
        if child.is_alive():
            child.kill()
        child.join()
        child.close()


class Controller:
    def __init__(self, cfg, profile_hash, docker, *, source_hash=None, clock=time.monotonic, sleep=time.sleep, tcp=tcp_ready):
        self.cfg = cfg
        self.installed = cfg
        self.profile_hash = profile_hash
        self.source_hash = source_hash
        self.docker = docker
        self.clock = clock
        self.sleep = sleep
        self.tcp = tcp
        self.members = {member["containerName"]: member for level in cfg["levels"]
                        for member in level["containers"]}

    def refresh_generation(self):
        if "recovery" in self.installed and "generation" in self.installed:
            self.cfg = identity.current_generation(self.installed)

    def resolve_gate(self, gate, name, target, context, resume):
        delays = iter(self.cfg.get("bootRetryDelaysSeconds", (0,)))
        while True:
            try:
                return identity.resolve(gate, name, target, self.docker, context, locked=True, resume=resume)
            except identity.OpenTransaction as error:
                delay = next(delays, None)
                if error.residue != "tls-read" or delay is None:
                    raise
                self.sleep(delay)

    def plan(self, action, *, recovering=None, private_opening=None):
        self.refresh_generation()
        if action == "start" and "ontopia" in self.cfg.get("recovery", {}):
            # A restarting JVM still needs the exact D-229 witness in identity.
            recovering = self.cfg["generation"]["roles"]["semantic"]
        self.gates = {}
        require(action in ("start", "stop"), "ACTION_INVALID")
        excluded = set(self.cfg["governedElsewhere"])
        names = self.members.keys() | excluded
        rows = self.docker.inventory(names)
        selected = {}
        reasons = []
        addresses = {}
        for row in rows:
            name = row["name"]
            if name in names:
                if name in selected:
                    reasons.append(["AMBIGUOUS_NAME", name])
                selected[name] = row
                if name in excluded:
                    if action == "stop" and row["running"]:
                        reasons.append(["GOVERNED_CONTAINER_RUNNING", name])
                else:
                    if row["status"] not in ("created", "exited", "running", "restarting"):
                        reasons.append(["UNSUPPORTED_STATE", name])
                    for net, ips in row["networks"].items():
                        for ip in ips.values():
                            if ip:
                                addresses.setdefault((net, ip), set()).add(name)
        if "generation" in self.cfg:
            g = self.cfg["generation"]
            if action == "start":
                for role, source in self.cfg.get("recovery", {}).get("waitSources", {}).items():
                    name = g.get("roles", {}).get(role)
                    if name in selected:
                        try:
                            cid, _, mounts, _ = self.docker.install_frame(g["active"][name])
                            require(cid == selected[name]["cid"], "GENERATION_CID_DRIFT")
                            wait_mount(role, source, mounts)
                        except (Held, OSError):
                            reasons.append(["WAIT_DIRECTORY_DRIFT", name])
            for name, cid in {**g["active"], **g["retained"]}.items():
                row = selected.get(name)
                if row and name in g["active"] and "recovery" in self.cfg:
                    if row["restartPolicy"]["name"] != "no" or row["status"] not in ("running", "exited"):
                        reasons.append(["UNSAFE_RESTART_TARGET", name])
                    if row.get("memory") != self.cfg["recovery"]["memoryBytes"][name]:
                        reasons.append(["MEMORY_LIMIT_DRIFT", name])
                if row and row["cid"] != cid:
                    reasons.append(["GENERATION_CID_DRIFT", name])
                if row and name in g["retained"] and (row["running"] or row["restarting"]
                                                       or row["restartPolicy"]["name"] != "no"
                                                       or name not in self.installed["generation"]["retained"]
                                                       and row["networks"]):
                    reasons.append(["RETAINED_WRITER_ENABLED", name])
        for name in names - selected.keys():
            reasons.append(["MISSING_CONTAINER", name])
        for row in rows:
            if row["name"] not in names and row["running"]:
                for net, ips in row["networks"].items():
                    for target in addresses.get((net, ips["live"]), ()):
                        reasons.append(["IPV4_CONFLICT", target, row["name"]])
        steps = []
        levels = list(enumerate(self.cfg["levels"], 1))
        for index, level in levels if action == "start" else reversed(levels):
            for member in level["containers"]:
                name = member["containerName"]
                target = selected.get(name)
                op = "missing" if target is None else action
                if target and target["running"] == (action == "start"):
                    op = "skip"
                step = dict(level=index, levelTimeoutSeconds=level["timeoutSeconds"], containerName=name,
                            exists=target is not None, readiness=member["readiness"], operation=op, observation=target)
                gate = member.get("gate", {})
                if gate and (action == "start" or "identity" in gate):
                    if "identity" in gate:
                        source = gate["identity"]
                        context = step["release"] = dict(owner=source.get("module", source["source"]))
                        if action == "start" and op == "skip" and name == recovering:
                            context["recovering"] = True
                        try:
                            resume = None
                            if action == "start" and op == "skip":
                                def resume(launch, generation):
                                    return self.owns_start(step, launch, generation)
                            if private_opening is not None and action == "start":
                                # Ephemeral A5 admission, never part of a boot profile or gate witness.
                                gate = dict(gate, privateOpening=private_opening)
                            gate = self.resolve_gate(gate, name, target, context, resume)
                        except Held as error:
                            if isinstance(error, identity.OpenTransaction):
                                context["residual"] = error.residue
                                context["message"] = str(error)
                            else:
                                detail = identity.ReleaseError("journal", context.get("planSha256"))
                                context["message"] = str(detail.describe(context["owner"]))
                            if isinstance(error, GateHeld):
                                context["gateReason"] = error.detail
                            reasons.append([error.code if isinstance(error, identity.ReleaseError) else str(error), name])
                            steps.append(step)
                            continue
                    self.gates[name] = gate
                    step["expectedImageId"] = gate["imageId"]
                    if action == "start":
                        step["gateOperation"] = "verify_and_signal" if op == "start" else "verify_application"
                steps.append(step)
        return dict(schema="ouf.platform-restart-plan.v1", profileSha256=self.profile_hash, action=action,
                    steps=steps, governedElsewhere={n: selected.get(n) for n in sorted(excluded)},
                    reasons=sorted(reasons, key=lambda r: (r[0] != "RELEASE_TRANSACTION_OPEN", r)))

    def observe(self, step, deadline):
        expected = step["observation"]
        row = self.docker.inspect(expected["cid"], deadline)
        require(row["name"] == step["containerName"] and row["cid"] == expected["cid"], "TARGET_CHANGED")
        require(row["status"] in ("created", "exited", "running", "restarting"), "UNSUPPORTED_STATE")
        require(self.clock() < deadline, "LEVEL_TIMEOUT")
        return row

    def ready(self, row, probe, deadline, stability):
        if not row["running"] or row["restarting"] or row["status"] != "running":
            stability.pop(row["cid"], None)
            return False
        if probe["type"] == "healthy":
            return row["health"] == "healthy"
        if probe["type"] == "tcp":
            address = row["networks"].get(probe["network"], {}).get("live")
            remaining = deadline - self.clock()
            return remaining > 0 and self.tcp(address, probe["port"], min(probe["timeoutSeconds"], remaining))
        # A continuous observation window for one Docker start generation.
        prior = stability.get(row["cid"])
        if prior is None or prior[0] != row["startedAt"]:
            stability[row["cid"]] = (row["startedAt"], self.clock())
        return self.clock() - stability[row["cid"]][1] >= probe["stableSeconds"]

    def allow_start(self):
        if "recovery" in self.cfg:
            from .recovery import stopping
            require(not stopping(self.cfg["receipts"]), "STOP_REQUESTED")

    def gate_intent(self, step, launch=None):
        name = step["containerName"]
        row = step["observation"]
        path = Path(self.cfg["receipts"]) / ("gate-" + row["cid"] + ".state")
        gate = sha(canonical(launch if launch is not None else self.gates[name]))
        # The inventory plan changes after start. Bind its stable approval and
        # launch instead of comparing the new running plan to the stopped one.
        binding = dict(cid=row["cid"], containerName=name, profileSha256=self.profile_hash,
                       planSha256=step.get("release", {}).get("planSha256", gate), gateSha256=gate)
        return path, binding

    def start_witness(self, path, binding, generation, gate):
        if not path.is_file() or path.is_symlink() or path.stat().st_nlink != 1:
            return None
        saved = json.loads(path.read_bytes(), object_pairs_hook=unique)
        if not isinstance(saved, dict):
            return None
        previous = saved.get("previousStartedAt")
        since, pid = generation
        intent = dict(binding, previousStartedAt=previous, phase="starting")
        armed = dict(intent, phase="armed", startedAt=since, pid=pid)
        known = [intent, armed]
        if "recovery" in self.cfg and supervised_gate.is_supervised(gate.get("entrypoint") or []):
            # The request may be lost before delivery. This supervisor only sets
            # a flag on USR1 and ignores it once admitted, so a repeat is harmless.
            # open_gate still sends it only to the same process, seen armed again.
            known.append(dict(armed, phase="uncertain"))
        if isinstance(previous, str) and previous and previous != since and saved in known:
            return previous
        return None

    def owns_start(self, step, launch, generation):
        return bool(self.start_witness(*self.gate_intent(step, launch), generation, launch))

    def arm_generation(self, step, operation, generation):
        path, binding = self.gate_intent(step)
        since, pid = generation
        previous = step["observation"]["startedAt"]
        if operation == "skip":
            previous = self.start_witness(path, binding, generation, self.gates[step["containerName"]])
            if not previous:
                raise GateHeld("GATE_START_NOT_OWNED")
        armed = dict(binding, previousStartedAt=previous, phase="armed", startedAt=since, pid=pid)
        save(path, armed)
        return path, armed

    def open_gate(self, step, member, operation, deadline, event):
        gate = self.gates[step["containerName"]]
        generation, state = self.docker.gate_state(step, gate, deadline)
        since, _ = generation
        previous = step["observation"]["startedAt"]
        if (operation == "skip") != (since == previous):
            raise GateHeld("GENERATION_CHANGED")
        if state in ("application", "restarting"):
            if operation != "skip":
                raise GateHeld("UNEXPECTED_GATE_RELEASE")
            event["gate"] = "already_open"
            return generation
        path, armed = self.arm_generation(step, operation, generation)
        while state == "arming":
            self.allow_start()
            remaining = deadline - self.clock()
            if remaining <= 0:
                raise GateHeld("HANDLER_NOT_ARMED")
            self.sleep(min(0.05, remaining))
            observed, state = self.docker.gate_state(step, gate, deadline)
            if observed != generation:
                raise GateHeld("GENERATION_CHANGED")
        if state != "armed":
            raise GateHeld("UNEXPECTED_GATE_RELEASE")
        if self.clock() >= deadline:
            raise GateHeld("GATE_VERIFICATION_TIMEOUT")
        cid = step["observation"]["cid"]
        if "recovery" in self.cfg and member["gate"].get("identity", {}).get("source") == "module-install":
            stamp = step["release"]["planSha256"]
            save(Path(self.cfg["receipts"])/("restart-"+stamp+".json"),
                 dict(cid=cid, planSha256=stamp, startedAt=since, pid=generation[1]))
        if operation == "skip" and self.docker.gate_state(step, gate, deadline) != (generation, "armed"):
            raise GateHeld("GENERATION_CHANGED")
        self.allow_start()
        event["gate"] = "signal_unconfirmed"
        try:
            self.signal_gate(step, generation, deadline, event)
        except Held:
            save(path, dict(armed, phase="uncertain"))
            raise GateHeld("SIGNAL_UNCONFIRMED") from None
        save(path, dict(armed, phase="sent"))
        event["gate"] = "signal_issued"
        return generation

    def signal_gate(self, step, generation, deadline, event):
        self.docker.command("kill", "--signal=USR1", step["observation"]["cid"], deadline=deadline)

    def gated_ready(self, step, member, generation, deadline):
        require(self.clock() < deadline, "READINESS_NOT_UP")
        try:
            observed, state = self.docker.gate_state(step, self.gates[step["containerName"]], deadline)
        except GateHeld as error:
            if self.clock() >= deadline or error.detail in {
                "RUNNING_GENERATION_UNVERIFIED", "PID1_COMMAND_MISMATCH", "PROCESS_UNAVAILABLE"
            }:
                return False
            raise
        if observed != generation:
            raise GateHeld("GENERATION_CHANGED")
        remaining = deadline - self.clock()
        probe = member["readiness"]
        if state != "application" or remaining <= 0:
            return False
        if not application_ready(generation[1], probe, min(remaining, probe["timeoutSeconds"])):
            return False
        require(self.clock() < deadline, "READINESS_NOT_UP")
        try:
            confirmed = self.docker.gate_state(step, self.gates[step["containerName"]], deadline)
        except GateHeld:
            require(self.clock() < deadline, "READINESS_NOT_UP")
            raise
        if confirmed != (generation, "application"):
            raise GateHeld("GENERATION_CHANGED")
        require(self.clock() < deadline, "READINESS_NOT_UP")
        return True

    def check_gate_deadlines(self, deadlines, report):
        for name, limit in deadlines.items():
            if self.clock() >= limit:
                report["container"] = name
                raise Held("READINESS_NOT_UP")

    def change(self, action, step, deadline):
        self.docker.change(action, step["observation"]["cid"], deadline)

    def level(self, action, steps, report, generations, gate_deadlines):
        number = steps[0]["level"]
        deadline = self.clock() + self.cfg["levels"][number - 1]["timeoutSeconds"]
        stability = {}
        for step in steps:
            self.check_gate_deadlines(gate_deadlines, report)
            name = step["containerName"]
            report["container"] = name
            row = self.observe(step, deadline)
            # Health can progress between barriers. The authorized identity,
            # generation and requested lifecycle transition must still match.
            require(all(row[k] == step["observation"][k] for k in
                        ("startedAt", "running", "status", "restartPolicy", "networks")), "TARGET_CHANGED")
            operation = "skip" if row["running"] == (action == "start") else action
            event = dict(at=stamp(), container=name, level=number, operation=operation, outcome="pending")
            report["events"].append(event)
            member = self.members[name]
            if action == "start" and "gate" in member:
                if row["status"] == "created":
                    raise GateHeld("FIRST_START_REQUIRES_UPGRADE_OWNER")
                if name in generations:
                    if operation != "skip" or row["startedAt"] != generations[name][0]:
                        raise GateHeld("GENERATION_CHANGED")
                else:
                    gate_deadlines.setdefault(name, min(deadline, self.clock() + member["readiness"]["budgetSeconds"]))
            if operation != "skip":
                try:
                    if action == "stop" or "generation" in self.cfg:
                        for excluded in report["plan"]["governedElsewhere"].values():
                            if action == "start" and excluded["name"] not in self.cfg["generation"]["retained"]:
                                continue
                            peer = self.docker.inspect(excluded["cid"], deadline)
                            require(peer["name"] == excluded["name"], "GOVERNED_CONTAINER_CHANGED")
                            require(not peer["running"] and not peer["restarting"], "GOVERNED_CONTAINER_RUNNING")
                            if "generation" in self.cfg:
                                require(peer["restartPolicy"]["name"] == "no", "RETAINED_WRITER_ENABLED")
                    if action == "start":
                        self.allow_start()
                        if "gate" in member:
                            path, binding = self.gate_intent(step)
                            save(path, dict(binding, phase="starting", previousStartedAt=row["startedAt"]))
                            self.allow_start()
                    self.change(action, step, gate_deadlines.get(name, deadline))
                except Held as error:
                    event.update(outcome="unconfirmed", reason=str(error))
                    raise
            event["outcome"] = "issued" if operation != "skip" else "skipped"
            if name in gate_deadlines and name not in generations:
                generations[name] = self.open_gate(step, member, operation, gate_deadlines[name], event)
            if action == "stop":
                require(not self.observe(step, deadline)["running"], "STOP_UNCONFIRMED")
                event["outcome"] = "stopped" if operation != "skip" else "skipped"
        if action == "stop":
            return
        while True:
            self.allow_start()
            waiting = []
            for step in steps:
                self.check_gate_deadlines(gate_deadlines, report)
                name = step["containerName"]
                report["container"] = name
                member = self.members[name]
                if name in generations:
                    limit = gate_deadlines.get(name, deadline)
                    # The log is no proof: after a power cut it can be unreadable. A Java service answers UP
                    # only when its startup is complete, because Spring's readinessState is part of the probe.
                    ready = self.gated_ready(step, member, generations[name], limit)
                    if ready and name in gate_deadlines:
                        del gate_deadlines[name]
                        report["events"].append(dict(at=stamp(), level=number, container=name, operation="readiness",
                                                     pid1=self.gates[name]["command"][0], outcome="UP"))
                    else:
                        require(self.clock() < limit, "READINESS_NOT_UP")
                else:
                    row = self.observe(step, deadline)
                    if "recovery" in self.cfg and row["status"] == "exited":
                        raise Held("APPLICATION_EXITED")
                    ready = self.ready(row, member["readiness"], deadline, stability)
                if not ready:
                    waiting.append(name)
            if not waiting and self.clock() < deadline:
                return
            report["container"] = waiting[0] if waiting else steps[-1]["containerName"]
            remaining = min([deadline, *gate_deadlines.values()]) - self.clock()
            if remaining > 0:
                self.sleep(min(0.25, remaining))
            for name in waiting:
                if name in generations and self.clock() >= gate_deadlines.get(name, deadline):
                    report["container"] = name
                    raise Held("READINESS_NOT_UP")
            require(self.clock() < deadline, "READINESS_TIMEOUT")

    def execute(self, plan, report, boot):
        action = plan["action"]
        levels = list(dict.fromkeys(s["level"] for s in plan["steps"]))
        for number in levels:
            steps = [s for s in plan["steps"] if s["level"] == number]
            report["level"] = number
            if (action == "start" and not report.get("recovery") and "ontopia" in self.cfg.get("recovery", {})
                    and any(s["containerName"] == self.cfg["generation"]["roles"]["semantic"] for s in steps)):
                from . import mirror
                require(len(steps) == 1, "GENERATION_ORDER")
                if mirror.ordered(self, steps[0], report):
                    report["events"].append(dict(at=stamp(), level=number, outcome="verified"))
                    continue
            delays = self.cfg["bootRetryDelaysSeconds"] if boot else []
            generations = {}
            gate_deadlines = {}
            for attempt in range(len(delays) + 1):
                if action == "start":
                    self.allow_start()
                try:
                    if attempt:
                        self.check_gate_deadlines(gate_deadlines, report)
                        current = self.plan(action)
                        require(not current["reasons"], "RETRY_PLAN_DENIED")
                        for old, new in zip(plan["steps"], current["steps"], strict=True):
                            require(old["observation"]["cid"] == new["observation"]["cid"], "TARGET_CHANGED")
                        steps = [s for s in current["steps"] if s["level"] == number]
                    self.level(action, steps, report, generations, gate_deadlines)
                except Held as error:
                    report["events"].append(dict(at=stamp(), level=number, attempt=attempt + 1,
                                                 container=report["container"], reason=str(error)))
                    if str(error) not in {
                        "READINESS_TIMEOUT", "LEVEL_TIMEOUT", "DOCKER_TIMEOUT", "DOCKER_COMMAND_FAILED"
                    }:
                        raise
                    self.check_gate_deadlines(gate_deadlines, report)
                    if attempt == len(delays):
                        raise
                    delay = delays[attempt]
                    if gate_deadlines:
                        delay = min(delay, min(gate_deadlines.values()) - self.clock())
                    if "recovery" in self.cfg:
                        until = self.clock() + delay
                        while self.clock() < until:
                            self.allow_start()
                            self.sleep(max(0, min(0.25, until-self.clock())))
                    else:
                        self.sleep(max(0, delay))
                else:
                    report["events"].append(dict(at=stamp(), level=number, outcome="verified"))
                    break

    def run(self, mode, action, requested=None, boot_id=None, *, on_boot_success=None):
        boot = Boot(self, boot_id) if mode == "boot" else None
        # Level retries already consume the configured readiness budget. Only
        # contention on the executor lock merits another complete attempt.
        delays = self.cfg["bootRetryDelaysSeconds"]
        for index in range(len(delays)+1):
            result = self._attempt(mode, action, requested, boot, index > 0)
            if result["status"] != "RETRY":
                break
            if index == len(delays):
                result.update(status="HELD")
                incident(self.cfg["incidents"], result)
                result["receipt"] = receipt(self.cfg["receipts"], result)
                break
            until = self.clock() + delays[index]
            while self.clock() < until:
                if "recovery" in self.cfg:
                    from .recovery import stopping
                    if stopping(self.cfg["receipts"]):
                        break
                self.sleep(max(0, min(.25, until-self.clock())))
        if boot:
            boot.finish(result, on_boot_success)
        return result

    def _attempt(self, mode, action, requested, boot, retry):
        require(mode in ("boot", "plan", "apply"), "MODE_INVALID")
        is_boot = mode == "boot"
        require(not is_boot or action == "start", "BOOT_START_ONLY")
        report = dict(schema="ouf.platform-restart-receipt.v1", mode=mode, action=action,
                      profileSha256=self.profile_hash, sourceSha256=self.source_hash, startedAt=stamp(), status="HELD", events=[],
                      level=None, container=None)
        locks = ExitStack()
        try:
            if is_boot:
                report["bootId"] = boot.binding["bootId"]
                if not retry:
                    prior = boot.begin()
                    if prior:
                        self.allow_start()
                        return prior
            sources = [m["gate"]["identity"] for m in self.members.values() if "identity" in m.get("gate", {})]
            reconcile = is_boot and "recovery" in self.cfg and "generation" in self.cfg
            exclusive = reconcile or action == "start" and mode != "plan" and "ontopia" in self.cfg.get("recovery", {})

            def acquire():
                if mode == "plan" and action == "start" and "recovery" in self.cfg:
                    # A completed stop still permits --prova. An active stop takes priority.
                    from .recovery import outstanding
                    require(not any(outstanding(self.cfg["receipts"])), "STOP_REQUESTED")
                elif action == "start" and mode != "plan":
                    self.allow_start()
                locks.enter_context(identity.release_locks(sources, exclusive=exclusive))

            try:
                # Site precedes A2 for the guardian, MCP and cold copies alike.
                identity.reserve(acquire, wait=not is_boot, clock=self.clock, sleep=self.sleep)
                if reconcile:
                    reconcile_publications(sources)
            except identity.OpenTransaction as error:
                report.update(owners=sorted({s.get("module", s["source"]) for s in sources}),
                              residual=error.residue)
                report["message"] = str(error.describe(", ".join(report["owners"])))
                raise
            if action == "start" and "recovery" in self.cfg:
                from .recovery import check_memory
                check_memory(self.cfg["recovery"])
            plan = self.plan(action)
            report["plan"] = plan
            digest = sha(canonical(plan))
            report["planSha256"] = digest
            if is_boot:
                report["planReceipt"] = receipt(self.cfg["receipts"], {
                    **report, "mode": "boot-plan", "status": "HELD" if plan["reasons"] else "PLAN_READY"})
            if plan["reasons"]:
                reason, name, *_ = plan["reasons"][0]
                report["container"] = name
                report["level"] = next((s["level"] for s in plan["steps"] if s["containerName"] == name), None)
                for step in plan["steps"]:
                    if step["containerName"] == name and "message" in step.get("release", {}):
                        release = step["release"]
                        report.update({k:release[k] for k in ("message", "residual", "gateReason") if k in release})
                raise Held(reason)
            if mode != "plan":
                if is_boot:
                    requested = digest
                    require(sha(canonical(self.plan(action))) == requested, "PLAN_CHANGED")
                require(digest == requested, "PLAN_CHANGED")
                self.execute(plan, report, is_boot)
                if action == "start":
                    self.allow_start()
            report["status"] = "PLAN_READY" if mode == "plan" else "SUCCEEDED"
        except Held as error:
            report["reason"] = error.code if isinstance(error, identity.ReleaseError) else str(error)
            if isinstance(error, identity.OpenTransaction):
                report["residual"] = error.residue
            if isinstance(error, GateHeld):
                report["gateReason"] = error.detail
            # journal_error keeps only our own frame and a safe file name.
            report.update({k:v for k,v in vars(error).items() if k in ("refused", "missing")})
        except (ValueError, OSError):
            report["reason"] = "OBSERVATION_OR_IO_FAILED"
        finally:
            locks.close()
        if report["container"]:
            for role, name in self.cfg.get("generation", {}).get("roles", {}).items():
                if name == report["container"]:
                    report["role"] = role
                    break
        if is_boot and "generation" in self.cfg and report.get("residual") == "executor-lock":
            report["status"] = "RETRY"
        elif is_boot and report.get("reason") not in (None, "BOOT_ALREADY_ATTEMPTED", "STOP_REQUESTED"):
            incident(self.cfg["incidents"], report)
        filename = receipt(self.cfg["receipts"], report)
        public = {**report, "receipt": filename}
        if "reason" in report:
            public.setdefault("message", messages.describe(report.get("gateReason", report["reason"])))
        return public


def incident(directory, report):
    entry = dict(schema="ouf.platform-restart-incident.v1", code="PLATFORM_BOOT_START_FAILED",
                 at=stamp(), level=report["level"], container=report["container"], reason=report["reason"])
    entry.update({k:report[k] for k in ("role", "gateReason", "residual") if k in report})
    if "message" in report:
        entry["message"] = report["message"]
    public = dict(entry)
    public.setdefault("message", messages.describe(report.get("gateReason", report["reason"])))
    print("<3>" + canonical(public).decode(), file=sys.stderr, flush=True)
    persist(directory, f"incident-{uuid.uuid4().hex}.json", entry)
