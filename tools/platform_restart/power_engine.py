"""Turn the selected Docker inventory into static platform_restart levels."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import stat
import subprocess
import time

from ..module_release import messages
from . import controller, identity
from .docker import Docker, GateHeld
from .profile import HEX, Held, canonical, name, require, safe_path, sha, validate_gate

# Deliberately omit Env, labels, mount options, health logs and MAC addresses.
DETAIL = (
    '[{{json .Id}},{{json .Name}},{{json .State.StartedAt}},{{json .State.Status}},'
    '{{json .State.Pid}},{{json .State.ExitCode}},{{json .State.OOMKilled}},'
    '{{json .HostConfig.AutoRemove}},{{json .HostConfig.Runtime}},{{json .Image}},'
    '{{json .Config.Entrypoint}},{{json .Config.Cmd}},{{json .Path}}]'
    '{{range .Mounts}}{{println}}["mount",{{json .Type}},{{json .Source}},'
    '{{json .Destination}},{{json .RW}}]{{end}}'
)


class InventoryDocker(Docker):
    def postgres_ready(self, cid, port, deadline):
        require(HEX.fullmatch(cid), "INVALID_CID")
        try:
            self._command(("exec", cid, "pg_isready", "-q", "-h", "127.0.0.1", "-p", str(port),
                           "-t", "2"), min(deadline, time.monotonic()+5), stderr=subprocess.DEVNULL)
            return True
        except Held as exc:
            if str(exc) not in ("DOCKER_COMMAND_FAILED", "DOCKER_TIMEOUT"):
                raise
            return False

    def command(self, *args, deadline=None):
        # Retry observations, never blindly repeat a mutation.
        for delay in (1, 2, None):
            try:
                return super().command(*args, deadline=deadline)
            except Held as exc:
                if (args[0] not in ("inspect", "ps") or delay is None
                        or str(exc) not in ("DOCKER_TIMEOUT", "DOCKER_COMMAND_FAILED")
                        or deadline and time.monotonic() + delay >= deadline):
                    raise
                time.sleep(delay)

    def inspect(self, cid, deadline=None):
        row = super().inspect(cid, deadline)
        lines = self.command("inspect", "--type", "container", "--format", DETAIL, cid,
                             deadline=deadline).splitlines()
        header, *items = map(json.loads, lines)
        found, label, since, status, pid, code, oom, remove, runtime, image, entry, cmd, path = header
        require((found, label, since, status) == (cid, "/" + row["name"], row["startedAt"], row["status"]),
                "Stato cambiato durante la lettura")
        mounts = sorted(v[1:] for v in items if v[0] == "mount")
        row.update(pid=pid, exitCode=code, oom=oom, remove=remove, runtime=runtime, image=image,
                   entry=entry, cmd=cmd, path=path, mounts=mounts)
        return row


def role(row, cfg):
    label = row["name"]
    name(label)
    require(not re.search("retained|retired|prev|before", label, re.I), f"Copia storica esclusa {label}")
    if row["runtime"] == "ouf-semantic-admitted-v2":
        return -1, None
    matches = [(i, rule) for i, rule in enumerate(cfg["roles"])
               if re.fullmatch(cfg["prefix"] + "(?:" + rule[0] + ")", label)]
    require(len(matches) == 1, f"Ruolo sconosciuto o ambiguo per {label}, verificare la configurazione")
    return matches[0]


def member(row, rule, budget):
    _, kind, port, *paths = rule
    target = dict(containerName=row["name"])
    require(type(port) is int and 0 < port < 65536, "Porta non valida")
    if kind in ("java", "mcp", "http"):
        probe = dict(type="actuator", address="127.0.0.1", port=port, path=paths[0], timeoutSeconds=2,
                     budgetSeconds=budget, acceptStatus=[204] if kind == "mcp" else [200])
        if kind != "http":
            gate = dict(imageId=row["image"], entrypoint=row["entry"], command=row["cmd"])
            if kind == "java":
                probe["jsonStatus"] = "UP"
            validate_gate(gate, probe, budget)
            require(controller.java_gate(gate) == (kind == "java"), "Comando del modulo inatteso")
            target["gate"] = gate
        else:
            safe_path(paths[0])
    else:
        require(kind in ("tcp", "healthy", "postgres"), "Sonda non riconosciuta")
        probe = dict(type=kind)
        if kind == "postgres":
            probe.update(port=port)
        if kind == "tcp":
            probe.update(port=port, timeoutSeconds=2, network=sorted(row["networks"])[0])
    require("gate" in target or not any("USR1" in arg for arg in (row["entry"] or []) + (row["cmd"] or [])),
            "Cancello senza ruolo applicativo")
    target["readiness"] = probe
    return target


def frame(row, cfg):
    label = row["name"]
    index, rule = role(row, cfg)
    require(HEX.fullmatch(row["cid"]) and re.fullmatch("sha256:[0-9a-f]{64}", row["image"])
            and row["remove"] is False and row["restartPolicy"]["name"] == "no"
            and row["status"] in ("running", "exited") and row["running"] == (row["status"] == "running"),
            f"Identità, stato o politica Docker non ammessa per {label}")
    networks = {}
    for net, ips in row["networks"].items():
        if row["running"] and ips["static"]:
            require(ips["live"] == ips["static"], f"IP fisso diverso per {label}")
        # IPAM survives stop. Live addresses and generated aliases do not.
        networks[net] = dict(ip=ips["static"])
    # Arguments are used only in memory. Persist a digest even for shell commands.
    return dict(name=label, cid=row["cid"], image=row["image"], runtime=row["runtime"],
                executable=Path(row["path"]).name, commandSha256=sha(canonical([row["entry"], row["cmd"]])),
                networks=networks, mounts=row["mounts"], order=index)


def check_exit(row):
    require(row["status"] == "exited" and not row["running"] and row["pid"] == 0,
            f"Arresto incompleto per {row['name']}")
    # 143 is the ordinary answer to SIGTERM, not a forced stop.
    return row["oom"] or row["exitCode"] not in (0, 143)


PRODUCERS = {
    "ouf-gateway-auth": "ouf-gateway-policy-token.service",
    "ouf-ingestion-auth": "ouf-ingestion-policy-token.service",
    "ouf-onboarding-auth": "ouf-policy-token@onboarding.service",
    "ouf-onboarding-identity": "ouf-onboarding-identity-token.service",
    "ouf-udp-auth": "ouf-policy-token@udp.service",
}


class Unavailable(Held):
    """Local to one ordinary service. Identity and custody failures remain fatal."""


def gate_check(condition, reason="Processo del cancello cambiato"):
    if not condition:
        raise GateHeld(reason)


def boot_time():
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


def run_ready(path):
    # The renewable directories publish exactly "token" by atomic rename.
    # A single-file bind instead names its publication directly.
    try:
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            path = path / "token"
            info = path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_size > 0 and info.st_mtime > boot_time()
                and not re.search(r"^\.|~$|(?:^|[._-])(?:tmp|temp|part|partial|new|bak|swp)(?:[._-]|$)",
                                  path.name, re.I))
    except (FileNotFoundError, NotADirectoryError):
        return False


def volatile(row):
    paths = {}
    for kind, src, dst, _ in row["mounts"]:
        if kind == "bind" and src.startswith(("/run/", "/var/run/")):
            path = Path(src)
            unit = next((PRODUCERS[p] for p in (*path.parts, *Path(dst).parts) if p in PRODUCERS), None)
            paths[path] = unit
    return paths


class PowerController(controller.Controller):
    """The normal planner, gate, level barriers and process checks with durable progress."""

    def __init__(self, cycle, rows):
        self.cycle = cycle
        self.processes = {}
        cfg = cycle.cfg
        levels, peers = [], []
        self.modules = {}
        self.held = set(cycle.blocked)
        for snap in cycle.photo:
            if snap["name"] in cycle.blocked:
                continue
            row = rows[snap["name"]]
            index, rule = role(row, cfg)
            if index < 0:
                peers.append(row["name"])
                continue
            target = member(row, rule, cfg["readySeconds"])
            if "gate" in target:
                self.modules[row["name"]] = "semantic" if rule[0].startswith("semantic") else rule[0]
            # One barrier per service also gives exact reverse order and full stop grace.
            levels.append(dict(containers=[target], timeoutSeconds=max(cfg["readySeconds"], cfg["stopSeconds"] + 45)))
        self.peers = {name: (rows[name]["startedAt"], rows[name]["pid"]) for name in peers}
        profile = dict(levels=levels, governedElsewhere=peers, receipts=str(cycle.directory))
        super().__init__(profile, cycle.state["hash"], cycle.docker, clock=cycle.clock, sleep=cycle.sleep)

    @contextmanager
    def idle(self, rows):
        modules = [(module, name, rows[name]["cid"]) for name, module in self.modules.items()]
        with identity.idle_releases(modules) as proofs:
            for module, name, _ in modules:
                row = rows[name]
                # Power may reverse its own interrupted start in the same boot.
                record = self.cycle.state["starts"].get(row["cid"])
                owned = (self.cycle.state["phase"] == "starting"
                         and self.can_signal(record, (row["startedAt"], row["pid"])))
                identity.check_application(self.docker, row, self.members[name]["gate"],
                                           self.clock() + 30, module, proofs[name], owned=owned)
            yield

    def plan(self, action):
        if action == "start":
            for level in self.cfg["levels"]:
                level["timeoutSeconds"] = self.cycle.cfg["readySeconds"]
        plan = super().plan(action)
        if plan["reasons"]:
            code, label, *_ = plan["reasons"][0]
            raise Held(f"Piano negato per {label} ({code})")
        for step in plan["steps"]:
            self.cycle.verify(step["observation"])
        for peer in plan["governedElsewhere"].values():
            self.cycle.verify(peer)
        if action == "start":
            self.check_peers(plan["governedElsewhere"])
        return plan

    def check_peers(self, rows):
        for name, process in self.peers.items():
            require((rows[name]["startedAt"], rows[name]["pid"]) == process, f"R3 cambiato per {name}")

    def dependencies(self):
        cfg = self.cycle.cfg
        roles = {s["name"]: cfg["roles"][s["order"]][0] for s in self.cycle.photo if s["order"] >= 0}
        needs = {}
        for label, role_name in roles.items():
            needs[label] = []
            for dependency in cfg.get("dependencies", {}).get(role_name, []):
                matches = [name for name, key in roles.items() if key == dependency]
                # Absent from the photograph means provided elsewhere, for example the IAM of the
                # organization. The publications and the readiness probe still decide.
                needs[label].extend(matches)
        # Preserve the configured sequence among independent services.
        ordered = {}
        while needs:
            label = next((name for name, parents in needs.items() if needs.keys().isdisjoint(parents)), None)
            require(label, "Ciclo nelle dipendenze di avvio")
            ordered[label] = needs.pop(label)
        return ordered

    def start(self, plan, report):
        needs = self.dependencies()
        failures = self.cycle.blocked.copy()

        def failed(label, reason):
            failures[label] = reason
            self.cycle.say(f"{label} ({reason})")

        for attempt in (1, 2):
            if attempt == 2:
                self.cycle.say("Secondo e ultimo tentativo per " + ", ".join(failures))
                plan = self.plan("start")
            steps = {s["containerName"]: s for s in plan["steps"]}
            for label, parents in needs.items():
                if label in self.held or (attempt == 2 and label not in failures):
                    continue
                waiting = [p for p in parents if p in failures or p not in steps]
                if waiting:
                    failed(label, "non avviato perché aspetta " + ", ".join(waiting))
                    continue
                step = steps[label]
                row = step["observation"]
                if self.cycle.keep_stopped(row):
                    self.held.add(label)
                    failed(label, "arresto regolare in questo avvio, usare ouf-accendi per riaccenderlo")
                    continue
                if row["running"]:
                    self.check_process(row)
                try:
                    modules = [(self.modules[label], label, row["cid"])] if label in self.modules else []
                    with identity.idle_releases(modules) as proofs:
                        current = dict(step, release=proofs.get(label, {}))
                        super().execute(dict(plan, steps=[current]), report, False)
                except Held as exc:
                    failed(label, self.local_failure(step, exc))
                else:
                    failures.pop(label, None)

            for label, reason in self.recheck(steps, failures, report).items():
                failed(label, reason)
            if failures.keys() <= self.held:
                break
        return failures

    def local_failure(self, step, exc):
        reason = exc.detail if isinstance(exc, GateHeld) else str(exc)
        public = reason + " — " + messages.describe(reason) if reason in messages.CATALOG else reason
        if isinstance(exc, (GateHeld, identity.ReleaseError)):
            # Do not probe a gate that belongs to a release or repeat an uncertain signal.
            self.held.add(step["containerName"])
            return public
        if not isinstance(exc, Unavailable) and reason not in {
                "DOCKER_COMMAND_FAILED", "DOCKER_TIMEOUT", "LEVEL_TIMEOUT", "READINESS_TIMEOUT",
                "READINESS_NOT_UP", "RUNNING_GENERATION_UNVERIFIED", "HANDLER_NOT_ARMED"}:
            raise exc
        # A lost reply never authorizes a blind retry.
        current = self.observe(step, self.clock() + 30)
        label = step["containerName"]
        if current["running"]:
            self.check_process(current)
        else:
            self.processes.pop(label, None)
        return public

    def recheck(self, steps, failures, report):
        self.cycle.say("Ripeto le sonde e verifico i processi")
        fallen = {}
        for label, step in steps.items():
            if label in failures:
                continue
            report["container"] = label
            deadline = self.clock() + 30
            row = self.observe(step, deadline)
            if not row["running"]:
                fallen[label] = f"processo terminato (uscita {row['exitCode']})"
                continue
            self.check_process(row)
            try:
                if label in self.gates:
                    up = self.gated_ready(step, self.members[label], self.processes[label], deadline)
                else:
                    up = self.probe(row, step["readiness"], deadline, {})
                if not up:
                    raise Unavailable("sonda finale negativa")
            except Held as exc:
                fallen[label] = self.local_failure(step, exc)

        # A service can exit while the remaining probes are in progress.
        rows = self.cycle.inventory()
        self.check_peers(rows)
        for label, row in rows.items():
            if label not in steps or label in failures:
                continue
            if not row["running"]:
                self.processes.pop(label, None)
                fallen[label] = f"processo terminato (uscita {row['exitCode']})"
            else:
                self.check_process(row)
                if row["health"] not in (None, "healthy"):
                    fallen[label] = "healthcheck Docker non pronto"
        return fallen

    def observe(self, step, deadline):
        row = super().observe(step, deadline)
        self.cycle.verify(row)
        previous = step["observation"]
        if (self.cycle.state["phase"] == "stopping" and previous["running"] and not row["running"]
                and previous["startedAt"] == row["startedAt"]):
            # The same generation exited between barriers. verify() checked
            # the stable frame and PID zero. Rebase only the local stop step.
            step.update(observation=row, operation="skip")
        return row

    def ready(self, row, probe, deadline, stability):
        if not row["running"]:
            raise Unavailable(f"processo terminato (uscita {row['exitCode']})")
        self.check_process(row)
        self.cycle.state["seen"][row["cid"]] = row["startedAt"]
        if not self.probe(row, probe, deadline, stability):
            return False
        self.processes[row["name"]] = (row["startedAt"], row["pid"])
        return True

    def check_process(self, row):
        label = row["name"]
        require(row["pid"] > 1 and (label not in self.processes or
                self.processes[label] == (row["startedAt"], row["pid"])), f"Processo cambiato per {label}")

    def probe(self, row, probe, deadline, stability):
        if probe["type"] == "postgres":
            return row["running"] and self.docker.postgres_ready(row["cid"], probe["port"], deadline)
        if probe["type"] == "actuator":
            left = min(probe["timeoutSeconds"], deadline - self.clock())
            return (row["status"] == "running" and left > 0
                    and controller.application_ready(row["pid"], probe, left))
        if probe["type"] == "tcp":
            check = super().ready
            return any(check(row, dict(probe, network=net), deadline, stability)
                       for net in row["networks"])
        return super().ready(row, probe, deadline, stability)

    def change(self, action, step, deadline):
        row = step["observation"]
        if action != "start" or row["name"] not in self.gates:
            return self.change_verified(action, step, deadline)
        record = dict(before=row["startedAt"], boot=self.cycle.boot)
        self.cycle.state["starts"][row["cid"]] = record
        self.cycle.save()
        try:
            self.change_verified(action, step, deadline)
        finally:
            # Even after Ctrl-C or a lost client reply, pin the observed generation
            # while we still hold the exclusive lock. Intent alone never grants USR1.
            live = self.observe(step, deadline)
            if live["running"] and live["startedAt"] != record["before"]:
                record["generation"] = [live["startedAt"], live["pid"]]
                self.cycle.save()

    def change_verified(self, action, step, deadline):
        # A failed start gets its one retry after all independent branches.
        for delay in ((None,) if action == "start" else (1, 2, None)):
            try:
                return super().change(action, step, deadline)
            except Held as exc:
                if str(exc) not in ("DOCKER_COMMAND_FAILED", "DOCKER_TIMEOUT"):
                    raise
                current = self.observe(step, deadline)
                if current["running"] == (action == "start"):
                    return
                # Never stack a second stop on a timed-out request or a new process.
                if (delay is None or str(exc) == "DOCKER_TIMEOUT" or self.clock()+delay >= deadline
                        or current["startedAt"] != step["observation"]["startedAt"]):
                    raise
                self.sleep(delay)
                require(self.observe(step, deadline) == current, "Stato cambiato durante il tentativo")

    def open_gate(self, step, member, operation, deadline, event):
        row = step["observation"]
        gate = self.gates[row["name"]]
        if operation == "start" and "generation" not in self.cycle.state["starts"][row["cid"]]:
            raise Unavailable("processo terminato prima del cancello")
        generation, status = self.docker.gate_state(step, gate, deadline)
        record = self.cycle.state["starts"].get(row["cid"])
        if operation == "skip":
            if status == "application":
                return super().open_gate(step, member, operation, deadline, event)
            gate_check(self.can_signal(record, generation))
            step = dict(step, observation=dict(row, startedAt=record["before"]))
        else:
            gate_check(record and record.get("generation") == list(generation), "Avvio non confermato")
        return super().open_gate(step, member, "start", deadline, event)

    def can_signal(self, record, generation):
        return (record and record["boot"] == self.cycle.boot and record["before"] != generation[0]
                and record.get("generation") == list(generation) and not record.get("signal"))

    def recover_gate(self, step):
        row = step["observation"]
        label = row["name"]
        gate = self.gates[label]
        deadline = self.clock() + self.cycle.cfg["stopSeconds"] + 45
        generation, status = self.docker.gate_state(step, gate, deadline)
        gate_check(generation == (row["startedAt"], row["pid"]))
        record = self.cycle.state["starts"].get(row["cid"])
        if status == "application" or self.can_signal(record, generation):
            return status == "application"
        if not (record and record["boot"] == self.cycle.boot and record.get("generation") == list(generation)
                and record.get("signal")):
            raise identity.OpenTransaction("gate", step["release"].get("planSha256")).describe(self.modules[label])
        # Give an already sent signal time to exec. Never signal an unknown
        # generation or repeat an uncertain delivery on the same process.
        self.sleep(1)
        current = self.observe(step, deadline)
        gate_check((current["startedAt"], current["pid"]) == generation)
        observed, status = self.docker.gate_state(step, gate, deadline)
        gate_check(observed == generation)
        if status == "application":
            return True
        gate_check(status in ("armed", "arming"), "Stato del cancello inatteso")
        self.cycle.say(f"Cancello di {label} in attesa, riavvio controllato del solo modulo")
        self.change_verified("stop", step, deadline)
        stopped = self.observe(step, deadline)
        gate_check(not stopped["running"] and stopped["startedAt"] == generation[0], "STOP_UNCONFIRMED")
        step.update(observation=stopped, operation="start", gateOperation="verify_and_signal")
        return False

    def signal_gate(self, step, generation, deadline, event):
        record = self.cycle.state["starts"][step["observation"]["cid"]]
        gate_check(record["generation"] == list(generation) and not record.get("signal"), "Segnale già richiesto")
        record["signal"] = True
        self.cycle.save()
        gate_check(self.docker.gate_state(step, self.gates[step["containerName"]], deadline)
                   == (generation, "armed"))
        self.cycle.say(f"Apro il cancello di {step['containerName']} una sola volta")
        super().signal_gate(step, generation, deadline, event)

    def level(self, action, steps, report, generations, gate_deadlines, started):
        step = steps[0].copy()
        row = step["observation"]
        cycle, label = self.cycle, row["name"]
        report["container"] = label
        start = self.clock()
        cycle.say(f"{'Avvio e verifica' if action == 'start' else 'Arresto e verifica'} {label}, "
                  f"limite {step['levelTimeoutSeconds']} s")
        if action == "start":
            already_open = row["running"] and (label not in self.gates or self.recover_gate(step))
            paths = {} if already_open else volatile(row)
            if paths:
                limit = cycle.cfg["runSeconds"]
                cycle.say(f"Attendo {len(paths)} pubblicazioni in /run per {label}, limite {limit} s")
                while missing := [unit or "produttore sconosciuto" for p, unit in paths.items() if not run_ready(p)]:
                    left = start + limit - self.clock()
                    if left <= 0:
                        raise Unavailable("pubblicazioni in /run mancanti, verificare " + ", ".join(missing))
                    self.sleep(min(2, left))
            proof = cycle.state["java"].get(row["cid"])
            if proof:
                started.add((row["cid"], proof))
        super().level(action, [step], report, generations, gate_deadlines, started)
        self.processes.update(generations)
        if action == "start":
            cycle.state.setdefault("seen", {})[row["cid"]] = self.processes[label][0]
        for cid, since in started:
            cycle.state["java"][cid] = since
        cycle.state["last"] = label
        cycle.save()
        cycle.say(f"{label} verificato in {self.clock()-start:.1f} s")
