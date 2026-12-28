"""Turn the selected Docker inventory into static platform_restart levels."""
import json
from pathlib import Path
import re
import stat
import subprocess
import time

from . import controller
from .docker import Docker
from .profile import HEX, Held, canonical, name, require, safe_path, sha, validate_gate

# Deliberately omit Env, labels, mount options, health logs and MAC addresses.
DETAIL = (
    '[{{json .Id}},{{json .Name}},{{json .State.StartedAt}},{{json .State.Status}},'
    '{{json .State.Pid}},{{json .State.ExitCode}},{{json .State.OOMKilled}},'
    '{{json .HostConfig.AutoRemove}},{{json .HostConfig.Runtime}},{{json .Image}},'
    '{{json .Config.Entrypoint}},{{json .Config.Cmd}},{{json .Path}}]'
    '{{range .Mounts}}{{println}}["mount",{{json .Type}},{{json .Source}},'
    '{{json .Destination}},{{json .RW}}]{{end}}'
    '{{range $n,$e := .NetworkSettings.Networks}}{{println}}'
    '["net",{{json $n}},{{json (index $e "Aliases")}}]{{end}}'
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
        aliases = {v[1]: sorted(v[2] or []) for v in items if v[0] == "net"}
        mounts = sorted(v[1:] for v in items if v[0] == "mount")
        row.update(pid=pid, exitCode=code, oom=oom, remove=remove, runtime=runtime, image=image,
                   entry=entry, cmd=cmd, path=path, mounts=mounts, aliases=aliases)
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
        networks[net] = dict(ip=ips["static"], aliases=row["aliases"][net])
    # Arguments are used only in memory. Persist a digest even for shell commands.
    return dict(name=label, cid=row["cid"], image=row["image"], runtime=row["runtime"],
                executable=Path(row["path"]).name, commandSha256=sha(canonical([row["entry"], row["cmd"]])),
                networks=networks, mounts=row["mounts"], order=index)


def check_exit(row):
    require(row["status"] == "exited" and row["pid"] == 0 and row["oom"] is False
            and type(row["exitCode"]) is int and row["exitCode"] != 137,
            f"Arresto forzato o incompleto per {row['name']} (uscita {row['exitCode']})")


def run_ready(path):
    try:
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            return any(stat.S_ISREG(s.st_mode) and s.st_size > 0
                       for s in (entry.lstat() for entry in path.iterdir()))
        return stat.S_ISREG(info.st_mode) and info.st_size > 0
    except FileNotFoundError:
        return False


def volatile(row):
    return [Path(src) for kind, src, _, _ in row["mounts"]
            if kind == "bind" and src.startswith(("/run/", "/var/run/"))]


class PowerController(controller.Controller):
    """The normal planner, gate, level barriers and process checks with durable progress."""

    def __init__(self, cycle, rows):
        self.cycle = cycle
        cfg = cycle.cfg
        levels, peers = [], []
        for snap in cycle.photo:
            row = rows[snap["name"]]
            index, rule = role(row, cfg)
            if index < 0:
                peers.append(row["name"])
                continue
            target = member(row, rule, cfg["readySeconds"])
            # One barrier per service also gives exact reverse order and full stop grace.
            levels.append(dict(containers=[target], timeoutSeconds=max(cfg["readySeconds"], cfg["stopSeconds"] + 45)))
        profile = dict(levels=levels, governedElsewhere=peers, receipts=str(cycle.directory))
        super().__init__(profile, cycle.state["hash"], cycle.docker, clock=cycle.clock, sleep=cycle.sleep)

    def plan(self, action):
        plan = super().plan(action)
        if plan["reasons"]:
            code, label, *_ = plan["reasons"][0]
            raise Held(f"Piano negato per {label} ({code})")
        for step in plan["steps"]:
            self.cycle.verify(step["observation"])
        for peer in plan["governedElsewhere"].values():
            self.cycle.verify(peer)
        return plan

    def observe(self, step, deadline):
        row = super().observe(step, deadline)
        self.cycle.verify(row)
        return row

    def ready(self, row, probe, deadline, stability):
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
        for delay in (1, 2, None):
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
        generation, status = self.docker.gate_state(step, gate, deadline)
        record = self.cycle.state["starts"].get(row["cid"])
        if operation == "skip":
            if status == "application":
                return super().open_gate(step, member, operation, deadline, event)
            require(record and record["boot"] == self.cycle.boot and record["before"] != generation[0]
                    and record.get("generation") == list(generation), "Cancello già in attesa, avvio non provato")
            if record.get("signal"):
                # Lost acknowledgement. Only wait for exec, never issue a second USR1.
                return generation
            step = dict(step, observation=dict(row, startedAt=record["before"]))
        else:
            require(record and record.get("generation") == list(generation), "Avvio non confermato")
        return super().open_gate(step, member, "start", deadline, event)

    def signal_gate(self, step, generation, deadline, event):
        record = self.cycle.state["starts"][step["observation"]["cid"]]
        require(record["generation"] == list(generation) and not record.get("signal"), "Segnale già richiesto")
        record["signal"] = True
        self.cycle.save()
        require(self.docker.gate_state(step, self.gates[step["containerName"]], deadline)
                == (generation, "armed"), "Processo del cancello cambiato")
        self.cycle.say(f"Apro il cancello di {step['containerName']} una sola volta")
        super().signal_gate(step, generation, deadline, event)

    def level(self, action, steps, report, generations, gate_deadlines, started):
        step, = steps
        row = step["observation"]
        cycle, label = self.cycle, row["name"]
        start = self.clock()
        cycle.say(f"{'Avvio e verifica' if action == 'start' else 'Arresto e verifica'} {label}, "
                  f"limite {step['levelTimeoutSeconds']} s")
        if action == "start":
            paths = volatile(row)
            if paths:
                limit = cycle.cfg["runSeconds"]
                cycle.say(f"Attendo {len(paths)} pubblicazioni in /run per {label}, limite {limit} s")
                while not all(run_ready(p) for p in paths):
                    left = start + limit - self.clock()
                    require(left > 0, f"Pubblicazioni in /run mancanti per {label}, verificare i timer")
                    self.sleep(min(2, left))
            proof = cycle.state["java"].get(row["cid"])
            if proof:
                started.add((row["cid"], proof))
        super().level(action, steps, report, generations, gate_deadlines, started)
        for cid, since in started:
            cycle.state["java"][cid] = since
        cycle.state["last"] = label
        cycle.save()
        cycle.say(f"{label} verificato in {self.clock()-start:.1f} s")
