"""Opt-in automatic restart and memory limits, projected on the reviewed frame of a module.

`resilience` in the module profile states the complete wanted result:
  {"restart": bool, "memory": null | {"limitBytes": int, "maxRamPercentage": int (Java only)}}
plus the optional delaySeconds, maxDelaySeconds and stableSeconds. Without the key nothing changes.
"""
from copy import deepcopy
import re

from . import supervised_gate as gate
from .contract import ENTRY, is_java, require

# The JVM reads this variable before JDK_JAVA_OPTIONS, which stays whole with the options of the image.
JAVA = "JAVA_TOOL_OPTIONS"
EXIT = "-XX:+ExitOnOutOfMemoryError"
MANAGED = re.compile(r"(?:-XX:MaxRAM=[0-9]+ -XX:MaxRAMPercentage=[0-9]+ )?-XX:\+ExitOnOutOfMemoryError")
NAMES = {name for name, _ in gate.SETTINGS.values()}


def enabled(p):
    return "resilience" in p


def environment(spec, command):
    values = {}
    if spec["restart"]:
        values = {name: str(spec.get(field, default)) for field, (name, default) in gate.SETTINGS.items()}
    if is_java(command):
        memory = spec["memory"]
        # MaxRAM states the limit itself: a JVM that cannot read its cgroup would size the heap on the host.
        options = ([f"-XX:MaxRAM={memory['limitBytes']}", f"-XX:MaxRAMPercentage={memory['maxRamPercentage']}"]
                   if memory else [])
        if options or spec["restart"]:
            values[JAVA] = " ".join([*options, EXIT])
    return values


def launch(p, config, host):
    """Apply the wanted result to one Config and HostConfig, in place."""
    spec = p["resilience"]
    config["Entrypoint"] = list(gate.ENTRY if spec["restart"] else ENTRY)
    limit = spec["memory"]["limitBytes"] if spec["memory"] else 0
    host["Memory"] = host["MemorySwap"] = limit  # Equal values: no swap.
    reserved = NAMES | {JAVA} if is_java(config["Cmd"]) else NAMES
    entries = []
    for entry in config.get("Env") or []:
        name, _, value = entry.partition("=")
        if name not in reserved:
            entries.append(entry)
        elif name == JAVA:
            require(MANAGED.fullmatch(value), "JAVA_OPTIONS_CONFLICT")
    entries += [f"{name}={value}" for name, value in environment(spec, config["Cmd"]).items()]
    if entries or config.get("Env") is not None:
        config["Env"] = entries


def project(p, old):
    if not enabled(p):
        return old
    changed = {row["name"] for row in p.get("configDelta", {}).get("env", ())}
    require(not changed & (NAMES | {JAVA}), "AMBIGUOUS_ENV")
    doc = deepcopy(old)
    launch(p, doc["Config"], doc["HostConfig"])
    doc["Path"], *doc["Args"] = doc["Config"]["Entrypoint"] + doc["Config"]["Cmd"]
    return doc


def changes(p, old):
    """Whether the same image still needs a new container."""
    if not enabled(p):
        return False
    doc = project(p, old)
    limits = ("Memory", "MemorySwap")
    return (doc["Config"] != old["Config"]
            or [doc["HostConfig"][k] for k in limits] != [old["HostConfig"].get(k) or 0 for k in limits])


def check_launch(p, request, defaults):
    """Refuse options elsewhere in the launch that would silently override the reviewed ones."""
    if not enabled(p):
        return request
    spec, defaults = p["resilience"], defaults or {}
    env = {}
    for entries in (defaults.get("Env") or (), request.get("Env") or ()):
        env.update(entry.partition("=")[::2] for entry in entries)
    require(not (NAMES | {JAVA}) & {entry.partition("=")[0] for entry in defaults.get("Env") or ()},
            "IMAGE_RESERVED_ENV")
    if spec["restart"]:
        require((request.get("StopSignal") or defaults.get("StopSignal") or "SIGTERM") in ("SIGTERM", "TERM", "15"),
                "SUPERVISED_STOP_SIGNAL")
    command = request["Cmd"]
    if not is_java(command):
        return request
    options = [*env.get("JDK_JAVA_OPTIONS", "").split(), *env.get("_JAVA_OPTIONS", "").split(),
               *command[1:command.index("-jar") if "-jar" in command else None]]
    if environment(spec, command):
        require("-XX:-ExitOnOutOfMemoryError" not in options, "JAVA_OPTIONS_CONFLICT")
    if spec["memory"]:
        wanted = {"-XX:MaxRAM": spec["memory"]["limitBytes"], "-XX:MaxRAMPercentage": spec["memory"]["maxRamPercentage"]}
        for option in options:
            name, _, value = option.partition("=")
            require(not name.startswith(("-Xmx", "@")) and name != "-XX:MaxHeapSize", "JAVA_OPTIONS_CONFLICT")
            if name in wanted:
                require(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value) and float(value) == wanted[name],
                        "JAVA_OPTIONS_CONFLICT")
    return request


def lines(p):
    """Closed Italian lines for the person who approves. No value here can be a credential."""
    if not enabled(p):
        return []
    spec, memory = p["resilience"], p["resilience"]["memory"]
    result = ["Ripartenza automatica dopo un errore: spenta"]
    if spec["restart"]:
        delay, maximum, stable = (spec.get(field, default) for field, (_, default) in gate.SETTINGS.items())
        result = [f"Ripartenza automatica dopo un errore: attiva, attesa da {delay} a {maximum} secondi, "
                  f"di nuovo minima dopo {stable} secondi di lavoro"]
    heap = f", memoria Java al {memory['maxRamPercentage']}%" if memory and "maxRamPercentage" in memory else ""
    return result + [f"Memoria del servizio: al massimo {memory['limitBytes']} byte{heap}" if memory
                     else "Memoria del servizio: nessun limite"]


def review(p):
    return {"resilience": p["resilience"], "approvalLines": lines(p)} if enabled(p) else {}
