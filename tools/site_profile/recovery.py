"""Compile the D-213 recovery inventory and seal it once the opening has succeeded."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

from tools.platform_restart import profile, install
from tools.platform_restart.docker import Docker
from tools.platform_restart.recovery import check_memory
from tools.row_model_profiles import require
from . import window

DEST = Path("/opt/ouf-platform")
STATE = Path("/var/lib/ouf-platform")
UNITS = Path("/etc/systemd/system")
COMMANDS = Path("/usr/local/sbin")
DEFAULTS = dict(reserveMiB=2048, iam=1536, gateway=384, public=384, m8=256)


def inventory(site, modules, tls):
    options = site.get("recovery", {})
    require(isinstance(options, dict) and options.keys() <= DEFAULTS.keys() | {"caddy", "etcd"},
            "Configurazione ripartenza")
    cfg = DEFAULTS | options
    require(all(type(cfg[k]) is int and 32 <= cfg[k] <= 1 << 30 for k in DEFAULTS), "Limiti di memoria")
    pg = site["postgres"]
    storage = site["access"]["storage"]
    renewal = storage["renewal"]
    services = {}

    def add(role, name, size, port=None, network=pg["network"]):
        require(isinstance(name, str) and profile.NAME.fullmatch(name) and type(size) is int
                and 32 << 20 <= size <= 1 << 50, "Servizio o limite non valido")
        spec = services[role] = dict(name=name, memoryBytes=size)
        if port is not None:
            require(type(port) is int and 0 < port < 65536 and profile.NAME.fullmatch(network), "Porta o rete")
            spec.update(network=network, port=port)

    add("postgres", pg["container"], pg["memoryMiB"] << 20)
    add("storage", renewal["server"]["name"], storage["memoryBytes"], renewal["port"], renewal["network"])
    for role, p in modules.items():
        spec = p["resilience"]
        require(spec["restart"] and spec["memory"], "Guardiano e limite obbligatori")
        add(role, p["container"], spec["memory"]["limitBytes"])
    for role, port in dict(iam=site["iamPort"], gateway=site["access"]["privatePort"],
                           public=site["gatewayPort"], m8=site["access"]["m8Port"]).items():
        binding = tls["docker"].get(role, {})
        add(role, binding.get("name", tls["generation"] + "-" + role), cfg[role] << 20,
            binding.get("port", port))
    for role in ("etcd", "caddy"):
        if role in cfg:
            item = cfg[role]
            require(isinstance(item, dict) and item.keys() == {"name", "port", "network", "memoryMiB"}
                    and type(item["memoryMiB"]) is int, "Servizio opzionale non valido")
            add(role, item["name"], item["memoryMiB"] << 20, item["port"], item["network"])
    require(set(modules) == set(profile.GATED), "Moduli della generazione discordanti")
    require(len({s["name"] for s in services.values()}) == len(services), "Nomi dei servizi duplicati")
    return dict(services=services, reserveMiB=cfg["reserveMiB"])


def limits(spec):
    return dict(reserveMiB=spec["reserveMiB"],
                memoryBytes={s["name"]: s["memoryBytes"] for s in spec["services"].values()})


def compile_profile(batch, state, binary, docker_factory=Docker, *, r3=()):
    flow = window.window(batch, state)
    require(flow["steps"][-2]["done"] and batch["ontopia"]["phase"] == "ACKED", "Apertura incompleta")
    spec = batch["recovery"]
    services = spec["services"]
    memory = limits(spec)
    check_memory(memory)
    cfg = dict(schema=profile.SCHEMA, docker=binary, dockerSocket=batch["instance"]["dockerSocket"],
               receipts=(STATE / "receipts").as_posix(), incidents=(STATE / "incidents").as_posix(),
               inventoryTimeoutSeconds=120, stopTimeoutSeconds=180, bootRetryDelaysSeconds=[2, 10, 30],
               recovery=memory, levels=[])
    docker = docker_factory(cfg)
    origin = batch["origin"]
    previous = docker.inspect(origin["sourceCid"])
    retained = {previous["name"]: previous["cid"]}
    sem = window.semantic_receipt(batch, state)
    plan = window.load(sem / "plan")
    for role, row in origin["modules"].items():
        old = plan["retainedName"] if role == "semantic" else row["container"]
        require(old not in retained, "Predecessore ambiguo")
        retained[old] = None
    names = set(memory["memoryBytes"])
    rows = {r["name"]: r for r in docker.inventory(names | retained.keys())}
    for name in retained:
        row = rows[name]
        require(not row["running"] and not row["restarting"] and row["restartPolicy"]["name"] == "no"
                and retained[name] in (None, row["cid"]), "Versione precedente non recintata")
        retained[name] = row["cid"]
    require(retained[plan["retainedName"]] == plan["old"], "Origine Semantic discordante")
    roles, active = {}, {}
    for group in profile.ORDER:
        items = []
        for role in group:
            if role not in services:
                continue
            spec = services[role]
            name = spec["name"]
            row = rows[name]
            require(row["running"] and row["restartPolicy"]["name"] == "no"
                    and row["memory"] == spec["memoryBytes"], "Servizio o memoria discordante " + role)
            active[name] = row["cid"]
            if role not in profile.OPTIONAL:
                roles[role] = name
            if role in batch["modules"]:
                ready = dict(timeoutSeconds=3, budgetSeconds=240)
            elif role == "postgres":
                ready = dict(type="healthy")
            else:
                ready = dict(type="tcp", network=spec["network"], port=spec["port"], timeoutSeconds=3)
            items.append(dict(containerName=name, readiness=ready))
        if items:
            cfg["levels"].append(dict(timeoutSeconds=300, containers=items))
    peers = [docker.inspect(cid) for cid in r3]
    require(set(r3).isdisjoint(active.values()) and set(r3).isdisjoint(retained.values())
            and all(peer["restartPolicy"]["name"] == "no" for peer in peers), "Identità R3 discordanti")
    cfg.update(governedElsewhere=sorted([*retained, *(peer["name"] for peer in peers)]),
               generation=dict(strategy="D-213", roles=roles, active=active, retained=retained))
    result = window.boot_profile(batch, state, cfg)
    require(result["generation"]["active"] == active, "CID diverso dalle ricevute")
    return result


def launchers(meta):
    py = meta["python"]
    command = (f"{py} -I -B {DEST}/platform.pyz MODE --profile {DEST}/profile.json "
               f"--profile-sha256 {meta['profileSha256']} --receipts {meta['receipts']} "
               f"--incidents {meta['incidents']}")
    verify = f"{meta['checksum']} --check --status {DEST}/boot.sha256"
    files = {}
    for name, mode in (("ouf-accendi", "start"), ("ouf-spegni", "stop"), ("ouf-stato", "status")):
        script = "#!/bin/sh\nset -eu\n" + verify + "\n"
        if mode == "status":
            script += 'test "$#" = 0\nexec ' + command.replace("MODE", "status")
        else:
            script += ('case "$#:$*" in 0:) m=auto;; 1:--prova) m=plan;; *) exit 2;; esac\nexec '
                       + command.replace("MODE", '"$m" --action ' + mode))
        files[COMMANDS / name] = (script + "\n").encode()
    files[UNITS / "ouf-guardian.service"] = (
        "[Unit]\nAfter=docker.service ouf-platform-start.service\n[Service]\nType=oneshot\n"
        "TimeoutStartSec=10min\nUMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\n"
        f"ReadWritePaths={meta['receipts']}\nExecStartPre={verify}\n"
        f"ExecStart={command.replace('MODE', 'watch')}\n").encode()
    files[UNITS / "ouf-guardian.timer"] = (
        "[Timer]\nOnBootSec=5s\nOnUnitInactiveSec=5s\nAccuracySec=1s\n"
        "[Install]\nWantedBy=timers.target\n").encode()
    return files


def activate(args, commit):
    meta = window.load(DEST / "installation.json")
    files = launchers(meta)
    for path, data in files.items():
        profile.custody(path.parent, stat.S_ISDIR)
        install.publish(path, data, 0o755 if path.parent == COMMANDS else 0o644)
    system = meta["systemctl"]
    install.systemctl(system, "daemon-reload")
    for path in files:
        if path.parent == UNITS:
            def prop(key):
                return install.systemctl(system, "show", "--property", key, "--value", path.name)
            profile.require(prop("FragmentPath") == str(path) and not prop("DropInPaths")
                            and prop("NeedDaemonReload") == "no", "LOADED_UNIT_CHANGED")
    # The installed CLI serializes with boot, manual operations and the timer.
    output = subprocess.check_output([str(COMMANDS / "ouf-accendi")], env={"LC_ALL": "C"})
    started = json.loads(output)
    profile.require(started["status"] == "SUCCEEDED", "START_RECEIPT_REQUIRED")
    args.mode, args.receipt = "enable", started["receipt"]
    install.administer(args, DEST, commit)
    install.systemctl(system, "enable", "--now", "ouf-guardian.timer")
    profile.require(install.systemctl(system, "is-enabled", "ouf-guardian.timer") == "enabled"
                    and install.systemctl(system, "is-active", "ouf-guardian.timer") == "active",
                    "GUARDIAN_NOT_ENABLED")


def finish(folder):
    import fcntl
    from tools.platform_restart.identity import read
    os.umask(0o077)
    profile.require(os.geteuid() == 0 and sys.platform == "linux", "ROOT_REQUIRED")
    state = Path("/opt/ouf-a2/state")
    batch = read(folder / "d213.json")
    policy = read(state.parent / "profile.json")
    require(policy == read(folder / "a2.json"), "A2 diverso dalla distinta")
    parent = read(state / "d213-active")
    proposal = read(window.run_path(state, parent["run"]) / "plan")
    draft = read(Path(proposal["draft"]["path"]))
    require(window.digest(proposal) == parent["digest"] and window.digest(draft) == proposal["batchSha256"]
            and draft["recovery"] == batch["recovery"] and draft["origin"] == batch["origin"],
            "Distinta diversa dalla finestra approvata")
    for directory in [STATE, STATE / "receipts", STATE / "incidents"]:
        profile.custody(directory.parent, stat.S_ISDIR)
        directory.mkdir(mode=0o700, exist_ok=True)
        profile.private_dir(directory)
    with (STATE / "install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        binary = "/usr/bin/docker"
        require(len(set(policy["roleCids"])) == 2, "Coppia R3 incompleta")
        cfg = compile_profile(batch, state, dict(path=binary, sha256=install.filehash(binary)),
                              r3=policy["roleCids"])
        raw = profile.canonical(cfg)
        source = STATE / "profile.json"
        install.publish(source, raw, 0o600)
        args = SimpleNamespace(mode="plan", profile=str(source), profile_sha256=profile.sha(raw),
                               unit_dir=str(UNITS), systemctl="/usr/bin/systemctl", checksum="/usr/bin/sha256sum")
        commit = policy["commit"]
        if not (DEST / "installation.json").exists() or not (UNITS / install.UNIT).exists():
            args.plan_sha256 = install.configure(args, DEST, commit)["planSha256"]
            args.mode = "apply"
            install.configure(args, DEST, commit)
        profile.private_dir(DEST)
        meta = read(DEST / "installation.json")
        profile.require(meta["commit"] == commit and meta["profileSha256"] == profile.sha(raw)
                        and meta["sourceSha256"] == profile.sha(install.archive(recovery=True))
                        and meta["systemctlSha256"] == install.filehash(meta["systemctl"]), "INSTALL_DRIFT")
        args.mode = "verify"
        install.administer(args, DEST, commit)
        activate(args, commit)

