"""Compile the D-213 recovery inventory and seal it once the opening has succeeded."""
import json
import os
import shlex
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
DEFAULTS = dict(reserveMiB=2048, iam=2048, gateway=640, public=384, m8=256, control=512)


def a5_keys(cfg):
    """The service profile determines the optional public ingress."""
    return DEFAULTS.keys() | {"etcd"} | ({"caddy"} if "tls" in cfg else set())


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
    if "networkId" in storage:
        services["storage"]["networkId"] = storage["networkId"]
    for role, p in modules.items():
        spec = p["resilience"]
        require(spec["restart"] and spec["memory"], "Guardiano e limite obbligatori")
        add(role, p["container"], spec["memory"]["limitBytes"])
    for role, port in dict(iam=site["iamPort"], gateway=site["access"]["privatePort"],
                           public=site["gatewayPort"], m8=site["access"]["m8Port"]).items():
        if role == "iam" and site["access"].get("iamKind") == "existing-iam":
            require("iam" not in tls["docker"], "IAM esterno con binding locale")
            continue
        binding = tls["docker"].get(role, {})
        add(role, binding.get("name", tls["generation"] + "-" + role), cfg[role] << 20,
            binding.get("port", port))
    if "control" in site["access"].get("pins", {}):
        ctrl = site["access"]["control"]
        binding = tls["docker"]["control"]
        require(binding["name"] == ctrl["container"] and binding["port"] == ctrl["port"], "Control TLS")
        add("control", ctrl["container"], cfg["control"] << 20, ctrl["port"])
        from .evidence import profiles as readers
        for role, reader in readers(site).items():
            binding = tls["docker"][role]
            require(binding["name"] == reader["container"] and binding["port"] == reader["port"], "Reader TLS")
            add(role, reader["container"], reader["memoryMiB"] << 20, reader["port"])
    for role in ("etcd", "caddy"):
        if role in cfg:
            item = cfg[role]
            require(isinstance(item, dict) and item.keys() == {"name", "port", "network", "memoryMiB"}
                    and type(item["memoryMiB"]) is int, "Servizio opzionale non valido")
            add(role, item["name"], item["memoryMiB"] << 20, item["port"], item["network"])
    from tools.module_release.protections import host
    for role, spec in services.items():
        host(role, spec["memoryBytes"])
    require(set(modules) == set(profile.GATED), "Moduli della generazione discordanti")
    require(len({s["name"] for s in services.values()}) == len(services), "Nomi dei servizi duplicati")
    if "spaces" in storage:
        services["mcp"]["waitSource"] = storage["root"]+"/"+storage["spaces"]["probes"]["name"]
        services["gateway"]["waitSource"] = site["root"]+"/servizi/oidc-waits"
    # Account for the optional pair even while offline. Never put it in boot levels.
    from .minima import catalog_mib
    return dict(services=services, reserveMiB=cfg["reserveMiB"] + catalog_mib(site))


def limits(spec):
    sources = {r:s["waitSource"] for r,s in spec["services"].items() if "waitSource" in s}
    return dict(reserveMiB=spec["reserveMiB"], **({"waitSources": sources} if sources else {}),
                memoryBytes={s["name"]: s["memoryBytes"] for s in spec["services"].values()})


TRANSIENT = {"OPERATION_BUSY", "READINESS_TIMEOUT", "READINESS_NOT_UP", "LEVEL_TIMEOUT", "DOCKER_TIMEOUT"}


class GatewayWait(TimeoutError):
    """Only the Gateway owner can complete the transition before module recovery."""


def check_resume_plan(plan):
    """Never send work to the Gateway while another check denies the plan."""
    if not plan["reasons"]:
        return
    releases = {s["containerName"]:s.get("release", {}) for s in plan["steps"]}
    wait = TimeoutError
    for code, name, *_ in plan["reasons"]:
        release = releases.get(name, {})
        if code == "RELEASE_TRANSACTION_OPEN":
            if release.get("residual") == "gateway-head":
                wait = GatewayWait
                continue
            if release.get("residual") in ("generation", "arming", "restarting"):
                continue
        if code in TRANSIENT:
            continue
        error = profile.Held(code)
        if code == "RELEASE_JOURNAL_UNVERIFIED":
            error.refused = release.get("refused")
            error.missing = release.get("missing")
        raise error
    raise wait


def resume_modules(batch, state, *, roles, opening=None):
    """Riaccende soltanto i moduli della fase già ammessi da A2."""
    from tools.platform_restart import controller, identity
    require(roles and roles <= set(profile.GATED), "Fase moduli non riconosciuta")
    for directory in (STATE, STATE/"receipts", STATE/"incidents"):
        profile.custody(directory.parent, stat.S_ISDIR)
        directory.mkdir(mode=0o700, exist_ok=True)
        profile.private_dir(directory)
    with identity.maintenance_lock(site=True):
        private_run = opening(state) if opening else None
        active, levels, unpublished = {}, [], {}
        before_avvio = roles == {"onboarding"} and not os.path.lexists(state/"gateway-head")
        for group in profile.ORDER:
            members = []
            for role in group:
                if role not in roles:
                    continue
                proof = window.install_receipt(batch, state, role)
                if not proof and not os.path.lexists(state/("module-"+role+".installed")):
                    proof = window.native_ready(batch, state, role)
                    if proof:
                        unpublished[role] = proof["planSha256"]
                require(proof, "Ricevuta modulo mancante "+role)
                p = batch["modules"][role]
                name = p["container"]
                require(batch["recovery"]["services"][role]["name"] == name, "Modulo discordante")
                active[name] = proof["cid"]
                members.append(window.module_member(state, role, p, dict(timeoutSeconds=3, budgetSeconds=240)))
            if members:
                levels.append(dict(timeoutSeconds=300, containers=members))
        binary = "/usr/bin/docker"
        cfg = dict(docker=dict(path=binary, sha256=install.filehash(binary)),
                   dockerSocket=batch["instance"]["dockerSocket"], receipts=str(STATE/"receipts"),
                   incidents=str(STATE/"incidents"), inventoryTimeoutSeconds=120, stopTimeoutSeconds=180,
                   governedElsewhere=[], generation=dict(active=active, retained={},
                       roles={r:batch["modules"][r]["container"] for r in roles}),
                   recovery=limits(batch["recovery"]), levels=levels)
        if unpublished:
            cfg["unpublished"] = unpublished
        if before_avvio:
            policy = identity.read(state.parent/"profile.json")
            if "ingress" in policy.get("d213Gateway", {}):
                from tools.cert_autorenew import runtime
                path = Path(policy["d213Gateway"]["ingress"]["path"])
                profile.custody(path)
                _, ingress, _ = runtime.apisix_document(path, "public")
                profile.require(set(ingress) == {"routes", "ssls"} and ingress["routes"] == [],
                                "GATEWAY_AVVIO_REQUIRED")
                cfg["beforeAvvio"] = True
        check_memory(cfg["recovery"])
        ctl = controller.Controller(cfg, profile.sha(profile.canonical(cfg)), Docker(cfg))
        # Entrambi i lock sono già esclusivi. Non riaprirli passando da run().
        ctl.allow_start()
        plan = ctl.plan("start", private_opening=private_run)
        check_resume_plan(plan)
        report = dict(schema="ouf.platform-restart-receipt.v1", mode="apply", action="start",
                      startedAt=controller.stamp(), profileSha256=ctl.profile_hash, plan=plan,
                      planSha256=profile.sha(profile.canonical(plan)), recovery=True, events=[])
        try:
            ctl.execute(plan, report, False)
        except profile.Held as error:
            if str(error) in TRANSIENT:
                raise TimeoutError from None
            raise
        controller.receipt(cfg["receipts"], dict(report, status="SUCCEEDED"))


def compile_profile(batch, state, binary, docker_factory=Docker):
    flow = window.window(batch, state)
    require(flow["steps"][-2]["done"] and batch["ontopia"]["phase"] == "ACKED", "Apertura incompleta")
    spec = batch["recovery"]
    services = spec["services"]
    memory = limits(spec)
    check_memory(memory)
    if "weekly" in batch["ontopia"].get("policy", {}):
        root = Path(batch["ontopia"]["snapshot"]).parent.parent
        memory["ontopia"] = dict(root=root.as_posix(), batchSha256=profile.sha(profile.canonical(batch)))
    cfg = dict(schema=profile.SCHEMA, docker=binary, dockerSocket=batch["instance"]["dockerSocket"],
               receipts=(STATE / "receipts").as_posix(), incidents=(STATE / "incidents").as_posix(),
               inventoryTimeoutSeconds=120, stopTimeoutSeconds=180, bootRetryDelaysSeconds=[2, 10, 30],
               recovery=memory, levels=[])
    docker = docker_factory(cfg)
    origin = batch["origin"]
    retained = {}
    if "sourceCid" in origin:
        parent = window.run_path(state, window.load(state/"d213-active")["run"])
        proof = window.load(parent/"guard-retirement/backup.json")["evidence"]["source"]
        previous = docker.inspect(origin["sourceCid"])
        require(previous["cid"] == origin["sourceCid"], "Origine PostgreSQL discordante")
        retained[previous["name"]] = previous["cid"]
    for module, row in origin.get("modules", {}).items():
        old = row["container"]
        require(old not in retained, "Predecessore ambiguo")
        retained[old] = proof[module]["cid"]
    names = set(memory["memoryBytes"])
    rows = {r["name"]: r for r in docker.inventory(names | retained.keys())}
    for name in retained:
        row = rows[name]
        require(not row["running"] and not row["restarting"] and row["restartPolicy"]["name"] == "no"
                and retained[name] == row["cid"], "Versione precedente non recintata")
        retained[name] = row["cid"]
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
    cfg.update(governedElsewhere=sorted(retained),
               generation=dict(strategy="D-213", roles=roles, active=active, retained=retained))
    if "iam" not in services:
        cfg["generation"]["externalIam"] = True
    result = window.boot_profile(batch, state, cfg)
    require(result["generation"]["active"] == active, "CID diverso dalle ricevute")
    return result


def maintenance_units(python, digest):
    require(profile.HEX.fullmatch(digest), "Impronta manutenzione MCP non valida")
    worker = STATE / "mcp_maintenance.py"
    return {
        "ouf-mcp-maintenance.service": (
            "[Unit]\nDescription=Riconcilia gli esiti incerti di MCP\n"
            "After=docker.service ouf-platform-start.service\nStartLimitIntervalSec=0\n"
            "[Service]\nType=oneshot\nTimeoutStartSec=45s\nMemoryMax=128M\nTasksMax=64\n"
            "NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nUMask=0077\n"
            "StandardOutput=null\nStandardError=journal\nSuccessExitStatus=75\n"
            f"ExecStartPre=/usr/bin/sha256sum --check --status {DEST}/boot.sha256\n"
            f"ExecStartPre=/bin/sh -ec 'echo \"{digest}  {worker}\" | /usr/bin/sha256sum --check --status'\n"
            f"ExecStart={python} -I -B {worker}\n"),
        "ouf-mcp-maintenance.timer": (
            "[Timer]\nOnActiveSec=10s\n"
            "OnUnitInactiveSec=30s\nAccuracySec=1s\n[Install]\nWantedBy=timers.target\n"),
    }


def launchers(meta):
    py = meta["python"]
    command = (f"{py} -I -B {DEST}/platform.pyz MODE --profile {DEST}/profile.json "
               f"--profile-sha256 {meta['profileSha256']} --receipts {meta['receipts']} "
               f"--incidents {meta['incidents']}")
    verify = f"{meta['checksum']} --check --status {DEST}/boot.sha256"
    files = {}
    if "maintenance" in meta:
        units = maintenance_units(py, meta["maintenance"])
        files.update({UNITS/name: data.encode("ascii") for name, data in units.items()})
    for name, mode in (("ouf-accendi", "start"), ("ouf-spegni", "stop"), ("ouf-stato", "status")):
        script = "#!/bin/sh\nset -eu\n" + verify + "\n"
        if mode == "status":
            if "maintenance" in meta:
                script += ("systemctl show ouf-mcp-maintenance.timer -p ActiveState -p LastTriggerUSec\n"
                           "systemctl show ouf-mcp-maintenance.service -p Result -p ExecMainStatus\n")
            script += 'test "$#" = 0\n'
            if "renewals" in meta:
                # Always read both snapshots. A fault takes precedence over a temporary wait.
                script += ("renew=0\nguard=0\n" + shlex.join([py, "-I", "-B", *meta["renewals"]]) +
                           " || renew=$?\n" + command.replace("MODE", "status") + ' || guard=$?\n'
                           'case "$renew:$guard" in\n'
                           '  0:0) exit 0 ;;\n'
                           '  75:0|0:75|75:75) exit 75 ;;\n'
                           '  *) exit 1 ;;\n'
                           'esac')
            else:
                script += 'exec ' + command.replace("MODE", "status")
        else:
            if mode == "stop":
                script += """case "$#:$*" in
    1:--con-copia) /usr/local/sbin/ouf-copia prima --con-copia >&2; shift ;;
    0:) if test "${OUF_COLD_COPY:-}" != 1 && test -x /usr/local/sbin/ouf-copia; then
            /usr/local/sbin/ouf-copia prima >&2 || echo "Copia non verificabile" >&2
        fi ;;
esac
"""
            script += ('case "$#:$*" in 0:) m=auto;; 1:--prova) m=plan;; *) exit 2;; esac\nexec '
                       + command.replace("MODE", '"$m" --action ' + mode))
        files[COMMANDS / name] = (script + "\n").encode()
    writable = meta["receipts"]
    if "ontopia" in meta:
        writable += " " + meta["ontopia"] + "/ontopia-updates"
    files[UNITS / "ouf-guardian.service"] = (
        "[Unit]\nAfter=docker.service ouf-platform-start.service\nStartLimitIntervalSec=0\n"
        "[Service]\nType=oneshot\n"
        "Restart=on-failure\nRestartSec=5s\nRestartSteps=4\nRestartMaxDelaySec=60s\n"
        # 75 is a wait: another operation holds the lock. The timer observes again after five seconds.
        "TimeoutStartSec=10min\nSuccessExitStatus=75\nUMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\n"
        f"ReadWritePaths={writable}\nExecStartPre={verify}\n"
        f"ExecStart={command.replace('MODE', 'watch')}\n").encode()
    files[UNITS / "ouf-guardian.timer"] = (
        "[Timer]\nOnBootSec=5s\nOnUnitInactiveSec=5s\nAccuracySec=1s\n"
        "[Install]\nWantedBy=timers.target\n").encode()
    return files


def activate(args, commit):
    meta = window.load(DEST / "installation.json")
    if hasattr(args, "renewals"):
        meta["renewals"] = args.renewals
    if hasattr(args, "maintenance"):
        meta["maintenance"] = args.maintenance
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
    try:
        output = subprocess.check_output([str(COMMANDS / "ouf-accendi")], env={"LC_ALL": "C"}, timeout=3000)
    except subprocess.CalledProcessError as error:
        # Retry only failures identified by the installed controller. A changed
        # identity, an open release or an unrecognised response remains held.
        try:
            result = json.loads(error.output)
        except (ValueError, TypeError):
            result = None
        if (error.returncode == 1 and isinstance(result, dict) and result.get("status") == "HELD"
                and result.get("reason") in TRANSIENT):
            raise TimeoutError from None
        raise
    started = json.loads(output)
    profile.require(started["status"] == "SUCCEEDED", "START_RECEIPT_REQUIRED")
    args.mode, args.receipt = "enable", started["receipt"]
    install.administer(args, DEST, commit)
    if "maintenance" in meta:
        timer = "ouf-mcp-maintenance.timer"
        # A loaded timer has not necessarily run. Require a completed cycle on this generation.
        try:
            install.systemctl(system, "start", "ouf-mcp-maintenance.service")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise TimeoutError("MCP_MAINTENANCE_PENDING") from exc
        install.systemctl(system, "enable", "--now", timer)
        profile.require(install.systemctl(system, "is-enabled", timer) == "enabled"
                        and install.systemctl(system, "is-active", timer) == "active", "MCP_MAINTENANCE_NOT_ENABLED")
    install.systemctl(system, "enable", "--now", "ouf-guardian.timer")
    profile.require(install.systemctl(system, "is-enabled", "ouf-guardian.timer") == "enabled"
                    and install.systemctl(system, "is-active", "ouf-guardian.timer") == "active",
                    "GUARDIAN_NOT_ENABLED")


def check_handoff(parent, proposal):
    if not proposal["detachPredecessor"]:
        return
    work = parent/"guard-retirement"
    require(not any((work/(name+".json")).exists() for name in ("returning", "restoring", "restored")),
            "WINDOW_RETURNING")
    saved = window.load(work/"backup.json")
    evidence = saved["evidence"]
    require(window.load(work/"detached.json") == dict(plan=window.digest(saved))
            and evidence["window"] == window.digest(proposal)
            and {k:v["cid"] for k,v in evidence["source"].items() if k != "postgres"} == proposal["sourceIds"],
            "DETACH_RECEIPT_DRIFT")
    def prop(name):
        return install.systemctl("/usr/bin/systemctl", "show", "--property", name, "--value", "ouf-accendi.service")
    require(prop("UnitFileState") == "disabled" and prop("ActiveState") in ("inactive", "failed")
            and prop("MainPID") == prop("ControlPID") == "0", "LEGACY_LAUNCHER_ACTIVE")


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
        require(parent == read(state/"d213-active"), "WINDOW_CLOSED")
        check_handoff(state/parent["run"], proposal)
        binary = "/usr/bin/docker"
        cfg = compile_profile(batch, state, dict(path=binary, sha256=install.filehash(binary)))
        raw = profile.canonical(cfg)
        source = STATE / "profile.json"
        install.publish(source, raw, 0o600)
        args = SimpleNamespace(mode="plan", profile=str(source), profile_sha256=profile.sha(raw),
                               unit_dir=str(UNITS), systemctl="/usr/bin/systemctl", checksum="/usr/bin/sha256sum")
        commit = policy["commit"]
        if install.delivery_pending(DEST, UNITS):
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
        check_handoff(state/parent["run"], proposal)
        # A2 imports this package from an ephemeral, commit-verified checkout.
        reader = STATE / "renewal_state.py"
        install.publish(reader, Path(__file__).with_name(reader.name).read_bytes(), 0o600)
        args.renewals = [str(reader), str(folder.resolve()), install.filehash(folder/"d213.json")]
        worker = STATE / "mcp_maintenance.py"
        install.publish(worker, Path(__file__).with_name(worker.name).read_bytes(), 0o600)
        args.maintenance = install.filehash(worker)
        activate(args, commit)

