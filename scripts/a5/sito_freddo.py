"""Dedicated A5. Preserve the installed generation, including PostgreSQL OIDs and Engine IDs."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from capture import cold
from capture.contract import canonical, digest_file, read_json, require, sha
from platform_restart.profile import custody, private_dir, save, sync_dir
from scripts.a5 import machine as m, campione
from tools.platform_restart import recovery

UNITS = Path("/etc/systemd/system")
BOOT = "ouf-platform-start.service"
BACKUP = "ouf-salvataggio"
ENGINE = ["/var/lib/containerd", "/var/lib/docker"]
JOURNAL = m.RESTORE
STAGE = Path("/.ouf-ripristino")
RESUME = Path("/var/lib/ouf-riaccensione.json")


def command(*args, wait=False, timeout=600, locks=None):
    env = m.seed.ENV
    if args == ("/usr/local/sbin/ouf-spegni",):
        env = dict(env, OUF_COLD_COPY="1")
    options = {}
    if locks:
        site, executor = locks
        options["pass_fds"] = (site, executor)
        env = dict(env, OUF_COPY_SITE_FD=str(site), OUF_COPY_EXECUTOR_FD=str(executor))
    result = subprocess.run(args, **options, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=timeout)
    if result.returncode:
        if b"RELEASE_TRANSACTION_OPEN" in result.stdout:
            print("Rilascio in corso, manutenzione non disponibile",file=sys.stderr)
            raise BlockingIOError
        if wait or result.returncode == 75 or any(k in result.stdout for k in (
                b"OPERATION_BUSY", b"READINESS_TIMEOUT", b"LEVEL_TIMEOUT", b"DOCKER_TIMEOUT")):
            raise TimeoutError
        require(False, "A5_COMMAND_"+Path(args[0]).name.upper())
    return result.stdout.decode().strip()


def generation(value):
    require(re.fullmatch("[a-z][a-z0-9-]{0,40}", value), "A5_GENERATION")
    return Path("/srv")/value


def selected(gen, units):
    root = generation(gen)
    require(BOOT in units and all(re.fullmatch(r"ouf-[a-zA-Z0-9@_.-]+\.(service|timer|socket)", u)
                                  and not u.startswith((BACKUP, "ouf-r3-")) for u in units), "A5_UNITS")
    return [f"/opt/{gen}-media", f"/opt/{gen}-deploy", root.as_posix(), f"/etc/ouf/{gen}",
            "/opt/ouf-a2", "/opt/ouf-platform", "/var/lib/ouf-platform", m.STATE.as_posix(),
            f"/var/lib/ouf-{gen}-tls", "/usr/libexec/ouf", "/etc/sudoers.d/ouf-a2",
            *("/usr/local/sbin/ouf-"+cmd for cmd in ("a2","accendi","spegni","stato","certificati")),
            *((UNITS/u).as_posix() for u in units),
            *(["/etc/ouf/salute", "/usr/local/sbin/ouf-salute", "/var/lib/ouf-salute"]
              if "ouf-salute.service" in units else []),
            *ENGINE]


def roots(gen):
    units = sorted(p.name for p in UNITS.glob("ouf-*") if not p.is_symlink()
                   and not p.name.startswith(BACKUP) and p.suffix in (".service",".timer",".socket"))
    paths = selected(gen, units)
    for path in paths:
        require(Path(path).resolve(strict=True) == Path(path), "A5_ROOT_LINK")
    enabled = command("systemctl","list-unit-files","ouf-*","--state=enabled",
                      "--no-legend","--no-pager").splitlines()
    enabled = sorted(l.split()[0] for l in enabled if not l.startswith(BACKUP))
    require(BOOT in enabled and set(enabled) <= set(units), "A5_ENABLED")
    return dict(paths=paths, units=units, enabled=enabled)


def mirror(root, batch, services):
    from tools.site_profile import ontopia_refresh
    row = ontopia_refresh.Update(root, batch, services["semanticService"],
                                 services["runner"].get("mode") == "locale").read()
    return {key:row[key] for key in ("active","previous")}


def catalogue(root):
    """Pin running images, six databases, live publication and storage, not a kit preview."""
    from tools.module_release import instance
    from tools.site_profile import keycloak, d213
    batch = read_json(root/"servizi/live/d213.json")
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    services = batch["recovery"]["services"]
    from tools.platform_restart import identity, profile
    platform = Path("/opt/ouf-platform")
    pin = read_json(platform/"installation.json")["profileSha256"]
    cfg = profile.load_profile((platform/"profile.json").read_bytes(), pin)
    with identity.release_locks([dict(executorRoot=identity.EXECUTOR)]):
        generation = identity.current_generation(cfg)["generation"]
    expected, parked = generation["active"], generation["retained"]
    names = {r["name"] for r in services.values()}
    require(names == expected.keys() and names | parked.keys() == set(command("docker","ps","-a","--format","{{.Names}}").splitlines())
            and command("docker","info","-f","{{.DockerRootDir}}") == ENGINE[1], "DEDICATED_ENGINE")
    for name, old in parked.items():
        fmt = '[{{json .Id}},{{json .State.Status}},{{json .HostConfig.RestartPolicy.Name}},{{json .NetworkSettings.Networks}}]'
        current, status, restart, networks = json.loads(command("docker","inspect","-f",fmt,name))
        require(current == old and status == "exited" and restart == "no" and not networks, "CONTAINER_DRIFT")
    images, volumes = {}, set()
    for name in sorted(names):
        fields = '[{{json .Id}},{{json .Image}},{{json .Mounts}},{{json .State.Running}},{{json .HostConfig.RestartPolicy.Name}}]'
        current, image, mounts, running, restart = json.loads(command("docker","inspect","-f",fields,name))
        require(current == expected[name] and restart == "no", "CONTAINER_DRIFT")
        if not running:
            raise TimeoutError
        images[name] = image
        for mount in mounts:
            if mount["Type"] == "volume":
                volumes.add(mount["Name"])
            elif mount["Type"] == "bind":
                source = Path(mount["Source"]).resolve(strict=True)
                require(source.is_relative_to(root) or str(source) in ("/usr/bin/busybox","/usr/bin/docker-proxy")
                        or source.is_relative_to("/opt/ouf-a2"), "EXTERNAL_BIND")
            else:
                require(mount["Type"] == "tmpfs", "EXTERNAL_MOUNT")
    site = read_json(root/"inbox/sito.json")
    require(site["postgres"]["volume"] in volumes and volumes == set(command("docker","volume","ls","-q").splitlines())
            and set(batch["receipts"]) == set(d213.MODULES)
            and instance.system_id(peer, cid) == peer["system"], "A5_DATABASES")
    databases = {r["database"] for r in batch["receipts"].values()}
    if site["access"]["iamKind"] == "keycloak-ouf":
        keycloak.verify(site, peer)
        databases.add(keycloak.DATABASE)
    for db in databases:
        require(campione.sql(peer, db, "SELECT current_database()", db).decode() == db, "DB_MISSING")
    etcd = services["etcd"]["name"]
    data = json.loads(command("docker","exec",etcd,"etcdctl","get","/apisix/","--prefix","-w","json",wait=True))
    require(data.get("kvs") and not data.get("more") and int(data["count"]) == len(data["kvs"]),
            "GATEWAY_PARTIAL")
    versions = {name:m.checked_file(Path(name)) for name in m.BINARIES}
    require(sha(canonical(versions)) == read_json(m.STATE)["done"]["docker"], "RUNTIME_VERSION")
    delivery = read_json(Path("/opt")/(site["access"]["installationId"]+"-media")/"servizi.json")
    return dict(images=images, databases=sorted(databases), system=peer["system"],
                mirror=mirror(root,batch,delivery),
                gateway=sha(canonical(sorted([row["key"], row["value"]] for row in data["kvs"]))),
                public=digest_file(root/"public/apisix.yaml"))


def companions(enabled):
    return [u for u in enabled if u != BOOT and not u.startswith(BACKUP)]


def wake(enabled, locks=None):
    command("systemctl","start","containerd.service","docker.service", wait=True)
    command("/usr/local/sbin/ouf-accendi", timeout=3600, locks=locks)
    if companions(enabled):
        command("systemctl","start",*companions(enabled),wait=True)


def resume(locks=None):
    # Acceso -> riservato -> pausa in /run -> copia -> riaccensione -> acceso.
    # Il marcatore precede il primo stop. Il finally mantiene entrambi i lock
    # durante i tentativi. Se muore il processo, la .path avvia solo la
    # riaccensione, appena si libera /srv. Al reboot la pausa sparisce e
    # subentra l'avvio ordinato, con la richiesta ancora su disco.
    # Uno stop esplicito ha sempre la precedenza.
    from tools.platform_restart.identity import maintenance_lock
    if not RESUME.exists():
        return
    if locks is None:
        with maintenance_lock(site=True) as owned:
            return restart_until_ready(owned)
    restart_until_ready(locks)


def restart_until_ready(locks):
    delay = 30
    while RESUME.exists():
        try:
            custody(RESUME)
            enabled = read_json(RESUME)
            recovery.COPY_PAUSE.unlink(missing_ok=True)
            # Il registro salute è nell'archivio. Solo a tar chiuso può tornare
            # a scrivere, anche se wake deve ancora riprovare per ore.
            if "ouf-salute.timer" in enabled:
                try:
                    command("systemctl", "start", "ouf-salute.timer", wait=True, timeout=15)
                except Exception:
                    # Non subordinare la riaccensione al monitor. wake riprova
                    # anche il timer insieme agli altri servizi.
                    print("Timer salute in attesa di riavvio", file=sys.stderr)
            if recovery.stopping("/var/lib/ouf-platform/receipts"):
                # Anche lo spegnimento esplicito ha bisogno del motore.
                command("systemctl","start","containerd.service","docker.service", wait=True)
                if companions(enabled):
                    command("systemctl","start",*companions(enabled),wait=True)
            else:
                wake(enabled, locks)
            RESUME.unlink()
            sync_dir(RESUME.parent)
        except Exception as exc:
            print("Riaccensione in attesa", type(exc).__name__, "nuovo tentativo fra", delay, "s",
                  file=sys.stderr, flush=True)
            time.sleep(delay)
            delay = min(900, delay*2)


def revision():
    code = Path(__file__).resolve().parents[2]
    git = ("/usr/bin/git", "--no-optional-locks", "-C", str(code))
    commit = command(*git,"rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",commit) and not command(
        *git,"status","--porcelain","--","scripts","tools","contracts"), "DEPLOY_REVISION")
    return commit


def executables(gen, machine):
    base = Path(__file__).resolve().parents[2]
    from scripts.a5.consegna import encode
    files = {f"opt/{gen}-deploy/{path}":digest_file(base/path) for path in (
        "scripts/a5/machine.py", "scripts/a5/install-docker.sh", "scripts/a5/ripristina.py",
        "scripts/a5/sito_freddo.py", "tools/capture/cold.py")}
    files[f"opt/{gen}-media/macchina.json"] = sha(encode(machine))
    return files


def transfer(machine, origin):
    plan = m.seed.digest(m.seed.canonical([origin,machine]))
    root = Path(machine["paths"]["root"])
    require(read_json(m.STATE)["plan"] == read_json(root/"machine.json")["plan"] == plan, "MACHINE_PLAN")
    return dict(origin=origin,plan=plan)


def backup(cfg, folder):
    gen = cfg["generation"]
    root = generation(gen)
    private_dir(root)
    info = roots(gen)
    info["backup"] = {k:cfg[k] for k in ("generation","sample","recipients","keep","minFreeMiB")}
    media = Path(info["paths"][0])
    machine = read_json(media/"macchina.json")
    revision_id = revision()
    require(revision_id == read_json(media/"ingressi/a2Base.json")["commit"], "DEPLOY_REVISION")
    require(not Path("/etc/ouf/r3-cert-renewal").exists(), "R3_EXCLUDED")
    m.validate(machine)
    require(machine["generation"] == gen, "A5_PROFILE")
    info.update(machine=machine, revision=revision_id, executables=executables(gen,machine),
                transfer=transfer(machine,m.Host(machine).machine))
    site = read_json(root/"inbox/sito.json")
    require(machine["iamKind"] == site["access"]["iamKind"], "A5_PROFILE")
    for name in (*m.material_groups(machine["iamKind"]), "ca.pem", "truststore",
                 "servizi/etcd-data/member/snap/db", "servizi/live/d213.json"):
        require((root/name).is_file() and not (root/name).is_symlink(), "MISSING_MATERIAL")
    store = site["access"]["storage"]
    require(Path(store["root"]).is_relative_to(root) and
            any((Path(store["root"])/store["dataDir"]).iterdir()), "MISSING_STORAGE")
    require(not RESUME.exists(), "RESUME_SITE_FIRST")
    sample = cfg["sample"]
    if sample is None:
        sample = campione.choose(read_json(root/"servizi/live/d213.json"))
    info.update(generation=gen, sample=sample, account=m.accounts(machine, True),
                catalogue=catalogue(root), witnesses=campione.measure(root, sample))
    require(info["account"], "ACCOUNTS")
    # Refuse the outage if even the allocated source blocks would consume the reserve.
    size = int(command("du","-scx","-B1","--",*info["paths"],timeout=1800).splitlines()[-1].split()[0])
    require(shutil.disk_usage(folder.parent).free > size + (cfg["minFreeMiB"] << 20), "CAPTURE_FREE_SPACE")
    pin = stopped_copy(cfg, folder, info)
    cold.verify_archives(folder, pin)
    # Reject a witness that changed while draining requests.
    verify_site(root, info)
    return pin


def stopped_copy(cfg, folder, info):
    from tools.platform_restart.identity import maintenance_lock
    try:
        with maintenance_lock(site=True) as locks:
            return capture_locked(cfg, folder, info, locks)
    except BlockingIOError:
        print("Manutenzione occupata, copia rinviata", file=sys.stderr)
        raise


def capture_locked(cfg, folder, info, locks):
    enabled = info["enabled"]
    require(not recovery.stopping("/var/lib/ouf-platform/receipts"), "STOP_REQUESTED")
    # Anche un rilascio interrotto può avere un giornale aperto senza un processo.
    command("/usr/local/sbin/ouf-spegni","--prova",timeout=600,locks=locks)
    save(RESUME, enabled)
    begin = time.monotonic()
    stopped = sealed = None
    try:
        timers = [u for u in enabled if u.endswith(".timer")]
        if timers:
            command("systemctl","stop",*timers)
            for unit in timers:
                state = command("systemctl","show",unit[:-6]+".service","-p","ActiveState","--value")
                if state not in ("inactive", "failed"):
                    raise TimeoutError
        sockets = [u for u in enabled if u.endswith(".socket")]
        if sockets:
            command("systemctl","stop",*sockets)
            command("systemctl","stop",*(u[:-7]+".service" for u in sockets))
        command("/usr/local/sbin/ouf-spegni", timeout=3600, locks=locks)
        require(not command("docker","ps","-q"), "WRITER_RUNNING")
        command("systemctl","stop",*companions(enabled),"docker.service","containerd.service")
        os.sync()
        stopped = time.monotonic()
        pin = cold.seal(folder, cfg, info, lambda sink: cold.pack(info["paths"], sink),
                        defer_verification=True)
        sealed = time.monotonic()
        return pin
    finally:
        resume(locks)
        if sealed is not None:
            end = time.monotonic()
            print(f"Copia A5 · arresto {stopped-begin:.2f}s · archivio {sealed-stopped:.2f}s · "
                  f"riavvio {end-sealed:.2f}s · fermo complessivo {end-begin:.2f}s", file=sys.stderr)


def verify_site(root, data):
    require(catalogue(root) == data["catalogue"], "CATALOGUE_DRIFT")
    campione.compare(data["witnesses"], campione.measure(root, data["sample"]))


def prepare_machine(machine, expected, journal):
    host = m.Host(machine)
    state = dict(done={}, pending="pacchetti")
    host.preflight(state)
    def install():
        host.execute("pacchetti")
        require(host.observe("pacchetti"), "PACKAGES_INCOMPLETE")
    journal.step("packages", install)
    def accounts():
        m.accounts(machine, True, apply=True, expected=expected)
        require(m.accounts(machine, True) == expected, "ACCOUNT_IDS")
    journal.step("accounts", accounts)


def storage_identity(site):
    # Rebind only device and inode numbers. Preserve the previous owner in the
    # recovery record and compare the directory set, permissions, policy and CID.
    from tools.storage import generation as g
    cfg = site["access"]["storage"]
    root = Path(cfg["root"])
    owner = read_json(root/"owner.json")
    current = g.directories(root)
    def stable(rows):
        return {name: row[2:] for name, row in rows.items()}
    require(stable(owner["directories"]) == stable(current) and
            owner["final"] == digest_file(root/cfg["configDir"]/"s3.json"), "STORAGE_DRIFT")
    if owner["directories"] != current:
        before = root.parent/"storage-before-restore.json"
        if not before.exists():
            save(before, owner)
        g.publish(root/"owner.json", g.encode(dict(owner, directories=current)))


def activate(machine, enabled):
    from scripts.a5 import tls_pubblico
    root = Path(machine["paths"]["root"])
    site = read_json(root/"inbox/sito.json")
    storage_identity(site)
    services = read_json(Path(machine["paths"]["bundle"]).parent/"servizi.json")
    if "tls" in services:
        tls_pubblico.install_names(site, services)
    alias = UNITS/"ouf-accendi.service"
    if not os.path.lexists(alias):
        alias.symlink_to(BOOT)
    require(alias.is_symlink() and os.readlink(alias) == BOOT, "BOOT_ALIAS")
    command(*m.runtime_args(machine), timeout=1800)
    command("systemctl","daemon-reload")


def inventory(data):
    gen = data["generation"]
    require(data["paths"] == selected(gen, data["units"]) and BOOT in data["enabled"]
            and set(data["enabled"]) <= set(data["units"]), "A5_PATHS")
    require(data["backup"]["generation"] == gen and data["backup"]["sample"] in (None, data["sample"]),
            "BACKUP_GENERATION")
    databases = data["catalogue"]["databases"]
    kind = data["machine"]["iamKind"]
    local = kind == "keycloak-ouf"
    require(kind in ("keycloak-ouf","existing-iam") and len(set(databases)) == 5 + int(local)
            and ("ouf_iam" in databases) == local and data["catalogue"]["images"],
            "A5_DATABASES")
    campione.compare(data["witnesses"], data["witnesses"])


NOTICE = Path("/etc/motd.d/90-ouf-ripristino")
ISSUE = Path("/etc/issue.d/90-ouf-ripristino.issue")
RULES = Path("/var/lib/ouf-ripristino.nft")


def notice(path, pending):
    from tools.site_profile.foundation import put
    if pending:
        path.parent.mkdir(mode=0o755, exist_ok=True)
        sync_dir(path.parent.parent)
        put(path, ("OUF - ricostruzione a metà, rimonta il supporto e rilancia questo comando "
                   "dalla stessa revisione con gli stessi parametri\n"
                   'python3 -I -B scripts/a5/ripristina.py ripristina "$COPIA" "$IDENTITA" "$PIN"\n'
                   ).encode(), mode=0o644)
    elif path.exists():
        path.unlink()
        sync_dir(path.parent)


def ingress(root, closed):
    """Blocca prima del DNAT anche Caddy. I controlli dal sito restano locali."""
    from tools.site_profile.foundation import put
    drop = UNITS/"docker.service.d/90-ouf-ripristino.conf"
    destroy = "destroy table inet ouf_ripristino"
    if closed:
        site = read_json(root/"inbox/sito.json")
        ports = {site["gatewayPort"]}
        if site["access"]["iamKind"] == "keycloak-ouf":
            ports.add(site["iamPort"])
        if "caddy" in site["recovery"]:
            ports.update((80,443))
        require(all(type(p) is int and 0 < p <= 65535 for p in ports), "INGRESS_PORT")
        rules = (destroy+"\ntable inet ouf_ripristino {\n"
                 " chain ingresso { type filter hook prerouting priority -310; policy accept;\n"
                 '  iifname != "lo" fib daddr type local tcp dport { '
                 + ", ".join(map(str,sorted(ports)))+" } drop\n }\n}\n")
        put(RULES,rules.encode())
        drop.parent.mkdir(mode=0o755,exist_ok=True)
        sync_dir(UNITS)
        put(drop,f"[Service]\nExecStartPre=/usr/sbin/nft -f {RULES}\n".encode(),mode=0o644)
        command("/usr/sbin/nft","-f",str(RULES))
    else:
        drop.unlink(missing_ok=True)
        sync_dir(drop.parent)
        command("systemctl","daemon-reload")
        command("/usr/sbin/nft",destroy)
        RULES.unlink(missing_ok=True)
        sync_dir(RULES.parent)


def restore(data, tar, pin, schedule):
    inventory(data)
    require(data.get("revision") == revision(), "DEPLOY_REVISION")
    gen = data["generation"]
    root = generation(gen)
    machine = data["machine"]
    require(data.get("executables") == executables(gen,machine), "DEPLOY_EXECUTABLES")
    m.validate(machine)
    require(machine["generation"] == gen and machine["paths"]["root"] == str(root), "A5_MACHINE")
    paths = list(map(Path, data["paths"]))
    for p in paths:
        require(p.parent.resolve() == p.parent, "TARGET_LINK")
    machine_id = digest_file(Path("/etc/machine-id"))
    if not os.path.lexists(JOURNAL):
        require(not list(Path("/srv").glob("*/machine.json")) and not list(UNITS.glob("ouf-*"))
                and not list(Path("/opt").glob("*-media")), "SITE_EXISTS")
        require(not any(os.path.lexists(p) for p in [*paths, STAGE, RESUME]), "SITE_EXISTS")
        m.runtime({}, False)
        m.account_ids(machine, data["account"], False)
        m.accounts(machine, False)
        notice(ISSUE, True)
        notice(NOTICE, True)
    else:
        custody(JOURNAL)
    journal = cold.begin(JOURNAL, pin, [*paths, STAGE], machine_id)
    def extract():
        if os.path.lexists(STAGE):
            private_dir(STAGE)
            shutil.rmtree(STAGE)
        require(shutil.disk_usage(STAGE.parent).free > tar.size, "RESTORE_SPACE")
        STAGE.mkdir(mode=0o700)
        cold.extract(tar, STAGE)
    journal.step("extract", extract)
    def move(p):
        p.parent.mkdir(mode=0o755, exist_ok=True)
        m.seed.trusted(p.parent)
        journal.move(STAGE/p.relative_to(p.anchor), p)
    move(paths[0])
    require(read_json(paths[0]/"macchina.json") == machine, "A5_MACHINE")
    if "accounts" not in journal.state["done"]:
        if journal.state["pending"] != "accounts":
            m.accounts(machine, False)
        prepare_machine(machine, data["account"], journal)
    for p in paths[1:]:
        move(p)
    require(transfer(machine, data["transfer"]["origin"]) == data["transfer"], "MACHINE_PLAN")
    # Prima di avviare il motore chiudiamo anche i port forwarding. Al reboot
    # Docker reinstalla il filtro prima di partire. Nessuna unità del sito è
    # abilitata finché il confronto non ha una ricevuta persistente.
    if "verified" not in journal.state["done"]:
        ingress(root, True)
    journal.step("services", lambda: activate(machine, data["enabled"]))
    wake(data["enabled"])
    journal.step("verified", lambda: verify_site(root, data))
    journal.step("schedule", lambda: schedule(data["backup"]))
    def publish():
        command("systemctl","enable",*data["enabled"])
        ingress(root, False)
        os.sync()
    journal.step("publish", publish)
    if STAGE.exists():
        for path in sorted(STAGE.rglob("*"),reverse=True):
            path.rmdir()
        STAGE.rmdir()
    journal.state["transfer"] = data["transfer"]
    journal.finish()
    notice(ISSUE, False)
    notice(NOTICE, False)
